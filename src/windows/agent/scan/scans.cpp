// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "scan/scans.hpp"

#include "nt.hpp"  // windows.h before detours.h

#include <detours.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <thread>
#include <vector>

#include "config.hpp"
#include "core/exec_table.hpp"
#include "core/foreign_stop.hpp"
#include "core/guard.hpp"
#include "core/module_table.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "hooks/exec_guard.hpp"
#include "hooks/load_gate.hpp"
#include "json_writer.hpp"
#include "process/dacl.hpp"
#include "report/cards.hpp"
#include "scan/image_integrity.hpp"
#include "strings.hpp"
#include "trust/file_identity.hpp"

namespace mebet::scan {

namespace {

// ---- Known threads: id → creation time (a reused id with another creation time is new).
struct Threads {
    SRWLOCK lock = SRWLOCK_INIT;
    std::map<DWORD, std::uint64_t> known;
};

Threads& threads() {
    static Threads* t = new Threads();
    return *t;
}

std::uint64_t creation_time(HANDLE thread) {
    FILETIME c{}, e{}, k{}, u{};
    if (!GetThreadTimes(thread, &c, &e, &k, &u)) return 0;
    return (static_cast<std::uint64_t>(c.dwHighDateTime) << 32) | c.dwLowDateTime;
}

std::uintptr_t start_address(HANDLE thread) {
    PVOID start = nullptr;
    const auto& a = nt::api();
    if (!a.NtQueryInformationThread ||
        !nt::ok(a.NtQueryInformationThread(thread, nt::kThreadQuerySetWin32StartAddress, &start, sizeof(start), nullptr)))
        return 0;
    return reinterpret_cast<std::uintptr_t>(start);
}

void close_foreign_thread(std::uintptr_t start, DWORD tid, const char* when) {
    report::Event ev;
    ev.type = "close.foreign_thread";
    ev.level = report::Level::error;
    ev.title = "Closed: thread starting outside allowed code";
    JsonWriter w;
    w.begin_object();
    w.field("when", when);
    w.field("thread_id", static_cast<std::uint64_t>(tid));
    w.key("start").raw(cards::address_json(start));
    std::string key;
    w.key("region").raw(cards::region_json(start, &key));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.foreign_thread", key.empty() ? std::string("no_region") : key};
    guard::signal(config::Module::foreign_threads, config::Reason::foreign_thread, std::wstring(), std::move(ev));
    // The thread is running in there already: stop its code (core/foreign_stop.hpp). Not before the
    // guard is armed — at start-up the walk would stop regions still to be judged, and the main
    // thread that carries that close out could run into one of them.
    if (guard::armed() && config::closes(config::Module::foreign_threads)) stop::foreign_code(start);
}

// `path`: the file mapped there, read when the image was found (it may be gone by now).
void close_hidden_image(std::uintptr_t base, const std::wstring& path) {
    report::Event ev;
    ev.type = "close.hidden_image";
    ev.level = report::Level::error;
    ev.title = "Closed: image mapped around the loader " + to_utf8(win::file_name_of(path));
    JsonWriter w;
    w.begin_object();
    w.field("base", cards::address_hex(base));
    std::string group;
    if (!path.empty()) {
        const trust::Decision d = trust::decide_path(path);
        w.key("file").raw(cards::file_card_json(d));
        group = d.facts.hashed ? d.facts.sha256.hex() : to_utf8(lower_ascii(win::file_name_of(path)));
    } else {
        w.key("region").raw(cards::region_json(base, &group));
    }
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.hidden_image", group};
    guard::signal(config::Module::hidden_images, config::Reason::hidden_image, win::file_name_of(path), std::move(ev));
    if (guard::armed() && config::closes(config::Module::hidden_images)) stop::hidden_image(base);
}

void close_foreign_region(const MEMORY_BASIC_INFORMATION& mbi, const char* when) {
    report::Event ev;
    ev.type = "close.foreign_code";
    ev.level = report::Level::error;
    ev.title = std::string("Closed: executable ") + (mbi.Type == MEM_MAPPED ? "mapped" : "private") +
               " memory outside the allowed table";
    std::string key;
    JsonWriter w;
    w.begin_object();
    w.field("when", when);
    w.field("source", "sweep: allocated outside the hooks or from another process");
    w.key("region").raw(cards::region_json(reinterpret_cast<std::uintptr_t>(mbi.BaseAddress), &key));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.foreign_code", key.empty() ? std::string("unreadable") : key};
    guard::signal(config::Module::foreign_exec_memory, config::Reason::foreign_code, std::wstring(), std::move(ev));
    // Hashed for the report above; now it stops running (and so does every other unvouched region).
    if (guard::armed() && config::closes(config::Module::foreign_exec_memory))
        stop::foreign_code(reinterpret_cast<std::uintptr_t>(mbi.BaseAddress));
}

bool loader_knows(std::uintptr_t addr) {
    HMODULE m = nullptr;
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                              reinterpret_cast<LPCWSTR>(addr), &m) != 0;
}

// Machine type and SizeOfImage from a mapped image's headers (SizeOfImage sits at the same
// offset in PE32 and PE32+). False when the headers are not readable.
bool image_header(std::uintptr_t base, USHORT* machine, DWORD* size) {
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 || dos->e_lfanew > 0x800) return false;
        const auto* nth = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + static_cast<std::uintptr_t>(dos->e_lfanew));
        if (nth->Signature != IMAGE_NT_SIGNATURE) return false;
        *machine = nth->FileHeader.Machine;
        *size = nth->OptionalHeader.SizeOfImage;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// M-01. Under WOW64 the system maps its own native images into every 32-bit process before
// any of our code runs: the native ntdll and the WOW64 layer (wow64*.dll; xtajit.dll on ARM64).
// The 32-bit loader list does not have them, so they looked like images mapped around the
// loader and the x86 build closed itself (hidden_image, 214) on every 64-bit Windows. Accept
// exactly those: the OS's native machine type, a WOW64-layer name and Microsoft-signed. The
// judgement path is the kernel's own name under System32, which `open_read` opens through
// Sysnative under WOW64.
bool wow64_layer_image(std::uintptr_t base) {
    static const USHORT native = win::wow64_native_machine();
    if (native == IMAGE_FILE_MACHINE_UNKNOWN) return false;
    USHORT machine = 0;
    DWORD size = 0;
    if (!image_header(base, &machine, &size) || machine != native || size == 0) return false;
    const std::wstring path = win::mapped_file_name(reinterpret_cast<void*>(base));
    const std::wstring name = win::file_name_of(path);
    static const wchar_t* const kLayer[] = {L"ntdll.dll",    L"wow64.dll",    L"wow64base.dll", L"wow64con.dll",
                                            L"wow64win.dll", L"wow64cpu.dll", L"xtajit.dll",    L"wowarmhw.dll"};
    bool layer = false;
    for (const wchar_t* k : kLayer) layer = layer || iequals_ascii(name, k);
    if (!layer || !win::same_path(path, win::windows_dir() + L"\\System32\\" + name)) return false;
    // The header is only a hint and may be smaller than what is mapped (an image grown by pages —
    // wow64cpu.dll maps 0xF000 for a 0xA000 SizeOfImage): the mapped range must cover the image.
    const std::size_t extent = win::image_extent(base);
    if (!extent || extent < static_cast<std::size_t>(size) || extent > static_cast<std::size_t>(size) + 0x10000)
        return false;
    // The file sits in the native System32, which a 32-bit open redirects away from — `open_read`
    // knows `Sysnative`. It must be the OS's own, signed file.
    const trust::Decision d = trust::decide_path(win::windows_dir() + L"\\System32\\" + name);
    if (!d.verdict.allowed || d.verdict.trust != trust::Trust::os) return false;
    modules::add(base, extent, trust::Trust::os, path);
    return true;
}

bool committed_exec(std::uintptr_t a) {
    MEMORY_BASIC_INFORMATION m{};
    return VirtualQuery(reinterpret_cast<void*>(a), &m, sizeof(m)) && m.State == MEM_COMMIT && (m.Protect & 0xF0) &&
           !(m.Protect & PAGE_GUARD);
}

bool readable(std::uintptr_t a, std::size_t n) {
    MEMORY_BASIC_INFORMATION m{};
    if (!VirtualQuery(reinterpret_cast<void*>(a), &m, sizeof(m)) || m.State != MEM_COMMIT) return false;
    if (m.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    if (!(m.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                       PAGE_EXECUTE_WRITECOPY)))
        return false;
    return a + n <= reinterpret_cast<std::uintptr_t>(m.BaseAddress) + m.RegionSize;
}

// ТЗ §5: executable memory created before the hooks (antivirus trampolines) cannot prove
// who asked for it; it is allowed only if its jumps lead into an allowed module.
bool preexisting_region_ok(std::uintptr_t begin, std::uintptr_t end) {
    int good = 0, bad = 0;
    const std::uintptr_t limit = end - begin > 0x10000 ? begin + 0x10000 : end;
    auto judge = [&](std::uintptr_t t) {
        if (!t || (t >= begin && t < end)) return;
        trust::Trust tr;
        if (modules::find(t, &tr)) {
            if (tr != trust::Trust::unknown) ++good; else ++bad;
        } else if (committed_exec(t)) {
            ++bad;
        }
    };
    __try {
#if defined(_M_ARM64)
        for (std::uintptr_t p = begin; p + 4 <= limit; p += 4) {
            const std::uint32_t op = *reinterpret_cast<const std::uint32_t*>(p);
            if ((op & 0x7C000000u) == 0x14000000u) {  // B / BL imm26
                std::int32_t imm = static_cast<std::int32_t>(op & 0x03FFFFFFu);
                if (imm & 0x02000000) imm -= 0x04000000;
                judge(p + static_cast<std::intptr_t>(imm) * 4);
            } else if ((op & 0xFF000000u) == 0x58000000u) {  // LDR Xt, literal
                std::int32_t imm19 = static_cast<std::int32_t>((op >> 5) & 0x7FFFFu);
                if (imm19 & 0x40000) imm19 -= 0x80000;
                const std::uintptr_t lit = p + static_cast<std::intptr_t>(imm19) * 4;
                if (readable(lit, 8)) judge(*reinterpret_cast<const std::uintptr_t*>(lit));
            }
        }
#else
        std::uintptr_t p = begin;
        while (p < limit) {
            const auto* b = reinterpret_cast<const unsigned char*>(p);
            if (b[0] == 0xFF && b[1] == 0x25) {  // jmp [rip+disp32] / jmp [abs32]
#if defined(_M_X64)
                const std::uintptr_t slot = p + 6 + *reinterpret_cast<const std::int32_t*>(b + 2);
#else
                const std::uintptr_t slot = *reinterpret_cast<const std::uint32_t*>(b + 2);
#endif
                if (readable(slot, sizeof(void*))) judge(*reinterpret_cast<const std::uintptr_t*>(slot));
                p += 6;
                continue;
            }
#if defined(_M_X64)
            if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {  // mov rax, imm64; jmp rax
                judge(*reinterpret_cast<const std::uintptr_t*>(b + 2));
                p += 12;
                continue;
            }
#endif
            PVOID target = nullptr;
            LONG extra = 0;
            const auto next = reinterpret_cast<std::uintptr_t>(
                DetourCopyInstruction(nullptr, nullptr, reinterpret_cast<PVOID>(p), &target, &extra));
            if (!next || next <= p) {
                ++p;
                continue;
            }
            if (target && target != DETOUR_INSTRUCTION_TARGET_DYNAMIC) judge(reinterpret_cast<std::uintptr_t>(target));
            p = next;
        }
#endif
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // the region changed under us; judge on what we saw
    }
    return good > 0 && bad == 0;
}

enum class SweepMode { startup, periodic };

// A hooked call records the executable memory it has just made a moment after making it, and the
// periodic walk can catch it in between: what it sees then looks like foreign code. Nothing but the
// record says who asked for such memory, so before it judges a find the walk looks again a few times
// over a quarter of a second — and while a hooked call is still between its real call and its record
// (a thread preempted right there), up to ten seconds longer. What has not settled by then is judged
// in this very sweep; nothing is carried over to the next one.
//
// What counts as settled is narrow on purpose: only a record made meanwhile. Memory that turns
// non-executable or goes away was still seen executable and unrecorded — counted as settled, it let
// shellcode that flips RX/RW slip through every sweep.
//
// Images need none of this waiting: an image carries its own proof — the file it is mapped from — and
// is judged by it whenever it is seen (judge_unrecorded_image). The window serves an image only while
// that file cannot be read.
//
// M-07, for the record: the sweep once skipped everything while a call was in flight, and a
// thread killed inside a hook left that count up for good. Now only calls on live threads count.
constexpr DWORD kSettleMs[] = {2, 18, 60, 170};
// A call still between its real call and its record, on a thread that still runs (descheduled
// right there, say) gets this long. A thread killed inside a hook is not waited for at all.
constexpr DWORD kInFlightMaxMs = 10000;
constexpr DWORD kInFlightStepMs = 50;
// A view whose file the load gate is judging: as long as a check may take, and some.
std::uint64_t pending_max_ms() { return static_cast<std::uint64_t>(config::opt().verify_timeout_ms) + 5000; }

// False — "nothing to judge" — as soon as a close is pending: the worker carries the close out
// only once the sweep returns, and the game must not run on for these seconds behind it.
template <typename Settled>
bool still_there(Settled settled) {
    for (const DWORD wait : kSettleMs) {
        if (guard::closing() || settled()) return false;
        Sleep(wait);
        watchdog::worker_beat();
    }
    // By the clock, not by summed sleeps: one settled() can block on a file open (a share that stalls),
    // and the loop must not then keep a whole sweep inside one find while every other check waits.
    const std::uint64_t deadline = GetTickCount64() + kInFlightMaxMs;
    while (GetTickCount64() < deadline && exec::live_op_within(kInFlightMaxMs)) {
        if (guard::closing() || settled()) return false;
        Sleep(kInFlightStepMs);
        watchdog::worker_beat();
    }
    return !guard::closing() && !settled();
}

// No image has its base at `alloc` any more.
bool image_gone(std::uintptr_t alloc) {
    MEMORY_BASIC_INFORMATION m{};
    return !VirtualQuery(reinterpret_cast<void*>(alloc), &m, sizeof(m)) || m.Type != MEM_IMAGE ||
           reinterpret_cast<std::uintptr_t>(m.AllocationBase) != alloc;
}

// No image of code has its base at `alloc` any more: none at all, or only one mapped for its resources
// (SEC_IMAGE_NO_EXECUTE, LoadLibraryEx AS_IMAGE_RESOURCE — GetFileVersionInfo maps one, and the trust
// engine and the report cards call it), which can run nothing and is never recorded (nt_hooks
// view_kind). Told by the view's allocation protection, which a page's protection does not change: an
// image of code whose pages were made non-executable is still one. CI: a library unloaded, and the
// guard's own version-info read put a resource view at the same base — the hidden image "stayed".
bool code_image_gone(std::uintptr_t alloc) {
    MEMORY_BASIC_INFORMATION m{};
    return image_gone(alloc) || (VirtualQuery(reinterpret_cast<void*>(alloc), &m, sizeof(m)) &&
                                 !execguard::executable(m.AllocationProtect));
}

// Volume and file id of the file mapped at `alloc` (not size and time: those its owner can change
// while the image is mapped). False when it cannot be read.
bool mapped_file_id(std::uintptr_t alloc, trust::FileIdentity& id) {
    const std::wstring path = win::mapped_file_name(reinterpret_cast<void*>(alloc));
    if (path.empty()) return false;
    const HANDLE h = trust::open_read(path);
    if (h == INVALID_HANDLE_VALUE) return false;
    const bool ok = trust::identity_of(h, id);
    CloseHandle(h);
    return ok;
}

bool same_file(const trust::FileIdentity& a, const trust::FileIdentity& b) {
    return a.volume == b.volume && std::memcmp(a.file_id, b.file_id, sizeof(a.file_id)) == 0;
}

// ---- An image of code that no record covers ---------------------------------------------------------
// It was mapped before the hooks, or past them (a direct system call, a view another process mapped) —
// or through a hook that is a moment from recording it. The walk does not try to tell which: that takes
// knowing what happened when, between its own looks and hooks at work on other threads, and every such
// guess has lost a race on a busy machine (games closed for loading and unloading their own libraries).
// It judges what is there instead — the file mapped as that image, by the gate's own rule:
//   allowed     recorded like any module — once its code is that file's code. No hook saw this image
//               made, so nothing but the mapping's name ties it to the file, and the name says which
//               file the section was made from, not what the section holds: every page of the file's
//               code is compared with the image (scan/image_integrity.hpp). A hook on its way records
//               the same image without that: it judged the file through the very handle the section
//               was made from. An image whose code is not its file's answers to image_origin; where
//               that only reports, it is recorded as before.
//   refused     the game closes: as an image around the loader (hidden_image) when the loader does not
//               list it, by the file's own refusal when it does.
//   unreadable  looked at again over the settle window (a file locked for a moment reads a moment
//               later); still an image of code with no file to read after it — refused the same.
// An image gone before it could be looked at leaves nothing to judge: the walk answers for what is in
// memory. One whose file was read and refused was there, and is refused even if the image is gone by
// then (one that vanished the moment its file was opened escaped every sweep) — unless a hook has taken
// the image over meanwhile: the hook has the last word, it records the image or refuses it itself.

// The name of the file mapped as an image of code at `alloc`. The walk read this region a moment ago,
// and libraries come and go meanwhile: by now a view of another kind may sit at the base (a library
// unloaded, a file mapped for its resources where it was), and that view's file is not the image's. So
// the name counts only read twice the same, with an image of code found there before and between — all
// by memory queries alone, before the file is touched. False: no such image there (any more), or it
// changed under the look; nothing to judge now. True with an empty name: the image is there and its
// file has no name to read.
bool code_image_name(std::uintptr_t alloc, std::wstring* name) {
    if (code_image_gone(alloc)) return false;
    *name = win::mapped_file_name(reinterpret_cast<void*>(alloc));
    if (code_image_gone(alloc)) return false;
    return win::name_equals(*name, win::mapped_file_name(reinterpret_cast<void*>(alloc)));
}

enum class Seen { nothing, allowed, refused, unread };

// One look at the image at `alloc`: its file judged and, when the file is allowed, its code compared with
// it. nothing: a hook has it now (recorded meanwhile, or its file is being judged by the gate this
// moment), or no image of code is there any more. unread: the file cannot be read now — or it is allowed
// and the image's code could not be read to compare.
Seen look_at_image(std::uintptr_t alloc, std::wstring* name, integrity::Judged* j) {
    if (modules::find(alloc) || modules::pending_within(alloc, pending_max_ms())) return Seen::nothing;
    if (!code_image_name(alloc, name)) return Seen::nothing;
    const std::size_t extent = win::image_extent(alloc);
    if (!extent) return Seen::nothing;
    *j = integrity::judge_view(alloc, extent, *name);
    if (j->d.verdict.allowed) return j->origin == integrity::Origin::unread ? Seen::unread : Seen::allowed;
    return j->d.facts.identity_known ? Seen::refused : Seen::unread;
}

// The file judged as `d` — by its id, as the trust engine judged it — is still mapped at `alloc` as an
// image of code. Libraries come and go between a look and what follows from it.
bool still_judged_file(std::uintptr_t alloc, const trust::Decision& d) {
    trust::FileIdentity now{};
    return d.facts.identity_known && !code_image_gone(alloc) && mapped_file_id(alloc, now) &&
           same_file(now, d.facts.identity);
}

// ---- Images the sweep recorded: which of them no hook ever claimed -----------------------------------
// The sweep records an allowed image it finds without a record, and most of the time a hook on another
// thread is a moment from recording that image itself (its record then replaces the sweep's). One the
// sweep's own record still stands for a while later came into the game past the hooks: allowed, so
// nothing to close for — and worth a report (gate::report_past_hooks).
struct Admitted {
    std::uint64_t serial = 0, at_ms = 0;
    trust::Decision d;
};
struct AdmittedImages {
    SRWLOCK lock = SRWLOCK_INIT;
    std::map<std::uintptr_t, Admitted> by_base;
};
AdmittedImages& admitted() {
    static AdmittedImages* a = new AdmittedImages();
    return *a;
}
// How long a hook that was mapping the image when the sweep saw it may take to record it.
constexpr std::uint64_t kHookWordMs = 2000;

void report_images_past_hooks() {
    std::vector<std::pair<std::uintptr_t, Admitted>> due;
    AdmittedImages& a = admitted();
    const std::uint64_t now = win::now_ms();
    AcquireSRWLockExclusive(&a.lock);
    for (auto it = a.by_base.begin(); it != a.by_base.end();) {
        if (now - it->second.at_ms < kHookWordMs) {
            ++it;
            continue;
        }
        due.emplace_back(it->first, std::move(it->second));
        it = a.by_base.erase(it);
    }
    ReleaseSRWLockExclusive(&a.lock);
    for (const auto& [base, image] : due) {
        modules::Record rec;
        if (modules::record_at(base, &rec) && rec.serial == image.serial) gate::report_past_hooks(image.d, base, "sweep");
    }
}

// The image at `alloc` was judged allowed: recorded as a module. The verdict is about the file that was
// mapped when its name was read, and libraries come and go meanwhile: recorded only if that very file is
// still mapped there as code, never over a record a hook has made meanwhile (add_if_absent), and taken
// back if the image went in between.
void record_judged_image(std::uintptr_t alloc, const trust::Decision& d) {
    const std::size_t extent = win::image_extent(alloc);
    if (!extent || !still_judged_file(alloc, d)) return;
    const std::uint64_t serial = modules::add_if_absent(alloc, extent, d.verdict.trust, d.facts.path, &d.facts.identity);
    if (!serial) return;  // a hook recorded it meanwhile
    if (!still_judged_file(alloc, d)) {
        modules::remove_if(alloc, serial);
        return;
    }
    AdmittedImages& a = admitted();
    AcquireSRWLockExclusive(&a.lock);
    a.by_base[alloc] = Admitted{serial, win::now_ms(), d};
    ReleaseSRWLockExclusive(&a.lock);
    if (config::kTestBuild) {  // test builds: the sweep, not a hook, admitted this image (e2e image_past_hooks_trusted)
        std::fprintf(stderr, "[Mebet] image no hook recorded, admitted: %s (%s)\n", to_utf8(d.facts.path).c_str(),
                     trust::trust_name(d.verdict.trust));
        std::fflush(stderr);
    }
}

void judge_unrecorded_image(std::uintptr_t alloc, const char* when) {
    if (wow64_layer_image(alloc)) return;
    std::wstring name;
    integrity::Judged j;
    Seen seen = look_at_image(alloc, &name, &j);
    if (seen == Seen::unread) still_there([&] { return (seen = look_at_image(alloc, &name, &j)) != Seen::unread; });
    if (guard::closing() || seen == Seen::nothing) return;
    const trust::Decision& d = j.d;
    if (d.verdict.allowed) {
        if (!gate::admit(d)) return;
        if (j.clean()) {
            record_judged_image(alloc, d);
            return;
        }
        // The file is allowed and the image does not hold its code — or the code could not be read to
        // tell. Only for the image that was looked at: a hook that took it over since has the last word,
        // and one that went meanwhile, or gave its place to another, is judged when it is seen again.
        if (modules::find(alloc) || modules::pending_within(alloc, pending_max_ms())) return;
        if (!still_judged_file(alloc, d)) return;
        if (integrity::refuse_foreign(alloc, d, j.origin, j.where, when)) {
            // Closing for it. The loader does not list it: nothing but a thread already inside runs
            // its code — stopped like an image mapped around the loader.
            if (guard::armed() && !loader_knows(alloc)) stop::hidden_image(alloc);
            return;
        }
        record_judged_image(alloc, d);  // reported only: recorded as before
        return;
    }
    // Refused. A hook that took the image over since has the last word: it records it or refuses it itself.
    if (modules::find(alloc) || modules::pending_within(alloc, pending_max_ms())) return;
    const bool listed = loader_knows(alloc);
    if (config::kTestBuild) {  // test builds: what was refused and why, so a failed e2e run says it
        std::fprintf(stderr, "[Mebet] image no hook recorded, refused: %s; file %s, rule %s; loader lists it %d\n",
                     to_utf8(name).c_str(), seen == Seen::unread ? "unreadable" : "read",
                     d.verdict.rule.empty() ? "-" : d.verdict.rule.c_str(), listed);
        std::fflush(stderr);
    }
    if (listed) gate::deny_module(d, d.verdict.reason, when);
    else close_hidden_image(alloc, name);
}

// The record at `alloc` still describes the image mapped there: the very file it was made for, told by
// its id — or, for a record without one (a KnownDLL, a WOW64 image, a file whose id the loader's
// handle could not read), by the kernel's name, and then by the id of the file under the record's own
// name (proven once, kept). Unreadable is not proof: a library on its way out is let go when it is
// gone, but a file kept from the guard by whoever mapped it leaves the record unproven.
//
// A name that changed is not yet another file. A file can be renamed while it is mapped, and the
// mapping's name follows it: that is how a library in use is updated — moved aside, the new one written
// in its place. The image is the same view of the same file. Taken for another file, its record was
// dropped and the image judged anew as one no hook had seen, and for as long as that took the library
// had no record: a thread that started in it meanwhile closed the game (foreign_thread). So under
// another name the file's id decides: the same file keeps its record, which takes the new name.
bool record_holds(std::uintptr_t alloc, const modules::Record& rec) {
    if (!rec.id_known && rec.path.empty() && rec.kernel_name.empty())
        return true;  // nothing to compare with (the guard's own views)
    bool stale = false;  // set only when a DIFFERENT file is positively seen mapped there
    bool other_name_unread = false;  // the last look: another name is mapped there, its file's id did not read
    auto look = [&] {
        other_name_unread = false;
        if (image_gone(alloc)) return true;  // going: the unmap hook removes the record; hold for now
        // The mapping's name as the kernel gives it now, against the one stored when the record was made
        // — both in the same form, so they compare reliably.
        if (!rec.kernel_name.empty()) {
            const std::wstring name = win::mapped_file_name(reinterpret_cast<void*>(alloc));
            if (name.empty()) return false;  // cannot read the mapping's name now: not proof, retry
            trust::FileIdentity now{};
            if (win::name_equals(name, rec.kernel_name)) {
                // The same name. An overwrite in place keeps the name, so confirm by id when it can be read.
                if (rec.id_known && mapped_file_id(alloc, now)) stale = !same_file(now, rec.id);
                return true;
            }
            // Another name. A record without an id has nothing but the name to tell by: another file.
            if (!rec.id_known) {
                stale = true;
                return true;
            }
            // With an id, the file under that name says which it is. One that does not read is looked at
            // again over the settle window (a file being moved opens a moment later), and counts as
            // another file if it never reads: a different file swapped in at this base has a different
            // name even when its own file cannot be opened to compare ids (a cheat unmapping a trusted
            // DLL by a direct syscall, mapping its own there, and keeping that file unreadable).
            if (!mapped_file_id(alloc, now)) {
                other_name_unread = true;
                return false;
            }
            stale = !same_file(now, rec.id);
            if (!stale) modules::moved(alloc, rec.serial, name);  // the same file, renamed: the record follows it
            return true;
        }
        trust::FileIdentity now{};
        if (rec.id_known) {
            if (!mapped_file_id(alloc, now)) return false;  // its file cannot be read now: not proof of a swap
            stale = !same_file(now, rec.id);
            return true;
        }
        const std::wstring name = win::mapped_file_name(reinterpret_cast<void*>(alloc));
        if (name.empty()) return false;
        if (win::name_equals(name, rec.path)) {  // the same name: hold, and pin the id if it can be read
            trust::FileIdentity was{};
            const HANDLE h = trust::open_read(rec.path);
            const bool known = h != INVALID_HANDLE_VALUE && trust::identity_of(h, was);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            if (known && mapped_file_id(alloc, now) && same_file(now, was))
                modules::prove_identity(alloc, rec.serial, now);
            return true;
        }
        // A different name is mapped here. Only a readable, differing id makes the record stale.
        trust::FileIdentity was{};
        const HANDLE h = trust::open_read(rec.path);
        const bool known = h != INVALID_HANDLE_VALUE && trust::identity_of(h, was);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (!known || !mapped_file_id(alloc, now)) return false;  // cannot compare: not proof
        stale = !same_file(now, was);
        return true;
    };
    // Never closed for a file that could not be read — whoever mapped it decides when it opens, and
    // an honest module whose file was locked or whose share dropped was closed for it. Stale only on
    // positive evidence — another file's id, or another name with no id to be read under it; a brief
    // settle window lets a transient read succeed.
    if (!look()) still_there(look);
    return !stale && !other_name_unread;
}

void sweep_memory(SweepMode mode) {
    const bool periodic = mode == SweepMode::periodic;
    report_images_past_hooks();
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    auto addr = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
    const auto max = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);
    if (addr < 0x10000) addr = 0x10000;
    std::uintptr_t last_image_base = 0;
    while (addr < max && !guard::closing()) {
        const std::uint64_t forgotten_before = exec::forget_generation();  // before the look (exec::forgotten_since)
        // A 32-bit process on WOW64: its system calls throw (not return 0) for the last unmapped page
        // before the 2 GB line, so nothing from there on can be asked. A 64-bit process has its whole
        // address space above that line — the limit must not be applied there.
        if (sizeof(void*) == 4 && addr >= 0x7FFF0000u) break;
        MEMORY_BASIC_INFORMATION mbi{};
        const BOOL vq = VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi));
        if (!vq) break;
        const auto base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const std::uintptr_t next = base + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
        watchdog::worker_beat();  // a walk over a big process is work, not silence
        if (mbi.State != MEM_COMMIT || !(mbi.Protect & 0xF0) || (mbi.Protect & PAGE_GUARD)) continue;
        if (mbi.Type == MEM_IMAGE) {
            const auto alloc = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
            if (alloc == last_image_base) continue;
            last_image_base = alloc;
            modules::Record rec;
            std::uintptr_t owner = 0;
            if (modules::record_at(alloc, &rec)) {
                // A record holds only while the file mapped there is the one judged. A view unmapped
                // past the hooks (a direct system call, another process) left its record behind, and
                // another image mapped at that base was taken for the old trusted one for good.
                if (record_holds(alloc, rec)) continue;
                modules::remove_if(alloc, rec.serial);  // stale: judged below like any image
            } else if (modules::find(alloc, nullptr, &owner)) {
                // An image starting inside the range of another record: images never overlap, so the
                // one recorded there is gone, and its range lent its trust to whatever is mapped in it
                // now — this image went unjudged for good. That record is stale; this image is judged.
                modules::Record old;
                if (owner == alloc || !modules::record_at(owner, &old)) continue;
                modules::remove_if(owner, old.serial);
            }
            if (config::enabled(config::Module::hidden_images))
                judge_unrecorded_image(alloc, mode == SweepMode::startup ? "startup" : "sweep");
            continue;
        }
        // MEM_PRIVATE / MEM_MAPPED executable.
        if (!config::enabled(config::Module::foreign_exec_memory)) continue;
        if (exec::covers(base, next)) continue;
        if (mode == SweepMode::startup && preexisting_region_ok(base, next)) {
            exec::allow(base, next, exec::Owner{trust::Trust::os, 0, exec::Source::preexisting});
            continue;
        }
        if (periodic && !still_there([&] {
                return exec::covers(base, next) || exec::forgotten_since(base, next, forgotten_before);
            }))
            continue;
        close_foreign_region(mbi, mode == SweepMode::startup ? "startup" : "sweep");
    }
    // Records whose view is gone — unmapped past the hooks (a direct system call, another process): the
    // unmap hook forgets every view it sees go, these it never saw. A record outliving its image would
    // lend its trust to whatever comes to that range later ("who asked", allowed_code). By serial: a
    // record another thread made meanwhile for a new image at that base stays.
    if (!guard::closing())
        for (const modules::Record& r : modules::all())
            if (image_gone(r.base)) modules::remove_if(r.base, r.serial);
}

void sweep_threads(SweepMode mode) {
    if (!config::enabled(config::Module::foreign_threads)) return;
    const auto& a = nt::api();
    if (!a.NtGetNextThread) return;
    Threads& t = threads();
    HANDLE prev = nullptr;
    for (int i = 0; i < 8192 && !guard::closing(); ++i) {
        HANDLE next = nullptr;
        if (!nt::ok(a.NtGetNextThread(nt::current_process(), prev, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next)) || !next) break;
        if (prev) CloseHandle(prev);
        prev = next;
        watchdog::worker_beat();
        const DWORD tid = GetThreadId(next);
        const std::uint64_t created = creation_time(next);
        AcquireSRWLockShared(&t.lock);
        auto it = t.known.find(tid);
        const bool known = it != t.known.end() && it->second == created;
        ReleaseSRWLockShared(&t.lock);
        if (known) continue;
        // Not seen yet (SKIP_THREAD_ATTACH, or before the agent): its DACL is still the default. One thread
        // is not like that — the game's first, created with the game's DACL (exe/main.cpp), which gives
        // these rights to nobody, the game included. The start-up look runs on that very thread, and a
        // thread needs no opening to ask about itself: its own pseudo-handle has every right.
        const bool self = tid == GetCurrentThreadId();
        HANDLE h = self ? nt::current_thread() : OpenThread(THREAD_QUERY_INFORMATION | WRITE_DAC | READ_CONTROL, FALSE, tid);
        if (!h) continue;
        const std::uintptr_t start = start_address(h);
        dacl::protect_thread(h);
        if (!self) CloseHandle(h);
        AcquireSRWLockExclusive(&t.lock);
        t.known[tid] = created;
        ReleaseSRWLockExclusive(&t.lock);
        if (start && !allowed_code(start)) close_foreign_thread(start, tid, mode == SweepMode::startup ? "startup" : "sweep");
    }
    if (prev) CloseHandle(prev);
}

}  // namespace

bool allowed_code(std::uintptr_t address) {
    trust::Trust t;
    if (modules::find(address, &t)) return t != trust::Trust::unknown;
    exec::Owner o{};
    if (exec::find(address, &o)) return o.trust != trust::Trust::unknown;
    return false;
}

namespace {

// KnownDLLs: section objects the system builds at boot from System32 (\KnownDlls) or
// SysWOW64 (\KnownDlls32). A module with such a name that sits in that folder came from
// there; only an administrator can change the list or the files.
std::vector<std::wstring> known_dll_names() {
    std::vector<std::wstring> out{L"ntdll.dll"};
    const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs";
    for (const auto& value : win::reg_value_names(HKEY_LOCAL_MACHINE, key)) {
        const std::wstring name = lower_ascii(win::reg_string(HKEY_LOCAL_MACHINE, key, value.c_str()));
        if (iends_with(name, L".dll")) out.push_back(name);
    }
    return out;
}

// A module that was in the process before the guard, as the start-up check recorded it.
struct Early {
    std::uintptr_t base = 0;             // 0: not recorded here as trusted (a hook has it, refused, gone)
    HANDLE file = INVALID_HANDLE_VALUE;  // the handle its file was judged through; none for a KnownDLL
};

void check_loaded_module(HMODULE m, const std::vector<std::wstring>& known, Early* early) {
    const auto base = reinterpret_cast<std::uintptr_t>(m);
    if (modules::find(base)) return;  // mapped through the hook already
    const std::size_t extent = win::image_extent(base);  // the kernel's, not the loader's entry
    if (!extent) return;
    const std::wstring path = win::mapped_file_name(m);  // from the kernel, not the PEB
    const std::wstring name = lower_ascii(win::file_name_of(path));
    if (win::same_path(win::dir_of(path), win::image_system_dir())) {
        for (const auto& k : known) {
            if (name == k) {
                modules::add(base, extent, trust::Trust::known_dll, path);
                early->base = base;
                return;
            }
        }
    }
    const trust::Decision d = gate::decide_loaded_module(base, extent, win::module_path(m), &early->file);
    // The gate's last word, as for every other way into the process: a JVM agent library that was here
    // before the guard is one all the same.
    if (d.verdict.allowed && gate::admit(d)) {
        modules::add(base, extent, d.verdict.trust, d.facts.path, d.facts.identity_known ? &d.facts.identity : nullptr);
        early->base = base;
    } else if (d.verdict.allowed) {
        modules::add(base, extent, trust::Trust::unknown, d.facts.path);  // refused by the gate: no trusted code
    } else if (config::enabled(config::Module::startup_self_check)) {
        modules::add(base, extent, trust::Trust::unknown, d.facts.path);
        gate::deny_module(d, config::Reason::early_module, "startup");
    }
}

// fn(0) … fn(n - 1), on this thread and a few helpers: the checks are independent (ТЗ §2: speed).
template <typename Fn>
void on_a_few_threads(DWORD n, Fn fn) {
    std::atomic<DWORD> next{0};
    auto work = [&]() {
        for (DWORD i = next.fetch_add(1); i < n && !guard::closing(); i = next.fetch_add(1)) fn(i);
    };
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const unsigned helpers = si.dwNumberOfProcessors > 4 ? 3u : si.dwNumberOfProcessors > 1 ? si.dwNumberOfProcessors - 1 : 0u;
    std::vector<std::thread> pool;
    for (unsigned h = 0; h < helpers; ++h) pool.emplace_back(work);
    work();
    for (auto& t : pool) t.join();
}

}  // namespace

void startup_check() {
    // 1. Every module in the loader list, by the same rule as new loads (ТЗ §5).
    HMODULE mods[1024];
    DWORD needed = 0;
    DWORD n = 0;
    if (EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed))
        n = needed / sizeof(HMODULE) < 1024 ? needed / sizeof(HMODULE) : 1024;
    std::vector<Early> early(n);
    {
        const std::vector<std::wstring> known = known_dll_names();
        on_a_few_threads(n, [&](DWORD i) { check_loaded_module(mods[i], known, &early[i]); });
    }
    // 2. One full pass over memory (ТЗ §5): early injections before the agent.
    execguard::judge_pending();
    sweep_memory(SweepMode::startup);
    // 3. The modules of step 1 were mapped before there was a hook to see it: recorded on their files'
    //    verdicts, each now proves it holds its file's code (scan/image_integrity.hpp). After step 2,
    //    not before: a jump another program has put into one of them — an antivirus — is honest by
    //    where it leads, and that is known once every module and every piece of executable memory that
    //    was here has been judged.
    on_a_few_threads(n, [&](DWORD i) {
        if (early[i].base) integrity::prove_loaded(early[i].base, early[i].file);
    });
    for (Early& e : early)
        if (e.file != INVALID_HANDLE_VALUE) CloseHandle(e.file);
    // 4. The threads that were here.
    sweep_threads(SweepMode::startup);
    guard::arm();
}

void memory_sweep() { sweep_memory(SweepMode::periodic); }

void quick_memory_look() {
    // Every second, a look with no waiting and no judging: is there executable memory the table does
    // not know, or an image nothing has recorded? Then the full sweep runs now rather than in up to
    // five seconds — code that came without a new thread (a thread hijacked, an APC, a thread started
    // with SKIP_THREAD_ATTACH) had all that time to do its work and go.
    if (!config::enabled(config::Module::foreign_exec_memory) && !config::enabled(config::Module::hidden_images)) return;
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    auto addr = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
    const auto max = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);
    if (addr < 0x10000) addr = 0x10000;
    std::uintptr_t last_image = 0;
    bool suspicious = false;
    while (addr < max && !guard::closing() && !suspicious) {
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQuery(reinterpret_cast<void*>(addr), &m, sizeof(m))) break;
        const auto base = reinterpret_cast<std::uintptr_t>(m.BaseAddress);
        const std::uintptr_t next = base + m.RegionSize;
        if (next <= addr) break;
        addr = next;
        if (m.State != MEM_COMMIT || !(m.Protect & 0xF0) || (m.Protect & PAGE_GUARD)) continue;
        if (m.Type == MEM_IMAGE) {
            const auto alloc = reinterpret_cast<std::uintptr_t>(m.AllocationBase);
            if (alloc == last_image) continue;
            last_image = alloc;
            suspicious = config::enabled(config::Module::hidden_images) && !modules::find(alloc) &&
                         !modules::pending_within(alloc, pending_max_ms());
        } else {
            suspicious = config::enabled(config::Module::foreign_exec_memory) && !exec::covers(base, next) &&
                         !stop::stopped(base);
        }
    }
    if (suspicious) sweep_memory(SweepMode::periodic);
}
void thread_sweep() { sweep_threads(SweepMode::periodic); }

void on_thread_attach() {
    const std::uintptr_t start = start_address(nt::current_thread());
    dacl::protect_current_thread();
    Threads& t = threads();
    const DWORD tid = GetCurrentThreadId();
    const std::uint64_t created = creation_time(GetCurrentThread());
    AcquireSRWLockExclusive(&t.lock);
    t.known[tid] = created;
    ReleaseSRWLockExclusive(&t.lock);
    if (guard::armed() && start && config::enabled(config::Module::foreign_threads) && !allowed_code(start)) {
        // The thread has not run one instruction of its own yet. A hand-mapped image (memory written
        // from outside, sections relocated and imports resolved by the injector, a thread started at
        // its entry — no loader, so no load gate) was only reported here, and the thread then went on
        // into the cheat while the close took its time. Its code is made non-executable before this
        // returns: the thread faults on its first instruction and is parked there
        // (core/foreign_stop.hpp). Only when the close is real — in report mode the game runs on.
        const unsigned stopped = config::closes(config::Module::foreign_threads) ? stop::foreign_code(start) : 0u;
        // Inside DllMain: keep it light, the worker builds the full report.
        report::Event ev;
        ev.type = "close.foreign_thread";
        ev.level = report::Level::error;
        ev.title = "Closed: thread starting outside allowed code";
        ev.extra_json = "{\"when\":\"thread_attach\",\"start\":\"" + cards::address_hex(start) +
                        "\",\"stopped_regions\":" + std::to_string(stopped) + "}";
        ev.fingerprint = {"close.foreign_thread", "thread_attach"};
        guard::signal(config::Module::foreign_threads, config::Reason::foreign_thread, std::wstring(), std::move(ev));
    }
}

}  // namespace mebet::scan
