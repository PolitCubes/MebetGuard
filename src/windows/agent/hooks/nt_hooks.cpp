// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "hooks/nt_hooks.hpp"

#include "nt.hpp"  // windows.h must come before detours.h

#include <detours.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

#include "core/exec_table.hpp"
#include "core/guard.hpp"
#include "core/module_table.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "hooks/exec_guard.hpp"
#include "hooks/load_gate.hpp"
#include "json_writer.hpp"
#include "report/cards.hpp"
#include "strings.hpp"

// The CRT's index of this module's implicit TLS block (tlssup).
extern "C" unsigned long _tls_index;

namespace mebet::hooks {

namespace {

// Originals (Detours replaces them with trampolines on attach).
nt::NtCreateSectionFn real_NtCreateSection = nullptr;
nt::NtMapViewOfSectionFn real_NtMapViewOfSection = nullptr;
nt::NtUnmapViewOfSectionFn real_NtUnmapViewOfSection = nullptr;
nt::NtAllocateVirtualMemoryFn real_NtAllocateVirtualMemory = nullptr;
nt::NtProtectVirtualMemoryFn real_NtProtectVirtualMemory = nullptr;
nt::NtFreeVirtualMemoryFn real_NtFreeVirtualMemory = nullptr;
nt::NtCreateSectionExFn real_NtCreateSectionEx = nullptr;
nt::NtMapViewOfSectionExFn real_NtMapViewOfSectionEx = nullptr;
nt::NtUnmapViewOfSectionExFn real_NtUnmapViewOfSectionEx = nullptr;
nt::NtAllocateVirtualMemoryExFn real_NtAllocateVirtualMemoryEx = nullptr;

// Test builds: MEBET_TEST_UNJUDGED_IMAGE_PROTECT=1 lets Java's own requests to change an image page's
// protection through unjudged — as a writer the hooks never see does (another process with a handle):
// what is left to catch such a patch is the image comparison (e2e image_hook_*). Read once at install.
bool g_test_unjudged_image_protect = false;
// Test builds: MEBET_TEST_UNMAP_DELAY_MS=<ms> holds back the unmap of a library the loader is unloading
// (an image whose record its unload notification has already dropped) for that long. The image then
// stays mapped, unrecorded and unlisted — the window a thread descheduled between the loader's unload
// notification and its unmap leaves on a busy machine, made long and certain (e2e unload_window).
// Read once at install.
DWORD g_test_unmap_delay_ms = 0;

// Canary tokens: an argument pointer only the self-check passes (ТЗ §7 «канарейка»).
// With our hook in place the call never reaches the kernel; without it the kernel sees
// arguments that fail validation and does nothing.
volatile PVOID g_tokens[kHookCount];
unsigned g_installed = 0;  // installed_mask()
volatile LONG g_canary_hits = 0;
inline bool is_token(const volatile void* p, int i) { return p == &g_tokens[i]; }
inline NTSTATUS canary(int i) {
    InterlockedOr(&g_canary_hits, 1 << i);
    return static_cast<NTSTATUS>(0xC00000EFL);  // STATUS_INVALID_PARAMETER_1
}

constexpr NTSTATUS kAccessDenied = nt::kStatusAccessDenied;

// A thread gets our implicit TLS block (thread_local, and the guard MSVC checks on every use of
// a function-local static) only after its early init, and loses it before it is gone; the heap
// still allocates and decommits on such a thread (at exit) and lands in these hooks. Touching
// TLS there reads address 8 * _tls_index and kills the process — seen on Windows ARM64 as
// hook_NtFreeVirtualMemory → guard::shutting_down() → core() while a thread exits. The hooks
// that judge (section, map, allocate, protect) cannot judge on such a thread: what needs no
// judging passes straight through, and what would — executable memory, an image — is refused.
// A thread really without TLS (being set up or torn down) asks for neither; game code that cleared
// its own TLS pointer around a call to get past the judge gets a refusal instead of a pass.
// The two that only forget (unmap, free) still forget: skipped, a region
// freed by a thread on its way out stayed in the tables as allowed, and whatever was allocated
// at that address later was taken for it. Everything they touch works without TLS (the tables
// and the shutdown flag are plain globals).

// What a view just mapped at `base` is, as the view itself tells — not the section handle, which may
// allow nothing. An image that can run code (SEC_IMAGE: allocation protection PAGE_EXECUTE_WRITECOPY);
// an image mapped only for its resources (SEC_IMAGE_NO_EXECUTE, LoadLibraryEx AS_IMAGE_RESOURCE: icons,
// version info, PAGE_READONLY) — NtQuerySection cannot tell this one from a code image, so every icon
// read from an unsigned file was judged as code and closed the game; plain data; or unknown, when
// nothing of the view is mapped here (a view the kernel put in another address space). TLS-free.
enum class View { unknown, code_image, resource_image, data };
View view_kind(void* base) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(base, &mbi, sizeof(mbi)) || mbi.AllocationBase != base || mbi.State != MEM_COMMIT)
        return View::unknown;
    if (mbi.Type == MEM_IMAGE) return execguard::executable(mbi.AllocationProtect) ? View::code_image : View::resource_image;
    return View::data;
}

inline bool tls_ready() {
    // TEB: NT_TIB (7 pointers), EnvironmentPointer, ClientId (2), ActiveRpcHandle, then
    // ThreadLocalStoragePointer — pointer slot 11 on x86, x64 and ARM64 alike.
    const auto* teb = reinterpret_cast<void* const*>(NtCurrentTeb());
    const auto* slots = static_cast<void* const*>(teb[11]);
    return slots && slots[_tls_index];
}

// The logic of each hook lives in a template that takes the real call as a lambda: the hook of
// the ТЗ and its Ex variant run the very same judge, only the call behind it differs.

// ---------------------------------------------------------------------------------------
// 1. NtCreateSection / 7. NtCreateSectionEx — the load gate.
bool image_attributes(ULONG allocation) {
    return (allocation & nt::kSecImage) != 0 && (allocation & nt::kSecImageNoExecute) != nt::kSecImageNoExecute;
}

template <typename Real>
NTSTATUS create_section(PHANDLE section, ULONG allocation, HANDLE file, Real real) {
    if (!tls_ready()) {
        if (image_attributes(allocation) && file) return kAccessDenied;  // cannot be judged here (see tls_ready)
        return real();
    }
    watchdog::check_from_hook();
    if (!image_attributes(allocation) || !file || guard::shutting_down() || gate::own_read_on_this_thread()) {
        return real();  // fast path
    }
    if (!gate::on_image_section(file)) {
        gate::on_section_call_done();
        return kAccessDenied;
    }
    const NTSTATUS s = real();
    // Looked at while the file is still held against writers: a second judging reads what the image has.
    const bool kept = !nt::ok(s) || !section || gate::confirm_section(file);
    gate::on_section_call_done();
    if (!kept) {
        CloseHandle(*section);
        *section = nullptr;
        return kAccessDenied;
    }
    if (nt::ok(s) && section) gate::on_section_created(*section);
    return s;
}

NTSTATUS NTAPI hook_NtCreateSection(PHANDLE section, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes,
                                    PLARGE_INTEGER max_size, ULONG page_protection, ULONG allocation, HANDLE file) {
    if (is_token(section, 0)) return canary(0);
    return create_section(section, allocation, file, [&] {
        return real_NtCreateSection(section, access, attributes, max_size, page_protection, allocation, file);
    });
}

NTSTATUS NTAPI hook_NtCreateSectionEx(PHANDLE section, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes,
                                      PLARGE_INTEGER max_size, ULONG page_protection, ULONG allocation, HANDLE file,
                                      PVOID extended, ULONG extended_count) {
    if (is_token(section, 6)) return canary(6);
    return create_section(section, allocation, file, [&] {
        return real_NtCreateSectionEx(section, access, attributes, max_size, page_protection, allocation, file,
                                      extended, extended_count);
    });
}

// ---------------------------------------------------------------------------------------
// 2. NtMapViewOfSection / 8. NtMapViewOfSectionEx — safety net for images, accounting for
//    executable data views.
bool section_is_image(HANDLE section) {
    nt::SectionBasicInformation info{};
    SIZE_T ret = 0;
    const auto& a = nt::api();
    if (!a.NtQuerySection || !nt::ok(a.NtQuerySection(section, nt::kSectionBasicInformation, &info, sizeof(info), &ret)))
        return false;
    return image_attributes(info.AllocationAttributes);
}

// The real call writes the mapped base and size into the hook's own locals, never the caller's
// out-variables, which another thread could zero between the syscall and the judge — a lost race then
// left an image mapped, unjudged. The caller's variables are set only at the very end, once judged.
template <typename Real>
NTSTATUS map_view(const char* operation, HANDLE section, HANDLE process, PVOID* out_base, PSIZE_T out_size,
                  ULONG protect, Real real) {
    PVOID lbase = out_base ? *out_base : nullptr;
    SIZE_T lsize = out_size ? *out_size : 0;
    auto give_back = [&](PVOID* ob, PSIZE_T os) {
        if (ob) *ob = lbase;
        if (os) *os = lsize;
    };
    if (!tls_ready()) {
        if (!execguard::is_current_process(process)) return real(out_base, out_size);
        if (execguard::executable(protect)) return kAccessDenied;  // cannot be judged here (see tls_ready)
        const NTSTATUS s = real(&lbase, &lsize);
        // Only the view tells whether it is an image that can run code; such a view is taken back, as
        // it cannot be judged here either. Data (icons, a resource image) passes.
        if (nt::ok(s) && lbase && view_kind(lbase) == View::code_image) {
            real_NtUnmapViewOfSection(process, lbase);
            return kAccessDenied;
        }
        give_back(out_base, out_size);
        return s;
    }
    watchdog::check_from_hook();
    if (guard::shutting_down() || !execguard::is_current_process(process)) return real(out_base, out_size);
    const bool confirmed = execguard::confirmed_current_process(process);
    execguard::Requester req;
    // NtQuerySection only for a view asked executable: a data view (every ZGC heap view, every file
    // mapping) needs no section type here — the view's own kind is read after the map. One system call
    // less per map.
    if (execguard::executable(protect) && !section_is_image(section)) {
        req = execguard::find_requester();
        if (!execguard::may_create_exec(req, operation, 0, out_size ? *out_size : 0)) return kAccessDenied;
    }
    const int op = exec::op_begin();
    const NTSTATUS s = real(&lbase, &lsize);
    if (!nt::ok(s) || !lbase || !lsize) {
        exec::op_end(op);
        give_back(out_base, out_size);
        return s;
    }
    const View k = view_kind(lbase);
    // Nothing of the view is mapped in this address space (unknown): it is in another process, whatever
    // the handle claimed — record nothing, judge nothing.
    if (k == View::unknown) {
        exec::op_end(op);
        give_back(out_base, out_size);
        return s;
    }
    if (k == View::resource_image) {  // an image that can run no code: no module to judge
        exec::op_end(op);
        give_back(out_base, out_size);
        return s;
    }
    if (k == View::code_image) {
        // A trusted view is recorded as a module; a handle we cannot prove is the game's own may not
        // plant one, so an image on such a handle is taken back rather than recorded.
        if (!confirmed || !gate::on_image_view(section, lbase, lsize, s)) {
            real_NtUnmapViewOfSection(process, lbase);
            lbase = nullptr;
            exec::op_end(op);
            give_back(out_base, out_size);
            return kAccessDenied;
        }
    } else if (execguard::executable(protect)) {  // an executable data view
        if (!confirmed) {  // never recorded as allowed on an unproven handle
            real_NtUnmapViewOfSection(process, lbase);
            lbase = nullptr;
            exec::op_end(op);
            give_back(out_base, out_size);
            return kAccessDenied;
        }
        execguard::record(reinterpret_cast<std::uintptr_t>(lbase), lsize, req, exec::Source::map);
    }
    // A non-executable data view (whatever NtQuerySection said) can run no code: nothing to judge.
    exec::op_end(op);
    give_back(out_base, out_size);
    return s;
}

NTSTATUS NTAPI hook_NtMapViewOfSection(HANDLE section, HANDLE process, PVOID* base, ULONG_PTR zero_bits,
                                       SIZE_T commit, PLARGE_INTEGER offset, PSIZE_T view_size, ULONG inherit,
                                       ULONG allocation, ULONG protect) {
    if (is_token(base, 1)) return canary(1);
    return map_view("NtMapViewOfSection", section, process, base, view_size, protect, [&](PVOID* b, PSIZE_T sz) {
        return real_NtMapViewOfSection(section, process, b, zero_bits, commit, offset, sz, inherit, allocation, protect);
    });
}

NTSTATUS NTAPI hook_NtMapViewOfSectionEx(HANDLE section, HANDLE process, PVOID* base, PLARGE_INTEGER offset,
                                         PSIZE_T view_size, ULONG allocation, ULONG protect, PVOID extended,
                                         ULONG extended_count) {
    if (is_token(base, 7)) return canary(7);
    return map_view("NtMapViewOfSectionEx", section, process, base, view_size, protect, [&](PVOID* b, PSIZE_T sz) {
        return real_NtMapViewOfSectionEx(section, process, b, offset, sz, allocation, protect, extended, extended_count);
    });
}

// ---------------------------------------------------------------------------------------
// 3. NtUnmapViewOfSection / 9. NtUnmapViewOfSectionEx — forget what is gone.
template <typename Real>
NTSTATUS unmap_view(HANDLE process, PVOID base, Real real) {
    if (tls_ready()) watchdog::check_from_hook();
    if (guard::shutting_down() || !base) return real();
    const auto addr = reinterpret_cast<std::uintptr_t>(base);
    if (config::kTestBuild && g_test_unmap_delay_ms && execguard::is_current_process(process) && !modules::find(addr)) {
        MEMORY_BASIC_INFORMATION m{};
        if (VirtualQuery(base, &m, sizeof(m)) && m.Type == MEM_IMAGE && m.AllocationBase == base)
            Sleep(g_test_unmap_delay_ms);  // see g_test_unmap_delay_ms
    }
    // The kernel takes any address inside the view, so the module is found by range and
    // forgotten by its own base: forgotten by the address the caller passed, a view unmapped
    // through an address in its middle stayed in the table with its trust.
    std::uintptr_t module_base = 0;
    const bool is_module = modules::find(addr, nullptr, &module_base);
    if (!execguard::is_current_process(process)) return real();
    if (!is_module && !exec::find(addr)) {
        // An image nothing here records: a library the loader is unloading (its record left at the
        // notification) — or anything else. Its unload record learns that its own image is gone, so an
        // image mapped at that base afterwards (past the hooks) gets no long wait as one "about to go"
        // (scans.cpp kUnmapDueMaxMs). By the view's own base, whatever address inside it was passed.
        MEMORY_BASIC_INFORMATION m{};
        const std::uintptr_t image = VirtualQuery(base, &m, sizeof(m)) && m.Type == MEM_IMAGE
                                         ? reinterpret_cast<std::uintptr_t>(m.AllocationBase)
                                         : 0;
        const NTSTATUS s = real();
        if (image && nt::ok(s)) modules::note_unmapped(image);
        return s;
    }
    std::uintptr_t begin = 0, end = 0;
    const bool range = execguard::allocation_range(addr, &begin, &end);
    const NTSTATUS s = real();
    if (nt::ok(s)) {
        if (range) exec::forget(begin, end);
        if (is_module) gate::on_view_unmapped(reinterpret_cast<void*>(module_base));
    }
    return s;
}

NTSTATUS NTAPI hook_NtUnmapViewOfSection(HANDLE process, PVOID base) {
    if (is_token(base, 2)) return canary(2);
    return unmap_view(process, base, [&] { return real_NtUnmapViewOfSection(process, base); });
}

NTSTATUS NTAPI hook_NtUnmapViewOfSectionEx(HANDLE process, PVOID base, ULONG flags) {
    if (is_token(base, 8)) return canary(8);
    return unmap_view(process, base, [&] { return real_NtUnmapViewOfSectionEx(process, base, flags); });
}

// ---------------------------------------------------------------------------------------
// 4. NtAllocateVirtualMemory / 10. NtAllocateVirtualMemoryEx — fast path: executable protection
//    not requested.
// Judged, called and recorded on the hook's own copies of the caller's base and size (as map_view): read
// twice from the caller's memory, another thread could change them in between — what was judged would
// not be what the system did, and what was recorded not what it allocated.
template <typename Real>
NTSTATUS allocate(const char* operation, HANDLE process, PVOID* base, PSIZE_T size, ULONG protect, Real real) {
    if (!tls_ready()) {
        if (execguard::executable(protect) && execguard::is_current_process(process)) return kAccessDenied;
        return real(base, size);
    }
    watchdog::check_from_hook();
    if (!execguard::executable(protect) || guard::shutting_down() || !execguard::is_current_process(process) ||
        !base || !size) {
        return real(base, size);
    }
    PVOID lbase = *base;
    SIZE_T lsize = *size;
    const execguard::Requester req = execguard::find_requester();
    if (!execguard::may_create_exec(req, operation, reinterpret_cast<std::uintptr_t>(lbase), lsize)) return kAccessDenied;
    const int op = exec::op_begin();
    const NTSTATUS s = real(&lbase, &lsize);
    if (nt::ok(s) && lbase) execguard::record(reinterpret_cast<std::uintptr_t>(lbase), lsize, req, exec::Source::allocate);
    exec::op_end(op);
    if (nt::ok(s)) {
        *base = lbase;
        *size = lsize;
    }
    return s;
}

NTSTATUS NTAPI hook_NtAllocateVirtualMemory(HANDLE process, PVOID* base, ULONG_PTR zero_bits, PSIZE_T size,
                                            ULONG type, ULONG protect) {
    if (is_token(base, 3)) return canary(3);
    return allocate("NtAllocateVirtualMemory", process, base, size, protect, [&](PVOID* b, PSIZE_T s) {
        return real_NtAllocateVirtualMemory(process, b, zero_bits, s, type, protect);
    });
}

NTSTATUS NTAPI hook_NtAllocateVirtualMemoryEx(HANDLE process, PVOID* base, PSIZE_T size, ULONG type, ULONG protect,
                                              PVOID extended, ULONG extended_count) {
    if (is_token(base, 9)) return canary(9);
    return allocate("NtAllocateVirtualMemoryEx", process, base, size, protect, [&](PVOID* b, PSIZE_T s) {
        return real_NtAllocateVirtualMemoryEx(process, b, s, type, protect, extended, extended_count);
    });
}

// ---------------------------------------------------------------------------------------
// 5. NtProtectVirtualMemory — fast path: the new protection is not executable.

// A protection change on a page that holds one of the guard's own patches (its ntdll hooks): any new
// protection — a page made only writable is where the original bytes go back in, before it is made
// executable again. Allowed code passes: antivirus hook engines that are allowed patch neighbouring
// stubs on the same pages. Code that is not, Java through FFM and its bridges included, does not.
bool on_hook_page(std::uintptr_t addr, std::size_t size) {
    const std::uintptr_t page = 0x1000;
    const std::uintptr_t b = addr & ~(page - 1), e = (addr + (size ? size : 1) + page - 1) & ~(page - 1);
    return hooks::in_own_patch_pages(b, e);
}

bool refuse_hook_page_protect(std::uintptr_t addr, std::size_t size, ULONG protect) {
    const execguard::Requester req = execguard::find_requester();
    if (req.allowed && !req.from_jvm_code) return false;
    report::Event ev;
    ev.type = "close.hook_page_protect";
    ev.level = report::Level::error;
    ev.title = "Closed: protection change on a page of the guard's hooks";
    char p[16];
    std::snprintf(p, sizeof(p), "0x%lX", static_cast<unsigned long>(protect));
    JsonWriter w;
    w.begin_object();
    w.field("address", cards::address_hex(addr));
    w.field("size", static_cast<std::uint64_t>(size));
    w.field("protect", p);
    w.key("requester").raw(cards::address_json(req.address));
    if (req.from_jvm_code) w.field("requester_kind", req.via_bridge ? "jvm_generated_code_via_bridge" : "jvm_generated_code");
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {ev.type};
    guard::signal(config::Module::hook_self_check, config::Reason::hook_tampered, std::wstring(), std::move(ev));
    return config::closes(config::Module::hook_self_check);
}

NTSTATUS NTAPI hook_NtProtectVirtualMemory(HANDLE process, PVOID* base, PSIZE_T size, ULONG protect, PULONG old) {
    if (is_token(base, 4)) return canary(4);
    if (!tls_ready()) {
        if (execguard::executable(protect) && execguard::is_current_process(process)) return kAccessDenied;
        return real_NtProtectVirtualMemory(process, base, size, protect, old);
    }
    watchdog::check_from_hook();
    if (!base || !size || guard::shutting_down()) return real_NtProtectVirtualMemory(process, base, size, protect, old);
    // One read of the caller's base and size: judged and changed is the same range (see allocate).
    PVOID lbase = *base;
    SIZE_T lsize = *size;
    const auto addr = reinterpret_cast<std::uintptr_t>(lbase);
    auto call = [&]() {
        const NTSTATUS st = real_NtProtectVirtualMemory(process, &lbase, &lsize, protect, old);
        if (nt::ok(st)) {
            *base = lbase;
            *size = lsize;
        }
        return st;
    };
    if (lbase && config::enabled(config::Module::hook_self_check) && on_hook_page(addr, lsize) &&
        execguard::is_current_process(process) && refuse_hook_page_protect(addr, lsize, protect)) {
        return kAccessDenied;
    }
    if (!execguard::executable(protect) || !lbase || !execguard::is_current_process(process)) return call();
    MEMORY_BASIC_INFORMATION mbi{};
    const bool on_image = modules::find(addr) ||
                          (VirtualQuery(lbase, &mbi, sizeof(mbi)) && mbi.Type == MEM_IMAGE);
    if (on_image) {
        // An image page made executable (relocations, import tables, a module's own self-modification,
        // a trusted overlay's hooks) belongs to the load gate. Only code the JVM itself never emits such
        // a request from — Java reaching the OS through the Foreign Function API (from_jvm_code) to make
        // jvm.dll's own .text writable-and-executable and run from its padding, or to restore ntdll's
        // hooked bytes — is judged here. The loader and every module (trusted or merely unrecognized)
        // pass, so no honest self-decrypting or relocating image is denied.
        if (g_test_unjudged_image_protect) return call();
        const execguard::Requester req = execguard::find_requester();
        if (req.from_jvm_code && !execguard::may_create_exec(req, "NtProtectVirtualMemory", addr, lsize))
            return kAccessDenied;
        return call();
    }
    if (exec::covers(addr, addr + (lsize ? lsize : 1))) return call();
    const execguard::Requester req = execguard::find_requester();
    if (!execguard::may_create_exec(req, "NtProtectVirtualMemory", addr, lsize)) return kAccessDenied;
    const int op = exec::op_begin();
    const NTSTATUS s = call();
    if (nt::ok(s)) execguard::record(reinterpret_cast<std::uintptr_t>(lbase), lsize, req, exec::Source::protect);
    exec::op_end(op);
    return s;
}

// ---------------------------------------------------------------------------------------
// 6. NtFreeVirtualMemory — fast path: nothing recorded at the address (lock-free lookup).
NTSTATUS NTAPI hook_NtFreeVirtualMemory(HANDLE process, PVOID* base, PSIZE_T size, ULONG type) {
    if (is_token(base, 5)) return canary(5);
    if (tls_ready()) watchdog::check_from_hook();
    if (guard::shutting_down() || !base || !size) return real_NtFreeVirtualMemory(process, base, size, type);
    // One read of the caller's base and size, for the look-up and for the call alike. Read twice, an
    // unrecorded address could be looked up while another thread put a recorded one in its place: that
    // region freed, its record left behind — and memory allocated there later would pass as allowed.
    PVOID lbase = *base;
    SIZE_T lsize = *size;
    auto call = [&]() {
        const NTSTATUS st = real_NtFreeVirtualMemory(process, &lbase, &lsize, type);
        if (nt::ok(st)) {
            *base = lbase;
            *size = lsize;
        }
        return st;
    };
    if (!lbase || !exec::find(reinterpret_cast<std::uintptr_t>(lbase))) return call();
    if (!execguard::is_current_process(process)) return call();
    std::uintptr_t begin = 0, end = 0;
    const bool release = (type & MEM_RELEASE) != 0;
    const bool range = release && execguard::allocation_range(reinterpret_cast<std::uintptr_t>(lbase), &begin, &end);
    const NTSTATUS s = call();
    if (nt::ok(s)) {
        if (range) {
            exec::forget(begin, end);
        } else {
            const auto b = reinterpret_cast<std::uintptr_t>(lbase);
            exec::forget(b, b + lsize);
        }
    }
    return s;
}

// ---------------------------------------------------------------------------------------

struct Target {
    const char* name;
    void** real;
    void* hook;
    void* entry;  // ntdll export (the patched address)
    unsigned char expected[16];
};

Target g_targets[kHookCount] = {
    {"NtCreateSection", reinterpret_cast<void**>(&real_NtCreateSection), reinterpret_cast<void*>(&hook_NtCreateSection), nullptr, {}},
    {"NtMapViewOfSection", reinterpret_cast<void**>(&real_NtMapViewOfSection), reinterpret_cast<void*>(&hook_NtMapViewOfSection), nullptr, {}},
    {"NtUnmapViewOfSection", reinterpret_cast<void**>(&real_NtUnmapViewOfSection), reinterpret_cast<void*>(&hook_NtUnmapViewOfSection), nullptr, {}},
    {"NtAllocateVirtualMemory", reinterpret_cast<void**>(&real_NtAllocateVirtualMemory), reinterpret_cast<void*>(&hook_NtAllocateVirtualMemory), nullptr, {}},
    {"NtProtectVirtualMemory", reinterpret_cast<void**>(&real_NtProtectVirtualMemory), reinterpret_cast<void*>(&hook_NtProtectVirtualMemory), nullptr, {}},
    {"NtFreeVirtualMemory", reinterpret_cast<void**>(&real_NtFreeVirtualMemory), reinterpret_cast<void*>(&hook_NtFreeVirtualMemory), nullptr, {}},
    // The Ex variants: hooked where ntdll has them.
    {"NtCreateSectionEx", reinterpret_cast<void**>(&real_NtCreateSectionEx), reinterpret_cast<void*>(&hook_NtCreateSectionEx), nullptr, {}},
    {"NtMapViewOfSectionEx", reinterpret_cast<void**>(&real_NtMapViewOfSectionEx), reinterpret_cast<void*>(&hook_NtMapViewOfSectionEx), nullptr, {}},
    {"NtUnmapViewOfSectionEx", reinterpret_cast<void**>(&real_NtUnmapViewOfSectionEx), reinterpret_cast<void*>(&hook_NtUnmapViewOfSectionEx), nullptr, {}},
    {"NtAllocateVirtualMemoryEx", reinterpret_cast<void**>(&real_NtAllocateVirtualMemoryEx), reinterpret_cast<void*>(&hook_NtAllocateVirtualMemoryEx), nullptr, {}},
};
constexpr int kRequiredHooks = 6;  // the six of the ТЗ; the Ex variants only where ntdll has them
constexpr unsigned kMandatoryMask = (1u << kRequiredHooks) - 1;  // always in the self-check mask

// Other threads must not run inside the bytes being patched: Detours suspends them.
std::vector<HANDLE> other_threads() {
    std::vector<HANDLE> out;
    const auto& a = nt::api();
    if (!a.NtGetNextThread) return out;
    const DWORD self = GetCurrentThreadId();
    const ACCESS_MASK access =
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION;
    HANDLE prev = nullptr;
    for (int guard_count = 0; guard_count < 4096; ++guard_count) {
        HANDLE next = nullptr;
        if (!nt::ok(a.NtGetNextThread(nt::current_process(), prev, access, 0, 0, &next)) || !next) break;
        // NtGetNextThread does not close the previous handle; keep those Detours needs.
        if (prev && GetThreadId(prev) == self) CloseHandle(prev);
        if (GetThreadId(next) != self) out.push_back(next);
        prev = next;
    }
    if (prev && GetThreadId(prev) == self) CloseHandle(prev);
    return out;
}

void allow_trampoline_regions() {
    for (const Target& tg : g_targets) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (*tg.real && VirtualQuery(*tg.real, &mbi, sizeof(mbi)) && mbi.Type == MEM_PRIVATE) {
            const auto b = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
            std::uintptr_t begin = 0, end = 0;
            if (execguard::allocation_range(b, &begin, &end)) {
                exec::allow(begin, end, exec::Owner{trust::Trust::self, modules::self_base(), exec::Source::hooks});
            }
        }
    }
}

}  // namespace

bool install(std::string* failed) {
    g_test_unjudged_image_protect = config::kTestBuild && !win::env(L"MEBET_TEST_UNJUDGED_IMAGE_PROTECT").empty();
    if (config::kTestBuild) {
        const std::wstring delay = win::env(L"MEBET_TEST_UNMAP_DELAY_MS");
        g_test_unmap_delay_ms = delay.empty() ? 0 : static_cast<DWORD>(std::wcstoul(delay.c_str(), nullptr, 10));
    }
    const auto& a = nt::api();
    real_NtCreateSection = a.NtCreateSection;
    real_NtMapViewOfSection = a.NtMapViewOfSection;
    real_NtUnmapViewOfSection = a.NtUnmapViewOfSection;
    real_NtAllocateVirtualMemory = a.NtAllocateVirtualMemory;
    real_NtProtectVirtualMemory = a.NtProtectVirtualMemory;
    real_NtFreeVirtualMemory = a.NtFreeVirtualMemory;
    real_NtCreateSectionEx = a.NtCreateSectionEx;
    real_NtMapViewOfSectionEx = a.NtMapViewOfSectionEx;
    real_NtUnmapViewOfSectionEx = a.NtUnmapViewOfSectionEx;
    real_NtAllocateVirtualMemoryEx = a.NtAllocateVirtualMemoryEx;
    for (int i = 0; i < kHookCount; ++i) {
        Target& tg = g_targets[i];
        tg.entry = *tg.real;
        if (!tg.entry && i < kRequiredHooks) {
            if (failed) *failed = std::string(tg.name) + " missing";
            return false;
        }
    }

    // One transaction patches the required six at once; each Ex variant is retried on its own, so one
    // the system has already patched in a way Detours cannot relocate cannot roll the rest back.
    auto attach = [&](const std::vector<int>& which, std::string* why) -> bool {
        std::vector<HANDLE> threads = other_threads();
        LONG err = DetourTransactionBegin();
        if (err == NO_ERROR) err = DetourUpdateThread(GetCurrentThread());
        for (HANDLE t : threads) DetourUpdateThread(t);
        const char* at = "DetourTransactionCommit";
        for (int i : which) {
            if (err != NO_ERROR) break;
            err = DetourAttach(g_targets[i].real, g_targets[i].hook);
            if (err != NO_ERROR) at = g_targets[i].name;
        }
        if (err == NO_ERROR) err = DetourTransactionCommit();
        else DetourTransactionAbort();
        for (HANDLE t : threads) CloseHandle(t);
        if (err != NO_ERROR && why) *why = std::string(at) + " error " + std::to_string(err);
        return err == NO_ERROR;
    };

    std::vector<int> required;
    for (int i = 0; i < kRequiredHooks; ++i) required.push_back(i);
    if (std::string why; !attach(required, &why)) {  // the six of the ТЗ must all go in
        if (failed) *failed = why;
        return false;
    }
    // The Ex variants, each on its own: one a security product has already patched is left out — the
    // periodic sweep still covers that path — instead of failing the whole install and closing an
    // honest game (hardening_failed).
    for (int i = kRequiredHooks; i < kHookCount; ++i) {
        if (!g_targets[i].entry) continue;
        if (!attach({i}, nullptr)) g_targets[i].entry = nullptr;  // not hooked after all
    }
    g_installed = 0;
    for (int i = 0; i < kHookCount; ++i) {
        if (!g_targets[i].entry) continue;
        std::memcpy(g_targets[i].expected, g_targets[i].entry, sizeof(g_targets[i].expected));
        g_installed |= 1u << i;
    }
    allow_trampoline_regions();
    return true;
}

namespace {
unsigned char* g_extra_entry = nullptr;   // the patched entry of attach_function
unsigned char g_extra_expected[16] = {};  // its bytes once patched
}  // namespace

bool attach_function(void** real, void* hook) {
    if (!real || !*real || g_extra_entry) return false;
    auto* entry = static_cast<unsigned char*>(*real);
    std::vector<HANDLE> threads = other_threads();
    LONG err = DetourTransactionBegin();
    if (err == NO_ERROR) err = DetourUpdateThread(GetCurrentThread());
    for (HANDLE t : threads) DetourUpdateThread(t);
    if (err == NO_ERROR) err = DetourAttach(real, hook);
    if (err == NO_ERROR) err = DetourTransactionCommit();
    else DetourTransactionAbort();
    for (HANDLE t : threads) CloseHandle(t);
    if (err != NO_ERROR) return false;
    g_extra_entry = entry;
    std::memcpy(g_extra_expected, entry, sizeof(g_extra_expected));
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(*real, &mbi, sizeof(mbi)) && mbi.Type == MEM_PRIVATE) {
        std::uintptr_t begin = 0, end = 0;
        if (execguard::allocation_range(reinterpret_cast<std::uintptr_t>(mbi.AllocationBase), &begin, &end))
            exec::allow(begin, end, exec::Owner{trust::Trust::self, modules::self_base(), exec::Source::hooks});
    }
    return true;
}

bool patched_entry_intact() {
    return !g_extra_entry || std::memcmp(g_extra_entry, g_extra_expected, sizeof(g_extra_expected)) == 0;
}

unsigned installed_mask() { return g_installed; }

unsigned canary_round() {
    InterlockedExchange(&g_canary_hits, 0);
    const auto& a = nt::api();
    SIZE_T zero = 0;
    // Each call is harmless if our hook is gone: invalid handles, zero sizes, zero protections.
    a.NtCreateSection(reinterpret_cast<PHANDLE>(const_cast<PVOID*>(&g_tokens[0])), 0, nullptr, nullptr, 0, 0, nullptr);
    a.NtMapViewOfSection(nullptr, nullptr, const_cast<PVOID*>(&g_tokens[1]), 0, 0, nullptr, &zero, 0, 0, 0);
    a.NtUnmapViewOfSection(nullptr, const_cast<PVOID>(static_cast<const volatile void*>(&g_tokens[2])));
    a.NtAllocateVirtualMemory(nullptr, const_cast<PVOID*>(&g_tokens[3]), 0, &zero, 0, 0);
    a.NtProtectVirtualMemory(nullptr, const_cast<PVOID*>(&g_tokens[4]), &zero, 0, nullptr);
    a.NtFreeVirtualMemory(nullptr, const_cast<PVOID*>(&g_tokens[5]), &zero, 0);
    if (g_installed & (1u << 6))
        a.NtCreateSectionEx(reinterpret_cast<PHANDLE>(const_cast<PVOID*>(&g_tokens[6])), 0, nullptr, nullptr, 0, 0, nullptr,
                            nullptr, 0);
    if (g_installed & (1u << 7))
        a.NtMapViewOfSectionEx(nullptr, nullptr, const_cast<PVOID*>(&g_tokens[7]), nullptr, &zero, 0, 0, nullptr, 0);
    if (g_installed & (1u << 8))
        a.NtUnmapViewOfSectionEx(nullptr, const_cast<PVOID>(static_cast<const volatile void*>(&g_tokens[8])), 0);
    if (g_installed & (1u << 9))
        a.NtAllocateVirtualMemoryEx(nullptr, const_cast<PVOID*>(&g_tokens[9]), &zero, 0, 0, nullptr, 0);
    // The six of the ТЗ are always in the mask, whatever g_installed holds: a 4-byte write to that
    // global must not take them out of the self-check — with the mandatory bits forced on, a canary
    // that no longer reaches a removed hook reads as "not reached" and the game is closed.
    return static_cast<unsigned>(InterlockedCompareExchange(&g_canary_hits, 0, 0)) & (g_installed | kMandatoryMask);
}

namespace {

// Follows one jump at a function entry: x86/x64 E9 rel32, EB rel8, FF 25 [mem];
// ARM64 B imm26 and LDR Xn, literal + BR Xn.
std::uintptr_t jump_target(const unsigned char* p) {
#if defined(_M_X64) || defined(_M_IX86)
    if (p[0] == 0xE9) return reinterpret_cast<std::uintptr_t>(p) + 5 + *reinterpret_cast<const std::int32_t*>(p + 1);
    if (p[0] == 0xEB) return reinterpret_cast<std::uintptr_t>(p) + 2 + static_cast<std::int8_t>(p[1]);
    if (p[0] == 0xFF && p[1] == 0x25) {
#if defined(_M_X64)
        const auto* slot = reinterpret_cast<const std::uintptr_t*>(p + 6 + *reinterpret_cast<const std::int32_t*>(p + 2));
#else
        const auto* slot = *reinterpret_cast<const std::uintptr_t* const*>(p + 2);
#endif
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(slot, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT) return *slot;
    }
    return 0;
#elif defined(_M_ARM64)
    const std::uint32_t op = *reinterpret_cast<const std::uint32_t*>(p);
    if ((op & 0xFC000000u) == 0x14000000u) {  // B imm26
        std::int32_t imm = static_cast<std::int32_t>(op & 0x03FFFFFFu);
        if (imm & 0x02000000) imm -= 0x04000000;
        return reinterpret_cast<std::uintptr_t>(p) + static_cast<std::intptr_t>(imm) * 4;
    }
    if ((op & 0xFF000000u) == 0x58000000u) {  // LDR Xt, literal
        std::int32_t imm19 = static_cast<std::int32_t>((op >> 5) & 0x7FFFFu);
        if (imm19 & 0x40000) imm19 -= 0x80000;
        const auto* slot = reinterpret_cast<const std::uintptr_t*>(p + static_cast<std::intptr_t>(imm19) * 4);
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(slot, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT) return *slot;
    }
    return 0;
#else
    (void)p;
    return 0;
#endif
}

}  // namespace

void check_entries(EntryCheck out[kHookCount]) {
    for (int i = 0; i < kHookCount; ++i) {
        const auto* p = static_cast<const unsigned char*>(g_targets[i].entry);
        out[i].name = g_targets[i].name;
        out[i].present = i < kRequiredHooks || (g_installed & (1u << i)) != 0;
        out[i].bytes_same = p && std::memcmp(p, g_targets[i].expected, sizeof(g_targets[i].expected)) == 0;
        out[i].first_jump = p ? jump_target(p) : 0;
    }
}

std::string entry_bytes_hex(int index, bool expected) {
    if (index < 0 || index >= kHookCount || !g_targets[index].entry) return std::string();
    return expected ? hex(g_targets[index].expected, 16) : hex(g_targets[index].entry, 16);
}

}  // namespace mebet::hooks

namespace mebet::hooks {

bool in_own_patch(std::uintptr_t begin, std::uintptr_t end) {
    for (int i = 0; i < kHookCount; ++i) {
        const auto e = reinterpret_cast<std::uintptr_t>(g_targets[i].entry);
        if (e && begin >= e && end <= e + sizeof(g_targets[i].expected)) return true;
    }
    return false;
}

bool in_own_patch_pages(std::uintptr_t begin, std::uintptr_t end) {
    if (!(g_installed)) return false;
    for (int i = 0; i < kHookCount; ++i) {
        const auto e = reinterpret_cast<std::uintptr_t>(g_targets[i].entry);
        if (e && (g_installed & (1u << i)) && e < end && e + sizeof(g_targets[i].expected) > begin) return true;
    }
    return false;
}

}  // namespace mebet::hooks
