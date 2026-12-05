// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "scan/image_integrity.hpp"

#include "nt.hpp"

#include <psapi.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/module_table.hpp"
#include "core/timing.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "hooks/nt_hooks.hpp"
#include "json_writer.hpp"
#include "report/cards.hpp"
#include "scan/scans.hpp"
#include "strings.hpp"
#include "trust/file_identity.hpp"
#include "trust/pe_file.hpp"

namespace mebet::integrity {

namespace {

using pe::kPage;

// Only images of our own machine type are compared: an ARM64X image in an emulated x64 process, or
// the native WOW64 layer in a 32-bit one, is laid out in memory by rules this comparison does not
// follow.
#if defined(_M_X64)
constexpr USHORT kOwnMachine = IMAGE_FILE_MACHINE_AMD64;
#elif defined(_M_ARM64)
constexpr USHORT kOwnMachine = IMAGE_FILE_MACHINE_ARM64;
#else
constexpr USHORT kOwnMachine = IMAGE_FILE_MACHINE_I386;
#endif

std::uint64_t fnv(const unsigned char* p, std::size_t n) {
    std::uint64_t h = 1469598103934665603ull;
    for (std::size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 1099511628211ull;
    return h;
}

bool read_self(std::uintptr_t addr, void* out, std::size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(addr), out, n, &got) && got == n;
}

std::string hex_bytes(const unsigned char* p, std::size_t n) {
    static const char d[] = "0123456789abcdef";
    std::string s;
    for (std::size_t i = 0; i < n; ++i) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

std::string hex_of(std::uint64_t v) {
    char at[32];
    std::snprintf(at, sizeof(at), "0x%llx", static_cast<unsigned long long>(v));
    return at;
}

// Opens the module's file and proves it is the one recorded (by id, when the record has one).
HANDLE open_module_file(const modules::Record& rec) {
    if (rec.path.empty()) return INVALID_HANDLE_VALUE;
    const HANDLE h = trust::open_read(rec.path);
    if (h == INVALID_HANDLE_VALUE || !rec.id_known) return h;
    trust::FileIdentity now{};
    if (!trust::identity_of(h, now) || now.volume != rec.id.volume ||
        std::memcmp(now.file_id, rec.id.file_id, sizeof(now.file_id)) != 0) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

// ---- What the file says the image holds ---------------------------------------------------------------

struct Range {
    std::uint32_t begin, end;  // RVAs, whole pages
};

// The pages of the file's code: every section the file marks executable.
std::vector<Range> code_ranges(const pe::Layout& l) {
    std::vector<Range> out;
    for (const pe::Section& s : l.sections) {
        if (!(s.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const std::uint64_t end = (std::uint64_t{s.va} + (s.vsize ? s.vsize : s.raw_size) + kPage - 1) & ~std::uint64_t{kPage - 1};
        if (end > 0xFFFF0000ull) continue;
        out.push_back({s.va & ~(kPage - 1), static_cast<std::uint32_t>(end)});
    }
    std::sort(out.begin(), out.end(), [](const Range& a, const Range& b) { return a.begin < b.begin; });
    std::vector<Range> merged;
    for (const Range& r : out) {
        if (!merged.empty() && r.begin <= merged.back().end) merged.back().end = std::max(merged.back().end, r.end);
        else merged.push_back(r);
    }
    return merged;
}

enum class Built { yes, unread, unknown };

// The bytes an image of this file holds at rva [rva, rva + n) once prepared for the base `as_base`: the
// file's, its base relocations applied. Built with a margin on both sides, so a pointer that straddles
// the edge of the range is whole — a page built alone kept half of such a pointer unmoved, and the half
// then stood as a change. unread: the file did not read now; unknown: it has a relocation of a kind
// this does not know.
Built expected(const pe::Bytes& f, const pe::Layout& l, std::uint64_t as_base, std::uint32_t rva, std::uint32_t n,
               std::vector<unsigned char>& room, unsigned char* out) {
    constexpr std::uint32_t kMargin = 8;
    const std::uint32_t lead = rva < kMargin ? rva : kMargin;
    if (std::uint64_t{rva} + n + kMargin > 0xFFFFFFFFull) return Built::unknown;
    room.resize(std::size_t{lead} + n + kMargin);
    const auto whole = static_cast<std::uint32_t>(room.size());
    if (!pe::file_view(f, l, rva - lead, whole, room.data())) return Built::unread;
    if (!pe::relocate(l, as_base, rva - lead, whole, room.data())) return Built::unknown;
    std::memcpy(out, room.data() + lead, n);
    return Built::yes;
}

// The places the file hands to the kernel hold what the kernel wrote there: taken as they are.
void take_kernel_sites(const pe::Layout& l, std::uint32_t rva, std::uint32_t n, const unsigned char* mem,
                       unsigned char* file) {
    const std::uint64_t end = std::uint64_t{rva} + n;
    auto it = std::lower_bound(l.kernel_sites.begin(), l.kernel_sites.end(), rva < 3 ? 0u : rva - 3);
    for (; it != l.kernel_sites.end() && *it < end; ++it)
        for (std::uint64_t at = *it; at < std::uint64_t{*it} + 4; ++at)
            if (at >= rva && at < end) file[at - rva] = mem[at - rva];
}

// ---- What honest programs write into code -------------------------------------------------------------

bool leads_to_allowed(std::uintptr_t target) { return target && scan::allowed_code(target); }

// A jump written at `at` (inside `mem`, the page at `page`) whose bytes end at or after `run_end`,
// leading into allowed code: an overlay's hook, or the guard's own.
bool honest_jump(const unsigned char* mem, std::uint32_t at, std::uint32_t run_end, std::uintptr_t page) {
    const unsigned char* b = mem + at;
    const std::uint32_t room = kPage - at;
#if defined(_M_ARM64)
    if (at % 4) return false;
    std::uint32_t op;
    if (room < 4) return false;
    std::memcpy(&op, b, 4);
    if ((op & 0xFC000000u) == 0x14000000u && at + 4 >= run_end) {  // B imm26
        std::int32_t imm = static_cast<std::int32_t>(op & 0x03FFFFFFu);
        if (imm & 0x02000000) imm -= 0x04000000;
        return leads_to_allowed(page + at + static_cast<std::intptr_t>(imm) * 4);
    }
    // LDR X16|X17, #8 ; BR X16|X17 ; .quad target
    if (room >= 16 && at + 16 >= run_end) {
        std::uint32_t op2;
        std::memcpy(&op2, b + 4, 4);
        const bool ldr = op == 0x58000050u || op == 0x58000051u;
        const bool br = op2 == 0xD61F0200u || op2 == 0xD61F0220u;
        if (ldr && br && (op & 0x1F) == ((op2 >> 5) & 0x1F)) {
            std::uint64_t t;
            std::memcpy(&t, b + 8, 8);
            return leads_to_allowed(static_cast<std::uintptr_t>(t));
        }
    }
    return false;
#else
    if (room >= 5 && b[0] == 0xE9 && at + 5 >= run_end) {  // jmp rel32
        std::int32_t rel;
        std::memcpy(&rel, b + 1, 4);
        return leads_to_allowed(page + at + 5 + static_cast<std::intptr_t>(rel));
    }
    if (room >= 2 && b[0] == 0xEB && at + 2 >= run_end)  // jmp rel8: stays inside the module
        return leads_to_allowed(page + at + 2 + static_cast<std::int8_t>(b[1]));
    if (room >= 6 && b[0] == 0xFF && b[1] == 0x25 && at + 6 >= run_end) {  // jmp [rip+disp32] / jmp [abs32]
        std::int32_t d;
        std::memcpy(&d, b + 2, 4);
#if defined(_M_X64)
        const std::uintptr_t slot = page + at + 6 + static_cast<std::intptr_t>(d);
#else
        const std::uintptr_t slot = static_cast<std::uint32_t>(d);
#endif
        std::uintptr_t t = 0;
        return read_self(slot, &t, sizeof(t)) && leads_to_allowed(t);
    }
    if (room >= 6 && b[0] == 0x68 && b[5] == 0xC3 && at + 6 >= run_end) {  // push imm32; ret
        std::uint32_t t;
        std::memcpy(&t, b + 1, 4);
        return leads_to_allowed(t);
    }
#if defined(_M_X64)
    if (room >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0 && at + 12 >= run_end) {
        std::uint64_t t;  // mov rax, imm64; jmp rax
        std::memcpy(&t, b + 2, 8);
        return leads_to_allowed(static_cast<std::uintptr_t>(t));
    }
    if (room >= 13 && b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3 &&
        at + 13 >= run_end) {
        std::uint64_t t;  // mov r11, imm64; jmp r11
        std::memcpy(&t, b + 2, 8);
        return leads_to_allowed(static_cast<std::uintptr_t>(t));
    }
    if (room >= 14 && b[0] == 0x68 && b[5] == 0xC7 && b[6] == 0x44 && b[7] == 0x24 && b[8] == 0x04 && b[13] == 0xC3 &&
        at + 14 >= run_end) {
        std::uint32_t lo, hi;  // push lo32; mov dword [rsp+4], hi32; ret
        std::memcpy(&lo, b + 1, 4);
        std::memcpy(&hi, b + 9, 4);
        return leads_to_allowed(static_cast<std::uintptr_t>((std::uint64_t{hi} << 32) | lo));
    }
#endif
    return false;
#endif
}

// One run of changed bytes [s, e) of the page: honest, or not. `image_size`: how much of the image is
// mapped.
bool honest_run(const unsigned char* mem, const unsigned char* file, std::uint32_t s, std::uint32_t e,
                std::uintptr_t page, std::size_t image_size) {
    if (hooks::in_own_patch(page + s, page + e)) return true;
    // The whole run is a table of pointers (an import table inside a code section, a hook's slot) and
    // every slot it touches is honest: into allowed code, or a system RVA of the file turned into a
    // pointer of its own at load (user32's service tables: no relocation entry, an RVA in the file, at
    // init the loader writes the address of its own private bookkeeping — a heap address, not even
    // inside the image; then the file must hold an RVA into the image there, the memory a pointer far
    // above the image's RVAs). A slot the run only half covers counts with the bytes it has.
    const std::uint32_t step = sizeof(void*);
    const std::uint32_t first = s & ~(step - 1);
    const std::uint32_t last = (e + step - 1) & ~(step - 1);
    bool all = first < last;
    for (std::uint32_t slot = first; all && slot < last && slot + step <= kPage; slot += step) {
        if (std::memcmp(mem + slot, file + slot, step) == 0) continue;  // untouched here
        std::uintptr_t v, fv;
        std::memcpy(&v, mem + slot, sizeof(v));
        if (leads_to_allowed(v)) continue;
        std::memcpy(&fv, file + slot, sizeof(fv));
        all = fv >= 0x1000 && fv < image_size && v >= 0x10000 && v != fv;
    }
    if (all) return true;
    if (e - s > 24) return false;  // longer than any hook: code laid in, a body rewritten
    for (std::uint32_t back = 0; back <= 8 && back <= s; ++back)
        if (honest_jump(mem, s - back, e, page)) return true;
    return false;
}

struct Finding {
    std::uint32_t at = 0, len = 0;
};

// The first dishonest run of changed bytes in the page, if any.
bool foreign_change(const unsigned char* mem, const unsigned char* file, std::uintptr_t page, std::size_t image_size,
                    Finding* out) {
    std::uint32_t i = 0;
    while (i < kPage) {
        if (mem[i] == file[i]) {
            ++i;
            continue;
        }
        std::uint32_t e = i + 1;
        // Runs a few equal bytes apart are one change (a jump whose displacement keeps a byte).
        for (std::uint32_t j = e; j < kPage && j < e + 8; ++j)
            if (mem[j] != file[j]) e = j + 1;
        if (!honest_run(mem, file, i, e, page, image_size)) {
            out->at = i;
            out->len = e - i;
            return true;
        }
        i = e;
    }
    return false;
}

Mismatch mismatch_at(std::uint64_t page_rva, const Finding& f, const unsigned char* mem, const unsigned char* file) {
    Mismatch m;
    m.rva = static_cast<std::uint32_t>(page_rva + f.at);
    m.length = f.len;
    const std::uint32_t show = f.len < 32 ? f.len : 32;
    m.memory_bytes = hex_bytes(mem + f.at, show);
    m.file_bytes = hex_bytes(file + f.at, show);
    return m;
}

// ---- 1. The image is its file's: every page of the code, once ------------------------------------------

enum class Compared { same, differs, unread, unknown };

// Every page of the file's code inside the mapped `extent` of the image at `base`, against the file as
// an image prepared for `as_base`.
Compared compare_code(std::uintptr_t base, std::size_t extent, const pe::Bytes& f, const pe::Layout& l,
                      const std::vector<Range>& code, std::uint64_t as_base, Mismatch* where) {
    constexpr std::uint32_t kChunk = 16 * kPage;
    std::vector<unsigned char> mem(kChunk), file(kChunk), room;
    const std::uint64_t mapped = extent & ~std::uint64_t{kPage - 1};
    for (const Range& r : code) {
        const std::uint64_t end = r.end < mapped ? r.end : mapped;
        for (std::uint64_t rva = r.begin; rva < end;) {
            const auto n = static_cast<std::uint32_t>(end - rva < kChunk ? end - rva : kChunk);
            if (!read_self(base + static_cast<std::uintptr_t>(rva), mem.data(), n)) return Compared::unread;
            const Built b = expected(f, l, as_base, static_cast<std::uint32_t>(rva), n, room, file.data());
            if (b == Built::unread) return Compared::unread;
            if (b == Built::unknown) return Compared::unknown;
            take_kernel_sites(l, static_cast<std::uint32_t>(rva), n, mem.data(), file.data());
            if (std::memcmp(mem.data(), file.data(), n) != 0) {
                for (std::uint32_t p = 0; p < n; p += kPage) {
                    Finding found;
                    if (std::memcmp(mem.data() + p, file.data() + p, kPage) == 0 ||
                        !foreign_change(mem.data() + p, file.data() + p, base + static_cast<std::uintptr_t>(rva) + p, extent,
                                        &found))
                        continue;
                    if (where) *where = mismatch_at(rva + p, found, mem.data() + p, file.data() + p);
                    return Compared::differs;
                }
            }
            rva += n;
            watchdog::worker_beat();
        }
    }
    return Compared::same;
}

}  // namespace

Origin view_is_file(std::uintptr_t base, std::size_t extent, HANDLE file, Mismatch* where) {
    timing::Scope scope(config::Module::image_origin);
    // Every page of the file's code is read here, through a view of the file: a page not in memory
    // waits on the file's device, and a share or a removable disk can keep it waiting for long.
    watchdog::SlowWork slow;
    const pe::Bytes f(file);
    pe::Layout l = pe::read_layout(f);
    if (!l.read) return Origin::unread;
    if (!l.usable || l.machine != kOwnMachine) return Origin::unknown;
    if (!pe::load_fixups(f, l)) return Origin::unread;
    if (!l.relocs_whole || !l.kernel_known) return Origin::unknown;
    const std::vector<Range> code = code_ranges(l);
    // The base the image's pointers were prepared for. Where the image sits — or, for a view mapped
    // somewhere else than the section was made for and not moved by a loader since, the base the kernel
    // wrote into the image's own header. Both are tried, each for the whole image: whichever it is, the
    // code must be the file's prepared for one base.
    std::uint64_t bases[2] = {base, 0};
    int count = 1;
    std::uint64_t header = 0;
    if (std::uint64_t{l.image_base_at} + 8 <= extent && read_self(base + l.image_base_at, &header, l.pe64 ? 8 : 4) &&
        header && header != base)
        bases[count++] = header;
    // A difference seen once is looked at again a moment later: a hook being written this instant is
    // half a jump.
    for (int look = 0; look < 2; ++look) {
        if (look) Sleep(20);
        Mismatch first;
        bool differs = true;
        for (int i = 0; i < count && differs; ++i) {
            Mismatch m;
            const Compared c = compare_code(base, extent, f, l, code, bases[i], &m);
            if (c == Compared::unread) return Origin::unread;
            if (c == Compared::unknown) return Origin::unknown;
            differs = c == Compared::differs;
            if (differs && i == 0) first = m;
        }
        if (!differs) return Origin::file;
        if (where) *where = first;
    }
    return Origin::foreign;
}

Judged judge_view(std::uintptr_t base, std::size_t extent, const std::wstring& path) {
    Judged j;
    HANDLE file = INVALID_HANDLE_VALUE;
    j.d = trust::decide_path(path, &file);
    if (file == INVALID_HANDLE_VALUE) return j;
    if (j.d.verdict.allowed && extent && config::enabled(config::Module::image_origin))
        j.origin = view_is_file(base, extent, file, &j.where);
    CloseHandle(file);
    return j;
}

bool refuse_foreign(std::uintptr_t base, const trust::Decision& d, Origin origin, const Mismatch& where,
                    const char* entrance) {
    const std::wstring name = win::file_name_of(d.facts.path);
    const bool differs = origin == Origin::foreign;
    // Test builds: what differs and where, so a failed e2e run says it. Not into a console: this can run
    // inside the load hook, and a console held by a text selection would hold the loading thread with it.
    if (config::kTestBuild && !win::stderr_is_console()) {
        std::fprintf(stderr, "[Mebet] image is not its file: %s entrance=%s %s +0x%x mem %s file %s\n",
                     to_utf8(d.facts.path).c_str(), entrance, differs ? "differs" : "unread",
                     static_cast<unsigned>(where.rva), where.memory_bytes.c_str(), where.file_bytes.c_str());
        std::fflush(stderr);
    }
    // The event holds the file's card, and the card reads the whole file. This can be the thread that is
    // loading the library: the event is built here only when the game closes for it (guard::signal).
    const std::string by = entrance;
    guard::signal(config::Module::image_origin, config::Reason::image_patched, name, [=]() {
        report::Event ev;
        ev.type = "close.image_not_file";
        ev.level = report::Level::error;
        ev.title = std::string(differs ? "Closed: image does not hold the code of its file "
                                       : "Closed: image whose code could not be compared with its file ") +
                   to_utf8(name);
        JsonWriter w;
        w.begin_object();
        w.key("file").raw(cards::file_card_json(d));
        w.field("base", cards::address_hex(base));
        w.field("entrance", by);
        w.field("kind", differs ? "image_not_file" : "image_unread");
        if (differs) {
            w.field("rva", hex_of(where.rva));
            w.field("length", static_cast<std::uint64_t>(where.length));
            w.field("memory_bytes", where.memory_bytes);
            w.field("file_bytes", where.file_bytes);
        }
        w.end_object();
        ev.extra_json = w.take();
        ev.fingerprint = {"close.image_not_file", to_utf8(lower_ascii(name))};
        return ev;
    });
    return config::closes(config::Module::image_origin);
}

void prove_loaded(std::uintptr_t base, HANDLE file) {
    if (!config::enabled(config::Module::image_origin)) return;
    modules::Record rec;
    if (!modules::record_at(base, &rec) || rec.trust == trust::Trust::unknown || !rec.size) return;
    const HANDLE own = file == INVALID_HANDLE_VALUE ? open_module_file(rec) : INVALID_HANDLE_VALUE;
    const HANDLE f = file == INVALID_HANDLE_VALUE ? own : file;
    if (f == INVALID_HANDLE_VALUE) return;
    Mismatch where;
    const Origin origin = view_is_file(base, rec.size, f, &where);
    // The report shows the file as the trust engine sees it (a module trusted without reading its file
    // is judged for that now). The record stays: the module is the loader's, and the close, when the
    // level asks for one, is on its way.
    if (origin == Origin::foreign || origin == Origin::unread)
        refuse_foreign(base, trust::decide(f, rec.path), origin, where, "startup");
    if (own != INVALID_HANDLE_VALUE) CloseHandle(own);
}

namespace {

// ---- 2 and 3. The periodic look at every trusted module ------------------------------------------------

// What the file says, read once per module record.
struct Known {
    std::uint64_t serial = 0;
    pe::Layout layout;
    bool comparable = false;  // a usable layout of this machine
    std::vector<Range> code;  // of a comparable layout
};

// Worker thread only.
std::map<std::uintptr_t, Known>& layouts() {
    static auto* m = new std::map<std::uintptr_t, Known>();
    return *m;
}
// (module base, page rva) → hash of the content last judged honest: not compared again until it changes.
std::map<std::pair<std::uintptr_t, std::uint32_t>, std::uint64_t>& judged() {
    static auto* m = new std::map<std::pair<std::uintptr_t, std::uint32_t>, std::uint64_t>();
    return *m;
}
// Bases of the modules whose executable page outside the code is already reported. One finding per
// module: a further page of it says nothing new, and a report reads the module's whole file (its card).
std::set<std::uintptr_t>& reported_exec() {
    static auto* s = new std::set<std::uintptr_t>();
    return *s;
}

// Forgets the modules that are gone (a base reused by another image is another record).
void forget_gone(const std::vector<modules::Record>& recs) {
    auto& known = layouts();
    for (auto it = known.begin(); it != known.end();) {
        bool live = false;
        for (const auto& r : recs) live = live || (r.base == it->first && r.serial == it->second.serial);
        if (live) {
            ++it;
            continue;
        }
        auto& j = judged();
        for (auto k = j.begin(); k != j.end();) k = k->first.first == it->first ? j.erase(k) : std::next(k);
        reported_exec().erase(it->first);
        it = known.erase(it);
    }
}

// The layout of the record's file. nullptr: the file did not open or read now — tried again next sweep.
Known* known_layout(const modules::Record& r) {
    auto& known = layouts();
    const auto it = known.find(r.base);
    if (it != known.end() && it->second.serial == r.serial) return &it->second;
    const HANDLE h = open_module_file(r);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    Known k;
    k.serial = r.serial;
    {
        watchdog::SlowWork slow;  // the headers are read from the file: the read can wait on its device
        const pe::Bytes f(h);
        k.layout = pe::read_layout(f);
    }
    CloseHandle(h);
    watchdog::worker_beat();
    if (!k.layout.read) return nullptr;
    k.comparable = k.layout.usable && k.layout.machine == kOwnMachine;
    if (k.comparable) k.code = code_ranges(k.layout);
    return &known.insert_or_assign(r.base, std::move(k)).first->second;
}

bool watched(const modules::Record& r) { return r.trust != trust::Trust::unknown && !r.path.empty() && r.size; }

// The file of the module whose pages are being compared: opened when its first changed page is met and
// kept until the sweep moves on to another module — one open and one view per module, not per page.
struct ModuleFile {
    std::size_t record = static_cast<std::size_t>(-1);
    HANDLE handle = INVALID_HANDLE_VALUE;
    std::unique_ptr<pe::Bytes> bytes;

    ~ModuleFile() { close(); }
    void close() {
        bytes.reset();
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        handle = INVALID_HANDLE_VALUE;
    }
    // nullptr: the file does not open now.
    const pe::Bytes* of(std::size_t index, const modules::Record& rec) {
        if (index != record) {
            close();
            record = index;
            handle = open_module_file(rec);
            if (handle != INVALID_HANDLE_VALUE) bytes = std::make_unique<pe::Bytes>(handle);
        }
        return bytes.get();
    }
};

void close_patched(const modules::Record& rec, const Mismatch& m) {
    report::Event ev;
    ev.type = "close.image_patched";
    ev.level = report::Level::error;
    const std::wstring name = win::file_name_of(rec.path);
    ev.title = "Closed: code changed in memory inside " + to_utf8(name);
    JsonWriter w;
    w.begin_object();
    w.key("module").raw(cards::file_card_json(rec.path));
    w.field("rva", hex_of(m.rva));
    w.field("length", static_cast<std::uint64_t>(m.length));
    w.field("memory_bytes", m.memory_bytes);
    w.field("file_bytes", m.file_bytes);
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.image_patched", to_utf8(lower_ascii(name))};
    guard::signal(config::Module::image_integrity, config::Reason::image_patched, name, std::move(ev));
}

void close_exec_page(const modules::Record& rec, std::uint32_t rva, DWORD protect, bool past_image) {
    const std::wstring name = win::file_name_of(rec.path);
    unsigned char head[32] = {};
    // A page behind a guard is reported as it was found: reading it would take the guard off.
    const bool read = !(protect & PAGE_GUARD) && read_self(rec.base + rva, head, sizeof(head));
    if (config::kTestBuild) {
        std::fprintf(stderr, "[Mebet] executable page outside the code: %s+0x%x protect 0x%x%s\n", to_utf8(name).c_str(),
                     static_cast<unsigned>(rva), static_cast<unsigned>(protect), past_image ? " (after the image)" : "");
        std::fflush(stderr);
    }
    report::Event ev;
    ev.type = "close.image_exec_page";
    ev.level = report::Level::error;
    ev.title = "Closed: executable page outside the code of " + to_utf8(name);
    JsonWriter w;
    w.begin_object();
    w.key("module").raw(cards::file_card_json(rec.path));
    w.field("rva", hex_of(rva));
    w.field("protect", hex_of(protect));
    w.field("where", past_image ? "after the image" : "inside the image, not a code section of the file");
    if (read) w.field("memory_bytes", hex_bytes(head, sizeof(head)));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.image_exec_page", to_utf8(lower_ascii(name))};
    guard::signal(config::Module::image_exec_pages, config::Reason::image_patched, name, std::move(ev));
}

// The image recorded at rec.base is still the one mapped there (not unloaded, not replaced).
bool still_mapped(const modules::Record& rec) {
    MEMORY_BASIC_INFORMATION m{};
    if (!VirtualQuery(reinterpret_cast<void*>(rec.base), &m, sizeof(m)) || m.Type != MEM_IMAGE ||
        reinterpret_cast<std::uintptr_t>(m.AllocationBase) != rec.base)
        return false;
    const std::wstring name = win::mapped_file_name(reinterpret_cast<void*>(rec.base));
    if (name.empty()) return false;
    if (!rec.kernel_name.empty()) return win::name_equals(name, rec.kernel_name);
    return win::name_equals(name, rec.path) || win::same_path(name, rec.path);
}

// The page is the process's own copy (written to), not one shared with the file's other mappings.
// False also when that cannot be said now.
bool own_copy(std::uintptr_t page) {
    unsigned char b;
    PSAPI_WORKING_SET_EX_INFORMATION q{};
    q.VirtualAddress = reinterpret_cast<void*>(page);
    // Read first: a page not in the working set says nothing about itself.
    return read_self(page, &b, 1) && QueryWorkingSetEx(GetCurrentProcess(), &q, sizeof(q)) && q.VirtualAttributes.Valid &&
           !q.VirtualAttributes.Shared;
}

// Where the code range that holds `rva` ends; 0 when the page is not the file's code.
std::uint32_t code_end(const std::vector<Range>& code, std::uint64_t rva) {
    for (const Range& r : code)
        if (rva >= r.begin && rva < r.end) return r.end;
    return 0;
}

struct Candidate {
    std::size_t record;
    std::uint32_t rva;
};

}  // namespace

void sweep() {
    if (!config::enabled(config::Module::image_integrity)) return;
    const std::vector<modules::Record> recs = modules::all();
    forget_gone(recs);

    // Every code page of every trusted module, in one query.
    std::vector<PSAPI_WORKING_SET_EX_INFORMATION> pages;
    std::vector<Candidate> where;
    for (std::size_t i = 0; i < recs.size(); ++i) {
        const modules::Record& r = recs[i];
        if (!watched(r)) continue;
        const Known* k = known_layout(r);
        if (!k || !k->comparable) continue;
        for (const Range& c : k->code) {
            for (std::uint64_t rva = c.begin; rva < c.end && rva < r.size; rva += kPage) {
                PSAPI_WORKING_SET_EX_INFORMATION q{};
                q.VirtualAddress = reinterpret_cast<void*>(r.base + static_cast<std::uintptr_t>(rva));
                pages.push_back(q);
                where.push_back({i, static_cast<std::uint32_t>(rva)});
            }
        }
    }
    if (pages.empty()) return;
    if (!QueryWorkingSetEx(GetCurrentProcess(), pages.data(),
                           static_cast<DWORD>(pages.size() * sizeof(PSAPI_WORKING_SET_EX_INFORMATION))))
        return;
    watchdog::worker_beat();

    ModuleFile open;
    std::vector<unsigned char> mem(kPage), file(kPage), room;
    for (std::size_t p = 0; p < pages.size() && !guard::closing(); ++p) {
        const auto& a = pages[p].VirtualAttributes;
        if (!a.Valid || a.Shared) continue;  // shared with the file's other mappings: unchanged
        const modules::Record& r = recs[where[p].record];
        const std::uint32_t rva = where[p].rva;
        const std::uintptr_t page = r.base + rva;
        if (!read_self(page, mem.data(), kPage)) continue;
        const std::uint64_t h = fnv(mem.data(), kPage);
        auto& j = judged();
        const auto key = std::make_pair(r.base, rva);
        const auto seen = j.find(key);
        if (seen != j.end() && seen->second == h) continue;

        pe::Layout& l = layouts()[r.base].layout;
        Built built = Built::unread;
        {
            // The module's file is read here — its relocations once, then the page — and a read can
            // wait on the file's device.
            watchdog::SlowWork slow;
            const pe::Bytes* f = open.of(where[p].record, r);
            if (f && pe::load_fixups(*f, l))
                built = l.relocs_whole ? expected(*f, l, r.base, rva, kPage, room, file.data()) : Built::unknown;
        }
        watchdog::worker_beat();
        if (built == Built::unread) continue;  // the file does not open or read now: next sweep
        if (built == Built::unknown) {
            j[key] = h;  // cannot be rebuilt (an unknown relocation kind): not judged, not retried
            continue;
        }
        take_kernel_sites(l, rva, kPage, mem.data(), file.data());
        Finding found;
        if (!foreign_change(mem.data(), file.data(), page, r.size, &found)) {
            j[key] = h;
            continue;
        }
        // A change seen once: looked at again a moment later, on an image proven still mapped — a
        // library unloaded under the look leaves its record for a moment, and another image's bytes
        // at its base are no patch of it.
        Sleep(20);
        if (!still_mapped(r) || !read_self(page, mem.data(), kPage)) continue;
        take_kernel_sites(l, rva, kPage, mem.data(), file.data());
        if (!foreign_change(mem.data(), file.data(), page, r.size, &found)) continue;
        const Mismatch m = mismatch_at(rva, found, mem.data(), file.data());
        if (config::kTestBuild) {
            // Which bytes and at which RVA: the report has them, the launcher log is what a failed
            // e2e run shows.
            std::fprintf(stderr, "[Mebet] integrity: %s+0x%x mem %s file %s\n", to_utf8(win::file_name_of(r.path)).c_str(),
                         static_cast<unsigned>(m.rva), m.memory_bytes.c_str(), m.file_bytes.c_str());
            std::fflush(stderr);
        }
        close_patched(r, m);
        j[key] = fnv(mem.data(), kPage);  // report mode: once per change
        if (config::closes(config::Module::image_integrity)) return;
    }
}

void exec_pages_sweep() {
    if (!config::enabled(config::Module::image_exec_pages)) return;
    const std::vector<modules::Record> recs = modules::all();
    forget_gone(recs);
    for (const modules::Record& r : recs) {
        if (guard::closing()) return;
        if (!watched(r) || reported_exec().count(r.base)) continue;
        const Known* k = known_layout(r);
        if (!k || !k->comparable) continue;
        const std::uintptr_t end = r.base + r.size;
        bool found = false;
        for (std::uintptr_t at = r.base; at < end && !found;) {
            MEMORY_BASIC_INFORMATION m{};
            if (!VirtualQuery(reinterpret_cast<void*>(at), &m, sizeof(m)) || m.Type != MEM_IMAGE ||
                reinterpret_cast<std::uintptr_t>(m.AllocationBase) != r.base)
                break;  // the image went under the walk: the memory sweep lets its record go
            const std::uintptr_t region_end = reinterpret_cast<std::uintptr_t>(m.BaseAddress) + m.RegionSize;
            if (region_end <= at) break;
            const std::uintptr_t stop = region_end < end ? region_end : end;
            // A guard on the page (PAGE_GUARD) hides nothing: it is executable the moment it is touched.
            if (m.State == MEM_COMMIT && (m.Protect & 0xF0)) {
                const bool guarded = (m.Protect & PAGE_GUARD) != 0;
                for (std::uintptr_t page = at; page < stop && !found;) {
                    const std::uint64_t rva = page - r.base;
                    if (const std::uint32_t code = code_end(k->code, rva)) {
                        // The file's code: the rest of that range with it. Where the range ends is the
                        // file's word, the image's size is the kernel's: a file that names code past
                        // what is mapped must not carry the walk past the image — in a 32-bit process
                        // the sum wraps, and the walk went on over somebody else's memory.
                        page = code < r.size ? r.base + code : end;
                        continue;
                    }
                    page += kPage;
                    // After the image as its file declares it, Windows keeps a page of its own (the
                    // jumps of the function overrides lead there): shared, like every page nobody
                    // wrote, and with no guard on it. One written to, or one somebody put a guard on,
                    // is not the kernel's. (A guarded page is not asked whose copy it is: the answer
                    // takes a read, and the read would take the guard off.)
                    const bool past_image = rva >= k->layout.size_of_image;
                    if (past_image && !guarded && !own_copy(r.base + static_cast<std::uintptr_t>(rva))) continue;
                    if (!still_mapped(r)) break;  // unloaded under the walk: another image's page
                    reported_exec().insert(r.base);
                    close_exec_page(r, static_cast<std::uint32_t>(rva), m.Protect, past_image);
                    found = true;  // one finding per module
                }
            }
            at = stop;
        }
        watchdog::worker_beat();
        if (found && config::closes(config::Module::image_exec_pages)) return;
    }
}

}  // namespace mebet::integrity
