// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "scan/image_integrity.hpp"

#include "nt.hpp"

#include <psapi.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "config.hpp"
#include "core/exec_table.hpp"
#include "core/guard.hpp"
#include "core/module_table.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "hooks/nt_hooks.hpp"
#include "json_writer.hpp"
#include "report/cards.hpp"
#include "scan/scans.hpp"
#include "strings.hpp"
#include "trust/engine.hpp"
#include "trust/file_identity.hpp"

namespace mebet::integrity {

namespace {

constexpr std::uint32_t kPage = 0x1000;

#if defined(_M_X64)
constexpr USHORT kOwnMachine = IMAGE_FILE_MACHINE_AMD64;
#elif defined(_M_ARM64)
constexpr USHORT kOwnMachine = IMAGE_FILE_MACHINE_ARM64;
#else
constexpr USHORT kOwnMachine = IMAGE_FILE_MACHINE_I386;
#endif

struct Section {
    std::uint32_t va, vsize, raw_ptr, raw_size, characteristics;
};

// What the file says, read once per module record (from the file, never from memory a cheat can write).
struct Layout {
    bool usable = false;
    std::uint64_t image_base = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t size_of_image = 0;
    std::vector<Section> sections;
    std::uint32_t reloc_rva = 0, reloc_size = 0;
    bool relocs_loaded = false;
    std::vector<unsigned char> relocs;  // the base relocation directory, read when first needed
    std::uint32_t iat_rva = 0, iat_size = 0;      // the import address table: where the loader writes pointers
    std::uint32_t pdata_rva = 0, pdata_size = 0;  // the function table (x64, ARM64)
    std::uint32_t lc_rva = 0, lc_size = 0;        // the load configuration (dynamic relocations)
    bool pdata_loaded = false;
    std::vector<unsigned char> pdata;  // read when a change is first judged
};

struct Known {
    std::uint64_t serial = 0;
    Layout layout;
};

// Worker thread only.
std::map<std::uintptr_t, Known>& layouts() {
    static auto* m = new std::map<std::uintptr_t, Known>();
    return *m;
}
// What a page's honest verdict rested on outside the page: a jump's slot (jmp [rip+disp] reads its
// target from memory elsewhere, often the module's writable data), the bytes a short jump lands on.
using Dep = std::pair<std::uintptr_t, std::uint64_t>;
struct Judged {
    std::uint64_t hash = 0;  // keyed hash of the page as judged
    std::vector<Dep> deps;   // and what else had to stay as it was
};
// (module base, page rva) → the content last judged honest: not compared again while it and what the
// verdict rested on stay the same (and not past a full round, every 12 sweeps).
std::map<std::pair<std::uintptr_t, std::uint32_t>, Judged>& judged() {
    static auto* m = new std::map<std::pair<std::uintptr_t, std::uint32_t>, Judged>();
    return *m;
}

// SipHash-2-4 under a key drawn once per run: whoever writes into a page cannot shape the change so its
// hash stays the one the cache holds (FNV without a key could be aimed at).
struct HashKey {
    std::uint64_t k0, k1;
};
const HashKey& hash_key() {
    static const HashKey k = [] {
        HashKey out{};
        using Gen = BOOLEAN(WINAPI*)(PVOID, ULONG);  // RtlGenRandom
        HMODULE adv = GetModuleHandleW(L"advapi32.dll");
        const auto gen = adv ? reinterpret_cast<Gen>(reinterpret_cast<void*>(GetProcAddress(adv, "SystemFunction036")))
                             : nullptr;
        if (!gen || !gen(&out, sizeof(out))) {
            LARGE_INTEGER q{};
            QueryPerformanceCounter(&q);
            out.k0 = static_cast<std::uint64_t>(q.QuadPart) * 0x9E3779B97F4A7C15ull ^ reinterpret_cast<std::uintptr_t>(&out);
            out.k1 = GetTickCount64() * 0xC2B2AE3D27D4EB4Full ^ GetCurrentProcessId();
        }
        return out;
    }();
    return k;
}

std::uint64_t rotl(std::uint64_t x, int b) { return (x << b) | (x >> (64 - b)); }

std::uint64_t page_hash(const unsigned char* p) {
    const HashKey& k = hash_key();
    std::uint64_t v0 = 0x736f6d6570736575ull ^ k.k0, v1 = 0x646f72616e646f6dull ^ k.k1;
    std::uint64_t v2 = 0x6c7967656e657261ull ^ k.k0, v3 = 0x7465646279746573ull ^ k.k1;
    auto round = [&] {
        v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
        v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
        v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
        v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
    };
    for (std::uint32_t i = 0; i < kPage; i += 8) {  // a whole page: no tail
        std::uint64_t m;
        std::memcpy(&m, p + i, 8);
        v3 ^= m;
        round();
        round();
        v0 ^= m;
    }
    const std::uint64_t b = std::uint64_t{kPage} << 56;
    v3 ^= b;
    round();
    round();
    v0 ^= b;
    v2 ^= 0xff;
    round();
    round();
    round();
    round();
    return v0 ^ v1 ^ v2 ^ v3;
}

bool read_at(HANDLE f, std::uint64_t offset, void* out, DWORD n) {
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD got = 0;
    return ReadFile(f, out, n, &got, &ov) && got == n;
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

Layout read_layout(HANDLE f) {
    Layout l;
    IMAGE_DOS_HEADER dos{};
    if (!read_at(f, 0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        dos.e_lfanew > 0x10000)
        return l;
    const auto nt_off = static_cast<std::uint64_t>(dos.e_lfanew);
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh{};
    if (!read_at(f, nt_off, &sig, sizeof(sig)) || sig != IMAGE_NT_SIGNATURE ||
        !read_at(f, nt_off + 4, &fh, sizeof(fh)))
        return l;
    // Only images of our own machine type: an ARM64X image in an emulated x64 process, or the native
    // WOW64 layer in a 32-bit one, is laid out in memory by rules this comparison does not follow.
    if (fh.Machine != kOwnMachine || fh.NumberOfSections == 0 || fh.NumberOfSections > 96) return l;
    const std::uint64_t opt_off = nt_off + 4 + sizeof(fh);
    WORD magic = 0;
    if (!read_at(f, opt_off, &magic, sizeof(magic))) return l;
    IMAGE_DATA_DIRECTORY reloc{}, iat{}, pdata{}, lc{};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 oh{};
        if (fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) ||
            !read_at(f, opt_off, &oh, sizeof(oh)))
            return l;
        l.image_base = oh.ImageBase;
        l.section_alignment = oh.SectionAlignment;
        l.size_of_image = oh.SizeOfImage;
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) reloc = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IAT) iat = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) pdata = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) lc = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 oh{};
        if (fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) ||
            !read_at(f, opt_off, &oh, sizeof(oh)))
            return l;
        l.image_base = oh.ImageBase;
        l.section_alignment = oh.SectionAlignment;
        l.size_of_image = oh.SizeOfImage;
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) reloc = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IAT) iat = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) pdata = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (oh.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) lc = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    } else {
        return l;
    }
    // Images whose sections are not page-aligned map pieces of several sections into one page.
    if (l.section_alignment < kPage) return l;
    std::vector<IMAGE_SECTION_HEADER> sh(fh.NumberOfSections);
    if (!read_at(f, opt_off + fh.SizeOfOptionalHeader, sh.data(),
                 static_cast<DWORD>(sh.size() * sizeof(IMAGE_SECTION_HEADER))))
        return l;
    for (const auto& s : sh)
        l.sections.push_back({s.VirtualAddress, s.Misc.VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics});
    l.reloc_rva = reloc.VirtualAddress;
    l.reloc_size = reloc.Size;
    l.iat_rva = iat.VirtualAddress;
    l.iat_size = iat.Size;
    l.pdata_rva = pdata.VirtualAddress;
    l.pdata_size = pdata.Size;
    l.lc_rva = lc.VirtualAddress;
    l.lc_size = lc.Size;
    l.usable = true;
    return l;
}

std::uint32_t align_up(std::uint32_t v, std::uint32_t a) { return (v + a - 1) & ~(a - 1); }

// File bytes as the image maps them at rva [from, from + n): a section's raw data up to its raw size
// (capped by its aligned virtual size), zero after it and between sections.
bool file_view(HANDLE f, const Layout& l, std::uint32_t from, std::uint32_t n, unsigned char* out) {
    std::memset(out, 0, n);
    for (const Section& s : l.sections) {
        const std::uint32_t mapped = s.raw_size < align_up(s.vsize ? s.vsize : s.raw_size, l.section_alignment)
                                         ? s.raw_size
                                         : align_up(s.vsize ? s.vsize : s.raw_size, l.section_alignment);
        const std::uint64_t b = s.va > from ? s.va : from;
        const std::uint64_t e = std::uint64_t{s.va} + mapped < std::uint64_t{from} + n ? std::uint64_t{s.va} + mapped
                                                                                      : std::uint64_t{from} + n;
        if (b >= e || !s.raw_ptr) continue;
        if (!read_at(f, s.raw_ptr + (b - s.va), out + (b - from), static_cast<DWORD>(e - b))) return false;
    }
    return true;
}

bool load_relocs(HANDLE f, Layout& l) {
    if (l.relocs_loaded) return true;
    l.relocs_loaded = true;
    if (!l.reloc_rva || !l.reloc_size || l.reloc_size > (16u << 20)) return true;  // none: nothing to apply
    l.relocs.resize(l.reloc_size);
    if (!file_view(f, l, l.reloc_rva, l.reloc_size, l.relocs.data())) {
        // Not "no relocations": read again next time. Taken for none, every relocated pointer of the
        // module would differ from the file from then on.
        l.relocs.clear();
        l.relocs_loaded = false;
        return false;
    }
    return true;
}

// The function table, read once per module when a change in it is first judged. None (or unreadable):
// every place passes as a hook site, as before there was this check.
void load_pdata(HANDLE f, Layout& l) {
    if (l.pdata_loaded) return;
    l.pdata_loaded = true;
    if (!l.pdata_rva || !l.pdata_size || l.pdata_size > (16u << 20)) return;
    l.pdata.resize(l.pdata_size);
    if (!file_view(f, l, l.pdata_rva, l.pdata_size, l.pdata.data())) {
        l.pdata.clear();
        l.pdata_loaded = false;  // read again next time
    }
}

// Applies the base relocations of the blocks that touch rva [from, from + n) to `buf`, as the loader
// would for an image at `actual`. False on a relocation kind this comparison does not know.
bool relocate(const Layout& l, std::uint64_t actual, std::uint32_t from, std::uint32_t n, unsigned char* buf) {
    const std::uint64_t delta = actual - l.image_base;
    if (!delta) return true;
    std::size_t off = 0;
    while (off + sizeof(IMAGE_BASE_RELOCATION) <= l.relocs.size()) {
        IMAGE_BASE_RELOCATION blk;
        std::memcpy(&blk, l.relocs.data() + off, sizeof(blk));
        if (blk.SizeOfBlock < sizeof(blk) || off + blk.SizeOfBlock > l.relocs.size()) break;
        // A block covers one page; an entry near its end can reach into the next.
        if (blk.VirtualAddress + kPage + 8 > from && blk.VirtualAddress < from + n) {
            const std::size_t entries = (blk.SizeOfBlock - sizeof(blk)) / sizeof(WORD);
            for (std::size_t i = 0; i < entries; ++i) {
                WORD e;
                std::memcpy(&e, l.relocs.data() + off + sizeof(blk) + i * sizeof(WORD), sizeof(e));
                const int type = e >> 12;
                const std::uint64_t rva = std::uint64_t{blk.VirtualAddress} + (e & 0xFFF);
                int width = 0;
                if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
                if (type == IMAGE_REL_BASED_HIGHLOW) width = 4;
                else if (type == IMAGE_REL_BASED_DIR64) width = 8;
                else return false;
                // The part of the value inside the buffer; a value split by the buffer's edge is
                // rebuilt from what is inside only when it is whole.
                if (rva < from || rva + width > std::uint64_t{from} + n) continue;
                unsigned char* p = buf + (rva - from);
                if (width == 4) {
                    std::uint32_t v;
                    std::memcpy(&v, p, 4);
                    v += static_cast<std::uint32_t>(delta);
                    std::memcpy(p, &v, 4);
                } else {
                    std::uint64_t v;
                    std::memcpy(&v, p, 8);
                    v += delta;
                    std::memcpy(p, &v, 8);
                }
            }
        }
        off += blk.SizeOfBlock;
    }
    return true;
}

bool read_self(std::uintptr_t addr, void* out, std::size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(addr), out, n, &got) && got == n;
}

bool leads_to_allowed(std::uintptr_t target) { return target && scan::allowed_code(target); }

bool executable_now(std::uintptr_t addr) {
    MEMORY_BASIC_INFORMATION m{};
    if (!addr || !VirtualQuery(reinterpret_cast<const void*>(addr), &m, sizeof(m)) || m.State != MEM_COMMIT) return false;
    return (m.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

// The layout of a module's file (the sweep's, or read now): worker thread only.
const Layout* layout_of(const modules::Record& r) {
    auto& known = layouts();
    auto it = known.find(r.base);
    if (it == known.end() || it->second.serial != r.serial) {
        const HANDLE f = open_module_file(r);
        if (f == INVALID_HANDLE_VALUE) return nullptr;
        Known k;
        k.serial = r.serial;
        k.layout = read_layout(f);
        CloseHandle(f);
        it = known.insert_or_assign(r.base, std::move(k)).first;
    }
    return &it->second.layout;
}

// `target` lies in a section the module's file marks executable — not in its data, which a page made
// executable after the load would turn into code nobody compared.
bool in_exec_section(const modules::Record& r, std::uintptr_t target) {
    const Layout* l = layout_of(r);
    if (!l || !l->usable) return executable_now(target);  // a layout this comparison does not read
    const std::uint64_t rva = target - r.base;
    std::uint64_t image_end = 0;
    for (const Section& s : l->sections) {
        const std::uint64_t end = std::uint64_t{s.va} + align_up(s.vsize ? s.vsize : s.raw_size, kPage);
        if (rva >= s.va && rva < end) return (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (end > image_end) image_end = end;
    }
    // Past the file's last section: Windows 11 maps one executable page of its own behind every system
    // image, and the loader sends export forwarder thunks (a DLL's fothk section) through stubs there —
    // secur32's go to a `jmp rax` behind ntdll's image. A system module's, executable now: where its own
    // code leads. Without this every load of a DLL with forwarder thunks was a "patch" (228).
    return rva >= image_end && (r.trust == trust::Trust::os || r.trust == trust::Trust::known_dll) &&
           executable_now(target);
}

// The publisher group (config/publishers.json) of a module trusted by publisher, nullptr for any other.
// Asked of the trust engine once per module record (a cached decision: judged at its load). Worker only.
const char* group_of(const modules::Record& r) {
    if (r.trust != trust::Trust::publisher) return nullptr;
    static auto* groups = new std::map<std::uintptr_t, std::pair<std::uint64_t, const char*>>();
    const auto it = groups->find(r.base);
    if (it != groups->end() && it->second.first == r.serial) return it->second.second;
    const trust::Decision d = trust::decide_path(r.path);
    const char* g = d.verdict.allowed ? trust::publisher_group(d.verdict.publisher) : nullptr;
    (*groups)[r.base] = {r.serial, g};
    return g;
}

// A module whose code may honestly hook another's: the system, display drivers, the guard, and the
// trusted publishers whose software does hook — overlays, antivirus, utilities (Windhawk, MacType),
// GPU tools (ShadowPlay), audio and peripheral software (their overlays). Not our Java, not the listed
// natives (LWJGL…), not the wrapper, not shell extensions or input methods: nobody's hooks live there,
// and a jump into them is borrowed code.
bool hooker_module(const modules::Record& r) {
    switch (r.trust) {
        case trust::Trust::os:
        case trust::Trust::known_dll:
        case trust::Trust::whql:
        case trust::Trust::self: return true;
        case trust::Trust::publisher: break;
        default: return false;
    }
    const char* g = group_of(r);
    for (const char* h : {"overlay", "antivirus", "utility", "gpu", "audio", "peripheral"})
        if (g && std::strcmp(g, h) == 0) return true;
    return false;
}

// Where an honest hook leads: the executable code of a hooking module, or executable memory such a
// module asked for (an overlay's trampolines).
bool hook_destination(std::uintptr_t target) {
    if (!target) return false;
    trust::Trust t;
    std::uintptr_t b = 0;
    modules::Record r;
    if (modules::find(target, &t, &b)) return modules::record_at(b, &r) && hooker_module(r) && in_exec_section(r, target);
    exec::Owner o{};
    if (!exec::find(target, &o)) return false;
    switch (o.trust) {
        case trust::Trust::unknown:
        case trust::Trust::java:
        case trust::Trust::preexisting:
        case trust::Trust::hash:
        case trust::Trust::exe: return false;
        default: break;
    }
    if (!o.module_base)
        return o.trust == trust::Trust::os || o.trust == trust::Trust::known_dll || o.trust == trust::Trust::self;
    return modules::record_at(o.module_base, &r) && hooker_module(r);
}

// What is being judged: the module the page belongs to, its file's layout (its import table and its
// function table), and its file, open (ARM64 function lengths live in the file's .xdata).
struct Judge {
    const modules::Record* rec;
    Layout* layout;
    HANDLE file;
    std::uint32_t page_rva;
    std::vector<Dep>* deps;  // what an honest verdict read outside the page
};

std::uint32_t u32(const unsigned char* p) {
    std::uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

// A hook sits where a function begins, or in the padding before one (a hot patch's long jump): a
// jump written into the middle of a function rewrites what that function does. The file's function
// table (.pdata) says where functions are; code no entry covers (padding, a leaf function without
// unwind data) cannot be told apart and passes. 32-bit x86 has no such table.
bool hook_site(const Judge& jg, std::uint32_t rva) {
#if defined(_M_X64) || defined(_M_ARM64)
#if defined(_M_X64)
    constexpr std::size_t kEntry = 12;  // RUNTIME_FUNCTION: Begin, End, UnwindInfo
#else
    constexpr std::size_t kEntry = 8;  // Begin, UnwindData (packed length or the .xdata RVA)
#endif
    const auto& p = jg.layout->pdata;
    const std::size_t n = p.size() / kEntry;
    std::size_t lo = 0, hi = n;  // the first entry beginning after rva
    while (lo < hi) {
        const std::size_t mid = lo + (hi - lo) / 2;
        if (u32(p.data() + mid * kEntry) <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return true;
    const unsigned char* e = p.data() + (lo - 1) * kEntry;
    const std::uint32_t begin = u32(e);
    if (begin == rva) return true;
#if defined(_M_X64)
    return rva >= u32(e + 4);
#else
    const std::uint32_t unwind = u32(e + 4);
    std::uint32_t len = 0;
    if ((unwind & 3) == 1 || (unwind & 3) == 2) {
        len = ((unwind >> 2) & 0x7FF) * 4;
    } else if ((unwind & 3) == 0 && jg.file != INVALID_HANDLE_VALUE) {
        unsigned char x[4];
        if (file_view(jg.file, *jg.layout, unwind, 4, x)) len = (u32(x) & 0x3FFFF) * 4;
    }
    return !len || rva >= begin + len;
#endif
#else
    (void)jg;
    (void)rva;
    return true;
#endif
}

// The jump encoded at `b` (at address `addr`, `room` bytes readable): its target, its length, and
// whether it is a short one (jmp rel8). 0 for anything else.
std::uintptr_t decode_jump(const unsigned char* b, std::uint32_t room, std::uintptr_t addr, std::uint32_t* len,
                           bool* short_jump, std::uintptr_t* slot_read = nullptr) {
    *short_jump = false;
    if (slot_read) *slot_read = 0;
#if defined(_M_ARM64)
    if (room < 4 || addr % 4) return 0;
    const std::uint32_t op = u32(b);
    if ((op & 0xFC000000u) == 0x14000000u) {  // B imm26
        std::int32_t imm = static_cast<std::int32_t>(op & 0x03FFFFFFu);
        if (imm & 0x02000000) imm -= 0x04000000;
        *len = 4;
        return addr + static_cast<std::intptr_t>(imm) * 4;
    }
    // LDR X16|X17, #8 ; BR X16|X17 ; .quad target
    if (room >= 16) {
        const std::uint32_t op2 = u32(b + 4);
        const bool ldr = op == 0x58000050u || op == 0x58000051u;
        const bool br = op2 == 0xD61F0200u || op2 == 0xD61F0220u;
        if (ldr && br && (op & 0x1F) == ((op2 >> 5) & 0x1F)) {
            std::uint64_t t;
            std::memcpy(&t, b + 8, 8);
            *len = 16;
            return static_cast<std::uintptr_t>(t);
        }
    }
    return 0;
#else
    if (room >= 5 && b[0] == 0xE9) {  // jmp rel32
        std::int32_t rel;
        std::memcpy(&rel, b + 1, 4);
        *len = 5;
        return addr + 5 + static_cast<std::intptr_t>(rel);
    }
    if (room >= 2 && b[0] == 0xEB) {  // jmp rel8
        *len = 2;
        *short_jump = true;
        return addr + 2 + static_cast<std::int8_t>(b[1]);
    }
    if (room >= 6 && b[0] == 0xFF && b[1] == 0x25) {  // jmp [rip+disp32] / jmp [abs32]
        std::int32_t d;
        std::memcpy(&d, b + 2, 4);
#if defined(_M_X64)
        const std::uintptr_t slot = addr + 6 + static_cast<std::intptr_t>(d);
#else
        const std::uintptr_t slot = static_cast<std::uint32_t>(d);
#endif
        std::uintptr_t t = 0;
        if (slot == addr + 6 && room >= 6 + sizeof(t)) {  // the address right behind the jump
            std::memcpy(&t, b + 6, sizeof(t));
            *len = 6 + sizeof(t);
            return t;
        }
        *len = 6;
        if (!read_self(slot, &t, sizeof(t))) return 0;
        if (slot_read) *slot_read = slot;  // the target came from memory there
        return t;
    }
    if (room >= 6 && b[0] == 0x68 && b[5] == 0xC3) {  // push imm32; ret
        *len = 6;
        return u32(b + 1);
    }
#if defined(_M_X64)
    if (room >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {
        std::uint64_t t;  // mov rax, imm64; jmp rax
        std::memcpy(&t, b + 2, 8);
        *len = 12;
        return static_cast<std::uintptr_t>(t);
    }
    if (room >= 13 && b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) {
        std::uint64_t t;  // mov r11, imm64; jmp r11
        std::memcpy(&t, b + 2, 8);
        *len = 13;
        return static_cast<std::uintptr_t>(t);
    }
    if (room >= 14 && b[0] == 0x68 && b[5] == 0xC7 && b[6] == 0x44 && b[7] == 0x24 && b[8] == 0x04 && b[13] == 0xC3) {
        // push lo32; mov dword [rsp+4], hi32; ret
        *len = 14;
        return static_cast<std::uintptr_t>((std::uint64_t{u32(b + 9)} << 32) | u32(b + 1));
    }
#endif
    return 0;
#endif
}

// A display driver's module: WHQL-signed in the display driver's folder, or a trusted GPU vendor's.
bool display_driver_module(const modules::Record& r) {
    if (r.trust == trust::Trust::whql) return true;
    const char* g = group_of(r);
    return g && std::strcmp(g, "gpu") == 0;
}

// NVIDIA's OpenGL driver (nvoglv64) writes its dispatch thunks at run time into slots its file reserves
// for them — xchg ax,ax and int3 padding, every 0x40 bytes: a load of a per-thread table from one of the
// TEB's TLS slots, then a jump through it (seen: jmp [rax], [rax+d8], [rax+d32], and with the first
// argument's low bits as an index). Thousands of them within seconds of a GL context; before this, the
// comparison took the first for a patch and closed the game (228) on every NVIDIA card. Nothing but
// such a thunk fits those slots: it jumps only where the driver's own table says, and its code is the
// driver's. The length of the thunk at `m`, 0 for anything else. x64 only (seen there).
std::uint32_t tls_dispatch_thunk(const unsigned char* m, std::uint32_t room) {
#if defined(_M_X64)
    // mov rax, gs:[slot]: TEB.TlsSlots[64] at 0x1480
    if (room < 9 || m[0] != 0x65 || m[1] != 0x48 || m[2] != 0x8B || m[3] != 0x04 || m[4] != 0x25) return 0;
    std::uint32_t slot;
    std::memcpy(&slot, m + 5, 4);
    if (slot < 0x1480 || slot >= 0x1680 || slot % 8) return 0;
    const unsigned char* j = m + 9;
    const std::uint32_t left = room - 9;
    if (left >= 2 && j[0] == 0xFF && j[1] == 0x20) return 11;  // jmp [rax]
    if (left >= 3 && j[0] == 0xFF && j[1] == 0x60) return 12;  // jmp [rax+d8]
    if (left >= 6 && j[0] == 0xFF && j[1] == 0xA0) return 15;  // jmp [rax+d32]
    // mov r10, rcx ; and r10d, 7 ; jmp [rax+r10*8+d32]
    static const unsigned char kIndexed[] = {0x4C, 0x8B, 0xD1, 0x41, 0x83, 0xE2, 0x07, 0x42, 0xFF, 0xA4, 0xD0};
    if (left >= sizeof(kIndexed) + 4 && std::memcmp(j, kIndexed, sizeof(kIndexed)) == 0)
        return 9 + static_cast<std::uint32_t>(sizeof(kIndexed)) + 4;
#else
    (void)m;
    (void)room;
#endif
    return 0;
}

// The file's bytes there are such a reserved slot: xchg ax,ax (66 90), then only int3.
bool reserved_slot(const unsigned char* f, std::uint32_t n) {
    if (n < 2 || f[0] != 0x66 || f[1] != 0x90) return false;
    for (std::uint32_t i = 2; i < n; ++i)
        if (f[i] != 0xCC) return false;
    return true;
}

// A jump written at `at` (inside `mem`, the page at `page`) whose bytes end at or after `run_end`:
// honest when it stands where a hook stands and leads where hooks lead. A short jump (jmp rel8) only
// as the short half of a hot patch — to a long jump, in the padding before the function, that is honest
// itself; anything else it does stays inside the function and skips its code. A long jump followed
// right away by such a short jump back to it (the hot patch's two halves as one change) is one too.
bool honest_jump(const Judge& jg, const unsigned char* mem, std::uint32_t at, std::uint32_t run_end,
                 std::uintptr_t page) {
    std::uint32_t len = 0;
    bool short_jump = false;
    std::uintptr_t slot = 0;
    const std::uintptr_t target = decode_jump(mem + at, kPage - at, page + at, &len, &short_jump, &slot);
    if (!target || !hook_site(jg, jg.page_rva + at)) return false;
    // What the verdict reads outside the page is remembered with it: a slot rewritten later (the page
    // itself unchanged) gets the page judged again.
    auto rest_on = [&](std::uintptr_t addr, std::uint64_t value) {
        if (addr && (addr < page || addr >= page + kPage) && jg.deps) jg.deps->push_back({addr, value});
    };
    if (short_jump) {
        if (at + len < run_end) return false;
        unsigned char next[16];
        std::uint32_t len2 = 0;
        bool short2 = false;
        std::uintptr_t slot2 = 0;
        if (!read_self(target, next, sizeof(next))) return false;
        const std::uintptr_t t2 = decode_jump(next, sizeof(next), target, &len2, &short2, &slot2);
        if (!t2 || short2 || !hook_destination(t2)) return false;
        std::uint64_t a, b;
        std::memcpy(&a, next, 8);
        std::memcpy(&b, next + 8, 8);
        rest_on(target, a);
        rest_on(target + 8, b);
        rest_on(slot2, t2);
        return true;
    }
    if (at + len < run_end) {
        // the hot patch's pair: this long jump, then right behind it a jmp rel8 back to it
        const std::uint32_t k = at + len;
        if (k + 2 > kPage || k + 2 < run_end || mem[k] != 0xEB ||
            page + k + 2 + static_cast<std::int8_t>(mem[k + 1]) != page + at || !hook_site(jg, jg.page_rva + k))
            return false;
    }
    if (!hook_destination(target)) return false;
    rest_on(slot, target);
    return true;
}

bool padding_in_file(const unsigned char* p, std::uint32_t n) {
    bool cc = true, zero = true, nop = true;
    for (std::uint32_t i = 0; i < n; ++i) {
        cc = cc && p[i] == 0xCC;
        zero = zero && p[i] == 0x00;
        nop = nop && p[i] == 0x90;
    }
    return cc || zero || nop;
}

// One run of changed bytes [s, e) of the page: honest, or not.
bool honest_run(const Judge& jg, const unsigned char* mem, const unsigned char* file, std::uint32_t s, std::uint32_t e,
                std::uintptr_t page) {
    if (hooks::in_own_patch(page + s, page + e)) return true;
    if (const std::uint32_t n = tls_dispatch_thunk(mem + s, kPage - s);
        n && s + n >= e && s + n <= kPage && reserved_slot(file + s, n) && display_driver_module(*jg.rec))
        return true;
    // The whole run is a table of pointers and every slot it touches is honest:
    // - in the import table (inside a code section in many system DLLs): the loader's addresses, into
    //   allowed code — or an overlay's hook of an import;
    // - in what the file has as padding: a hook's slot (jmp [rip+disp] reads it), leading where hooks lead;
    // - a system RVA of the file turned into a pointer of its own at load (user32's service tables: no
    //   relocation entry, an RVA in the file, at init the loader writes the address of its own private
    //   bookkeeping — a heap address, not even inside the image): the file holds an RVA into the image
    //   there, the memory a pointer far above the image's RVAs, and to nothing executable.
    // A slot the run only half covers counts with the bytes it has.
    const std::uint32_t step = sizeof(void*);
    const std::uint32_t first = s & ~(step - 1);
    const std::uint32_t last = (e + step - 1) & ~(step - 1);
    const Layout& l = *jg.layout;
    bool all = first < last;
    for (std::uint32_t slot = first; all && slot < last && slot + step <= kPage; slot += step) {
        if (std::memcmp(mem + slot, file + slot, step) == 0) continue;  // untouched here
        std::uintptr_t v, fv;
        std::memcpy(&v, mem + slot, sizeof(v));
        const std::uint32_t rva = jg.page_rva + slot;
        if (l.iat_size && rva >= l.iat_rva && rva + step <= std::uint64_t{l.iat_rva} + l.iat_size && leads_to_allowed(v))
            continue;
        if (padding_in_file(file + slot, step) && hook_destination(v)) continue;
        std::memcpy(&fv, file + slot, sizeof(fv));
        all = fv >= 0x1000 && fv < jg.rec->size && v >= 0x10000 && v != fv && !executable_now(v);
    }
    if (all) return true;
    if (e - s > 24) return false;  // longer than any hook: code laid in, a body rewritten
    for (std::uint32_t back = 0; back <= 8 && back <= s; ++back)
        if (honest_jump(jg, mem, s - back, e, page)) return true;
    return false;
}

struct Finding {
    std::uint32_t at = 0, len = 0;
};

// The first dishonest run of changed bytes in the page, if any.
bool foreign_change(const Judge& jg, const unsigned char* mem, const unsigned char* file, std::uintptr_t page,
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
        if (!honest_run(jg, mem, file, i, e, page)) {
            out->at = i;
            out->len = e - i;
            return true;
        }
        i = e;
    }
    return false;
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

void close_patched(const modules::Record& rec, std::uint32_t rva, const Finding& f, const unsigned char* mem,
                   const unsigned char* file) {
    report::Event ev;
    ev.type = "close.image_patched";
    ev.level = report::Level::error;
    const std::wstring name = win::file_name_of(rec.path);
    ev.title = "Closed: code changed in memory inside " + to_utf8(name);
    const std::uint32_t show = f.len < 32 ? f.len : 32;
    JsonWriter w;
    w.begin_object();
    w.key("module").raw(cards::file_card_json(rec.path));
    char at[32];
    std::snprintf(at, sizeof(at), "0x%x", static_cast<unsigned>(rva + f.at));
    w.field("rva", at);
    w.field("length", static_cast<std::uint64_t>(f.len));
    w.field("memory_bytes", hex_bytes(mem + f.at, show));
    w.field("file_bytes", hex_bytes(file + f.at, show));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.image_patched", to_utf8(lower_ascii(name))};
    guard::signal(config::Module::image_integrity, config::Reason::image_patched, name, std::move(ev));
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

struct Candidate {
    std::size_t record;
    std::uint32_t rva;
};

// (module base, page rva) → sweeps in a row the page could not be read.
std::map<std::pair<std::uintptr_t, std::uint32_t>, int>& unreadable() {
    static auto* m = new std::map<std::pair<std::uintptr_t, std::uint32_t>, int>();
    return *m;
}

std::string hex32(std::uint32_t v) {
    char b[16];
    std::snprintf(b, sizeof(b), "0x%x", static_cast<unsigned>(v));
    return b;
}

// What else than changed bytes closes: code where the file has none, a changed page nobody can read.
void close_page(const modules::Record& rec, std::uint32_t rva, const char* kind, DWORD protect) {
    report::Event ev;
    ev.type = "close.image_patched";
    ev.level = report::Level::error;
    const std::wstring name = win::file_name_of(rec.path);
    ev.title = std::string("Closed: ") +
               (std::strcmp(kind, "executable_data") == 0 ? "data made executable inside " : "a changed page hidden inside ") +
               to_utf8(name);
    JsonWriter w;
    w.begin_object();
    w.key("module").raw(cards::file_card_json(rec.path));
    w.field("rva", hex32(rva));
    w.field("kind", kind);
    w.field("protect", hex32(protect));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.image_patched", to_utf8(lower_ascii(name)), kind};
    if (config::kTestBuild) {
        std::fprintf(stderr, "[Mebet] integrity: %s+0x%x %s (protect 0x%lx)\n", to_utf8(name).c_str(),
                     static_cast<unsigned>(rva), kind, static_cast<unsigned long>(protect));
        std::fflush(stderr);
    }
    guard::signal(config::Module::image_integrity, config::Reason::image_patched, name, std::move(ev));
}

bool executable_protect(DWORD p) {
    return (p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

// Executable memory of the image where its file has no code: a data section (or the headers) made
// executable after the load — code there was never compared with anything, and the memory sweep takes
// the image's pages for the image's. The first such page, by VirtualQuery over the image as its file
// lays it out (SizeOfImage): Windows 11 maps one executable page of its own right behind every system
// image (a table and multi-byte NOPs, a reserved range after it) — no byte of it is in the file.
bool executable_outside_code(const modules::Record& r, const Layout& l, std::uint32_t* at, DWORD* protect) {
    std::uintptr_t a = r.base;
    const std::uint64_t image = l.size_of_image ? align_up(l.size_of_image, kPage) : r.size;
    const std::uintptr_t end = r.base + (image < r.size ? image : r.size);
    while (a < end) {
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQuery(reinterpret_cast<const void*>(a), &m, sizeof(m)) ||
            reinterpret_cast<std::uintptr_t>(m.AllocationBase) != r.base || !m.RegionSize)
            return false;  // not this image any more (unloaded under the walk)
        const std::uintptr_t rb = reinterpret_cast<std::uintptr_t>(m.BaseAddress);
        const std::uintptr_t re = rb + m.RegionSize < end ? rb + m.RegionSize : end;
        if (m.State == MEM_COMMIT && executable_protect(m.Protect)) {
            // Each page of the region must lie in a section the file marks executable.
            for (std::uintptr_t p = rb; p < re; p += kPage) {
                const std::uint64_t rva = p - r.base;
                bool code = false;
                for (const Section& s : l.sections)
                    if (rva >= s.va && rva < std::uint64_t{s.va} + align_up(s.vsize ? s.vsize : s.raw_size, kPage)) {
                        code = (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                        if (code) p = r.base + std::uint64_t{s.va} + align_up(s.vsize ? s.vsize : s.raw_size, kPage) - kPage;
                        break;
                    }
                if (!code) {
                    *at = static_cast<std::uint32_t>(rva);
                    *protect = m.Protect;
                    return true;
                }
            }
        }
        a = rb + m.RegionSize;
    }
    return false;
}

// Every dependency of a cached verdict still reads as it did.
bool deps_hold(const std::vector<Dep>& deps) {
    for (const Dep& d : deps) {
        std::uint64_t v = 0;
        if (!read_self(d.first, &v, sizeof(v)) || v != d.second) return false;
    }
    return true;
}

}  // namespace

void sweep() {
    if (!config::enabled(config::Module::image_integrity)) return;
    // Every 12th sweep (about a minute) every changed page is judged again, cache or not: what the
    // cache cannot see (a destination module gone, another image now at its address) has a bound.
    static unsigned rounds = 0;
    const bool full_round = ++rounds % 12 == 0;
    const std::vector<modules::Record> recs = modules::all();
    auto& known = layouts();

    // Forget modules that are gone (a base reused by another image is another record).
    for (auto it = known.begin(); it != known.end();) {
        bool live = false;
        for (const auto& r : recs) live = live || (r.base == it->first && r.serial == it->second.serial);
        if (!live) {
            auto& j = judged();
            for (auto k = j.begin(); k != j.end();) k = k->first.first == it->first ? j.erase(k) : std::next(k);
            auto& u = unreadable();
            for (auto k = u.begin(); k != u.end();) k = k->first.first == it->first ? u.erase(k) : std::next(k);
            it = known.erase(it);
        } else {
            ++it;
        }
    }

    // Every executable page of every trusted module, in one query.
    std::vector<PSAPI_WORKING_SET_EX_INFORMATION> pages;
    std::vector<Candidate> where;
    for (std::size_t i = 0; i < recs.size(); ++i) {
        const modules::Record& r = recs[i];
        if (r.trust == trust::Trust::unknown || r.path.empty() || !r.size) continue;
        auto it = known.find(r.base);
        if (it == known.end() || it->second.serial != r.serial) {
            const HANDLE f = open_module_file(r);
            if (f == INVALID_HANDLE_VALUE) continue;  // tried again next sweep
            Known k;
            k.serial = r.serial;
            k.layout = read_layout(f);
            CloseHandle(f);
            it = known.insert_or_assign(r.base, std::move(k)).first;
            watchdog::worker_beat();
        }
        const Layout& l = it->second.layout;
        if (!l.usable) continue;
        std::uint32_t xrva = 0;
        DWORD xprot = 0;
        if (executable_outside_code(r, l, &xrva, &xprot) && still_mapped(r)) {
            close_page(r, xrva, "executable_data", xprot);
            if (config::closes(config::Module::image_integrity)) return;
        }
        for (const Section& s : l.sections) {
            if (!(s.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            const std::uint32_t end = s.va + align_up(s.vsize ? s.vsize : s.raw_size, kPage);
            for (std::uint32_t rva = s.va & ~(kPage - 1); rva < end && rva < r.size; rva += kPage) {
                PSAPI_WORKING_SET_EX_INFORMATION q{};
                q.VirtualAddress = reinterpret_cast<void*>(r.base + rva);
                pages.push_back(q);
                where.push_back({i, rva});
            }
        }
    }
    if (pages.empty()) return;
    if (!QueryWorkingSetEx(GetCurrentProcess(), pages.data(),
                           static_cast<DWORD>(pages.size() * sizeof(PSAPI_WORKING_SET_EX_INFORMATION))))
        return;
    watchdog::worker_beat();

    std::vector<unsigned char> mem(kPage), file(kPage);
    for (std::size_t p = 0; p < pages.size() && !guard::closing(); ++p) {
        // Bit 15 is Shared in both of the block's forms: for a page in the working set and for one out of
        // it. Shared — the file's own page, the same in every mapping: unchanged. A page that is not shared
        // was written; one out of the working set (trimmed, paged out) is just as changed and is read in:
        // skipped, a patch in a rarely run function was compared only when it happened to be resident.
        if ((pages[p].VirtualAttributes.Flags >> 15) & 1) continue;
        const modules::Record& r = recs[where[p].record];
        const std::uint32_t rva = where[p].rva;
        const std::uintptr_t page = r.base + rva;
        const auto key = std::make_pair(r.base, rva);
        if (!read_self(page, mem.data(), kPage)) {
            // A changed page of code that cannot be read (PAGE_NOACCESS, PAGE_GUARD): hidden from this
            // comparison while it runs through an exception handler. Counted only while its protection
            // says so, in this very image: a read that failed because the library was being unloaded
            // (its page readable, the image going) is no hiding — counted, it added up across the loads
            // of a library loaded and unloaded all the time and closed the game (secur32 under churn).
            MEMORY_BASIC_INFORMATION m{};
            const bool hidden = VirtualQuery(reinterpret_cast<const void*>(page), &m, sizeof(m)) &&
                                m.State == MEM_COMMIT && reinterpret_cast<std::uintptr_t>(m.AllocationBase) == r.base &&
                                (m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0;
            if (!hidden) {
                unreadable().erase(key);
                continue;
            }
            if (++unreadable()[key] >= 3 && still_mapped(r)) {
                close_page(r, rva, "unreadable_page", m.Protect);
                unreadable().erase(key);
                if (config::closes(config::Module::image_integrity)) return;
            }
            continue;
        }
        unreadable().erase(key);
        const std::uint64_t h = page_hash(mem.data());
        auto& j = judged();
        const auto seen = j.find(key);
        if (!full_round && seen != j.end() && seen->second.hash == h && deps_hold(seen->second.deps)) continue;

        Layout& l = known[r.base].layout;
        const HANDLE f = open_module_file(r);
        if (f == INVALID_HANDLE_VALUE) continue;
        const bool read = file_view(f, l, rva, kPage, file.data()) && load_relocs(f, l);
        watchdog::worker_beat();
        if (!read) {
            // An I/O error (a disk gone slow, an open cancelled by the watchdog): judged next sweep. Never
            // let be for good — that turned one failed read into a page no later change was looked at in.
            CloseHandle(f);
            continue;
        }
        if (!relocate(l, r.base, rva, kPage, file.data())) {
            CloseHandle(f);
            j[key] = Judged{h, {}};  // cannot be rebuilt (an unknown relocation kind): not judged, not retried
            continue;
        }
        load_pdata(f, l);
        std::vector<Dep> deps;
        const Judge jg{&r, &l, f, rva, &deps};
        Finding found;
        if (!foreign_change(jg, mem.data(), file.data(), page, &found)) {
            CloseHandle(f);
            j[key] = Judged{h, std::move(deps)};
            continue;
        }
        // A change seen once: looked at again a moment later, on an image proven still mapped — a
        // library unloaded under the look leaves its record for a moment, and another image's bytes
        // at its base are no patch of it.
        Sleep(20);
        const bool again = still_mapped(r) && read_self(page, mem.data(), kPage) &&
                           foreign_change(jg, mem.data(), file.data(), page, &found);
        CloseHandle(f);
        if (!again) continue;
        if (config::kTestBuild) {
            // Which bytes and at which RVA: the report has them, the launcher log is what a failed
            // e2e run shows.
            std::fprintf(stderr, "[Mebet] integrity: %s+0x%x mem %s file %s\n",
                         to_utf8(win::file_name_of(r.path)).c_str(), static_cast<unsigned>(rva + found.at),
                         hex_bytes(mem.data() + found.at, found.len < 32 ? found.len : 32).c_str(),
                         hex_bytes(file.data() + found.at, found.len < 32 ? found.len : 32).c_str());
            std::fflush(stderr);
        }
        close_patched(r, rva, found, mem.data(), file.data());
        j[key] = Judged{page_hash(mem.data()), {}};  // report mode: once per change
        if (config::closes(config::Module::image_integrity)) return;
    }
}

namespace {

// Folders only an administrator writes into: Windows, Program Files. Anything else (the game's folder,
// the client's Java in the profile, natives unpacked to %TEMP%) its user can.
bool admin_only_place(const std::wstring& path) {
    static const std::vector<std::wstring> dirs = [] {
        std::vector<std::wstring> v{win::windows_dir()};
        const wchar_t* key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
        for (const wchar_t* name : {L"ProgramFilesDir", L"ProgramFilesDir (x86)", L"ProgramW6432Dir"}) {
            const std::wstring d = win::reg_string(HKEY_LOCAL_MACHINE, key, name, KEY_WOW64_64KEY);
            if (!d.empty()) v.push_back(d);
        }
        return v;
    }();
    for (const auto& d : dirs)
        if (!d.empty() && win::path_under(path, d)) return true;
    return false;
}

// The image's load configuration names a dynamic value relocation table: the kernel itself rewrites
// code at the map (import call optimization, retpolines, ARM64X) — its view is not the file's bytes.
bool kernel_rewrites_code(HANDLE f, const Layout& l) {
    if (!l.lc_rva || l.lc_size < 8) return false;
    unsigned char lc[0x100] = {};
    const std::uint32_t n = l.lc_size < sizeof(lc) ? l.lc_size : static_cast<std::uint32_t>(sizeof(lc));
    if (!file_view(f, l, l.lc_rva, n, lc)) return true;  // unread: no claim on it
    std::uint32_t size = 0;
    std::memcpy(&size, lc, 4);
    if (size > n) size = n;
#if defined(_M_X64) || defined(_M_ARM64)
    constexpr std::uint32_t kTable = 0xC0, kOffset = 0xE0;  // DynamicValueRelocTable, …TableOffset
    std::uint64_t table = 0;
#else
    constexpr std::uint32_t kTable = 0x78, kOffset = 0x88;
    std::uint32_t table = 0;
#endif
    std::uint32_t offset = 0;
    if (size >= kTable + sizeof(table)) std::memcpy(&table, lc + kTable, sizeof(table));
    if (size >= kOffset + 4) std::memcpy(&offset, lc + kOffset, 4);
    return table != 0 || offset != 0;
}

// Test builds: MEBET_TEST_TAMPER_VIEW=<file name> changes a byte of that image's first code page right
// after its map, before the comparison — what a kernel-cached image other than its file would be
// (e2e image_view_not_file). A real one is not to be made from user mode.
void test_tamper(std::uintptr_t base, const std::wstring& path, const Layout& l) {
    if (!config::kTestBuild) return;
    static const std::wstring name = win::env(L"MEBET_TEST_TAMPER_VIEW");
    if (name.empty() || !iequals_ascii(win::file_name_of(path), name)) return;
    for (const Section& s : l.sections) {
        if (!(s.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        auto* p = reinterpret_cast<unsigned char*>(base + s.va + 0x10);
        DWORD old = 0;
        if (VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &old)) {
            *p ^= 0xFF;
            VirtualProtect(p, 1, old, &old);
        }
        return;
    }
}

}  // namespace

bool check_first_map(std::uintptr_t base, std::size_t size, const std::wstring& path, const trust::FileIdentity* id) {
    if (!config::enabled(config::Module::image_integrity) || path.empty() || admin_only_place(path)) return true;
    const HANDLE f = trust::open_read(path);
    if (f == INVALID_HANDLE_VALUE) return true;  // the periodic comparison is what is left
    trust::FileIdentity now{};
    if (id && (!trust::identity_of(f, now) || now.volume != id->volume ||
               std::memcmp(now.file_id, id->file_id, sizeof(now.file_id)) != 0)) {
        CloseHandle(f);  // another file under that name by now: nothing to compare with
        return true;
    }
    Layout l = read_layout(f);
    if (!l.usable || size < l.size_of_image || kernel_rewrites_code(f, l) || !load_relocs(f, l)) {
        CloseHandle(f);
        return true;
    }
    test_tamper(base, path, l);
    // In chunks of 16 pages, each read from the file with 8 bytes more on either side: a relocated
    // pointer that crosses a chunk's edge is rebuilt whole.
    constexpr std::uint32_t kChunk = 16 * kPage, kMargin = 8;
    std::vector<unsigned char> mem(kChunk), file(kChunk + 2 * kMargin);
    for (const Section& s : l.sections) {
        if (!(s.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const std::uint32_t end = s.va + (s.raw_size < s.vsize || !s.vsize ? s.raw_size : s.vsize);
        for (std::uint32_t at = s.va; at < end && at < size; at += kChunk) {
            const std::uint32_t n = end - at < kChunk ? end - at : kChunk;
            const std::uint32_t from = at >= kMargin ? at - kMargin : 0;
            const std::uint32_t lead = at - from;
            if (!file_view(f, l, from, n + lead + kMargin, file.data()) ||
                !relocate(l, base, from, n + lead + kMargin, file.data()) || !read_self(base + at, mem.data(), n))
                continue;
            if (std::memcmp(mem.data(), file.data() + lead, n) == 0) continue;
            std::uint32_t i = 0;
            while (mem[i] == file[lead + i]) ++i;
            const std::uint32_t show = n - i < 16 ? n - i : 16;
            report::Event ev;
            ev.type = "close.image_patched";
            ev.level = report::Level::error;
            const std::wstring name = win::file_name_of(path);
            ev.title = "Closed: an image mapped with other bytes than its file: " + to_utf8(name);
            JsonWriter w;
            w.begin_object();
            w.key("module").raw(cards::file_card_json(path));
            w.field("rva", hex32(at + i));
            w.field("kind", "image_not_file");
            w.field("memory_bytes", hex_bytes(mem.data() + i, show));
            w.field("file_bytes", hex_bytes(file.data() + lead + i, show));
            w.end_object();
            ev.extra_json = w.take();
            ev.fingerprint = {"close.image_patched", to_utf8(lower_ascii(name)), "image_not_file"};
            if (config::kTestBuild) {
                std::fprintf(stderr, "[Mebet] integrity: %s+0x%x image_not_file mem %s file %s\n", to_utf8(name).c_str(),
                             static_cast<unsigned>(at + i), hex_bytes(mem.data() + i, show).c_str(),
                             hex_bytes(file.data() + lead + i, show).c_str());
                std::fflush(stderr);
            }
            CloseHandle(f);
            guard::signal(config::Module::image_integrity, config::Reason::image_patched, name, std::move(ev));
            return !config::closes(config::Module::image_integrity);
        }
    }
    CloseHandle(f);
    return true;
}

}  // namespace mebet::integrity
