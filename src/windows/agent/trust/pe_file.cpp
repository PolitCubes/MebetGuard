// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "trust/pe_file.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <new>

namespace mebet::pe {

namespace {

// In a function of its own: structured exception handling cannot share one with objects that have
// destructors. A view of a file faults when the file is cut short under it.
bool copy_guarded(void* out, const unsigned char* from, std::size_t n) {
    __try {
        std::memcpy(out, from, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

template <typename T>
T at(const unsigned char* p) {
    T v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// Where the load configuration keeps the dynamic value relocation table: DynamicValueRelocTableOffset
// and DynamicValueRelocTableSection of IMAGE_LOAD_CONFIG_DIRECTORY64 / 32 (by number: the fields are
// newer than some SDKs this builds with).
constexpr std::uint32_t kDvrtOffset64 = 0xE0, kDvrtSection64 = 0xE4;
constexpr std::uint32_t kDvrtOffset32 = 0x88, kDvrtSection32 = 0x8C;
// IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE, and the kinds of place its records name
// (IMAGE_FUNCTION_OVERRIDE_X64_REL32, _ARM64_BRANCH26): four bytes each — the displacement of a jump
// or a call on x64, the branch instruction itself on ARM64.
constexpr std::uint64_t kSymbolFunctionOverride = 7;
constexpr int kOverrideRel32 = 1, kOverrideBranch26 = 2;
// IMAGE_DYNAMIC_RELOCATION_ARM64X: the changes that turn an ARM64X image into its x64 view. One such
// file serves both kinds of process on Windows on Arm — every library of System32 there is one — and
// it lies on disk as its ARM64 view: the kernel makes these changes only in a view for an x64 process.
// The view of an ARM64 process is the file as it lies, so here the record is stepped over; and an x64
// process never compares such a file at all, its machine is not the process's own
// (scan/image_integrity.cpp kOwnMachine).
constexpr std::uint64_t kSymbolArm64X = 6;
constexpr std::uint32_t kMaxTable = 4u << 20;
constexpr std::size_t kMaxSites = 1u << 16;

// The places the file's function-override records hand to the kernel. False: the table is not one
// this reader understands (another version, another kind of rewrite, a record that does not add up).
bool override_sites(const unsigned char* t, std::size_t size, bool pe64, std::uint16_t machine,
                    std::vector<std::uint32_t>& sites) {
    const std::size_t head = pe64 ? 12 : 8;  // IMAGE_DYNAMIC_RELOCATION64 / 32: Symbol, BaseRelocSize
    std::size_t p = 0;
    while (p + head <= size) {
        const std::uint64_t symbol = pe64 ? at<std::uint64_t>(t + p) : at<std::uint32_t>(t + p);
        const std::uint32_t body = at<std::uint32_t>(t + p + head - 4);
        p += head;
        if (body > size - p) return false;
        if (symbol == kSymbolArm64X && machine == IMAGE_FILE_MACHINE_ARM64) {
            p += body;  // nothing the kernel does to the view of an ARM64 process
            continue;
        }
        if (symbol != kSymbolFunctionOverride || body < 4) return false;
        // IMAGE_FUNCTION_OVERRIDE_HEADER: FuncOverrideSize, the records, then the decision data.
        const std::uint32_t records = at<std::uint32_t>(t + p);
        if (records > body - 4) return false;
        const std::size_t records_end = p + 4 + records;
        std::size_t q = p + 4;
        while (q + 16 <= records_end) {
            // IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION: OriginalRva, BDDOffset, RvaSize, BaseRelocSize,
            // the RVAs of the variants, then the places to point at the one picked — in the form of
            // base relocation blocks.
            const std::uint32_t rvas = at<std::uint32_t>(t + q + 8), blocks = at<std::uint32_t>(t + q + 12);
            q += 16;
            if (rvas % 4 || rvas > records_end - q || blocks > records_end - q - rvas) return false;
            q += rvas;
            const std::size_t blocks_end = q + blocks;
            while (q + 8 <= blocks_end) {
                const std::uint32_t page = at<std::uint32_t>(t + q), block = at<std::uint32_t>(t + q + 4);
                if (block < 8 || block > blocks_end - q) return false;
                for (std::size_t i = 8; i + 2 <= block; i += 2) {
                    const std::uint16_t e = at<std::uint16_t>(t + q + i);
                    const int kind = e >> 12;
                    if (!kind) continue;  // padding
                    if (kind != kOverrideRel32 && kind != kOverrideBranch26) return false;
                    if (sites.size() >= kMaxSites) return false;
                    sites.push_back(page + (e & 0xFFF));
                }
                q += block;
            }
            q = blocks_end;
        }
        p += body;
    }
    return true;
}

// The file's table of kernel rewrites: none, read into `sites`, one this reader does not understand
// (strange), or not readable now.
enum class Table { none, read, strange, unread };

Table kernel_table(const Bytes& f, const Layout& l, std::vector<std::uint32_t>& sites) {
    if (!l.load_config.rva) return Table::none;
    std::uint32_t lc_size = 0;
    if (!file_view(f, l, l.load_config.rva, 4, reinterpret_cast<unsigned char*>(&lc_size))) return Table::unread;
    const std::uint32_t off_at = l.pe64 ? kDvrtOffset64 : kDvrtOffset32;
    const std::uint32_t sec_at = l.pe64 ? kDvrtSection64 : kDvrtSection32;
    if (lc_size < sec_at + 2) return Table::none;  // a load configuration older than the table
    std::uint32_t offset = 0;
    std::uint16_t section = 0;
    if (!file_view(f, l, l.load_config.rva + off_at, 4, reinterpret_cast<unsigned char*>(&offset)) ||
        !file_view(f, l, l.load_config.rva + sec_at, 2, reinterpret_cast<unsigned char*>(&section)))
        return Table::unread;
    if (!section) return Table::none;
    if (section > l.sections.size()) return Table::strange;
    const std::uint32_t table = l.sections[section - 1].va + offset;
    unsigned char head[8];  // IMAGE_DYNAMIC_RELOCATION_TABLE: Version, Size
    if (!file_view(f, l, table, 8, head)) return Table::unread;
    const std::uint32_t size = at<std::uint32_t>(head + 4);
    if (at<std::uint32_t>(head) != 1 || size > kMaxTable) return Table::strange;
    std::vector<unsigned char> body(size);
    if (size && !file_view(f, l, table + 8, size, body.data())) return Table::unread;
    if (!override_sites(body.data(), body.size(), l.pe64, l.machine, sites)) return Table::strange;
    std::sort(sites.begin(), sites.end());
    return Table::read;
}

// `name` is the export `entry`, as it is or decorated for x86 (_entry@N), or entry_<library> — the
// form a statically linked agent exports.
bool is_entry(const char* name, const char* entry) {
    if (*name == '_') ++name;
    const std::size_t n = std::strlen(entry);
    return std::strncmp(name, entry, n) == 0 && (name[n] == 0 || name[n] == '@' || name[n] == '_');
}

// The resource directory of a file: its reads, and whether all of them worked.
struct Resources {
    const Bytes& f;
    const Layout& l;
    bool read = true;  // false once a read failed: what was found after that is not what the file holds

    // `n` bytes at `at`, an offset from the start of the directory. False when they are not in the
    // directory (the file's own doing) as well as when they did not read (`read` tells the two apart).
    bool bytes(std::uint64_t at, std::uint32_t n, void* out) {
        if (at > l.resources.size || l.resources.size - at < n) return false;
        if (!file_view(f, l, l.resources.rva + static_cast<std::uint32_t>(at), n, static_cast<unsigned char*>(out)))
            read = false;
        return read;
    }

    // One entry of the directory table at `dir`: the one with the id `want`, or the first one when `want`
    // is negative. `to`: where it leads, an offset from the start of the directory; `table`: to another
    // table, not to data.
    bool entry(std::uint32_t dir, int want, std::uint32_t& to, bool& table) {
        constexpr std::uint32_t kEntry = 8;
        IMAGE_RESOURCE_DIRECTORY head{};
        if (!bytes(dir, sizeof(head), &head)) return false;
        const std::uint32_t count = std::uint32_t{head.NumberOfNamedEntries} + head.NumberOfIdEntries;
        for (std::uint32_t i = 0; i < count; ++i) {
            std::uint32_t e[2] = {};
            if (!bytes(std::uint64_t{dir} + sizeof(head) + std::uint64_t{i} * kEntry, kEntry, e)) return false;
            // An entry with a name instead of an id has the high bit set there: never equal to an id.
            if (want >= 0 && e[0] != static_cast<std::uint32_t>(want)) continue;
            table = (e[1] & 0x80000000u) != 0;
            to = e[1] & 0x7FFFFFFFu;
            return true;
        }
        return false;
    }
};

// A node of the tree a version resource is: its length, the length of its value and its type (three
// WORDs), its key in UTF-16 with the closing zero, padding to four bytes, the value, padding again, the
// nodes inside it.
struct VersionNode {
    std::uint32_t end = 0;        // one past the node
    std::uint32_t value = 0;      // where its value begins — or, when it has none, its first inner node
    std::uint32_t value_len = 0;
    std::wstring key;
};

std::uint32_t align4(std::uint32_t v) { return (v + 3) & ~std::uint32_t{3}; }

// The node at `pos` of the resource `v`, when it lies whole before `limit`.
bool version_node(const std::vector<unsigned char>& v, std::uint32_t pos, std::uint32_t limit, VersionNode& n) {
    if (pos >= limit || limit - pos < 6) return false;
    const std::uint32_t len = at<std::uint16_t>(v.data() + pos);
    if (len < 6 || len > limit - pos) return false;
    n.end = pos + len;
    n.value_len = at<std::uint16_t>(v.data() + pos + 2);
    n.key.clear();
    std::uint32_t p = pos + 6;
    for (;; p += 2) {
        if (n.end - p < 2 || n.key.size() > 64) return false;  // a key with no end
        const auto c = static_cast<wchar_t>(at<std::uint16_t>(v.data() + p));
        if (!c) break;
        n.key.push_back(c);
    }
    n.value = align4(p + 2);
    if (n.value > n.end) n.value = n.end;
    return true;
}

}  // namespace

Bytes::Bytes(HANDLE file) : file_(file) {
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0) return;
    size_ = static_cast<std::uint64_t>(size.QuadPart);
    if (size_ > SIZE_MAX) return;
    // The mapping is asked for exactly the size just read, not "as big as the file is": the bounds of
    // every read are that size, and a file that changed length between the two calls would have a view
    // of another. One cut short meanwhile cannot back a read-only mapping of the old size — the call
    // fails, and the reads go through the handle and fail past the end; one that grew is seen up to
    // the size read.
    map_ = CreateFileMappingW(file, nullptr, PAGE_READONLY, static_cast<DWORD>(size.HighPart), size.LowPart, nullptr);
    if (map_) view_ = static_cast<const unsigned char*>(MapViewOfFile(map_, FILE_MAP_READ, 0, 0, 0));
}

Bytes::~Bytes() {
    if (view_) UnmapViewOfFile(view_);
    if (map_) CloseHandle(map_);
}

bool Bytes::read(std::uint64_t offset, void* out, std::size_t n) const {
    if (offset > size_ || n > size_ - offset) return false;
    if (view_) return copy_guarded(out, view_ + offset, n);
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD got = 0;
    return n <= 0xFFFFFFFFu && ReadFile(file_, out, static_cast<DWORD>(n), &got, &ov) && got == n;
}

std::uint32_t align_up(std::uint32_t v, std::uint32_t a) { return (v + a - 1) & ~(a - 1); }

Layout read_layout(const Bytes& f) {
    Layout l;
    // Every read goes through this: a layout that is not usable because the file did not read is told
    // from one that is not usable because of what the file holds.
    l.read = true;
    auto rd = [&](std::uint64_t offset, void* out, std::size_t n) {
        if (!f.read(offset, out, n)) l.read = false;
        return l.read;
    };
    IMAGE_DOS_HEADER dos{};
    if (!rd(0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x10000)
        return l;
    const auto nt_off = static_cast<std::uint64_t>(dos.e_lfanew);
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh{};
    if (!rd(nt_off, &sig, sizeof(sig)) || sig != IMAGE_NT_SIGNATURE || !rd(nt_off + 4, &fh, sizeof(fh))) return l;
    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) return l;
    l.machine = fh.Machine;
    const std::uint64_t opt_off = nt_off + 4 + sizeof(fh);
    WORD magic = 0;
    if (!rd(opt_off, &magic, sizeof(magic))) return l;
    IMAGE_DATA_DIRECTORY dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 oh{};
        if (fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) || !rd(opt_off, &oh, sizeof(oh)))
            return l;
        l.pe64 = true;
        l.image_base = oh.ImageBase;
        l.image_base_at = static_cast<std::uint32_t>(opt_off + offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase));
        l.size_of_image = oh.SizeOfImage;
        l.section_alignment = oh.SectionAlignment;
        for (DWORD i = 0; i < oh.NumberOfRvaAndSizes && i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i) dirs[i] = oh.DataDirectory[i];
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 oh{};
        if (fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) || !rd(opt_off, &oh, sizeof(oh)))
            return l;
        l.image_base = oh.ImageBase;
        l.image_base_at = static_cast<std::uint32_t>(opt_off + offsetof(IMAGE_OPTIONAL_HEADER32, ImageBase));
        l.size_of_image = oh.SizeOfImage;
        l.section_alignment = oh.SectionAlignment;
        for (DWORD i = 0; i < oh.NumberOfRvaAndSizes && i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i) dirs[i] = oh.DataDirectory[i];
    } else {
        return l;
    }
    // Images whose sections are not page-aligned map pieces of several sections into one page.
    if (l.section_alignment < kPage) return l;
    std::vector<IMAGE_SECTION_HEADER> sh(fh.NumberOfSections);
    if (!rd(opt_off + fh.SizeOfOptionalHeader, sh.data(), sh.size() * sizeof(IMAGE_SECTION_HEADER))) return l;
    for (const auto& s : sh)
        l.sections.push_back({s.VirtualAddress, s.Misc.VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics});
    l.relocs_dir = {dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress, dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size};
    l.load_config = {dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress, dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size};
    l.exports = {dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress, dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].Size};
    l.resources = {dirs[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress, dirs[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size};
    l.usable = true;
    return l;
}

bool file_view(const Bytes& f, const Layout& l, std::uint32_t from, std::uint32_t n, unsigned char* out) {
    std::memset(out, 0, n);
    for (const Section& s : l.sections) {
        const std::uint32_t span = align_up(s.vsize ? s.vsize : s.raw_size, l.section_alignment);
        const std::uint32_t mapped = s.raw_size < span ? s.raw_size : span;
        const std::uint64_t b = s.va > from ? s.va : from;
        const std::uint64_t e = std::uint64_t{s.va} + mapped < std::uint64_t{from} + n ? std::uint64_t{s.va} + mapped
                                                                                      : std::uint64_t{from} + n;
        if (b >= e || !s.raw_ptr) continue;
        if (!f.read(s.raw_ptr + (b - s.va), out + (b - from), static_cast<std::size_t>(e - b))) return false;
    }
    return true;
}

// The buffers here are as big as the file's own tables say — megabytes for a large library — and this
// runs inside the load hook too, where nothing above catches an exception: one thrown there ends the
// game with a crash. A 32-bit process short of address space does not always have such a buffer to
// give. Then the tables were not read now, as with a file that did not read: the image is answered for
// as one that could not be compared, by the level of its check.
bool load_fixups(const Bytes& f, Layout& l) try {
    if (l.fixups_loaded) return true;
    const bool whole = l.relocs_dir.size <= (16u << 20);
    std::vector<unsigned char> relocs;
    if (l.relocs_dir.rva && l.relocs_dir.size && whole) {
        relocs.resize(l.relocs_dir.size);
        if (!file_view(f, l, l.relocs_dir.rva, l.relocs_dir.size, relocs.data())) return false;
    }
    std::vector<std::uint32_t> sites;
    const Table table = kernel_table(f, l, sites);
    if (table == Table::unread) return false;
    if (table == Table::strange) sites.clear();
    l.relocs = std::move(relocs);
    l.relocs_whole = whole;
    l.kernel_sites = std::move(sites);
    l.kernel_known = table != Table::strange;
    l.fixups_loaded = true;
    return true;
} catch (const std::bad_alloc&) {
    return false;
}

bool relocate(const Layout& l, std::uint64_t actual, std::uint32_t from, std::uint32_t n, unsigned char* buf) {
    const std::uint64_t delta = actual - l.image_base;
    if (!delta) return true;
    std::size_t off = 0;
    while (off + sizeof(IMAGE_BASE_RELOCATION) <= l.relocs.size()) {
        IMAGE_BASE_RELOCATION blk;
        std::memcpy(&blk, l.relocs.data() + off, sizeof(blk));
        // By what is left, not by the sum: in a 32-bit process `off + SizeOfBlock` wraps for a block
        // that claims nearly 4 GiB, and the walk then never ended or read far past the table.
        if (blk.SizeOfBlock < sizeof(blk) || blk.SizeOfBlock > l.relocs.size() - off) break;
        // A block covers one page; an entry near its end can reach into the next.
        if (std::uint64_t{blk.VirtualAddress} + kPage + 8 > from && blk.VirtualAddress < std::uint64_t{from} + n) {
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
                if (rva < from || rva + width > std::uint64_t{from} + n) continue;  // not wholly inside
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

bool exports_jvm_agent(const Bytes& f, const Layout& l) {
    if (!l.usable || !l.exports.rva || l.exports.size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;
    IMAGE_EXPORT_DIRECTORY dir{};
    if (!file_view(f, l, l.exports.rva, sizeof(dir), reinterpret_cast<unsigned char*>(&dir))) return false;
    const std::uint32_t count = dir.NumberOfNames;
    if (!count || count > (1u << 20) || !dir.AddressOfNames) return false;
    std::vector<std::uint32_t> names(count);
    if (!file_view(f, l, dir.AddressOfNames, count * 4, reinterpret_cast<unsigned char*>(names.data()))) return false;
    // The names sit together: read as one piece, then looked at in memory.
    const std::uint32_t lo = *std::min_element(names.begin(), names.end());
    const std::uint32_t hi = *std::max_element(names.begin(), names.end());
    constexpr std::uint32_t kLongest = 96;  // longer than any entry point looked for
    if (hi - lo > (8u << 20)) return false;
    std::vector<unsigned char> text(hi - lo + kLongest + 1);
    if (!file_view(f, l, lo, static_cast<std::uint32_t>(text.size() - 1), text.data())) return false;
    text.back() = 0;
    for (const std::uint32_t rva : names) {
        const char* name = reinterpret_cast<const char*>(text.data() + (rva - lo));
        if (is_entry(name, "Agent_OnLoad") || is_entry(name, "Agent_OnAttach") || is_entry(name, "jdwpTransport_OnLoad"))
            return true;
        if (*name == '_') ++name;
        if (std::strncmp(name, "Java_sun_tools_attach_", 22) == 0) return true;
    }
    return false;
}

bool original_file_name(const Bytes& f, const Layout& l, std::wstring& name) try {
    constexpr std::uint32_t kLargest = 256u << 10;  // a version resource is a kilobyte or two
    constexpr int kVersion = 16;                    // RT_VERSION
    name.clear();
    if (!l.read) return false;
    if (!l.usable || !l.resources.rva || l.resources.rva > 0xFFFFFFFFu - l.resources.size) return true;
    // The type "version" → its first name → that name's first language → the entry that says where the
    // resource lies. Where the walk ends early, the file either has no such resource or did not read.
    Resources r{f, l};
    std::uint32_t to = 0;
    bool table = false;
    if (!r.entry(0, kVersion, to, table) || !table) return r.read;
    if (!r.entry(to, -1, to, table) || !table) return r.read;
    if (!r.entry(to, -1, to, table) || table) return r.read;
    IMAGE_RESOURCE_DATA_ENTRY where{};
    if (!r.bytes(to, sizeof(where), &where)) return r.read;
    if (where.Size < 6 || where.Size > kLargest) return true;
    std::vector<unsigned char> v(where.Size);
    if (!file_view(f, l, where.OffsetToData, where.Size, v.data())) return false;
    VersionNode root;
    if (!version_node(v, 0, where.Size, root) || root.key != L"VS_VERSION_INFO") return true;
    // After the root's fixed part: "StringFileInfo" — a table of named strings per language — and
    // "VarFileInfo". The length a string node gives for its value is counted in characters by some
    // tools and in bytes by others, so the value is read up to its zero or the node's end.
    for (std::uint32_t b = align4(root.value + root.value_len); b < root.end;) {
        VersionNode block;
        if (!version_node(v, b, root.end, block)) break;
        if (block.key == L"StringFileInfo") {
            for (std::uint32_t t = block.value; t < block.end;) {
                VersionNode strings;
                if (!version_node(v, t, block.end, strings)) break;
                for (std::uint32_t s = strings.value; s < strings.end;) {
                    VersionNode str;
                    if (!version_node(v, s, strings.end, str)) break;
                    if (str.key == L"OriginalFilename") {
                        for (std::uint32_t c = str.value; str.end - c >= 2 && name.size() < 260; c += 2) {
                            const auto ch = static_cast<wchar_t>(at<std::uint16_t>(v.data() + c));
                            if (!ch) break;
                            name.push_back(ch);
                        }
                        while (!name.empty() && name.back() == L' ') name.pop_back();  // some are padded
                        return true;
                    }
                    s = align4(str.end);
                }
                t = align4(strings.end);
            }
        }
        b = align4(block.end);
    }
    return true;
} catch (const std::bad_alloc&) {
    name.clear();
    return false;
}

}  // namespace mebet::pe
