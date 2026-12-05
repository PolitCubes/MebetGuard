// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// What a PE file says about the image made from it — read from the file, never from memory a cheat
// can write. Two readers stand on it: the comparison of an image's code with its file
// (scan/image_integrity.cpp) and the trust engine's look at a library's exports (trust/engine.cpp).
//
// The bytes of an image differ from the bytes of its file in two ways, and the file names both:
//   - base relocations: pointers moved by the distance between the base the file was linked for and
//     the base the image got;
//   - function overrides (Windows 11 24H2 and later): a few jumps the kernel points at the variant of
//     a function it picked for this machine as it makes the image. The table of them sits in the file
//     (load configuration → dynamic value relocation table), and those places are the kernel's: on
//     Windows 11 26200 they are all a freshly mapped image differs in from its file — measured on every
//     DLL of System32 (2974 have such places, one to fourteen of them) and of four JDKs (vcruntime140).
// On Windows on Arm the same table of a system library holds one more record: the changes that make
// the x64 view of an ARM64X file. They are made only in a view for an x64 process — the view of an
// ARM64 process is the file as it lies — so the reader steps over that record instead of calling the
// whole table unknown (which left every system library there uncompared).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "nt.hpp"

namespace mebet::pe {

inline constexpr std::uint32_t kPage = 0x1000;

// The bytes of an open file. Through a read-only view of the whole file when it can be mapped: a
// byte-range lock held by another program stops ReadFile on someone else's handle, not a view — and a
// file the guard cannot read is a file it cannot compare anything with. By reads when it cannot be
// mapped (no address space left for a large file in a 32-bit process). Does not own the handle.
class Bytes {
public:
    explicit Bytes(HANDLE file);
    ~Bytes();
    Bytes(const Bytes&) = delete;
    Bytes& operator=(const Bytes&) = delete;

    // False when the range is not in the file or cannot be read (a file cut short under the view).
    bool read(std::uint64_t offset, void* out, std::size_t n) const;

private:
    HANDLE file_;
    HANDLE map_ = nullptr;
    const unsigned char* view_ = nullptr;
    std::uint64_t size_ = 0;
};

struct Section {
    std::uint32_t va, vsize, raw_ptr, raw_size, characteristics;
};

struct Span {
    std::uint32_t rva = 0, size = 0;
};

struct Layout {
    bool read = false;    // the headers were read, whatever they say (false: the file did not read)
    bool usable = false;  // a PE image with page-aligned sections (the others map pieces of several
                          // sections into one page)
    std::uint16_t machine = 0;
    bool pe64 = false;
    std::uint64_t image_base = 0;
    std::uint32_t image_base_at = 0;  // where the header keeps ImageBase: the same offset in a mapped image
    std::uint32_t size_of_image = 0;
    std::uint32_t section_alignment = 0;
    std::vector<Section> sections;
    Span relocs_dir, load_config, exports, resources;

    // Read when first needed (load_fixups).
    bool fixups_loaded = false;
    std::vector<unsigned char> relocs;        // the base relocation directory
    bool relocs_whole = true;                 // false: more relocations than this reads — pointers would
                                              // stay unmoved, nothing can be compared with this layout
    std::vector<std::uint32_t> kernel_sites;  // RVAs of the 4-byte places the kernel rewrites, sorted
    bool kernel_known = true;                 // false: the file has a table of kernel rewrites this
                                              // reader does not understand — what a freshly made image
                                              // of it looks like cannot be told from the file
};

std::uint32_t align_up(std::uint32_t v, std::uint32_t a);

Layout read_layout(const Bytes& f);

// File bytes as the image maps them at rva [from, from + n): a section's raw data up to its raw size
// (capped by its aligned virtual size), zero after it and between sections. False: not read.
bool file_view(const Bytes& f, const Layout& l, std::uint32_t from, std::uint32_t n, unsigned char* out);

// The file's base relocations and its table of kernel rewrites. False: could not be read now.
bool load_fixups(const Bytes& f, Layout& l);

// Applies the base relocations inside rva [from, from + n) to `buf`, as for an image prepared for the
// base `actual`. Only values that lie wholly inside the buffer: a caller that needs every byte of a
// range right builds it with a margin (a pointer can straddle a page). False on a relocation kind this
// reader does not know.
bool relocate(const Layout& l, std::uint64_t actual, std::uint32_t from, std::uint32_t n, unsigned char* buf);

// The library exports an entry point of a JVM agent: Agent_OnLoad / Agent_OnAttach (JVMTI),
// jdwpTransport_OnLoad (a debugger transport) or the natives of the attach API.
bool exports_jvm_agent(const Bytes& f, const Layout& l);

// The name the file was built under, as its version resource keeps it (OriginalFilename): what the
// program is, whatever its file is called now — the name on disk is anyone's to change, these bytes are
// under the file's signature. Read from the file itself and never through the version API: for a system
// file that one answers from the language file lying beside it, which is another file and whose it is
// nobody checked. Empty when the file carries none. False when the file did not read: then nothing is
// known of the name, and "carries none" would be a guess.
bool original_file_name(const Bytes& f, const Layout& l, std::wstring& name);

}  // namespace mebet::pe
