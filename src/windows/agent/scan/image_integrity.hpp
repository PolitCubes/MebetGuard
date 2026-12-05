// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// The code of an image is the code of its file (ТЗ §5 «Чужой код в памяти»).
//
// A module's record says its file was judged and allowed. That is a statement about a file; what runs
// is memory. Three things can come between the two, and each is watched here:
//
//   1. The image was never that file's. A hook that sees a section made judges the file through the
//      very handle the section is made from — the image is that file's by construction. Every other
//      way in has only the name the kernel gives for the mapping: an image found by the sweep, one the
//      loader announced, a view of a section no hook saw made, a module that was there before the
//      guard. The name says which file the section was once made from, not that the file still holds
//      what the section holds. So at those entrances the image is admitted on its file's verdict AND
//      on its code being that file's code: every page of the file's code sections, shared or not,
//      compared with the file once (view_is_file). Module image_origin — a report in release until the
//      field says it is quiet.
//
//   2. The code was changed afterwards (an administrator's program past the DACL: VirtualProtectEx +
//      WriteProcessMemory). An unchanged page of an image is shared with the file's other mappings; a
//      page written to is the process's own copy. The periodic sweep asks every code page of every
//      trusted module for that (QueryWorkingSetEx, one call) and compares the private ones with the
//      file. Module image_integrity.
//
//   3. A page that is not the file's code was made executable: a data page, the headers, the room
//      after the image. Nothing compares it with anything — data differs from the file by right — and
//      to the memory sweep it is a page of a recorded image. The periodic sweep walks the executable
//      pages of every trusted image and reports a module with one outside the file's code sections,
//      once — behind a guard (PAGE_GUARD) or not: a guarded page is executable when first touched.
//      Module image_exec_pages — a report in release, like the first.
//
// One comparison serves 1 and 2. The file's bytes are laid out as the image maps them, its base
// relocations applied; the few places the file itself hands to the kernel to rewrite (function
// overrides, trust/pe_file.hpp) are the kernel's and not compared. A difference stands as foreign
// unless it is what honest programs write into code: the guard's own hooks on ntdll, a jump (an
// overlay's hook: Steam, OBS, RTSS) or a pointer (an import table inside a code section) that leads
// into allowed code.
#pragma once

#include <cstdint>
#include <string>

#include "nt.hpp"
#include "trust/engine.hpp"

namespace mebet::integrity {

// Periodic (worker): 2 — code changed in the modules — and 3 — pages made executable outside the code.
void sweep();
void exec_pages_sweep();

// Whose code an image holds.
enum class Origin {
    file,     // its file's
    foreign,  // not its file's: `Mismatch` says where
    unread,   // could not be told now: the file or the image's code did not read
    unknown,  // cannot be told from this file at all: an image of another machine, sections that are
              // not page-aligned, relocations or kernel rewrites of a kind the comparison does not know
};

struct Mismatch {
    std::uint32_t rva = 0, length = 0;
    std::string memory_bytes, file_bytes;  // hex, up to 32 bytes
};

// Compares every page of the code sections of `file` with the image mapped at `base` (`extent` bytes
// of it are mapped).
Origin view_is_file(std::uintptr_t base, std::size_t extent, HANDLE file, Mismatch* where);

// The file mapped as the image at `base`, judged — and, when it is allowed, the image's code compared
// with it. Through one handle: what was judged is what is compared, and a file that read for its
// verdict reads for the comparison.
struct Judged {
    trust::Decision d;
    Origin origin = Origin::unknown;  // of an allowed file only
    Mismatch where;
    // The comparison found nothing against the image (its code is the file's, or cannot be compared).
    bool clean() const { return origin == Origin::file || origin == Origin::unknown; }
};
Judged judge_view(std::uintptr_t base, std::size_t extent, const std::wstring& path);

// The image at `base` was to be admitted as the allowed file `d` and does not hold that file's code
// (or its code could not be read to tell). Reported by the level of image_origin. True: the game is
// closing for it and the image is refused; false: reported only, the image is admitted as before.
// `entrance`: who was admitting it ("sweep", "startup", "loader_notification", "map").
bool refuse_foreign(std::uintptr_t base, const trust::Decision& d, Origin origin, const Mismatch& where,
                    const char* entrance);

// Start-up: a module that was in the process before the guard (recorded by now). `file`: the handle
// its file was judged through, or INVALID_HANDLE_VALUE for one trusted without reading its file (a
// KnownDLL) — that one is opened by the record's path, and left as it is when it does not open.
// Called once every such module is recorded: a hook another of them has put into this one is honest
// only once that other is known.
void prove_loaded(std::uintptr_t base, HANDLE file);

}  // namespace mebet::integrity
