// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Address ranges of every image the guard has judged and admitted (loader modules, KnownDLLs, the
// agent, the wrapper). Used by the hooks to find "who asked", by the thread checks to tell allowed
// code, and by the sweeps to know which images are judged already (ТЗ §5).
//
// A record is a judgement kept for as long as its view lives, and nothing more:
//   - made when an image is judged and admitted — by the map hook as it maps it, by the loader's
//     notification or the sweep for one no hook saw (scans.cpp judge_unrecorded_image);
//   - gone when that view is unmapped — in the unmap hook, once the real unmap has succeeded, by the
//     serial taken before it (remove_if), so a new image another thread mapped at the same base
//     meanwhile keeps its own record. Not at the loader's unload notification: the image is still
//     mapped then;
//   - a view unmapped past the hooks leaves its record behind: the sweep drops a record whose image
//     is gone, and one whose base now holds another file (scans.cpp record_holds);
//   - a file renamed while it is mapped is the same file, and its view the same view: the record stays
//     and takes the new name (moved). Which file is mapped is told by the file's id; the name only
//     where there is no id to ask.
//
// An image without a record is not thereby foreign — the hook mapping it may be a moment from
// recording it. Nothing here tries to tell: the sweep judges such an image by its file.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "trust/file_identity.hpp"
#include "trust/verdict.hpp"

namespace mebet::modules {

struct Record {
    std::uintptr_t base;
    std::size_t size;
    trust::Trust trust;
    std::wstring path;  // DOS path from the kernel, may be empty for early modules
    std::uint64_t serial = 0;  // unique per add: tells this record from a later one at the same base
    trust::FileIdentity id{};  // of the file the trust engine judged, when id_known
    bool id_known = false;
    std::wstring kernel_name;  // the mapping's name as the kernel gives it (same form the sweep reads):
                               // a different file mapped at this base has a different name, even when
                               // its own file cannot be read to compare ids.
};

void init();  // remembers ntdll / kernelbase / kernel32 / self / exe ranges

// `id`: the file the trust engine judged for this image (a Decision's facts.identity), when known.
void add(std::uintptr_t base, std::size_t size, trust::Trust t, const std::wstring& path,
         const trust::FileIdentity* id = nullptr);
void remove(std::uintptr_t base);
// For the sweep, which judges a file while other threads load and unload: adds only when the base
// has no record yet (the hook that mapped a library there has the last word) and returns the
// serial of the new record, 0 when nothing was added; remove_if removes only that very record.
std::uint64_t add_if_absent(std::uintptr_t base, std::size_t size, trust::Trust t, const std::wstring& path,
                            const trust::FileIdentity* id = nullptr);
// The record of the module at `base`, if any.
bool record_at(std::uintptr_t base, Record* out);
// Removes the record at `base` only if it is still the one with `serial`: the unmap hook (the record
// its view had before the unmap) and the sweep (a record it found stale or gone).
void remove_if(std::uintptr_t base, std::uint64_t serial);
// The sweep has proven which file the record `serial` at `base` (made without an id) is about.
void prove_identity(std::uintptr_t base, std::uint64_t serial, const trust::FileIdentity& id);
// The sweep has proven, by the file's id, that the file of the record `serial` at `base` is still the
// one mapped there and now has another name (renamed while mapped — how a library in use is updated).
// The record takes that name, as the kernel gives it, for both of its own: the next look compares
// names again, and whoever opens the module's file opens it where it is now.
void moved(std::uintptr_t base, std::uint64_t serial, const std::wstring& name);
// A view whose file is being judged right now (the load gate's slow path): the sweep leaves it alone
// for a while — not for good: a judging thread that never finishes (suspended, killed, a file that
// never opens) must not leave an image unjudged. Cleared by add() and remove().
void add_pending(std::uintptr_t base);
bool pending_within(std::uintptr_t base, std::uint64_t max_ms);

// Lock-free lookups.
bool find(std::uintptr_t addr, trust::Trust* t = nullptr, std::uintptr_t* base = nullptr);
// Frames to skip when looking for the module that asked for memory (ТЗ §5: skip
// ntdll / kernelbase / kernel32).
bool is_system_frame(std::uintptr_t addr);
bool in_self(std::uintptr_t addr);
std::uintptr_t self_base();

std::wstring path_of(std::uintptr_t base);
std::vector<Record> all();

}  // namespace mebet::modules
