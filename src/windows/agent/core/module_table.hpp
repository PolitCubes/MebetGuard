// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Address ranges of every image the guard has accepted (loader modules, KnownDLLs, the
// agent, the wrapper). Used by the hooks to find "who asked" and by the sweeps to tell a
// registered image from a hidden one (ТЗ §5).
//
// A record lives exactly as long as its view. It is made when the view is mapped and judged (the map
// hook; the loader's load notification or a sweep for an image mapped past the hooks) and goes when
// that view is unmapped: in the unmap hook, once the real unmap has succeeded, by the serial taken
// before it (remove_if) — so a new image another thread mapped at the same base meanwhile keeps its own
// record. A view unmapped past the hooks leaves its record behind; the sweep drops a record whose image
// is gone, and one whose base now holds another file (scans.cpp record_holds).
//
// Not at the loader's unload notification: the loader announces an unload a moment before it unmaps
// the image, and a record dropped there left a mapped, judged library unrecorded for that moment —
// exactly what a hidden image looks like. Every honest unload was a race the sweep had to excuse (a
// settle window, an unload history per base, a long wait proven by file id and code hash), and each
// excuse lost a race of its own on a busy machine (native_load_churn: one library's unload record
// overwritten by its neighbour's at the same base).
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
// A view whose file is being judged right now (the load gate's slow path): the sweep leaves it alone
// for a while — not for good: a judging thread that never finishes (suspended, killed, a file that
// never opens) must not leave an image unjudged. Cleared by add() and remove().
void add_pending(std::uintptr_t base);
bool pending_within(std::uintptr_t base, std::uint64_t max_ms);

// For the sweep, which looks at an image across a little time (its record, then the image, then a settle
// window): while `base` is watched, every record made there is noted — the mapping's name and the trust —
// so the sweep can ask whether the gate judged that very image meanwhile, even if it was recorded and
// unmapped again between two looks (a library loaded and unloaded within the settle window, another one
// loaded at the same base right after). Nothing is kept once the watch ends.
void watch(std::uintptr_t base);
void unwatch(std::uintptr_t base);
// A record made at the watched `base` since watch(), for the mapping `kernel_name` (any, when empty), with
// a trust the gate allows.
bool judged_while_watched(std::uintptr_t base, const std::wstring& kernel_name);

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
