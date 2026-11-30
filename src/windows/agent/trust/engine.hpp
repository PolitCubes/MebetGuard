// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Module trust decision (ТЗ §6): the one place that says whether a file may run in the
// game process. Order: denylist → collected list (hashes) → signatures (Microsoft rule,
// trusted publishers, WHQL in the display driver folder). One decision per file, cached
// in memory by FileId + size + mtime (ТЗ §5) and held only while the file's USN has not moved (no
// journal: while the whole file hashes the same); nothing is written to disk.
#pragma once

#include <string>
#include <vector>

#include "nt.hpp"
#include "trust/file_identity.hpp"
#include "trust/signatures.hpp"
#include "trust/verdict.hpp"

namespace mebet::trust {

struct FileFacts {
    std::wstring path;
    FileIdentity identity{};
    bool identity_known = false;
    bool hashed = false;
    std::uint64_t content_edge = 0;  // a cheap fingerprint of the file's ends (0 = unread): a verdict
                                     // cached by identity is kept only while this still matches, so a
                                     // file overwritten in place (same id and size) is judged afresh.
    bool usn_known = false;          // the volume keeps a change journal: a cached verdict holds only
    UsnStamp usn{};                  // while the file's USN is this one (any change of the file moves it)
    bool hashed_whole = false;       // sha256 covers the whole file (no journal: a cached verdict holds
                                     // only while the whole file still hashes the same)
    Sha256Digest sha256{};
    Signatures sigs;
};

struct Decision {
    Verdict verdict;
    FileFacts facts;
    double ms = 0;  // time spent deciding (cache miss only)
};

// Called once at agent start, before the hooks (paths of our own files, display drivers).
void init_engine(const std::wstring& java_home);

// Decision for a file opened by someone else (the loader's handle). The file content is
// always read through this handle, so the decision is about the file that will be mapped.
Decision decide(HANDLE file, const std::wstring& path_hint);
// The same, never from the cache: the file is judged by what it holds now.
Decision decide_fresh(HANDLE file);
// The file has changed since it was judged into `facts` — its USN moved (an image section made of it
// flushes writes made through a mapped view only then, so they move it only then). False when the
// volume keeps no journal: then the whole-file hash of the cache check stands in for it.
bool changed_since(HANDLE file, const FileFacts& facts);
// Decision for a file by path (mapped images found later, proxy-DLL check).
Decision decide_path(const std::wstring& path);

// SHA-256 of a whole file through a handle (reports, hash list).
bool sha256_of(HANDLE file, Sha256Digest& out, std::uint64_t max_bytes);

bool is_java_dir_file(const std::wstring& path);
const std::wstring& java_home();

// The group of a trusted publisher (config/publishers.json: "overlay", "antivirus", "shell"…) by the
// index a Verdict holds; nullptr for none.
const char* publisher_group(int index);

}  // namespace mebet::trust
