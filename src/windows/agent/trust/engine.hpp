// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Module trust decision (ТЗ §6): the one place that says whether a file may run in the
// game process. Order: denylist → collected list (hashes) → signatures (Microsoft rule,
// trusted publishers, WHQL in the display driver folder). Nothing is written to disk.
//
// A decision is kept in memory, by FileId + size + mtime (ТЗ §5), only for a file nobody but an
// administrator can change: on the system volume, owned by the system, with no right to write it, its
// access list or its owner given to anyone else. Every mark a kept decision could be matched by — the
// file's id, size and time, a sample of its bytes, its change journal number — a program of the same
// user can keep or put back on a file it can write (the journal number stands still for as long as
// anyone holds the file open); only the content says what the content is. So any other file — the
// game's folder, a temporary one, another disk — is judged in full each time it is asked about: a file
// loaded once costs nothing more, one loaded again costs its signature check again.
//
// The rule is asked of the file itself each time, when a decision is kept and when a kept one is used:
// a file made anew under the old one's id, size and time belongs to whoever made it, and that is not
// the system. The system volume alone, because any other can be taken out, changed and put back; and
// it is known by its device, not by its serial number — whoever can change a volume elsewhere writes
// any number on it.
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
    Sha256Digest sha256{};
    Signatures sigs;
    bool jvm_agent = false;  // an allowed library that exports an entry point of a JVM agent
                             // (trust/pe_file.hpp): read from the file, so it is one under any name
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
// Decision for a file by path (mapped images found later, proxy-DLL check).
Decision decide_path(const std::wstring& path);
// The same, and the handle the file was judged through is the caller's to read on and close — what it
// reads then is the file that was judged. INVALID_HANDLE_VALUE: the file did not open (the decision
// says "unreadable").
Decision decide_path(const std::wstring& path, HANDLE* judged);

// SHA-256 of a whole file through a handle (reports, hash list).
bool sha256_of(HANDLE file, Sha256Digest& out, std::uint64_t max_bytes);

bool is_java_dir_file(const std::wstring& path);
const std::wstring& java_home();

}  // namespace mebet::trust
