// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Files trusted by size and SHA-256 from a built-in list (config/client, config/java): judged, and
// those that pass held open for the whole game without write or delete sharing, so the bytes the JVM
// reads are the bytes that were hashed. Shared by the client_files and java_files modules.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "config_types.hpp"
#include "sha256.hpp"

namespace mebet::listed {

enum class Verdict { listed, unlisted, unreadable, folder };
const char* verdict_name(Verdict v);

struct File {
    std::wstring path;
    const char* where = "";  // "classpath", "mods", "java" …
    Verdict verdict = Verdict::unlisted;
    bool judged = false;     // set beforehand: the verdict is already decided (a folder, a wildcard)
    std::uint64_t size = 0;
    bool hashed = false;
    Sha256Digest sha{};
};

struct Table {
    const config::HashDef* rows;  // sorted by size, then hash
    unsigned count;
};

// True when a row of this size and hash is in the table.
bool contains(const Table& t, std::uint64_t size, const Sha256Digest& sha);
// The same, and the row's path (the label after "<list>:") is `rel` ('/' separated, compared without
// case): a listed file is not taken for good at another place.
bool contains_at(const Table& t, std::uint64_t size, const Sha256Digest& sha, const std::string& rel);

// Judges every file not yet judged, on a few threads (the hashing is the cost). A file that passes
// stays open until the process ends. A folder is unlisted (Verdict::folder) unless allow_folders.
void judge_all(std::vector<File>& files, const Table& t, bool allow_folders);

// The JSON array of up to 20 of the files that did not pass: where, verdict, name, anonymized path,
// size, SHA-256.
std::string bad_files_json(const std::vector<const File*>& bad);

}  // namespace mebet::listed
