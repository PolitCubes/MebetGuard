// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "launch/client_files.hpp"

#include <windows.h>

#include <set>
#include <string>
#include <vector>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/timing.hpp"
#include "core/win_util.hpp"
#include "json_writer.hpp"
#include "launch/listed_files.hpp"
#include "mebet_trust_data.hpp"
#include "report.hpp"
#include "strings.hpp"

namespace mebet::clientfiles {

namespace {

using listed::File;
using listed::Verdict;

const listed::Table kTable{config::kClientFiles, config::kClientFileCount};

// Mods seen so far (by the start check and the rescans), and where they are.
SRWLOCK g_mods_lock = SRWLOCK_INIT;
std::wstring g_mods_dir;
std::set<std::wstring>& seen_mods() {
    static auto* s = new std::set<std::wstring>();
    return *s;
}

bool absolute(const std::wstring& p) {
    return (p.size() >= 2 && p[1] == L':') || (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\');
}

// Test builds only (never shipped): the real-client benchmark (tests/perf/minecraft) builds its own
// jars and names them so.
void pre_judge(File& f) {
    if (config::kTestBuild && win::file_name_of(f.path).find(L"mebet-test-") != std::wstring::npos) {
        f.verdict = Verdict::listed;
        f.judged = true;
    }
}

// The classpath entries, as the JVM reads them: ';' separated, relative to the working folder. A
// wildcard ("dir\*") is expanded by the launcher later from whatever the folder holds then: judged
// as a folder.
void add_classpath(const std::wstring& cp, const std::wstring& cwd, std::vector<File>& out) {
    std::size_t pos = 0;
    while (pos <= cp.size()) {
        std::size_t end = cp.find(L';', pos);
        if (end == std::wstring::npos) end = cp.size();
        std::wstring e = cp.substr(pos, end - pos);
        pos = end + 1;
        if (e.empty()) continue;
        const bool wildcard = e.back() == L'*';
        if (wildcard) e.pop_back();
        if (!absolute(e)) e = cwd + L"\\" + e;
        File f;
        f.path = e;
        f.where = "classpath";
        if (wildcard) {
            f.verdict = config::kTestBuild ? Verdict::listed : Verdict::folder;
            f.judged = true;
        }
        pre_judge(f);
        out.push_back(std::move(f));
    }
}

bool mod_file(const std::wstring& name) {
    return iends_with(name, L".jar") || iends_with(name, L".zip") || iends_with(name, L".litemod");
}

// Every mod file under the folder (Forge reads mods/ and mods/<version>/, Fabric mods/; deeper
// folders are taken too: what is not run costs nothing to hash).
void add_mods(const std::wstring& dir, std::vector<std::wstring>& out, int depth = 0) {
    if (depth > 4) return;
    for (const auto& name : win::list_dir(dir)) {
        if (!name.empty() && name.back() == L'\\') {
            add_mods(dir + L"\\" + name.substr(0, name.size() - 1), out, depth + 1);
        } else if (mod_file(name)) {
            out.push_back(dir + L"\\" + name);
        }
    }
}

File mod(const std::wstring& path) {
    File f;
    f.path = path;
    f.where = "mods";
    pre_judge(f);
    return f;
}

void close_unlisted(const std::vector<const File*>& bad, const char* when) {
    report::Event ev;
    ev.type = "close.client_file";
    ev.level = report::Level::error;
    ev.title = "Closed: game file not on the client's list: " + to_utf8(win::file_name_of(bad.front()->path));
    JsonWriter w;
    w.begin_object();
    w.field("when", when);
    w.field("count", static_cast<std::uint64_t>(bad.size()));
    w.key("files").raw(listed::bad_files_json(bad));
    w.end_object();
    ev.extra_json = w.take();
    const File& first = *bad.front();
    ev.fingerprint = {"close.client_file", first.hashed ? first.sha.hex() : to_utf8(lower_ascii(win::file_name_of(first.path)))};
    guard::signal(config::Module::client_files, config::Reason::client_file, win::file_name_of(first.path), std::move(ev));
}

// Once a second on the worker: a mod that appeared after the start (Forge reads the folder seconds
// later) is judged like the others.
void rescan_mods() {
    AcquireSRWLockShared(&g_mods_lock);
    const std::wstring dir = g_mods_dir;
    ReleaseSRWLockShared(&g_mods_lock);
    if (dir.empty() || guard::closing()) return;
    std::vector<std::wstring> now;
    add_mods(dir, now);
    std::vector<File> fresh;
    AcquireSRWLockShared(&g_mods_lock);
    for (const auto& p : now)
        if (!seen_mods().count(p)) fresh.push_back(mod(p));
    ReleaseSRWLockShared(&g_mods_lock);
    if (fresh.empty()) return;
    timing::Scope scope(config::Module::client_files);
    listed::judge_all(fresh, kTable, false);
    std::vector<const File*> bad;
    AcquireSRWLockExclusive(&g_mods_lock);
    for (const auto& f : fresh) {
        seen_mods().insert(f.path);
        if (f.verdict != Verdict::listed) bad.push_back(&f);
    }
    ReleaseSRWLockExclusive(&g_mods_lock);
    if (!bad.empty()) close_unlisted(bad, "game");
}

}  // namespace

void check(const launch::Context& ctx) {
    if (!config::enabled(config::Module::client_files)) return;
    timing::Scope scope(config::Module::client_files);
    wchar_t buf[MAX_PATH * 2];
    const DWORD n = GetCurrentDirectoryW(MAX_PATH * 2, buf);
    const std::wstring cwd = n && n < MAX_PATH * 2 ? std::wstring(buf, n) : std::wstring(L".");

    std::vector<File> files;
    if (ctx.args.has_classpath) add_classpath(win::from_ansi(ctx.args.classpath), cwd, files);
    std::wstring game = ctx.args.game_dir.empty() ? cwd : win::from_ansi(ctx.args.game_dir);
    if (!absolute(game)) game = cwd + L"\\" + game;
    const std::wstring mods_dir = game + L"\\mods";
    std::vector<std::wstring> mods;
    add_mods(mods_dir, mods);
    for (const auto& m : mods) files.push_back(mod(m));

    // Test builds let classpath folders through: the e2e target is a folder of classes.
    listed::judge_all(files, kTable, config::kTestBuild);
    std::vector<const File*> bad;
    for (const auto& f : files)
        if (f.verdict != Verdict::listed) bad.push_back(&f);

    AcquireSRWLockExclusive(&g_mods_lock);
    g_mods_dir = mods_dir;
    for (const auto& m : mods) seen_mods().insert(m);
    ReleaseSRWLockExclusive(&g_mods_lock);

    if (!bad.empty()) {
        close_unlisted(bad, "start");
        return;
    }
    guard::add_periodic("client-files", 1000, &rescan_mods, config::Module::client_files);
}

}  // namespace mebet::clientfiles
