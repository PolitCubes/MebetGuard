// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "launch/java_files.hpp"

#include <windows.h>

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

namespace mebet::javafiles {

namespace {

using listed::File;
using listed::Verdict;

const listed::Table kTable{config::kJavaFiles, config::kJavaFileCount};

// Code images are the load gate's (signature of the Java vendor); license texts run nothing.
bool skipped(const std::wstring& rel) {
    if (win::name_starts_with(rel, L"legal\\")) return true;
    return iends_with(rel, L".dll") || iends_with(rel, L".exe");
}

void walk(const std::wstring& root, const std::wstring& rel, std::vector<File>& out, int depth = 0) {
    if (depth > 12) return;
    const std::wstring dir = rel.empty() ? root : root + L"\\" + rel;
    for (const auto& name : win::list_dir(dir)) {
        const bool folder = !name.empty() && name.back() == L'\\';
        const std::wstring child = rel.empty() ? name : rel + L"\\" + name;
        if (folder) {
            const std::wstring sub = child.substr(0, child.size() - 1);
            if (!skipped(sub + L"\\")) walk(root, sub, out, depth + 1);
        } else if (!skipped(child)) {
            File f;
            f.path = root + L"\\" + child;
            f.where = "java";
            out.push_back(std::move(f));
        }
    }
}

}  // namespace

void check(const launch::Context& ctx) {
    // No runtime of this target listed (tools/snap_java.py not run for it): nothing to compare with.
    if (!config::enabled(config::Module::java_files) || ctx.java_home.empty() || config::kJavaFileCount == 0) return;
    timing::Scope scope(config::Module::java_files);
    std::vector<File> files;
    walk(ctx.java_home, std::wstring(), files);

    if (config::kTestBuild) {
        // Is this Java one of the listed runtimes at all? Told by its lib/modules, which every JDK
        // has: a CI runner's own JDK has nothing to be compared with.
        bool ours = false;
        for (auto& f : files) {
            if (!win::name_equals(win::file_name_of(f.path), L"modules")) continue;
            std::vector<File> one{f};
            listed::judge_all(one, kTable, false);
            ours = one.front().verdict == Verdict::listed;
            f = one.front();  // judged already (and held, when it passed)
            break;
        }
        if (!ours) return;
    }

    listed::judge_all(files, kTable, false);
    std::vector<const File*> bad;
    for (auto& f : files) {
        // A listed file in its own place only: the runtime's layout is known, a class archive copied
        // next to the other VM or one file's bytes under another's name is not that file.
        if (f.verdict == Verdict::listed) {
            std::string rel = to_utf8(f.path.substr(ctx.java_home.size() + 1));
            for (char& c : rel)
                if (c == '\\') c = '/';
            if (!listed::contains_at(kTable, f.size, f.sha, rel)) f.verdict = Verdict::unlisted;
        }
        if (f.verdict != Verdict::listed) bad.push_back(&f);
    }
    if (bad.empty()) return;

    report::Event ev;
    ev.type = "close.java_file";
    ev.level = report::Level::error;
    ev.title = "Closed: file of the game's Java not on the runtime's list: " + to_utf8(win::file_name_of(bad.front()->path));
    JsonWriter w;
    w.begin_object();
    w.field("count", static_cast<std::uint64_t>(bad.size()));
    w.key("files").raw(listed::bad_files_json(bad));
    w.end_object();
    ev.extra_json = w.take();
    const File& first = *bad.front();
    ev.fingerprint = {"close.java_file", first.hashed ? first.sha.hex() : to_utf8(lower_ascii(win::file_name_of(first.path)))};
    guard::signal(config::Module::java_files, config::Reason::java_file, win::file_name_of(first.path), std::move(ev));
}

}  // namespace mebet::javafiles
