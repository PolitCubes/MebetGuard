// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "launch/client_files.hpp"

#include <windows.h>

#include <atomic>
#include <cstring>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/timing.hpp"
#include "core/win_util.hpp"
#include "json_writer.hpp"
#include "mebet_trust_data.hpp"
#include "report.hpp"
#include "report/cards.hpp"
#include "sha256.hpp"
#include "strings.hpp"
#include "trust/engine.hpp"

namespace mebet::clientfiles {

namespace {

// SHA-256 by the system's CNG (bcrypt.dll, already in the process through crypt32): it uses the CPU's
// SHA instructions where there are some — hundreds of megabytes of mods hash several times faster than
// with the guard's own portable code, which stays the fallback.
struct Cng {
    using OpenFn = LONG(WINAPI*)(void**, const wchar_t*, const wchar_t*, ULONG);
    using CreateFn = LONG(WINAPI*)(void*, void**, unsigned char*, ULONG, unsigned char*, ULONG, ULONG);
    using DataFn = LONG(WINAPI*)(void*, unsigned char*, ULONG, ULONG);
    using FinishFn = LONG(WINAPI*)(void*, unsigned char*, ULONG, ULONG);
    using DestroyFn = LONG(WINAPI*)(void*);
    void* alg = nullptr;
    CreateFn create = nullptr;
    DataFn data = nullptr;
    FinishFn finish = nullptr;
    DestroyFn destroy = nullptr;
};

const Cng& cng() {
    static const Cng c = [] {
        Cng r;
        const HMODULE m = LoadLibraryExW(L"bcrypt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m) return r;
        const auto open = reinterpret_cast<Cng::OpenFn>(reinterpret_cast<void*>(GetProcAddress(m, "BCryptOpenAlgorithmProvider")));
        r.create = reinterpret_cast<Cng::CreateFn>(reinterpret_cast<void*>(GetProcAddress(m, "BCryptCreateHash")));
        r.data = reinterpret_cast<Cng::DataFn>(reinterpret_cast<void*>(GetProcAddress(m, "BCryptHashData")));
        r.finish = reinterpret_cast<Cng::FinishFn>(reinterpret_cast<void*>(GetProcAddress(m, "BCryptFinishHash")));
        r.destroy = reinterpret_cast<Cng::DestroyFn>(reinterpret_cast<void*>(GetProcAddress(m, "BCryptDestroyHash")));
        if (!open || !r.create || !r.data || !r.finish || !r.destroy || open(&r.alg, L"SHA256", nullptr, 0) < 0)
            r.alg = nullptr;
        return r;
    }();
    return c;
}

// The view of a file into a CNG hash, chunk by chunk. False when the view faults (the file shrank).
// A function of its own: structured exception handling cannot share one with destructors.
bool cng_hash_view(const Cng& c, void* hash, const unsigned char* bytes, std::size_t total) {
    __try {
        const std::size_t chunk = 16u << 20;
        for (std::size_t done = 0; done < total; done += chunk) {
            const std::size_t n = total - done < chunk ? total - done : chunk;
            if (c.data(hash, const_cast<unsigned char*>(bytes + done), static_cast<ULONG>(n), 0) < 0) return false;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool fast_sha256(HANDLE file, std::uint64_t size, Sha256Digest& out) {
    const Cng& c = cng();
    if (!c.alg || size == 0 || size > (2ull << 30)) return trust::sha256_of(file, out, 2ull << 30);
    const HANDLE map = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!map) return false;
    const void* view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    bool ok = false;
    void* hash = nullptr;
    if (view && c.create(c.alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        ok = cng_hash_view(c, hash, static_cast<const unsigned char*>(view), static_cast<std::size_t>(size)) &&
             c.finish(hash, out.bytes, 32, 0) >= 0;
        c.destroy(hash);
    }
    if (view) UnmapViewOfFile(view);
    CloseHandle(map);
    return ok;
}

enum class Verdict { listed, unlisted, unreadable, folder };

const char* verdict_name(Verdict v) {
    switch (v) {
        case Verdict::listed: return "listed";
        case Verdict::unlisted: return "unlisted";
        case Verdict::unreadable: return "unreadable";
        case Verdict::folder: return "folder";
    }
    return "unknown";
}

struct Item {
    std::wstring path;
    const char* where;  // "classpath" | "mods"
    Verdict verdict = Verdict::unlisted;
    std::uint64_t size = 0;
    bool hashed = false;
    Sha256Digest sha{};
};

// Handles of the files that passed: open for the whole game, without write or delete sharing.
SRWLOCK g_held_lock = SRWLOCK_INIT;
std::vector<HANDLE>& held() {
    static auto* v = new std::vector<HANDLE>();
    return *v;
}

// Mods seen so far (by the start check and the rescans), and where they are.
SRWLOCK g_mods_lock = SRWLOCK_INIT;
std::wstring g_mods_dir;
std::set<std::wstring>& seen_mods() {
    static auto* s = new std::set<std::wstring>();
    return *s;
}

// First row of this size (kClientFiles is sorted by size, then hash).
unsigned first_of_size(std::uint64_t size) {
    unsigned lo = 0, hi = config::kClientFileCount;
    while (lo < hi) {
        const unsigned mid = lo + (hi - lo) / 2;
        if (config::kClientFiles[mid].size < size) lo = mid + 1; else hi = mid;
    }
    return lo;
}

bool size_listed(std::uint64_t size) {
    const unsigned i = first_of_size(size);
    return i < config::kClientFileCount && config::kClientFiles[i].size == size;
}

bool hash_listed(std::uint64_t size, const Sha256Digest& sha) {
    for (unsigned i = first_of_size(size); i < config::kClientFileCount && config::kClientFiles[i].size == size; ++i)
        if (std::memcmp(config::kClientFiles[i].sha256, sha.bytes, 32) == 0) return true;
    return false;
}

// Test builds only (never shipped): the e2e target is a folder of classes, and the real-client
// benchmark (tests/perf/minecraft) builds its own jars named so.
bool test_exempt(const std::wstring& path, bool folder) {
    if (!config::kTestBuild) return false;
    return folder || win::file_name_of(path).find(L"mebet-test-") != std::wstring::npos;
}

void judge(Item& it) {
    const DWORD attrs = GetFileAttributesW(it.path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        // A folder of classes on the classpath could hold anything at all.
        it.verdict = test_exempt(it.path, true) ? Verdict::listed : Verdict::folder;
        return;
    }
    if (test_exempt(it.path, false)) {
        it.verdict = Verdict::listed;
        return;
    }
    // No write and no delete sharing: a file somebody is writing cannot be opened so (and is not
    // what the game should run), and one opened so cannot be changed, renamed or deleted until the
    // game ends. A classpath entry that does not exist yet is refused too: it could be created
    // between this check and the JVM opening it.
    const HANDLE h = CreateFileW(it.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        it.verdict = Verdict::unreadable;
        return;
    }
    LARGE_INTEGER size{};
    bool ok = GetFileSizeEx(h, &size) != FALSE;
    it.size = ok ? static_cast<std::uint64_t>(size.QuadPart) : 0;
    if (ok && !size_listed(it.size)) {
        it.verdict = Verdict::unlisted;  // no listed file has this size: no need to read it
    } else if (ok && (it.hashed = fast_sha256(h, it.size, it.sha))) {
        it.verdict = hash_listed(it.size, it.sha) ? Verdict::listed : Verdict::unlisted;
    } else {
        it.verdict = Verdict::unreadable;
    }
    if (it.verdict != Verdict::listed) {
        CloseHandle(h);
        return;
    }
    AcquireSRWLockExclusive(&g_held_lock);
    held().push_back(h);
    ReleaseSRWLockExclusive(&g_held_lock);
}

// The classpath entries, as the JVM reads them: ';' separated, relative to the working folder. A
// wildcard ("dir\*") is expanded by the launcher later from whatever the folder holds then:
// judged as a folder.
void add_classpath(const std::wstring& cp, const std::wstring& cwd, std::vector<Item>& out) {
    std::size_t pos = 0;
    while (pos <= cp.size()) {
        std::size_t end = cp.find(L';', pos);
        if (end == std::wstring::npos) end = cp.size();
        std::wstring e = cp.substr(pos, end - pos);
        pos = end + 1;
        if (e.empty()) continue;
        const bool wildcard = e.size() >= 1 && e.back() == L'*';
        if (wildcard) e.pop_back();
        if (!(e.size() >= 2 && e[1] == L':') && !(e.size() >= 2 && e[0] == L'\\' && e[1] == L'\\'))
            e = cwd + L"\\" + e;
        Item it;
        it.path = e;
        it.where = "classpath";
        if (wildcard) {
            it.verdict = test_exempt(e, true) ? Verdict::listed : Verdict::folder;
            it.size = ~0ull;  // marks "already judged"
        }
        out.push_back(std::move(it));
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

void judge_all(std::vector<Item>& items) {
    std::atomic<std::size_t> next{0};
    auto work = [&]() {
        for (std::size_t i = next.fetch_add(1); i < items.size() && !guard::closing(); i = next.fetch_add(1))
            if (items[i].size != ~0ull) judge(items[i]);
    };
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    // The hashing is the cost (hundreds of megabytes of mods): on a few threads, as the start-up check.
    const unsigned helpers = si.dwNumberOfProcessors > 4 ? 3u : si.dwNumberOfProcessors > 1 ? si.dwNumberOfProcessors - 1 : 0u;
    std::vector<std::thread> pool;
    for (unsigned h = 0; h < helpers && h + 1 < items.size(); ++h) pool.emplace_back(work);
    work();
    for (auto& t : pool) t.join();
}

void close_unlisted(const std::vector<const Item*>& bad, const char* when) {
    report::Event ev;
    ev.type = "close.client_file";
    ev.level = report::Level::error;
    ev.title = "Closed: game file not on the client's list: " + to_utf8(win::file_name_of(bad.front()->path));
    JsonWriter w;
    w.begin_object();
    w.field("when", when);
    w.field("count", static_cast<std::uint64_t>(bad.size()));
    w.key("files").begin_array();
    for (std::size_t i = 0; i < bad.size() && i < 20; ++i) {
        const Item& it = *bad[i];
        w.begin_object();
        w.field("where", it.where);
        w.field("verdict", verdict_name(it.verdict));
        w.field("name", to_utf8(win::file_name_of(it.path)));
        w.field("path", cards::anonymize(it.path));
        if (it.size != ~0ull) w.field("size", it.size);
        if (it.hashed) w.field("sha256", it.sha.hex());
        w.end_object();
    }
    w.end_array();
    w.end_object();
    ev.extra_json = w.take();
    const Item& first = *bad.front();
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
    std::vector<Item> fresh;
    AcquireSRWLockShared(&g_mods_lock);
    for (const auto& p : now) {
        if (!seen_mods().count(p)) fresh.push_back(Item{p, "mods"});
    }
    ReleaseSRWLockShared(&g_mods_lock);
    if (fresh.empty()) return;
    timing::Scope scope(config::Module::client_files);
    for (auto& it : fresh) judge(it);
    std::vector<const Item*> bad;
    AcquireSRWLockExclusive(&g_mods_lock);
    for (const auto& it : fresh) {
        seen_mods().insert(it.path);
        if (it.verdict != Verdict::listed) bad.push_back(&it);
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

    std::vector<Item> items;
    if (ctx.args.has_classpath) add_classpath(win::from_ansi(ctx.args.classpath), cwd, items);

    std::wstring game = ctx.args.game_dir.empty() ? cwd : win::from_ansi(ctx.args.game_dir);
    if (!(game.size() >= 2 && game[1] == L':') && !(game.size() >= 2 && game[0] == L'\\' && game[1] == L'\\'))
        game = cwd + L"\\" + game;
    const std::wstring mods_dir = game + L"\\mods";
    std::vector<std::wstring> mods;
    add_mods(mods_dir, mods);
    for (auto& m : mods) items.push_back(Item{m, "mods"});

    judge_all(items);
    std::vector<const Item*> bad;
    for (const auto& it : items)
        if (it.verdict != Verdict::listed) bad.push_back(&it);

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
