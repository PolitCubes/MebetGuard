// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "launch/listed_files.hpp"

#include <windows.h>

#include <atomic>
#include <cstring>
#include <thread>

#include "core/guard.hpp"
#include "core/win_util.hpp"
#include "json_writer.hpp"
#include "report/cards.hpp"
#include "strings.hpp"
#include "trust/engine.hpp"

namespace mebet::listed {

namespace {

// SHA-256 by the system's CNG (bcrypt.dll, already in the process through crypt32): it uses the CPU's
// SHA instructions where there are some — hundreds of megabytes hash several times faster than with
// the guard's own portable code, which stays the fallback.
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

// Handles of the files that passed: open for the whole game.
SRWLOCK g_held_lock = SRWLOCK_INIT;
std::vector<HANDLE>& held() {
    static auto* v = new std::vector<HANDLE>();
    return *v;
}

unsigned first_of_size(const Table& t, std::uint64_t size) {
    unsigned lo = 0, hi = t.count;
    while (lo < hi) {
        const unsigned mid = lo + (hi - lo) / 2;
        if (t.rows[mid].size < size) lo = mid + 1; else hi = mid;
    }
    return lo;
}

bool size_listed(const Table& t, std::uint64_t size) {
    const unsigned i = first_of_size(t, size);
    return i < t.count && t.rows[i].size == size;
}

void judge(File& f, const Table& t, bool allow_folders) {
    const DWORD attrs = GetFileAttributesW(f.path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        f.verdict = allow_folders ? Verdict::listed : Verdict::folder;  // a folder could hold anything at all
        return;
    }
    // No write and no delete sharing: a file somebody is writing cannot be opened so (and is not what
    // the game should run), and one opened so cannot be changed, renamed or deleted until the game ends.
    // A file that does not exist is refused too: it could be created right after this check.
    const HANDLE h = CreateFileW(f.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        f.verdict = Verdict::unreadable;
        return;
    }
    LARGE_INTEGER size{};
    const bool ok = GetFileSizeEx(h, &size) != FALSE;
    f.size = ok ? static_cast<std::uint64_t>(size.QuadPart) : 0;
    if (ok && !size_listed(t, f.size)) {
        f.verdict = Verdict::unlisted;  // no listed file has this size: no need to read it
    } else if (ok && (f.hashed = fast_sha256(h, f.size, f.sha))) {
        f.verdict = contains(t, f.size, f.sha) ? Verdict::listed : Verdict::unlisted;
    } else {
        f.verdict = Verdict::unreadable;
    }
    if (f.verdict != Verdict::listed) {
        CloseHandle(h);
        return;
    }
    AcquireSRWLockExclusive(&g_held_lock);
    held().push_back(h);
    ReleaseSRWLockExclusive(&g_held_lock);
}

}  // namespace

const char* verdict_name(Verdict v) {
    switch (v) {
        case Verdict::listed: return "listed";
        case Verdict::unlisted: return "unlisted";
        case Verdict::unreadable: return "unreadable";
        case Verdict::folder: return "folder";
    }
    return "unknown";
}

bool contains(const Table& t, std::uint64_t size, const Sha256Digest& sha) {
    for (unsigned i = first_of_size(t, size); i < t.count && t.rows[i].size == size; ++i)
        if (std::memcmp(t.rows[i].sha256, sha.bytes, 32) == 0) return true;
    return false;
}

bool contains_at(const Table& t, std::uint64_t size, const Sha256Digest& sha, const std::string& rel) {
    for (unsigned i = first_of_size(t, size); i < t.count && t.rows[i].size == size; ++i) {
        if (std::memcmp(t.rows[i].sha256, sha.bytes, 32) != 0) continue;
        const char* path = std::strchr(t.rows[i].label, ':');
        if (path && iequals_ascii(std::string_view(path + 1), rel)) return true;
    }
    return false;
}

void judge_all(std::vector<File>& files, const Table& t, bool allow_folders) {
    std::atomic<std::size_t> next{0};
    auto work = [&]() {
        for (std::size_t i = next.fetch_add(1); i < files.size() && !guard::closing(); i = next.fetch_add(1)) {
            if (files[i].judged) continue;
            judge(files[i], t, allow_folders);
            files[i].judged = true;
        }
    };
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const unsigned helpers = si.dwNumberOfProcessors > 4 ? 3u : si.dwNumberOfProcessors > 1 ? si.dwNumberOfProcessors - 1 : 0u;
    std::vector<std::thread> pool;
    for (unsigned h = 0; h < helpers && h + 1 < files.size(); ++h) pool.emplace_back(work);
    work();
    for (auto& th : pool) th.join();
}

std::string bad_files_json(const std::vector<const File*>& bad) {
    JsonWriter w;
    w.begin_array();
    for (std::size_t i = 0; i < bad.size() && i < 20; ++i) {
        const File& f = *bad[i];
        w.begin_object();
        w.field("where", f.where);
        w.field("verdict", verdict_name(f.verdict));
        w.field("name", to_utf8(win::file_name_of(f.path)));
        w.field("path", cards::anonymize(f.path));
        if (f.size) w.field("size", f.size);
        if (f.hashed) w.field("sha256", f.sha.hex());
        w.end_object();
    }
    w.end_array();
    return w.take();
}

}  // namespace mebet::listed
