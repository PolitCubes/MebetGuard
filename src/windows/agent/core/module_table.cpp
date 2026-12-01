// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "core/module_table.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <utility>

#include "core/range_set.hpp"
#include "core/win_util.hpp"
#include "strings.hpp"

namespace mebet::modules {

namespace {

struct Payload {
    trust::Trust trust;
    std::uintptr_t base;
    bool operator==(const Payload& o) const { return trust == o.trust && base == o.base; }
};

// No function-local statics here: every use of one reads the TLS block of the thread, and the
// hooks look modules up and forget them on threads that have none (nt_hooks.cpp). Leaked on purpose.
template <typename T>
T& once(std::atomic<T*>& slot) {
    T* v = slot.load(std::memory_order_acquire);
    if (v) return *v;
    T* fresh = new T();
    if (slot.compare_exchange_strong(v, fresh, std::memory_order_acq_rel)) return *fresh;
    delete fresh;
    return *v;
}

std::atomic<RangeSet<Payload>*> g_ranges{nullptr};
RangeSet<Payload>& ranges() { return once(g_ranges); }

// What the loader has just unloaded: a library leaves the table at the loader's notification a
// moment before its image is unmapped, and the sweep may find it in between (scans.cpp).
struct Unloaded {
    std::uintptr_t base = 0;
    std::uint64_t at_ms = 0;
    bool trusted = false;
    std::wstring path;  // the file the record named
    trust::FileIdentity id{};
    bool id_known = false;
    bool unmapped = false;  // its image went through the unmap hook since (note_unmapped)
};
constexpr std::size_t kUnloadedKept = 64;
// Unloads remembered per base. A game that loads and unloads its libraries over and over (the churn) puts
// one after another at the same base: the sweep found one there in its unload (rmi.dll), the next one
// came and went in the same moment (jaas.dll), and with one entry per base its unload had replaced the
// one asked for — the honest image was closed as hidden (Windows ARM64 runner). A few per base, so a
// burst at one base cannot push out the others either.
constexpr std::size_t kUnloadedPerBase = 4;

struct Names {
    SRWLOCK lock = SRWLOCK_INIT;
    std::map<std::uintptr_t, Record> records;
    std::map<std::uintptr_t, std::uint64_t> pending;  // base → when its judging started (ms)
    Unloaded unloaded[kUnloadedKept] = {};
    std::size_t unloaded_next = 0;
};

std::atomic<Names*> g_names{nullptr};
Names& names() { return once(g_names); }
std::atomic<std::uint64_t> g_serial{0};

struct Span {
    std::uintptr_t begin = 0, end = 0;
    bool contains(std::uintptr_t a) const { return a >= begin && a < end; }
};

Span g_ntdll, g_kernelbase, g_kernel32, g_self;

Span span_of(HMODULE m) {
    Span s;
    if (!m) return s;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(m);
    const auto* nth = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const char*>(m) + dos->e_lfanew);
    s.begin = reinterpret_cast<std::uintptr_t>(m);
    s.end = s.begin + nth->OptionalHeader.SizeOfImage;
    return s;
}

HMODULE self_module() {
    HMODULE m = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(&self_module), &m);
    return m;
}

}  // namespace

void init() {
    g_ntdll = span_of(GetModuleHandleW(L"ntdll.dll"));
    g_kernelbase = span_of(GetModuleHandleW(L"kernelbase.dll"));
    g_kernel32 = span_of(GetModuleHandleW(L"kernel32.dll"));
    g_self = span_of(self_module());
}

// The range and the record of a module change together, under the lock of the names: with the
// two steps apart, a record removed by one thread and added again by another could end up
// without its range (or with the range of the one that is gone).
void add(std::uintptr_t base, std::size_t size, trust::Trust t, const std::wstring& path, const trust::FileIdentity* id) {
    if (!base || !size) return;
    // Before the lock: a syscall must not be held across it (the sweep's swap check reads this later).
    std::wstring kernel_name = win::mapped_file_name(reinterpret_cast<void*>(base));
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    auto it = n.records.find(base);
    // A stale bigger record at the same base: only its own range goes — modules mapped inside it
    // since then keep theirs.
    if (it != n.records.end() && it->second.size > size)
        ranges().remove_where(base, base + it->second.size, [base](const Payload& p) { return p.base == base; });
    ranges().add(base, base + size, Payload{t, base}, false);
    Record rec{base, size, t, path, g_serial.fetch_add(1, std::memory_order_relaxed) + 1,
               id ? *id : trust::FileIdentity{}, id != nullptr};
    rec.kernel_name = std::move(kernel_name);  // for the sweep's swap check
    n.records[base] = std::move(rec);
    n.pending.erase(base);
    ReleaseSRWLockExclusive(&n.lock);
}

void add_pending(std::uintptr_t base) {
    if (!base) return;
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    n.pending[base] = GetTickCount64();
    ReleaseSRWLockExclusive(&n.lock);
}

bool pending_within(std::uintptr_t base, std::uint64_t max_ms) {
    Names& n = names();
    AcquireSRWLockShared(&n.lock);
    const std::uint64_t now = GetTickCount64();  // under the lock: never older than a tick stored meanwhile
    auto it = n.pending.find(base);
    const bool fresh = it != n.pending.end() && (now <= it->second || now - it->second < max_ms);
    ReleaseSRWLockShared(&n.lock);
    return fresh;
}

std::uint64_t add_if_absent(std::uintptr_t base, std::size_t size, trust::Trust t, const std::wstring& path,
                            const trust::FileIdentity* id) {
    if (!base || !size) return 0;
    Names& n = names();
    std::uint64_t serial = 0;
    AcquireSRWLockExclusive(&n.lock);
    // Never over another module: a range of its own inside [base, base + size) means the image the
    // sweep judged is gone and another one sits there now — recorded by its own hook.
    bool others = false;
    for (const auto& e : ranges().entries()) {
        if (e.begin < base + size && e.end > base && e.payload.base != base) {
            others = true;
            break;
        }
    }
    if (!others && n.records.find(base) == n.records.end()) {
        serial = g_serial.fetch_add(1, std::memory_order_relaxed) + 1;
        ranges().add(base, base + size, Payload{t, base}, false);
        n.records[base] = Record{base, size, t, path, serial, id ? *id : trust::FileIdentity{}, id != nullptr};
    }
    ReleaseSRWLockExclusive(&n.lock);
    return serial;
}

namespace {
void remove_locked(Names& n, std::map<std::uintptr_t, Record>::iterator it) {
    const std::uintptr_t base = it->second.base;
    const std::size_t size = it->second.size;
    n.records.erase(it);
    if (size) ranges().remove_where(base, base + size, [base](const Payload& p) { return p.base == base; });
}
}  // namespace

void remove_unloading(std::uintptr_t base) {
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    auto it = n.records.find(base);
    if (it != n.records.end()) {
        // The oldest of this base's entries once it has kUnloadedPerBase, else the oldest of all: round-robin,
        // a burst of unloads elsewhere pushed out the one a sweep was about to ask for, and a library caught
        // between its unload notification and its unmap was closed as hidden.
        std::size_t here = 0, oldest_here = kUnloadedKept, oldest = 0;
        for (std::size_t i = 0; i < kUnloadedKept; ++i) {
            if (n.unloaded[i].base == base && n.unloaded[i].at_ms) {
                ++here;
                if (oldest_here == kUnloadedKept || n.unloaded[i].at_ms < n.unloaded[oldest_here].at_ms) oldest_here = i;
            }
            if (n.unloaded[i].at_ms < n.unloaded[oldest].at_ms) oldest = i;
        }
        const std::size_t slot = here >= kUnloadedPerBase ? oldest_here : oldest;
        n.unloaded[slot] = Unloaded{base, GetTickCount64(), it->second.trust != trust::Trust::unknown, it->second.path,
                                    it->second.id, it->second.id_known};
        remove_locked(n, it);
    }
    ReleaseSRWLockExclusive(&n.lock);
}

namespace {
// The newest unload from `base` within `max_age_ms`, copied out of the lock.
bool newest_unload(std::uintptr_t base, std::uint64_t max_age_ms, Unloaded* out) {
    Names& n = names();
    bool found = false;
    AcquireSRWLockShared(&n.lock);
    const std::uint64_t now = GetTickCount64();
    for (const Unloaded& u : n.unloaded) {
        if (u.base == base && u.at_ms && now - u.at_ms <= max_age_ms && (!found || u.at_ms >= out->at_ms)) {
            *out = u;
            found = true;
        }
    }
    ReleaseSRWLockShared(&n.lock);
    return found;
}
}  // namespace

bool unloaded_recently(std::uintptr_t base, std::uint64_t max_age_ms) {
    Unloaded u;
    return newest_unload(base, max_age_ms, &u) && u.trusted;
}

namespace {
// The id of the file under `p`, read from the file itself. Outside the lock: an open can take a while.
bool id_of(const std::wstring& p, trust::FileIdentity& out) {
    const HANDLE h = p.empty() ? INVALID_HANDLE_VALUE : trust::open_read(p);
    if (h == INVALID_HANDLE_VALUE) return false;
    const bool ok = trust::identity_of(h, out);
    CloseHandle(h);
    return ok;
}

bool same_id(const trust::FileIdentity& a, const trust::FileIdentity& b) {
    return a.volume == b.volume && std::memcmp(a.file_id, b.file_id, sizeof(a.file_id)) == 0;
}
}  // namespace

bool unloaded_recently_file(std::uintptr_t base, std::uint64_t max_age_ms, const std::wstring& path) {
    if (path.empty()) return false;
    // Any trusted unload from this base within the age, not only the newest: in the churn the next
    // library had come and gone at the same base before the sweep asked about the one it found.
    Unloaded found[kUnloadedPerBase];
    std::size_t count = 0;
    {
        Names& n = names();
        AcquireSRWLockShared(&n.lock);
        const std::uint64_t t = GetTickCount64();
        for (const Unloaded& u : n.unloaded)
            if (u.base == base && u.at_ms && t - u.at_ms <= max_age_ms && u.trusted && count < kUnloadedPerBase)
                found[count++] = u;
        ReleaseSRWLockShared(&n.lock);
    }
    if (!count) return false;
    trust::FileIdentity now{};
    if (!id_of(path, now)) return false;
    for (std::size_t i = 0; i < count; ++i) {
        trust::FileIdentity was = found[i].id;
        // A record without an id (Windows 7, a volume without file ids): the file under its own name, by
        // id too. Its name and the kernel's never compare: the record has the long normalized form, the
        // kernel's keeps 8.3 components ("JOHNDO~1"), and the same file did not match itself.
        if (!found[i].id_known && !id_of(found[i].path, was)) continue;
        if (same_id(now, was)) return true;
    }
    return false;
}

std::string describe_unload(std::uintptr_t base) {
    Unloaded found[kUnloadedPerBase];
    std::size_t count = 0;
    {
        Names& n = names();
        AcquireSRWLockShared(&n.lock);
        for (const Unloaded& u : n.unloaded)
            if (u.base == base && u.at_ms && count < kUnloadedPerBase) found[count++] = u;
        ReleaseSRWLockShared(&n.lock);
    }
    if (!count) return "no unload from this base";
    for (std::size_t i = 1; i < count; ++i)  // newest first
        for (std::size_t j = i; j > 0 && found[j].at_ms > found[j - 1].at_ms; --j) std::swap(found[j], found[j - 1]);
    std::string out;
    const std::uint64_t t = GetTickCount64();
    for (std::size_t i = 0; i < count; ++i) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "%sunload %llu ms ago, trusted %d id %d unmapped %d: ", i ? "; " : "",
                      static_cast<unsigned long long>(t - found[i].at_ms), found[i].trusted, found[i].id_known,
                      found[i].unmapped);
        out += buf + to_utf8(win::file_name_of(found[i].path));
    }
    return out;
}

void note_unmapped(std::uintptr_t base) {
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    for (Unloaded& u : n.unloaded)
        if (u.base == base) u.unmapped = true;
    ReleaseSRWLockExclusive(&n.lock);
}

bool unmap_due(std::uintptr_t base, std::uint64_t max_ms, const trust::FileIdentity& now, std::uint64_t* deadline_ms) {
    // Only the newest unload from the base counts, and only with a file id of its own: the name-based
    // fallback above is no proof on a volume whose ids are slots (FAT: a file deleted and another made
    // under the same name takes the same id), and a long wait is granted on proof alone.
    Names& n = names();
    bool due = false;
    AcquireSRWLockShared(&n.lock);
    const std::uint64_t t = GetTickCount64();
    const Unloaded* newest = nullptr;
    for (const Unloaded& u : n.unloaded)
        if (u.base == base && u.at_ms && t - u.at_ms < max_ms && (!newest || u.at_ms >= newest->at_ms)) newest = &u;
    if (newest && newest->trusted && newest->id_known && !newest->unmapped && same_id(now, newest->id)) {
        if (deadline_ms) *deadline_ms = newest->at_ms + max_ms;
        due = true;
    }
    ReleaseSRWLockShared(&n.lock);
    return due;
}

void prove_identity(std::uintptr_t base, std::uint64_t serial, const trust::FileIdentity& id) {
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    auto it = n.records.find(base);
    if (it != n.records.end() && it->second.serial == serial && !it->second.id_known) {
        it->second.id = id;
        it->second.id_known = true;
    }
    ReleaseSRWLockExclusive(&n.lock);
}

bool record_at(std::uintptr_t base, Record* out) {
    Names& n = names();
    AcquireSRWLockShared(&n.lock);
    auto it = n.records.find(base);
    const bool found = it != n.records.end();
    if (found && out) *out = it->second;
    ReleaseSRWLockShared(&n.lock);
    return found;
}

void remove(std::uintptr_t base) {
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    auto it = n.records.find(base);
    if (it != n.records.end()) remove_locked(n, it);
    n.pending.erase(base);
    ReleaseSRWLockExclusive(&n.lock);
}

void remove_if(std::uintptr_t base, std::uint64_t serial) {
    Names& n = names();
    AcquireSRWLockExclusive(&n.lock);
    auto it = n.records.find(base);
    if (it != n.records.end() && it->second.serial == serial) remove_locked(n, it);
    ReleaseSRWLockExclusive(&n.lock);
}

bool find(std::uintptr_t addr, trust::Trust* t, std::uintptr_t* base) {
    RangeSet<Payload>::Entry e{};
    if (!ranges().find(addr, &e)) return false;
    if (t) *t = e.payload.trust;
    if (base) *base = e.payload.base;
    return true;
}

bool is_system_frame(std::uintptr_t addr) {
    return g_ntdll.contains(addr) || g_kernelbase.contains(addr) || g_kernel32.contains(addr);
}

bool in_self(std::uintptr_t addr) { return g_self.contains(addr); }

std::uintptr_t self_base() { return g_self.begin; }

std::wstring path_of(std::uintptr_t base) {
    Names& n = names();
    AcquireSRWLockShared(&n.lock);
    auto it = n.records.find(base);
    std::wstring p = it != n.records.end() ? it->second.path : std::wstring();
    ReleaseSRWLockShared(&n.lock);
    return p;
}

std::vector<Record> all() {
    Names& n = names();
    std::vector<Record> out;
    AcquireSRWLockShared(&n.lock);
    out.reserve(n.records.size());
    for (const auto& kv : n.records) out.push_back(kv.second);
    ReleaseSRWLockShared(&n.lock);
    return out;
}

}  // namespace mebet::modules
