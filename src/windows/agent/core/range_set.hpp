// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Sorted set of address ranges with lock-free readers.
//
// Readers (hooks on the hot path) take the current snapshot with one atomic load and
// binary-search it: no lock, no allocation (ТЗ §5). Writers are rare (a module load, an
// executable allocation) and copy the snapshot under an SRW lock.
//
// Old snapshots are freed by epochs, never while a reader may still look at one. A reader registers
// in the counter of the epoch's parity, checks the epoch did not move meanwhile, and only then loads
// the snapshot. A writer moves the epoch on only when nobody is left in the other parity; a snapshot
// replaced in epoch r is freed once the epoch reaches r + 2 — every reader that could have loaded it
// has left by then. A reader that never leaves (its thread suspended for good) only stops the epoch:
// the old snapshots are kept, nothing is freed under it. Before, every write kept its snapshot for the
// whole session — ~10 KB per library load or unload, 0.3 GB an hour at ten a second.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include "nt.hpp"

namespace mebet {

template <typename Payload>
class RangeSet {
public:
    struct Entry {
        std::uintptr_t begin;
        std::uintptr_t end;  // exclusive
        Payload payload;
    };

    RangeSet() : current_(make_snapshot(0)) { InitializeSRWLock(&lock_); }
    RangeSet(const RangeSet&) = delete;
    RangeSet& operator=(const RangeSet&) = delete;

    // Lock-free.
    bool find(std::uintptr_t addr, Entry* out = nullptr) const {
        const Reader r(*this);
        const Snapshot* s = r.snapshot;
        const std::size_t i = first_ending_after(s, addr);
        if (i < s->count && s->entries[i].begin <= addr) {
            if (out) *out = s->entries[i];
            return true;
        }
        return false;
    }

    // Lock-free: is [begin, end) covered by the union of the entries? Binary search to the first entry
    // that reaches past `begin`, then only the entries that cover the span.
    bool covers(std::uintptr_t begin, std::uintptr_t end) const {
        const Reader r(*this);
        const Snapshot* s = r.snapshot;
        std::uintptr_t pos = begin;
        for (std::size_t i = first_ending_after(s, begin); i < s->count && pos < end; ++i) {
            const Entry& e = s->entries[i];
            if (e.begin > pos) return false;
            if (e.end > pos) pos = e.end;
        }
        return pos >= end;
    }

    // Lock-free: does [begin, end) touch any entry? One binary search.
    bool overlaps(std::uintptr_t begin, std::uintptr_t end) const {
        const Reader r(*this);
        const Snapshot* s = r.snapshot;
        const std::size_t i = first_ending_after(s, begin);
        return i < s->count && s->entries[i].begin < end;
    }

    // Adds [begin, end); with merge, touching entries with an equal payload are joined.
    void add(std::uintptr_t begin, std::uintptr_t end, const Payload& payload, bool merge) {
        if (begin >= end) return;
        AcquireSRWLockExclusive(&lock_);
        const Snapshot* old = current_.load(std::memory_order_relaxed);
        std::vector<Entry> v;
        v.reserve(old->count + 1);
        for (std::size_t i = 0; i < old->count; ++i) {
            const Entry& e = old->entries[i];
            if (e.end <= begin || e.begin >= end) {
                v.push_back(e);  // untouched
                continue;
            }
            // Overlap: keep the parts outside the new range.
            if (e.begin < begin) v.push_back({e.begin, begin, e.payload});
            if (e.end > end) v.push_back({end, e.end, e.payload});
        }
        Entry fresh{begin, end, payload};
        std::size_t at = 0;
        while (at < v.size() && v[at].begin < begin) ++at;
        v.insert(v.begin() + static_cast<std::ptrdiff_t>(at), fresh);
        if (merge) {
            std::vector<Entry> m;
            m.reserve(v.size());
            for (const Entry& e : v) {
                if (!m.empty() && m.back().end == e.begin && m.back().payload == e.payload) {
                    m.back().end = e.end;
                } else {
                    m.push_back(e);
                }
            }
            v.swap(m);
        }
        publish(v);
        ReleaseSRWLockExclusive(&lock_);
    }

    // Removes [begin, end) from every entry it touches.
    void remove(std::uintptr_t begin, std::uintptr_t end) {
        if (begin >= end || !overlaps(begin, end)) return;
        AcquireSRWLockExclusive(&lock_);
        const Snapshot* old = current_.load(std::memory_order_relaxed);
        std::vector<Entry> v;
        v.reserve(old->count + 1);
        for (std::size_t i = 0; i < old->count; ++i) {
            const Entry& e = old->entries[i];
            if (e.end <= begin || e.begin >= end) {
                v.push_back(e);
                continue;
            }
            if (e.begin < begin) v.push_back({e.begin, begin, e.payload});
            if (e.end > end) v.push_back({end, e.end, e.payload});
        }
        publish(v);
        ReleaseSRWLockExclusive(&lock_);
    }

    // Removes [begin, end) only from the entries whose payload `pred` accepts: the range of one
    // module, not the ranges of others that were mapped inside a stale span of it.
    template <typename Pred>
    void remove_where(std::uintptr_t begin, std::uintptr_t end, Pred pred) {
        if (begin >= end || !overlaps(begin, end)) return;
        AcquireSRWLockExclusive(&lock_);
        const Snapshot* old = current_.load(std::memory_order_relaxed);
        std::vector<Entry> v;
        v.reserve(old->count + 1);
        for (std::size_t i = 0; i < old->count; ++i) {
            const Entry& e = old->entries[i];
            if (e.end <= begin || e.begin >= end || !pred(e.payload)) {
                v.push_back(e);
                continue;
            }
            if (e.begin < begin) v.push_back({e.begin, begin, e.payload});
            if (e.end > end) v.push_back({end, e.end, e.payload});
        }
        publish(v);
        ReleaseSRWLockExclusive(&lock_);
    }

    std::vector<Entry> entries() const {
        const Reader r(*this);
        return std::vector<Entry>(r.snapshot->entries, r.snapshot->entries + r.snapshot->count);
    }

    // Snapshots replaced and not freed yet (tests, diagnostics).
    std::size_t retired_count() const {
        AcquireSRWLockShared(&lock_);
        const std::size_t n = retired_.size();
        ReleaseSRWLockShared(&lock_);
        return n;
    }

private:
    struct Snapshot {
        std::size_t count;
        Entry entries[1];
    };

    // A reader's registration for the time it looks at a snapshot.
    struct Reader {
        const RangeSet& set;
        unsigned parity;
        const Snapshot* snapshot;
        explicit Reader(const RangeSet& s) : set(s) {
            for (;;) {
                const unsigned e = set.epoch_.load(std::memory_order_seq_cst);
                parity = e & 1u;
                set.readers_[parity].fetch_add(1, std::memory_order_seq_cst);
                if (set.epoch_.load(std::memory_order_seq_cst) == e) break;
                set.readers_[parity].fetch_sub(1, std::memory_order_seq_cst);  // moved meanwhile: again
            }
            snapshot = set.current_.load(std::memory_order_seq_cst);
        }
        ~Reader() { set.readers_[parity].fetch_sub(1, std::memory_order_release); }
        Reader(const Reader&) = delete;
        Reader& operator=(const Reader&) = delete;
    };

    // Index of the first entry whose end is past `addr` (entries are sorted and do not overlap).
    static std::size_t first_ending_after(const Snapshot* s, std::uintptr_t addr) {
        std::size_t lo = 0, hi = s->count;
        while (lo < hi) {
            const std::size_t mid = lo + (hi - lo) / 2;
            if (s->entries[mid].end <= addr) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    static Snapshot* make_snapshot(std::size_t n) {
        const std::size_t bytes = sizeof(Snapshot) + (n ? n - 1 : 0) * sizeof(Entry);
        void* mem = ::operator new(bytes);
        Snapshot* s = static_cast<Snapshot*>(mem);
        s->count = n;
        return s;
    }

    // Under the lock.
    void publish(const std::vector<Entry>& v) {
        Snapshot* s = make_snapshot(v.size());
        for (std::size_t i = 0; i < v.size(); ++i) s->entries[i] = v[i];
        Snapshot* old = current_.exchange(s, std::memory_order_seq_cst);
        retired_.push_back({old, epoch_.load(std::memory_order_seq_cst)});
        reclaim();
    }

    // Under the lock. Moves the epoch on when nobody is left in the other parity, then frees what was
    // replaced two epochs or more ago.
    void reclaim() {
        const unsigned e = epoch_.load(std::memory_order_seq_cst);
        if (readers_[(e + 1u) & 1u].load(std::memory_order_seq_cst) == 0) epoch_.store(e + 1u, std::memory_order_seq_cst);
        const unsigned now = epoch_.load(std::memory_order_seq_cst);
        std::size_t kept = 0;
        for (std::size_t i = 0; i < retired_.size(); ++i) {
            if (now - retired_[i].second >= 2u) {
                ::operator delete(retired_[i].first);
            } else {
                retired_[kept++] = retired_[i];
            }
        }
        retired_.resize(kept);
    }

    std::atomic<Snapshot*> current_;
    mutable std::atomic<unsigned> epoch_{0};
    mutable std::atomic<long> readers_[2] = {{0}, {0}};
    std::vector<std::pair<Snapshot*, unsigned>> retired_;  // under the lock
    mutable SRWLOCK lock_;
};

}  // namespace mebet
