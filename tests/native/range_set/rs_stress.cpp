// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Stress test of RangeSet (src/windows/agent/core/range_set.hpp): six readers (find / covers / overlaps)
// against two writers (add / remove) for 5 s, every freed block filled with 0xDD — a reader still looking
// at a freed snapshot sees garbage or crashes. Then covers / overlaps are checked against a brute force
// over the entries. Exit 0 = clean. Freeing snapshots at once instead of by epochs crashes it (0xC0000005).
//
//   cl /nologo /O2 /EHsc /std:c++17 /I src/windows/agent/core /I src/windows/shared tests/native/range_set/rs_stress.cpp
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <random>
#include <thread>
#include <vector>

#include "range_set.hpp"

static std::atomic<long long> g_freed{0};

void operator delete(void* p) noexcept {
    if (!p) return;
    std::size_t n = _msize(p);
    std::memset(p, 0xDD, n);  // a reader still looking at it sees garbage, not the old entries
    g_freed.fetch_add(1);
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept { operator delete(p); }
void* operator new(std::size_t n) {
    void* p = std::malloc(n ? n : 1);
    if (!p) throw std::bad_alloc();
    return p;
}

int main() {
    mebet::RangeSet<int> set;
    const std::uintptr_t A = 0x100000, B = 0x200000;  // an anchor that is always there
    set.add(A, B, 7, true);
    std::atomic<bool> stop{false};
    std::atomic<long long> reads{0}, writes{0}, bad{0};
    std::vector<std::thread> ts;
    for (int r = 0; r < 6; ++r)
        ts.emplace_back([&, r] {
            std::mt19937_64 rng(r);
            while (!stop.load()) {
                mebet::RangeSet<int>::Entry e{};
                if (!set.find(A + 0x1000, &e) || e.payload != 7 || e.begin > A + 0x1000 || e.end <= A + 0x1000) ++bad;
                if (!set.covers(A, B)) ++bad;
                if (!set.overlaps(A + 10, A + 20)) ++bad;
                const std::uintptr_t x = 0x400000 + (rng() % 4096) * 0x1000;
                (void)set.find(x);
                (void)set.covers(x, x + 0x3000);
                (void)set.overlaps(x, x + 0x2000);
                ++reads;
            }
        });
    for (int w = 0; w < 2; ++w)
        ts.emplace_back([&, w] {
            std::mt19937_64 rng(100 + w);
            while (!stop.load()) {
                const std::uintptr_t x = 0x400000 + (rng() % 4096) * 0x1000;
                if (rng() % 2) set.add(x, x + (1 + rng() % 8) * 0x1000, static_cast<int>(rng() % 3), true);
                else set.remove(x, x + (1 + rng() % 8) * 0x1000);
                ++writes;
            }
        });
    std::this_thread::sleep_for(std::chrono::seconds(5));
    stop = true;
    for (auto& t : ts) t.join();
    // Brute-force cross-check of covers/overlaps against the entries.
    const auto es = set.entries();
    long long mismatch = 0;
    for (int k = 0; k < 20000; ++k) {
        const std::uintptr_t b = 0x3F0000 + static_cast<std::uintptr_t>(std::rand() % 5000) * 0x800;
        const std::uintptr_t e = b + (1 + std::rand() % 40) * 0x800;
        bool ov = false;
        for (const auto& x : es) ov = ov || (x.begin < e && x.end > b);
        std::uintptr_t pos = b;
        for (const auto& x : es) {
            if (x.end <= pos) continue;
            if (x.begin > pos) break;
            pos = x.end;
        }
        const bool cov = pos >= e;
        if (ov != set.overlaps(b, e) || cov != set.covers(b, e)) ++mismatch;
    }
    std::printf("reads %lld writes %lld bad %lld mismatch %lld freed %lld retired_now %zu entries %zu\n", reads.load(),
                writes.load(), bad.load(), mismatch, g_freed.load(), set.retired_count(), es.size());
    return bad.load() || mismatch ? 1 : 0;
}
