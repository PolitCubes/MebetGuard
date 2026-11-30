// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Own-time counter of every module (ТЗ §5: «счётчик собственного времени», §14 замеры).
// One QueryPerformanceCounter pair per measured block; never used on the fast path of a hook.
//
// A sum alone hides a freeze: 200 ms spread over 40 sweeps and one sweep of 200 ms read the same. So
// each counter also keeps its longest call and a histogram of call times (powers of two of a
// microsecond, lock-free) for the 99th percentile — an upper bound, the bucket's top.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "config.hpp"
#include "nt.hpp"

namespace mebet::timing {

constexpr int kBuckets = 24;  // bucket b: a call of [2^b, 2^(b+1)) µs; the last one, anything longer

struct Counter {
    std::atomic<std::uint64_t> ticks{0};
    std::atomic<std::uint64_t> calls{0};
    std::atomic<std::uint64_t> max_ticks{0};
    std::atomic<std::uint32_t> hist[kBuckets] = {};
};

Counter& counter(config::Module m);
double frequency_per_ms();
void record(Counter& c, std::uint64_t ticks);

// A periodic task of the worker by name ("memory", "memory-quick", "integrity"…): two tasks of one
// module (the full memory sweep and the one-second look) are told apart. nullptr past 32 names.
Counter* task_counter(const char* name);

class Scope {
public:
    explicit Scope(config::Module m, Counter* also = nullptr) : m_(m), also_(also) { QueryPerformanceCounter(&start_); }
    ~Scope() {
        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        const auto t = static_cast<std::uint64_t>(now.QuadPart - start_.QuadPart);
        record(counter(m_), t);
        if (also_) record(*also_, t);
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;

private:
    config::Module m_;
    Counter* also_;
    LARGE_INTEGER start_;
};

// "module=12.3ms/45 (max 3.1, p99 ≤2.0) …" for the exit summary and the reports.
std::string summary();
// "memory=…ms/N (max …, p99 ≤…) memory-quick=…" — the worker's periodic tasks.
std::string tasks_summary();
// JSON object {"module": {"ms": 12.3, "calls": 45, "max_ms": 3.1, "p99_ms": 2.0}, …, "tasks": {…}}
std::string summary_json();

}  // namespace mebet::timing
