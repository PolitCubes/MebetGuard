// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "core/timing.hpp"

#include <cstdio>
#include <cstring>

#include "json_writer.hpp"

namespace mebet::timing {

namespace {
Counter g_counters[static_cast<int>(config::Module::count_)];

struct Task {
    std::atomic<const char*> name{nullptr};
    Counter c;
};
Task g_tasks[32];

double ms_of(std::uint64_t ticks) { return static_cast<double>(ticks) / frequency_per_ms(); }

// The top of the bucket the 99th percentile call falls in, in ms; 0 with no calls.
double p99_ms(const Counter& c) {
    const std::uint64_t calls = c.calls.load(std::memory_order_relaxed);
    if (!calls) return 0;
    const std::uint64_t want = calls - calls / 100;  // at least 99 % of the calls at or below
    std::uint64_t seen = 0;
    for (int b = 0; b < kBuckets; ++b) {
        seen += c.hist[b].load(std::memory_order_relaxed);
        if (seen >= want) return static_cast<double>(std::uint64_t{1} << (b + 1)) / 1000.0;
    }
    return ms_of(c.max_ticks.load(std::memory_order_relaxed));
}

void append(std::string& out, const char* id, const Counter& c) {
    const auto calls = c.calls.load(std::memory_order_relaxed);
    if (!calls) return;
    char buf[160];
    std::snprintf(buf, sizeof(buf), "%s%s=%.1fms/%llu (max %.1f, p99 <=%.1f)", out.empty() ? "" : " ", id,
                  ms_of(c.ticks.load(std::memory_order_relaxed)), static_cast<unsigned long long>(calls),
                  ms_of(c.max_ticks.load(std::memory_order_relaxed)), p99_ms(c));
    out += buf;
}

void json(JsonWriter& w, const char* id, const Counter& c) {
    const auto calls = c.calls.load(std::memory_order_relaxed);
    if (!calls) return;
    w.key(id).begin_object();
    w.key("ms").value_double(ms_of(c.ticks.load(std::memory_order_relaxed)));
    w.field("calls", static_cast<std::uint64_t>(calls));
    w.key("max_ms").value_double(ms_of(c.max_ticks.load(std::memory_order_relaxed)));
    w.key("p99_ms").value_double(p99_ms(c));
    w.end_object();
}
}  // namespace

Counter& counter(config::Module m) { return g_counters[static_cast<int>(m)]; }

double frequency_per_ms() {
    static const double f = [] {
        LARGE_INTEGER q;
        QueryPerformanceFrequency(&q);
        return static_cast<double>(q.QuadPart) / 1000.0;
    }();
    return f;
}

void record(Counter& c, std::uint64_t ticks) {
    c.ticks.fetch_add(ticks, std::memory_order_relaxed);
    c.calls.fetch_add(1, std::memory_order_relaxed);
    std::uint64_t m = c.max_ticks.load(std::memory_order_relaxed);
    while (ticks > m && !c.max_ticks.compare_exchange_weak(m, ticks, std::memory_order_relaxed)) {
    }
    const auto us = static_cast<std::uint64_t>(ms_of(ticks) * 1000.0);
    int b = 0;
    while (b + 1 < kBuckets && (us >> (b + 1)) != 0) ++b;
    c.hist[b].fetch_add(1, std::memory_order_relaxed);
}

Counter* task_counter(const char* name) {
    for (Task& t : g_tasks) {
        const char* n = t.name.load(std::memory_order_acquire);
        if (n && std::strcmp(n, name) == 0) return &t.c;
        if (!n) {
            const char* expected = nullptr;
            if (t.name.compare_exchange_strong(expected, name, std::memory_order_acq_rel)) return &t.c;
            if (expected && std::strcmp(expected, name) == 0) return &t.c;
        }
    }
    return nullptr;
}

std::string summary() {
    std::string out;
    for (int i = 0; i < static_cast<int>(config::Module::count_); ++i) append(out, config::kModules[i].id, g_counters[i]);
    return out;
}

std::string tasks_summary() {
    std::string out;
    for (const Task& t : g_tasks)
        if (const char* n = t.name.load(std::memory_order_acquire)) append(out, n, t.c);
    return out;
}

std::string summary_json() {
    JsonWriter w;
    w.begin_object();
    for (int i = 0; i < static_cast<int>(config::Module::count_); ++i) json(w, config::kModules[i].id, g_counters[i]);
    w.key("tasks").begin_object();
    for (const Task& t : g_tasks)
        if (const char* n = t.name.load(std::memory_order_acquire)) json(w, n, t.c);
    w.end_object();
    w.end_object();
    return w.take();
}

}  // namespace mebet::timing
