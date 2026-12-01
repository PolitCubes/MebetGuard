// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "core/watchdog.hpp"

#include <atomic>
#include <cstdint>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/win_util.hpp"

namespace mebet::watchdog {

namespace {

// Unbiased interrupt time in 100 ns units: sleep and hibernation do not count, so a laptop
// waking up is not a stalled guard.
std::uint64_t now_100ns() {
    ULONGLONG t = 0;
    QueryUnbiasedInterruptTime(&t);
    return t;
}

constexpr std::uint64_t kMs = 10000;
// The watchdog only sleeps 250 ms between checks and runs at high priority: this much silence
// means it is frozen or gone.
constexpr std::uint64_t kWatchdogSilentMax = 8000 * kMs;
// The worker can be busy for a while (a sweep over a big process, a slow disk), so its silence
// alone counts only after this long; ended is caught at once, suspended within a second.
constexpr std::uint64_t kWorkerSilentMax = 30000 * kMs;
// The worker inside one call that shows nothing while it runs (a signature check, opening a file
// on a slow disk — see SlowWork): silence gets this long. A big file being hashed beats per
// chunk and does not need it.
constexpr std::uint64_t kWorkerSlowMax = 180000 * kMs;
// The worker this long inside one such call is cancelled (CancelSynchronousIo): a file open that waits
// on an oplock break its holder never acknowledges waits for ever, and a program of the player's own user
// can take a batch oplock on any module file the sweep opens — every check of the guard stood still for
// the three minutes of kWorkerSlowMax, then again after the next sweep. Cancelled, the open fails like an
// unreadable file, which the sweep goes past. A second time in kIoCancelWindow is no slow disk: closed.
constexpr std::uint64_t kWorkerIoCancelAfter = 30000 * kMs;
constexpr std::uint64_t kIoCancelWindow = 600000 * kMs;
// A guard thread that was created but never made its first beat (see Witness::unstarted).
constexpr std::uint64_t kStartMax = 60000 * kMs;
// A guard thread seen suspended, its beat standing still, on consecutive looks for this long is
// frozen. One look is not enough: while the system suspends or resumes the whole process, thread
// by thread, one guard thread can see the other suspended for an instant. And one look adds at
// most kFrozenStep, so it takes several.
constexpr std::uint64_t kFrozenMin = 750 * kMs;
constexpr std::uint64_t kFrozenStep = 250 * kMs;
// The most one look may add to what its thread has witnessed (see Witness).
constexpr std::uint64_t kWatchdogStep = 1000 * kMs;  // the watchdog looks every 250 ms
constexpr std::uint64_t kWorkerStep = 2000 * kMs;    // the worker at least once a second when idle
constexpr std::uint64_t kHookStep = 1000 * kMs;
constexpr DWORD kTickMs = 250;
// The hook's second look at guard threads it found stopped: every step, for at most the whole of it.
constexpr DWORD kHookSecondLookStepMs = 25;
constexpr DWORD kHookSecondLookMaxMs = 2000;
constexpr DWORD kLastWordsReportMs = 2000;  // the line and the report
constexpr DWORD kLastWordsLineMs = 250;     // the line only
constexpr int kThreadSuspendCount = 35;  // THREADINFOCLASS, Windows 8.1+

// 0 until the thread has made its first beat: a thread that has not started yet is not silent.
std::atomic<std::uint64_t> g_beat_worker{0};
std::atomic<std::uint64_t> g_beat_watchdog{0};
// Query/synchronize copies only: code in the process that finds them can wait on them, not
// suspend or end the thread. Read by the worker and by every hook thread, hence atomic. The
// one of the watchdog thread is made by its creator (the thread itself cannot: the DACL the guard
// puts on its threads leaves no right to ask for the suspend count) and handed over in
// g_watchdog_own; the thread publishes it in g_watchdog after its first beat.
std::atomic<HANDLE> g_worker{nullptr};
std::atomic<HANDLE> g_watchdog{nullptr};
std::atomic<HANDLE> g_watchdog_own{nullptr};
std::atomic<bool> g_watchdog_created{false};
std::atomic<std::uint64_t> g_created_at{0};  // when start() ran: the clock of threads that have not beaten yet
// Whether stderr is a console, decided once at start(): a stuck console write or a QuickEdit
// selection must not make the kill path call GetFileType/WriteFile, which would block behind it.
std::atomic<int> g_stderr_console{-1};
bool stderr_console() {
    const int c = g_stderr_console.load(std::memory_order_relaxed);
    return c >= 0 ? c != 0 : win::stderr_is_console();
}
// The worker's thread id, set by the worker itself. No TLS: SlowWork and worker_beat run on any
// thread, also in a loader callback on a thread that has no TLS block yet or any more. Windows
// may hand the id of a thread that has ended to a new one, which would then beat for a dead
// worker: wherever that matters, an ended worker is told by its handle first.
std::atomic<DWORD> g_worker_tid{0};
std::atomic<int> g_worker_slow{0};  // SlowWork scopes open on the worker
// The claim to end the process, and when it was made: one value, so that a claimer stopped right
// after claiming still starts the clock other threads finish the job by.
std::atomic<std::uint64_t> g_ending_at{0};
// The thread ending the process may be held up (frozen with the rest, say): after this, any hook
// finishes the job.
constexpr std::uint64_t kEndingMax = 5000 * kMs;
// Report level: one report from each side (the watchdog about the worker, the worker about the
// watchdog); the game keeps running.
std::atomic<bool> g_told_by_watchdog{false};
std::atomic<bool> g_told_by_worker{false};
// Time the watchdog thread has witnessed the process running (see witnessed_100ns); 0 = not started.
std::atomic<std::uint64_t> g_witnessed{0};
// What the hooks themselves have witnessed (see hook_witnessed).
std::atomic<std::uint64_t> g_hook_last{0};
std::atomic<std::uint64_t> g_hook_key{0};
std::atomic<std::uint64_t> g_hook_silent{0};
using ShutdownFn = BOOLEAN(NTAPI*)();
ShutdownFn g_dll_shutdown = nullptr;  // ntdll!RtlDllShutdownInProgress

// 1 suspended, 0 running, -1 unknown (the information class exists from Windows 8.1).
int suspended(HANDLE t) {
    const auto& a = nt::api();
    if (!t || !a.NtQueryInformationThread) return -1;
    ULONG count = 0;
    if (!nt::ok(a.NtQueryInformationThread(t, kThreadSuspendCount, &count, sizeof(count), nullptr))) return -1;
    return count > 0 ? 1 : 0;
}

bool ended(HANDLE t) { return t && WaitForSingleObject(t, 0) == WAIT_OBJECT_0; }
bool stopped(HANDLE t) { return ended(t) || suspended(t) == 1; }

std::uint64_t filetime(FILETIME f) { return (static_cast<std::uint64_t>(f.dwHighDateTime) << 32) | f.dwLowDateTime; }

// The hook's second look, patient: right after the whole process was let go again its threads are
// resumed one after another, and on a busy machine the guard's came up more than 100 ms after the
// thread in the hook (a Windows ARM64 runner: still suspended at the one look 100 ms later, and an
// honest game closed with guard_stalled). Over as soon as they run or beat again; threads somebody
// stopped are still stopped after the whole wait.
// The whole process is held (Suspend in a task manager, a dump tool), not just the guard: most of its
// other threads are suspended too. A thread being created while the hold was put on escapes it and runs
// alone meanwhile — its hooks found both guard threads suspended and closed an honest game, the
// moment it next called one (process_hold on a Windows ARM64 runner, half a minute into the hold). A
// cheat that stops the guard's threads leaves the game's running: a game held whole cannot be played,
// and when it is let go, the guard runs again. Never for a close already pending (see check_from_hook).

// When the hold began, on the wall clock that thread creation times use: `since` is the last beat of
// the guard thread(s) found stopped (now_100ns units), 0 = unknown.
std::uint64_t hold_began_wall(std::uint64_t since) {
    const std::uint64_t now = now_100ns();
    if (!since || since > now) return 0;
    FILETIME wall{};
    GetSystemTimeAsFileTime(&wall);
    const std::uint64_t w = filetime(wall);
    return w > now - since ? w - (now - since) : 0;
}

// How one thread counts in process_held(). Not at all:
//   - it has ended, its object still there because somebody keeps a handle (the JVM keeps its two
//     ArchiveWorkerThread after start): it neither runs nor can be held. Counted as running, two of them
//     on a busy x64 runner closed an honest game held whole with guard_stalled;
//   - it was born after the hold began (`hold_wall`, the wall clock of thread creation times; 0 = no
//     such limit): whoever put the hold on could not hold it — a thread pool's new worker (an ARM64
//     runner, half a minute into a hold: two of them closed an honest game), a debugger's break-in
//     thread, a thread the slipped one started. It says nothing about the game's own threads; and a
//     cheat that has stopped the guard cannot pad the count with threads it makes from then on;
//   - it has never run: a suspended decoy (CREATE_SUSPENDED) is no proof of a hold.
// GetThreadTimes cannot tell: it is counted. A thread whose exit code is STILL_ACTIVE is alive to it.
enum class Vote { none, held, running };
Vote vote(HANDLE t, std::uint64_t hold_wall) {
    DWORD code = 0;
    if (GetExitCodeThread(t, &code) && code != STILL_ACTIVE) return Vote::none;
    FILETIME c{}, e{}, k{}, u{};
    if (GetThreadTimes(t, &c, &e, &k, &u)) {
        if (hold_wall && filetime(c) > hold_wall) return Vote::none;
        if (filetime(k) == 0 && filetime(u) == 0) return Vote::none;
    }
    return suspended(t) == 1 ? Vote::held : Vote::running;
}

// The proof of a hold that decoys cannot give: the game does not run. Suspended threads that have run
// are cheap to make — a cheat makes a few hundred before it freezes the guard, lets each work a moment and
// suspends them; they outnumber the game's own, the count in process_held() found the game held while it
// played on, and the guard stayed frozen for good (tamper_freeze_guard_decoys). What a cheat cannot have is
// a game that is played and stands still. So for kActivityWindowMs the threads that were there before the
// hold began (alive, not suspended, not the guard's, not the caller) are watched, and the whole game
// stands only if at most one of them runs meanwhile: a thread the holder missed (whole_game_held: the one
// left running). A thread runs if its cycle count grows by kActiveCycles — QueryThreadCycleTime is exact,
// unlike the 15.6 ms clock of GetThreadTimes, and a suspended thread does not grow at all. A game being
// played runs more than one: its render loop, the network, the JVM's own (safepoints, the collector).
constexpr DWORD kActivityWindowMs = 500;
constexpr ULONG64 kActiveCycles = 100000;
constexpr int kActivityMax = 8192;
struct Activity {
    DWORD tid;
    ULONG64 cycles;
};
// One look at a time (g_activity_busy): 128 KB is no load for the stack of a hook. A look that ended less
// than a window ago is taken as it is by the threads that waited for it — during a hold every slipped
// thread asks at every hooked call.
Activity g_activity[kActivityMax];
std::atomic<bool> g_activity_busy{false};
std::uint64_t g_activity_at = 0;      // now_100ns when the last look ended; under g_activity_busy
int g_activity_runners = 0;           // its answer; under g_activity_busy
std::atomic<int> g_activity_seen{-1};  // the last answer, for describe_hold

// Alive, born before the hold (`hold_wall`, 0 = no limit), not the caller's, not the guard's.
bool may_run(HANDLE t, DWORD id, DWORD self, const DWORD (&guard_ids)[2], std::uint64_t hold_wall) {
    if (!id || id == self || id == guard_ids[0] || id == guard_ids[1]) return false;
    DWORD code = 0;
    if (GetExitCodeThread(t, &code) && code != STILL_ACTIVE) return false;
    FILETIME c{}, e{}, k{}, u{};
    return !(hold_wall && GetThreadTimes(t, &c, &e, &k, &u) && filetime(c) > hold_wall);
}

// How many of the threads that may run (above) did run over one window; more than kActivityMax of them
// counts as many: they cannot all be watched, and an honest game has nowhere near that.
int runners(HANDLE worker, HANDLE watchdog, std::uint64_t hold_wall) {
    const auto& a = nt::api();
    if (!a.NtGetNextThread) return kActivityMax;
    // A look takes one window; waiting ten of them means its thread is held up (suspended inside it):
    // nothing can be told then.
    for (DWORD waited = 0; g_activity_busy.exchange(true, std::memory_order_acquire); waited += 5) {
        if (waited >= 10 * kActivityWindowMs) return kActivityMax;
        Sleep(5);
    }
    struct Release {
        ~Release() { g_activity_busy.store(false, std::memory_order_release); }
    } release;
    if (g_activity_at && now_100ns() - g_activity_at < kActivityWindowMs * kMs) return g_activity_runners;
    const DWORD self = GetCurrentThreadId();
    const DWORD guard_ids[2] = {worker ? GetThreadId(worker) : 0, watchdog ? GetThreadId(watchdog) : 0};
    auto each = [&](auto&& fn) {
        HANDLE prev = nullptr;
        for (int n = 0; n < 8192; ++n) {
            HANDLE next = nullptr;
            if (!nt::ok(a.NtGetNextThread(nt::current_process(), prev, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next)) ||
                !next)
                break;
            if (prev) CloseHandle(prev);
            prev = next;
            const DWORD id = GetThreadId(next);
            if (!may_run(next, id, self, guard_ids, hold_wall)) continue;
            ULONG64 cycles = 0;
            if (!QueryThreadCycleTime(next, &cycles)) continue;
            if (!fn(next, id, cycles)) break;
        }
        if (prev) CloseHandle(prev);
    };
    int watched = 0;
    bool overflow = false;
    // Suspended ones are left out: they do not run now (the decoys among them, the game's own held).
    each([&](HANDLE t, DWORD id, ULONG64 cycles) {
        if (suspended(t) == 1) return true;
        if (watched == kActivityMax) {
            overflow = true;
            return false;
        }
        g_activity[watched++] = Activity{id, cycles};
        return true;
    });
    int ran = 0;
    if (!overflow && watched) {
        Sleep(kActivityWindowMs);
        int hint = 0;  // the threads come in the same order both times
        each([&](HANDLE, DWORD id, ULONG64 cycles) {
            int i = hint < watched && g_activity[hint].tid == id ? hint : -1;
            for (int j = 0; i < 0 && j < watched; ++j)
                if (g_activity[j].tid == id) i = j;
            if (i < 0) return true;
            hint = i + 1;
            if (cycles - g_activity[i].cycles >= kActiveCycles) ++ran;
            return true;
        });
    }
    g_activity_runners = overflow ? kActivityMax : ran;
    g_activity_at = now_100ns();
    g_activity_seen.store(g_activity_runners, std::memory_order_relaxed);
    return g_activity_runners;
}

// `since`: the last beat of the guard thread(s) found stopped — the hold began after it.
bool process_held(HANDLE worker, HANDLE watchdog, std::uint64_t since) {
    // A hold never ends a thread: a killed guard thread is tampering, not a pause.
    if (ended(worker) || (watchdog && ended(watchdog))) return false;
    const auto& a = nt::api();
    if (!a.NtGetNextThread) return false;
    const DWORD self = GetCurrentThreadId();
    const DWORD guard_ids[2] = {worker ? GetThreadId(worker) : 0, watchdog ? GetThreadId(watchdog) : 0};
    // THREAD_QUERY_LIMITED_INFORMATION only: it is all the guard's own thread DACL grants the user, and
    // enough for the suspend count and the times. Asking for more opens no protected thread at all, so
    // an honest game held whole looked like no threads, and was closed with guard_stalled.
    const std::uint64_t hold_wall = hold_began_wall(since);
    int ran = 0, held = 0;
    HANDLE prev = nullptr;
    for (int n = 0; n < 8192; ++n) {
        HANDLE next = nullptr;
        if (!nt::ok(a.NtGetNextThread(nt::current_process(), prev, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next)) || !next)
            break;
        if (prev) CloseHandle(prev);
        prev = next;
        const DWORD id = GetThreadId(next);
        if (id == self || (id && (id == guard_ids[0] || id == guard_ids[1]))) continue;
        const Vote v = vote(next, hold_wall);
        if (v == Vote::none) continue;
        ++ran;
        if (v == Vote::held) ++held;
    }
    if (prev) CloseHandle(prev);
    // Most of the threads that have actually run are suspended: the whole game may stand. A cheat that
    // suspends only the guard's threads leaves the game's own running, so held stays far below ran.
    // Suspended decoys that never ran or were born after the guard stopped do not count; those that ran
    // before can pad the ratio, so then the game is watched for a moment: it stands only if at most one
    // of its threads runs (runners()).
    if (ran == 0 || held * 4 < ran * 3) return false;
    return runners(worker, watchdog, hold_wall) <= 1;
}

// The newer of the two beats: after it, neither guard thread has beaten.
std::uint64_t last_beat() {
    const std::uint64_t w = g_beat_worker.load(std::memory_order_relaxed);
    const std::uint64_t d = g_beat_watchdog.load(std::memory_order_relaxed);
    return w > d ? w : d;
}

// Test builds: every thread of the process as process_held() sees it, printed right before the hook
// closes a game whose guard threads stand — for a failed e2e run to show which threads kept the process
// from looking held. Stack buffers and the loader list read in place only: with the rest of the process
// held, anything that takes a lock (the heap, the loader) may wait for ever on a thread that owns it.
void describe_hold(HANDLE worker, HANDLE watchdog, std::uint64_t since) {
    if (!config::kTestBuild) return;
    const auto& a = nt::api();
    if (!a.NtGetNextThread || !a.NtQueryInformationThread) return;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (!err || err == INVALID_HANDLE_VALUE) return;
    char line[512];
    std::size_t n = 0;
    auto put = [&](const char* s) {
        while (*s && n + 2 < sizeof(line)) line[n++] = *s++;
    };
    auto putw = [&](const wchar_t* s, std::size_t len) {
        for (std::size_t i = 0; i < len && n + 2 < sizeof(line); ++i)
            line[n++] = s[i] >= 32 && s[i] < 127 ? static_cast<char>(s[i]) : '?';
    };
    auto num = [&](long long v) {
        if (v < 0) {
            put("-");
            v = -v;
        }
        char d[24];
        int k = 0;
        do {
            d[k++] = static_cast<char>('0' + v % 10);
            v /= 10;
        } while (v && k < 23);
        while (k && n + 2 < sizeof(line)) line[n++] = d[--k];
    };
    auto hex = [&](std::uint64_t v) {
        char d[20];
        int k = 0;
        do {
            d[k++] = "0123456789abcdef"[v & 15];
            v >>= 4;
        } while (v && k < 19);
        put("0x");
        while (k && n + 2 < sizeof(line)) line[n++] = d[--k];
    };
    auto flush = [&] {
        line[n++] = '\n';
        DWORD w = 0;
        WriteFile(err, line, static_cast<DWORD>(n), &w, nullptr);
        n = 0;
    };
    auto u64 = [](FILETIME f) { return (static_cast<std::uint64_t>(f.dwHighDateTime) << 32) | f.dwLowDateTime; };
    // The module a start address is in, from the loader's own list (no lock: everything else stands).
    auto where = [&](std::uintptr_t addr) {
        const PEB* peb = NtCurrentTeb()->ProcessEnvironmentBlock;
        if (addr && peb && peb->Ldr) {
            const LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
            int seen = 0;
            for (const LIST_ENTRY* e = head->Flink; e && e != head && seen < 4096; e = e->Flink, ++seen) {
                const auto* m = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
                const auto base = reinterpret_cast<std::uintptr_t>(m->DllBase);
                // SizeOfImage: the ULONG after EntryPoint (winternl.h calls them Reserved3).
                const auto size = static_cast<std::uintptr_t>(reinterpret_cast<ULONG_PTR>(m->Reserved3[1]) & 0xFFFFFFFFu);
                if (addr < base || addr - base >= size) continue;
                const UNICODE_STRING& full = m->FullDllName;
                const std::size_t len = full.Buffer ? full.Length / sizeof(wchar_t) : 0;
                std::size_t from = 0;
                for (std::size_t i = 0; i < len; ++i)
                    if (full.Buffer[i] == L'\\') from = i + 1;
                putw(full.Buffer + from, len - from);
                put("+");
                hex(addr - base);
                return;
            }
        }
        hex(addr);
    };

    FILETIME now_ft{};
    GetSystemTimeAsFileTime(&now_ft);
    const std::uint64_t now_wall = u64(now_ft);
    const std::uint64_t now = now_100ns();
    const std::uint64_t hold_wall = hold_began_wall(since);
    const DWORD self = GetCurrentThreadId();
    const DWORD guard_ids[2] = {worker ? GetThreadId(worker) : 0, watchdog ? GetThreadId(watchdog) : 0};
    put("[Mebet] hold: threads as the hook sees them; worker beat ");
    num(static_cast<long long>((now - g_beat_worker.load(std::memory_order_relaxed)) / kMs));
    put(" ms ago, watchdog beat ");
    num(static_cast<long long>((now - g_beat_watchdog.load(std::memory_order_relaxed)) / kMs));
    put(" ms ago");
    flush();
    int ran = 0, held = 0, ended_n = 0, total = 0;
    HANDLE prev = nullptr;
    NTSTATUS last = 0;
    for (int i = 0; i < 8192; ++i) {
        HANDLE next = nullptr;
        last = a.NtGetNextThread(nt::current_process(), prev, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next);
        if (!nt::ok(last) || !next) break;
        if (prev) CloseHandle(prev);
        prev = next;
        ++total;
        const DWORD id = GetThreadId(next);
        FILETIME c{}, e{}, k{}, u{};
        const bool times = GetThreadTimes(next, &c, &e, &k, &u) != 0;
        ULONG64 cycles = 0;
        QueryThreadCycleTime(next, &cycles);
        DWORD code = 0;
        const bool got_code = GetExitCodeThread(next, &code) != 0;
        const int susp = suspended(next);
        PVOID start = nullptr;
        if (HANDLE q = OpenThread(THREAD_QUERY_INFORMATION, FALSE, id)) {
            a.NtQueryInformationThread(q, nt::kThreadQuerySetWin32StartAddress, &start, sizeof(start), nullptr);
            CloseHandle(q);
        }
        struct {
            UNICODE_STRING s;
            wchar_t buf[64];
        } name{};
        const bool named = nt::ok(a.NtQueryInformationThread(next, 38 /* ThreadNameInformation */, &name, sizeof(name),
                                                             nullptr)) &&
                           name.s.Buffer && name.s.Length;
        const bool is_guard = id && (id == guard_ids[0] || id == guard_ids[1]);
        const Vote v = id == self || is_guard ? Vote::none : vote(next, hold_wall);
        const bool counted = v != Vote::none;
        ran += counted;
        held += v == Vote::held;
        const bool is_ended = got_code && code != STILL_ACTIVE;
        ended_n += is_ended;
        put("[Mebet] hold:   tid ");
        num(id);
        put(id == self ? " this-hook" : is_guard ? " guard" : v == Vote::held ? " HELD" : v == Vote::running ? " RUNNING" : " not-counted");
        put(" suspended=");
        num(susp);
        put(!got_code ? " exit=?" : is_ended ? " ENDED" : " alive");
        put(" cpu=");
        num(times ? static_cast<long long>((u64(k) + u64(u)) / kMs) : -1);
        put("ms cycles=");
        num(static_cast<long long>(cycles));
        put(" born ");
        num(times ? static_cast<long long>((now_wall - u64(c)) / kMs) : -1);
        put("ms ago start ");
        where(reinterpret_cast<std::uintptr_t>(start));
        if (named) {
            put(" '");
            putw(name.s.Buffer, name.s.Length / sizeof(wchar_t));
            put("'");
        }
        flush();
    }
    if (prev) CloseHandle(prev);
    put("[Mebet] hold: ");
    num(total);
    put(" threads, counted ");
    num(ran);
    put(", held ");
    num(held);
    put(", ended ");
    num(ended_n);
    put(" -> ");
    put(ran > 0 && held * 4 >= ran * 3 ? "held by count" : "NOT held by count");
    put("; threads that ran in the last look: ");
    num(g_activity_seen.load(std::memory_order_relaxed));
    put("; the enumeration stopped with ");
    hex(static_cast<std::uint32_t>(last));
    flush();
}

template <typename Still>
bool still_stopped(Still still) {
    for (DWORD waited = 0; waited < kHookSecondLookMaxMs; waited += kHookSecondLookStepMs) {
        Sleep(kHookSecondLookStepMs);
        if (!still()) return false;
    }
    return true;
}

// How long another thread has been stopped, counted only while the observer itself was running.
// The whole process held for a minute (Suspend in a task manager, a dump tool, a machine that
// froze) stops the observer too: afterwards the beat of the other thread is a minute old, yet
// nobody stopped that thread on its own — it beats again as soon as it gets to run. The watchdog
// used to compare the beat with the clock and closed such a game with guard_stalled. So every
// look adds the time since the previous look, but never more than `step`: time the observer did
// not witness proves nothing. One observer thread per Witness, so no lock.
struct Witness {
    std::uint64_t last = 0;       // the previous look
    std::uint64_t beat = 0;       // the beat seen then
    std::uint64_t silent = 0;     // witnessed time without a new beat
    std::uint64_t frozen = 0;     // witnessed time suspended with the beat standing still
    std::uint64_t unstarted = 0;  // witnessed time before the first beat
    bool was_suspended = false;

    void look(std::uint64_t now, std::uint64_t current_beat, bool is_suspended, std::uint64_t step) {
        std::uint64_t dt = last && now > last ? now - last : 0;
        if (dt > step) dt = step;
        last = now;
        if (!current_beat) {
            // Created, not running yet: a new thread waits for the loader, and the loader can be
            // busy for seconds with a library on a slow disk. Not silence; it has its own limit.
            unstarted += dt;
            return;
        }
        const bool moved = current_beat != beat;
        beat = current_beat;
        silent = moved ? 0 : silent + dt;
        // A thread that beat between two looks ran between them, whatever its suspend count
        // says at both: a tool that suspends threads one at a time for an instant is not a freeze.
        frozen = is_suspended && was_suspended && !moved ? frozen + (dt < kFrozenStep ? dt : kFrozenStep) : 0;
        was_suspended = is_suspended;
    }
};

// For the hooks. A thread that has not made its first beat is not silent yet — but one that was
// stopped before it could ever beat must not stay invisible for good: it counts from the moment
// the watchdog was started, with the longer limit a start gets.
bool silent(const std::atomic<std::uint64_t>& beat, std::uint64_t now, std::uint64_t max) {
    const std::uint64_t b = beat.load(std::memory_order_relaxed);
    if (b) return now > b && now - b > max;
    const std::uint64_t created = g_created_at.load(std::memory_order_relaxed);
    return created && now > created && now - created > kStartMax;
}

// A whole close may take this long once it has started: the reason window (it closes itself
// after close_window_max_ms, guard.cpp), the report, and a margin. Past that the worker is stuck
// somewhere in the close, and the watchdog ends the process with the code of the close.
std::uint64_t close_budget() {
    return (static_cast<std::uint64_t>(config::opt::close_window_max_ms) + config::opt::close_report_wait_ms + 10000) * kMs;
}

// The close line, "[Mebet] closed: <id> (code <n>) <what>\n", without the CRT: the thread that
// froze the guard may hold the stdio or heap lock. Written once, by whoever claims it first.
std::atomic<bool> g_line_claimed{false};

void write_close_line(const char* id, int code, const char* what) {
    if (g_line_claimed.exchange(true)) return;
    char line[256];
    std::size_t n = 0;
    auto put = [&](const char* s) {
        while (*s && n + 1 < sizeof(line)) line[n++] = *s++;
    };
    put("[Mebet] closed: ");
    put(id);
    put(" (code ");
    char digits[12];
    int d = 0;
    unsigned v = static_cast<unsigned>(code);
    do {
        digits[d++] = static_cast<char>('0' + v % 10);
        v /= 10;
    } while (v && d < 11);
    while (d && n + 1 < sizeof(line)) line[n++] = digits[--d];
    put(") ");
    put(what);
    put("\n");
    DWORD written = 0;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line, static_cast<DWORD>(n), &written, nullptr);
}

[[noreturn]] void kill_process(int code) {
    const auto& a = nt::api();
    if (a.NtTerminateProcess) a.NtTerminateProcess(nt::current_process(), static_cast<NTSTATUS>(code));
    TerminateProcess(GetCurrentProcess(), static_cast<UINT>(code));
    for (;;) Sleep(INFINITE);
}

report::Event stalled_event(const char* what, bool closes) {
    report::Event ev;
    ev.type = closes ? "close.guard_stalled" : "report.guard_stalled";
    ev.level = closes ? report::Level::error : report::Level::warning;
    ev.title = std::string(closes ? "Closed: " : "Signal: ") + "guard thread stopped (" + what + ")";
    ev.fingerprint = {ev.type, what};
    ev.tags.emplace_back("reason", "guard_stalled");
    if (!closes) ev.tags.emplace_back("module", config::module(config::Module::guard_watchdog).id);
    return ev;
}

// The last words of a guard that ends the process itself: the line for the launcher log and the
// report. Each of them can block for good — stderr is a console somebody is selecting text in,
// building the report takes the heap lock and sending it the lock of the reporter, and the thread
// that was frozen may hold either. The watchdog used to do all of that itself before the kill:
// blocked there, it never killed, and every other thread that noticed the stall then waited for
// it forever. So the words are said by a thread of their own, started together with the watchdog
// and parked until needed; whoever ends the process only wakes it, waits a limited time and
// kills. Nothing on that path allocates or takes a lock. The same thread sends the one report of
// the report level: given to the worker, it would wait for the very thread that stalled.
enum class Report : unsigned char {
    none,     // the line only
    stalled,  // guard_stalled
    pending,  // the report of the pending close, unless the close has sent it already
};
struct LastWords {
    const char* id = "";
    const char* what = "";
    int code = 0;
    Report report = Report::none;
};
LastWords g_words;        // written once by the thread that won g_ending_at, before g_say is set
std::atomic<bool> g_words_published{false};  // release: its fields are visible once this reads true
HANDLE g_say = nullptr;   // wakes the last-words thread for the end
HANDLE g_said = nullptr;  // it has finished
HANDLE g_tell = nullptr;  // wakes it for the report of the report level
std::atomic<const char*> g_tell_what{nullptr};

DWORD WINAPI last_words_main(void*) {
    const HANDLE wake[2] = {g_say, g_tell};  // the end first when both are set
    for (;;) {
        const DWORD r = WaitForMultipleObjects(2, wake, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0) {
            const LastWords words = g_words;
            write_close_line(words.id, words.code, words.what);
            // Nothing may escape this thread: an exception would end the process with a crash code
            // instead of the close's own, before the caller kills it.
            try {
                if (words.report == Report::stalled) {
                    report::Reporter::instance().send_now(stalled_event(words.what, true), 1500);
                } else if (words.report == Report::pending) {
                    guard::send_pending_close_report(1500);
                }
            } catch (...) {
            }
            SetEvent(g_said);
            for (;;) Sleep(INFINITE);  // the caller ends the process
        }
        if (r == WAIT_OBJECT_0 + 1) {
            if (const char* what = g_tell_what.exchange(nullptr)) {
                try {
                    report::Reporter::instance().send_now(stalled_event(what, false), 1500);
                } catch (...) {
                }
            }
            continue;
        }
        Sleep(1000);  // the wait failed: do not spin
    }
}

// A thread that did not win the end finishes it: with the winner's code, and the line in the launcher
// log the winner (or its last-words thread) may never have written.
[[noreturn]] void finish_end(int fallback_code) {
    const auto& stalled = config::reason(config::Reason::guard_stalled);
    int code = 0;
    const char* id = nullptr;
    const char* what = nullptr;
    if (g_words_published.load(std::memory_order_acquire)) {  // the winner finished writing its reason
        code = g_words.code;
        id = g_words.id;
        what = g_words.what;
    }
    if (!code) {
        // Claimed and stopped before its words were written: a close that was pending keeps its own
        // reason (the launcher shows that one), else the guard was stalled.
        const char* pending = guard::closing() ? guard::pending_reason_id() : nullptr;
        code = pending ? guard::pending_exit_code() : fallback_code;
        id = pending ? pending : stalled.id;
        what = "the guard ended the process";
    }
    if (!stderr_console()) write_close_line(id, code, what);
    kill_process(code);
}

[[noreturn]] void end_process(const char* id, const char* what, int code, Report report) {
    std::uint64_t unclaimed = 0;
    const std::uint64_t now = now_100ns();
    if (!g_ending_at.compare_exchange_strong(unclaimed, now ? now : 1, std::memory_order_acq_rel)) {
        // Another thread is ending the process — unless it was stopped half-way: give it the
        // time it may take, then finish the job, with its code.
        Sleep(kLastWordsReportMs + 1000);
        finish_end(code);
    }
    g_words.id = id;
    g_words.what = what;
    g_words.code = code;
    g_words.report = report;
    g_words_published.store(true, std::memory_order_release);  // the fields above are now visible to a reader
    bool said = false;
    if (g_say && g_said) {
        SetEvent(g_say);
        said = WaitForSingleObject(g_said, report == Report::none ? kLastWordsLineMs : kLastWordsReportMs) == WAIT_OBJECT_0;
    }
    if (!said) {
        // The last-words thread did not answer. It starts in the guard module, so whoever froze or
        // killed the guard's threads got it too — exactly when the launcher log needs the line.
        // Written from here when stderr is a pipe or a file; a console can be held by a selection
        // and would hold the kill with it.
        // The console state was read at start(), before any thread could be frozen: no GetFileType here,
        // which on a synchronous stderr handle serialises behind the last-words thread's stuck write.
        if (!stderr_console()) write_close_line(id, code, what);
    }
    kill_process(code);
}

// One line to the launcher log from the watchdog thread: no allocation, no CRT stream.
void say(const char* text) {
    char line[256];
    std::size_t n = 0;
    for (const char* p = "[Mebet] "; *p && n + 1 < sizeof(line); ++p) line[n++] = *p;
    for (const char* p = text; *p && n + 1 < sizeof(line); ++p) line[n++] = *p;
    line[n++] = '\n';
    DWORD written = 0;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line, static_cast<DWORD>(n), &written, nullptr);
}

void on_stall(const char* what, bool try_report) {
    if (config::closes(config::Module::guard_watchdog)) {
        end_process(config::reason(config::Reason::guard_stalled).id, what,
                    config::reason(config::Reason::guard_stalled).exit_code, try_report ? Report::stalled : Report::none);
    }
    // Report level: one report, sent by the last-words thread.
    if (try_report && g_tell && !g_told_by_watchdog.exchange(true)) {
        g_tell_what.store(what);
        SetEvent(g_tell);
    }
}

// A close is pending and nobody is left to carry it out, or it was not finished in time: the
// process ends with the code and the reason of that close — in the launcher log too — and with
// its report if the close has not sent it. Never with 0: a launcher reads 0 as a normal exit.
[[noreturn]] void end_pending_close(const char* what) {
    const int pending = guard::pending_exit_code();
    const char* id = guard::pending_reason_id();
    const auto& stalled = config::reason(config::Reason::guard_stalled);
    end_process(id && pending ? id : stalled.id, what, pending ? pending : stalled.exit_code, Report::pending);
}

HANDLE query_copy(HANDLE t) {
    HANDLE out = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &out,
                         SYNCHRONIZE | THREAD_QUERY_INFORMATION | THREAD_TERMINATE /* CancelSynchronousIo */, FALSE, 0))
        out = nullptr;
    return out;
}

DWORD WINAPI watchdog_main(void*) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    Witness worker;
    bool io_cancelled = false;          // the worker's current silence was cancelled once already
    std::uint64_t last_io_cancel = 0;   // witnessed time of the last cancel, 0 = none
    std::uint64_t previous = now_100ns();
    std::uint64_t running_for = 0;  // witnessed time since the close itself started
    g_witnessed.store(1, std::memory_order_relaxed);
    for (;;) {
        const std::uint64_t now = now_100ns();
        const std::uint64_t dt = now - previous > kWatchdogStep ? kWatchdogStep : now - previous;
        previous = now;
        g_witnessed.fetch_add(dt, std::memory_order_relaxed);
        g_beat_watchdog.store(now, std::memory_order_relaxed);
        // Published by the thread itself, after its first beat: until it runs there is nothing
        // for the worker or the hooks to find silent or suspended.
        if (!g_watchdog.load(std::memory_order_relaxed))
            g_watchdog.store(g_watchdog_own.load(std::memory_order_acquire), std::memory_order_release);

        const HANDLE w = g_worker.load(std::memory_order_acquire);
        worker.look(now, g_beat_worker.load(std::memory_order_relaxed), suspended(w) == 1, kWatchdogStep);
        const bool closing = guard::closing();
        const bool dead = ended(w), frozen = worker.frozen >= kFrozenMin;
        // A close is pending and the worker carries it out. Frozen or killed before or in the
        // middle of it, it would leave the game running behind that close: end it with the code
        // of the close.
        if (closing && (dead || frozen)) end_pending_close("worker thread stopped during the close");
        if (dead) on_stall("worker thread ended", true);
        // Suspended is not yet stopped: the whole game is suspended the same way (a task manager,
        // a dump tool) and every thread counts as one, the guard's included. Only when the game's
        // own threads stand too is the worker stopped on its own. The hooks already ask this,
        // here the trigger was a bare 0.75 s of a suspended worker — a run of the hold with the
        // worker suspended a moment longer than the rest closed an honest game (whole_game_held
        // on a Windows ARM64 runner).
        if (frozen && !process_held(w, g_watchdog.load(std::memory_order_relaxed), g_beat_worker.load(std::memory_order_relaxed)))
            on_stall("worker thread suspended", true);
        if (guard::close_running()) {
            // The close itself has started. The worker does not beat while the reason window is
            // open, so its silence says nothing now; the close has a time limit instead. It used
            // to start counting when the close was requested — a worker in the middle of a long
            // task reached the close a minute later and was ended before it had sent the report
            // or shown the window.
            running_for += dt;
            if (running_for > close_budget()) end_pending_close("the close was not finished in time");
        } else {
            // Before the close starts the worker beats as always — while it finishes its task.
            const bool slow = g_worker_slow.load(std::memory_order_relaxed) > 0;
            if (!slow || worker.silent < kWorkerIoCancelAfter) {
                io_cancelled = false;
            } else if (!io_cancelled && w) {
                io_cancelled = true;
                const std::uint64_t at = g_witnessed.load(std::memory_order_relaxed);
                const bool again = last_io_cancel && at - last_io_cancel < kIoCancelWindow;
                last_io_cancel = at;
                CancelSynchronousIo(w);
                say("watchdog: the worker's file access cancelled after 30 s (a wait nobody ends: an oplock?)");
                if (again) on_stall("the worker's file access held twice in 10 minutes", true);
            }
            const bool too_silent = worker.silent > (slow ? kWorkerSlowMax : kWorkerSilentMax);
            if (too_silent && closing) end_pending_close("worker thread silent before the close");
            if (too_silent) on_stall("worker thread silent", true);
            if (worker.unstarted > kStartMax && closing) end_pending_close("worker thread did not start");
            if (worker.unstarted > kStartMax) on_stall("worker thread did not start", true);
        }
        Sleep(kTickMs);
    }
}

// Time the hooks themselves have seen pass while `key` stayed the same; several threads may get
// here at once, and a lost update only delays the verdict. The same rule as Witness: a look
// adds at most kHookStep.
std::uint64_t hook_witnessed(std::uint64_t key, std::uint64_t now) {
    const std::uint64_t last = g_hook_last.exchange(now, std::memory_order_relaxed);
    if (g_hook_key.exchange(key, std::memory_order_relaxed) != key || !last) {
        g_hook_silent.store(0, std::memory_order_relaxed);
        return 0;
    }
    std::uint64_t dt = now > last ? now - last : 0;
    if (dt > kHookStep) dt = kHookStep;
    return g_hook_silent.fetch_add(dt, std::memory_order_relaxed) + dt;
}

// Test builds: what a hook sees while a beat is old or a close is pending, at most once a
// second — a failed e2e run then says what the hooks took the guard threads for. No CRT, no
// allocation.
std::atomic<std::uint64_t> g_trace_last{0};
std::atomic<int> g_trace_console{-1};  // stderr is a console: asked once
void trace_hook(std::uint64_t now, HANDLE worker, HANDLE watchdog, bool closing) {
    if (!config::kTestBuild) return;
    // The cheap tests first: this runs on every hooked call of a test build, and the benchmarks
    // measure the test build.
    if (!closing && !silent(g_beat_worker, now, kWatchdogSilentMax) && !silent(g_beat_watchdog, now, kWatchdogSilentMax))
        return;
    const std::uint64_t last = g_trace_last.load(std::memory_order_relaxed);
    if (last && now - last < 1000 * kMs) return;
    int console = g_trace_console.load(std::memory_order_relaxed);
    if (console < 0) {
        console = win::stderr_is_console() ? 1 : 0;
        g_trace_console.store(console, std::memory_order_relaxed);
    }
    if (console) return;  // a held console would hold the hook
    g_trace_last.store(now, std::memory_order_relaxed);
    char line[160];
    std::size_t n = 0;
    auto put = [&](const char* text) {
        while (*text && n + 1 < sizeof(line)) line[n++] = *text++;
    };
    auto num = [&](long long v) {
        if (v < 0) {
            put("-");
            v = -v;
        }
        char digits[24];
        int d = 0;
        do {
            digits[d++] = static_cast<char>('0' + v % 10);
            v /= 10;
        } while (v && d < 23);
        while (d && n + 1 < sizeof(line)) line[n++] = digits[--d];
    };
    put("[Mebet] hook: worker beat ");
    num(static_cast<long long>((now - g_beat_worker.load(std::memory_order_relaxed)) / kMs));
    put(" ms ended=");
    num(ended(worker) ? 1 : 0);
    put(" suspended=");
    num(suspended(worker));
    put(", watchdog beat ");
    num(static_cast<long long>((now - g_beat_watchdog.load(std::memory_order_relaxed)) / kMs));
    put(" ms ended=");
    num(ended(watchdog) ? 1 : 0);
    put(" suspended=");
    num(suspended(watchdog));
    put(closing ? ", closing\n" : "\n");
    DWORD written = 0;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line, static_cast<DWORD>(n), &written, nullptr);
}

}  // namespace

void start(HANDLE worker) {
    if (!worker) return;
    g_dll_shutdown = reinterpret_cast<ShutdownFn>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDllShutdownInProgress")));
    const HANDLE worker_copy = query_copy(worker);
    CloseHandle(worker);
    if (!worker_copy || !config::enabled(config::Module::guard_watchdog)) {
        if (worker_copy) CloseHandle(worker_copy);  // not stored into g_worker: do not leak it
        return;
    }
    g_worker.store(worker_copy, std::memory_order_release);
    g_created_at.store(now_100ns(), std::memory_order_relaxed);
    g_stderr_console.store(win::stderr_is_console() ? 1 : 0, std::memory_order_relaxed);
    // The last-words thread first: a stall found a moment later already has it.
    g_say = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_said = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_tell = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (g_say && g_said && g_tell) {
        if (HANDLE t = CreateThread(nullptr, 0, &last_words_main, nullptr, 0, nullptr)) CloseHandle(t);
    }
    // The watchdog thread makes itself known (handle, first beat) once it runs. It used to be
    // created suspended with both published by its creator: the worker — already running — could
    // find it "suspended" before it had ever run, or "silent" while it still waited for the
    // loader behind a library on a slow disk, and a clean launch was closed with guard_stalled.
    // Suspended only until its handle is handed over; nobody can see it meanwhile.
    HANDLE w = CreateThread(nullptr, 0, &watchdog_main, nullptr, CREATE_SUSPENDED, nullptr);
    const HANDLE own = w ? query_copy(w) : nullptr;
    if (!w || !own) {
        if (w) {
            TerminateThread(w, 0);  // never ran
            CloseHandle(w);
        }
        on_stall("watchdog thread could not start", true);
        return;
    }
    g_watchdog_own.store(own, std::memory_order_release);
    g_watchdog_created.store(true, std::memory_order_release);
    ResumeThread(w);
    CloseHandle(w);
}

void worker_started() {
    g_worker_tid.store(GetCurrentThreadId(), std::memory_order_relaxed);
    g_beat_worker.store(now_100ns(), std::memory_order_relaxed);
}

void worker_tick() {
    static Witness watchdog;  // the worker thread only
    const std::uint64_t now = now_100ns();
    g_beat_worker.store(now, std::memory_order_relaxed);
    if (!g_watchdog_created.load(std::memory_order_acquire)) return;
    const HANDLE w = g_watchdog.load(std::memory_order_acquire);
    watchdog.look(now, g_beat_watchdog.load(std::memory_order_relaxed), suspended(w) == 1, kWorkerStep);
    if (guard::closing()) return;
    // The worker is alive, so the regular close runs (window, report, exit code).
    const char* what = nullptr;
    if (ended(w)) what = "watchdog thread ended";
    else if (watchdog.frozen >= kFrozenMin) what = "watchdog thread suspended";
    else if (watchdog.silent > kWatchdogSilentMax) what = "watchdog thread silent";
    else if (watchdog.unstarted > kStartMax) what = "watchdog thread did not start";
    if (!what) return;
    // Report level: one report, not one on every loop (each of them wakes this loop again).
    if (!config::closes(config::Module::guard_watchdog) && g_told_by_worker.exchange(true)) return;
    guard::signal(config::Module::guard_watchdog, config::Reason::guard_stalled, win::wide(what), stalled_event(what, true));
}

void worker_beat() {
    if (GetCurrentThreadId() != g_worker_tid.load(std::memory_order_relaxed)) return;
    g_beat_worker.store(now_100ns(), std::memory_order_relaxed);
}

SlowWork::SlowWork() : on_worker_(GetCurrentThreadId() == g_worker_tid.load(std::memory_order_relaxed)) {
    if (!on_worker_) return;
    g_beat_worker.store(now_100ns(), std::memory_order_relaxed);
    g_worker_slow.fetch_add(1, std::memory_order_relaxed);
}

SlowWork::~SlowWork() {
    if (!on_worker_) return;
    g_beat_worker.store(now_100ns(), std::memory_order_relaxed);
    g_worker_slow.fetch_sub(1, std::memory_order_relaxed);
}

std::uint64_t witnessed_100ns() { return g_witnessed.load(std::memory_order_relaxed); }

void check_from_hook() {
    if (!g_watchdog_created.load(std::memory_order_acquire)) return;
    // Null until the watchdog thread has made its first beat; then nothing below finds it stopped
    // and only its silence counts.
    const HANDLE watchdog = g_watchdog.load(std::memory_order_acquire);
    const std::uint64_t now = now_100ns();
    if (const std::uint64_t at = g_ending_at.load(std::memory_order_acquire)) {
        // The process is being ended. Every hooked call on the way — the report of the close goes
        // out through WinHTTP, which maps and allocates — would otherwise find the same stall, lose
        // the race to end the process and wait in it, and the report never left. Only when the end
        // takes far longer than it can (its thread frozen too) does a hook finish it.
        if (now < at || now - at < kEndingMax) return;
        finish_end(config::reason(config::Reason::guard_stalled).exit_code);
    }
    if (config::kTestBuild) trace_hook(now, g_worker.load(std::memory_order_acquire), watchdog, guard::closing());
    if (!silent(g_beat_watchdog, now, kWatchdogSilentMax)) return;  // the fast path
    const HANDLE worker = g_worker.load(std::memory_order_acquire);
    // The worker deals with it — if it is the worker that beats: an ended worker's id may beat
    // for it from a new thread.
    if (!silent(g_beat_worker, now, kWatchdogSilentMax) && !ended(worker)) return;
    if (guard::shutting_down() || (g_dll_shutdown && g_dll_shutdown())) return;
    // Both beats are old. They are just as old right after the whole process was held (Suspend
    // in a task manager), when this thread happens to run before the guard threads do — and
    // those beat again within a moment. Threads somebody stopped stay stopped: look twice.
    auto beats = [] {
        return g_beat_worker.load(std::memory_order_relaxed) + g_beat_watchdog.load(std::memory_order_relaxed);
    };
    const std::uint64_t seen = beats();
    if (guard::closing()) {
        // A close is pending and the watchdog thread, which would end a close that hangs, is
        // silent. A worker that is stopped leaves nobody to carry the close out. A worker that is
        // alive gets the limit the watchdog would give it: the close's own once it has started
        // (the worker does not beat while the reason window is open — the process used to end
        // here as soon as both beats were 8 s old, and the window of a close caused by the
        // watchdog thread itself vanished after 8 seconds), its slow-work limit before that.
        if (stopped(worker)) {
            // The whole game held (a dump tool, a debugger) and this thread slipped the hold: the
            // condemned process waits for the hold to lift and the close then finishes, as the honest
            // stall path does — it is not run to its end mid-suspend, skipping the reason window.
            if (process_held(worker, watchdog, last_beat())) return;
            if (still_stopped([&] { return stopped(worker); }) && !process_held(worker, watchdog, last_beat()))
                end_pending_close("guard threads stopped during the close");
            return;
        }
        // Before the close starts, the same limit the watchdog thread would apply: the long one
        // only while the worker is inside slow work. The long one always gave a cheat that froze
        // the watchdog and set off a detection on purpose three minutes instead of thirty seconds.
        const bool slow = g_worker_slow.load(std::memory_order_relaxed) > 0;
        const std::uint64_t limit =
            guard::close_running() ? close_budget() : (slow ? kWorkerSlowMax : kWorkerSilentMax);
        if (hook_witnessed(~seen, now) > limit) end_pending_close("the close was not finished in time");
        return;
    }
    if (!config::closes(config::Module::guard_watchdog)) return;
    if (stopped(worker) && (!watchdog || stopped(watchdog))) {
        if (process_held(worker, watchdog, last_beat())) return;  // the whole game stands, this thread slipped the hold
        if (still_stopped([&] { return stopped(worker) && (!watchdog || stopped(watchdog)) && beats() == seen; }) &&
            !process_held(worker, watchdog, last_beat())) {
            describe_hold(worker, watchdog, last_beat());
            on_stall("both guard threads silent", false);
        }
        return;
    }
    // Neither ended nor visibly suspended (before Windows 8.1 the suspend count cannot be asked
    // for; a thread can also be parked without being suspended): silent for as long again, as
    // witnessed by the hooks themselves.
    if (hook_witnessed(seen, now) > kWatchdogSilentMax) on_stall("both guard threads silent", false);
}

}  // namespace mebet::watchdog
