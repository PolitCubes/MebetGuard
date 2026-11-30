// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "core/guard.hpp"

#include <atomic>
#include <cstdio>
#include <thread>
#include <memory>
#include <vector>

#include "core/timing.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "strings.hpp"
#include "window/game_window.hpp"
#include "window/reason_window.hpp"
#include "window/splash.hpp"

namespace mebet::guard {

namespace {

struct CloseRequest {
    config::Reason reason;
    std::wstring detail;
    report::Event event;
};

struct Periodic {
    const char* name;
    unsigned interval_ms;
    Task task;
    config::Module module;
    std::uint64_t next_ms;
    timing::Counter* counter;  // this task's own time (two tasks of one module told apart)
};

// Read by every hook, also on a thread that has no TLS block (see nt_hooks.cpp): a plain
// global, not a member of the function-local static below.
std::atomic<bool> g_shutdown{false};

struct Core {
    const BootInfo* boot = nullptr;
    std::atomic<bool> closing{false};
    std::atomic<bool> armed{false};
    std::atomic<bool> flow_started{false};
    std::atomic<bool> report_claimed{false};  // the report of the close: sent by run_close or by the watchdog
    std::atomic<int> exit_code{0};
    std::atomic<int> reason{-1};  // of the pending close, set together with exit_code
    std::atomic<CloseRequest*> close{nullptr};
    HANDLE wake = nullptr;
    HANDLE reason_pipe = nullptr;  // to the launcher's stage (exe/main.cpp): it shows the reason window
    DWORD worker_tid = 0;
    SRWLOCK deferred_lock = SRWLOCK_INIT;
    std::vector<std::function<void()>> deferred;
    std::vector<Periodic> periodic;
};

Core& core() {
    static Core* c = new Core();  // leaked: hooks may look at it while the process exits
    return *c;
}

// What became of the reason window, filled by the window thread (see run_close).
struct WindowOutcome {
    std::atomic<UINT> what{9};  // 9: the call did not answer
    std::atomic<unsigned> err{0};
    std::atomic<std::uint64_t> ms{0};
};

std::string window_outcome(const WindowOutcome& w, bool thread, bool waited_out) {
    const UINT what = w.what.load();
    const unsigned err = w.err.load();
    std::string s;
    if (!thread) {
        s = "no thread for it, the game ends without it";
    } else if (what == 1) {
        s = "shown and dismissed after " + std::to_string(w.ms.load()) + " ms";
    } else if (waited_out) {
        s = std::string("shown, not closed in ") + std::to_string(config::opt::close_window_max_ms / 1000) +
            " s: the game ends without it";
    } else if (what == 0) {
        s = "the call failed (error " + std::to_string(err) + "), the game ends without it";
    } else if (what == 9) {
        s = "the call did not answer, the game ends without it";
    } else {
        s = "shown and closed from another thread after " + std::to_string(w.ms.load()) + " ms";
    }
    return s;
}

bool russian_ui() {
    const WORD lang = PRIMARYLANGID(GetUserDefaultUILanguage());
    return lang == LANG_RUSSIAN || lang == LANG_UKRAINIAN || lang == LANG_BELARUSIAN || lang == LANG_KAZAK;
}

BOOL CALLBACK hide_window(HWND hwnd, LPARAM) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == GetCurrentProcessId() && IsWindowVisible(hwnd)) ShowWindowAsync(hwnd, SW_HIDE);
    return TRUE;
}

void drain_deferred() {
    Core& c = core();
    std::vector<std::function<void()>> items;
    AcquireSRWLockExclusive(&c.deferred_lock);
    items.swap(c.deferred);
    ReleaseSRWLockExclusive(&c.deferred_lock);
    for (auto& fn : items) {
        // A close is pending: the rest (inventory cards, reports) can wait for ever — the close
        // and its report must not wait for them.
        if (c.closing.load(std::memory_order_acquire)) break;
        if (fn) fn();
        watchdog::worker_beat();
    }
}

// The event of a close as it is sent: the detection's own, marked with the reason and the code.
report::Event close_event(const CloseRequest& r, report::Event ev) {
    const auto& def = config::reason(r.reason);
    if (ev.type.empty()) ev.type = std::string("close.") + def.id;
    if (ev.title.empty()) ev.title = std::string("Closed: ") + def.id;
    ev.level = report::Level::error;
    ev.tags.emplace_back("reason", def.id);
    ev.tags.emplace_back("exit_code", std::to_string(def.exit_code));
    return ev;
}

[[noreturn]] void run_close(CloseRequest& r) {
    Core& c = core();
    if (c.flow_started.exchange(true)) {
        for (;;) Sleep(INFINITE);  // another thread is already closing
    }
    const auto& def = config::reason(r.reason);

    // 1. The game disappears at once; the splash gives way to the reason window (ТЗ §4).
    splash::hide_now();
    EnumWindows(&hide_window, 0);

    // 2. The report goes out while the window is on screen (ТЗ §12: send or 3 s) — unless the
    //    watchdog, which ends a close that came too late, has sent it already.
    const std::uint64_t started = win::now_ms();
    std::atomic<bool> sent{false};
    std::thread sender;
    if (!c.report_claimed.exchange(true)) {
        report::Event ev = close_event(r, std::move(r.event));
        try {
            sender = std::thread([&sent, ev]() mutable {
                try {
                    report::Reporter::instance().send_now(std::move(ev), config::opt::close_report_wait_ms);
                } catch (...) {
                    // out of memory or threads: no report, but never an abort instead of the close
                }
                sent.store(true);
            });
        } catch (...) {
            sent.store(true);  // no thread to send it: the close goes on without the report
        }
    } else {
        sent.store(true);
    }

    // 3. Reason and code in the launcher log too (no log file, ТЗ §3). Steps 3 and 4 allocate:
    //    out of memory, an exception there would end the process with a crash code instead of the
    //    reason's — it ends with the reason's code all the same, without them.
    try {
        std::fprintf(stderr, "[Mebet] closed: %s (code %d) %s\n", def.id, def.exit_code, to_utf8(r.detail).c_str());
        std::fflush(stderr);

        // 4. The reason window (draft layout until the mockups are chosen). Test builds on CI
        //    skip it when MEBET_TEST_NO_UI is set, so a smoke test cannot hang on a dialog.
        //    It waits for the player, but not for ever: the game is hidden but its threads still run
        //    behind it, and nothing else of the guard works meanwhile. A window nobody dismisses
        //    (covered, hidden by code in the process, a player who walked away) used to keep that
        //    state for good — on every path, before the worker and the watchdog exist too. So the
        //    window has a thread of its own, and the close goes on after close_window_max_ms.
        //    The window's own end (shown and dismissed, shown and left, or never shown at all) is
        //    said in the launcher log after that wait — a test build on a developer's machine waits
        //    for a player, so what happened to the window must never be guessed from the time only.
        std::wstring title;
        const std::wstring text = reason_text(r.reason, r.detail, &title);
        const bool no_ui = config::kTestBuild && !win::env(L"MEBET_TEST_NO_UI").empty();
        // Started through the launcher's stage (as always but by hand): the window is its to show, after
        // this process is gone — the game does not run on behind it for as long as the player looks.
        bool handed = false;
        if (c.reason_pipe) {
            std::wstring msg = title;
            msg.push_back(L'\0');
            msg += text;
            DWORD written = 0;
            handed = WriteFile(c.reason_pipe, msg.data(), static_cast<DWORD>(msg.size() * sizeof(wchar_t)), &written,
                               nullptr) &&
                     written == msg.size() * sizeof(wchar_t);
            if (handed) {
                std::fputs("[Mebet] the reason window: handed to the launcher stage, the game ends now\n", stderr);
                std::fflush(stderr);
            }
        }
        if (!no_ui && !handed) {
            auto win = std::make_shared<WindowOutcome>();  // on the heap: the window thread outlives this wait
            const HANDLE dismissed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (dismissed) {
                try {
                    std::thread([title, text, dismissed, win] {
                        const std::uint64_t t0 = win::now_ms();
                        UINT what = 9;
                        unsigned err = 0;
                        reason_window::show(title, text, &what, &err);
                        win->what.store(what);
                        win->err.store(err);
                        win->ms.store(win::now_ms() - t0);
                        SetEvent(dismissed);
                    }).detach();
                } catch (...) {
                    // No thread for the window (out of resources): an exception here would abort the
                    // process instead of closing it with the reason's code.
                }
            }
            // No thread for the window (out of resources): no window — shown here instead it would wait
            // for the player with no time limit. The line in the launcher log says why.
            const bool waited = dismissed && WaitForSingleObject(dismissed, config::opt::close_window_max_ms) == WAIT_TIMEOUT;
            std::fprintf(stderr, "[Mebet] the reason window: %s\n", window_outcome(*win, dismissed != nullptr, waited).c_str());
            std::fflush(stderr);
        }
    } catch (...) {
        std::fputs("[Mebet] closed: the reason could not be shown (out of memory)\n", stderr);
    }

    // 5. Wait for the report at most until 3 s after the close started.
    while (!sent.load() && win::now_ms() - started < config::opt::close_report_wait_ms) Sleep(20);
    if (sender.joinable()) sender.detach();
    const auto& a = nt::api();
    if (a.NtTerminateProcess) a.NtTerminateProcess(nt::current_process(), static_cast<NTSTATUS>(def.exit_code));
    TerminateProcess(GetCurrentProcess(), static_cast<UINT>(def.exit_code));
    for (;;) Sleep(INFINITE);
}

DWORD WINAPI worker_main(void*) {
    watchdog::worker_started();
    Core& c = core();
    game_window::install_in_worker();
    for (;;) {
        std::uint64_t now = win::now_ms();
        DWORD timeout = 1000;
        for (const Periodic& p : c.periodic) {
            const std::uint64_t left = p.next_ms > now ? p.next_ms - now : 0;
            if (left < timeout) timeout = static_cast<DWORD>(left);
        }
        MsgWaitForMultipleObjectsEx(1, &c.wake, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        watchdog::worker_tick();  // heartbeat; is the watchdog thread still alive?

        if (CloseRequest* r = c.close.load()) run_close(*r);

        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        drain_deferred();
        if (CloseRequest* r = c.close.load()) run_close(*r);

        now = win::now_ms();
        for (Periodic& p : c.periodic) {
            if (now < p.next_ms) continue;
            {
                timing::Scope scope(p.module, p.counter);
                p.task();
            }
            p.next_ms = win::now_ms() + p.interval_ms;
            watchdog::worker_beat();
            if (CloseRequest* r = c.close.load()) run_close(*r);
        }
    }
}

}  // namespace

void init(const BootInfo* boot) {
    Core& c = core();
    c.boot = boot;
    c.wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    // The reason pipe of the launcher's stage: taken out of the environment (Java would show it to any
    // mod) and made non-inheritable (a process the game starts would keep the pipe open, and the
    // launcher's stage would never see it end).
    wchar_t v[32];
    const DWORD n = GetEnvironmentVariableW(L"MEBET_REASON_PIPE", v, 32);
    SetEnvironmentVariableW(L"MEBET_REASON_PIPE", nullptr);
    if (n && n < 32) {
        const HANDLE h = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(wcstoull(v, nullptr, 16)));
        if (h && GetFileType(h) == FILE_TYPE_PIPE && SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0)) c.reason_pipe = h;
    }
}

const BootInfo& boot() { return *core().boot; }

// A close is pending once its request is published — the request is what the worker acts on, and a
// requester stopped right after publishing it must not leave "no close" visible.
bool closing() { return core().close.load(std::memory_order_acquire) != nullptr; }
bool close_running() { return core().flow_started.load(std::memory_order_acquire); }

void send_pending_close_report(unsigned timeout_ms) {
    Core& c = core();
    CloseRequest* r = c.close.load();
    if (!r || c.report_claimed.exchange(true)) return;  // no close, or its report is on its way
    report::Reporter::instance().send_now(close_event(*r, r->event), timeout_ms);
}
bool shutting_down() { return g_shutdown.load(std::memory_order_relaxed); }
void set_shutting_down() { g_shutdown.store(true); }
bool armed() { return core().armed.load(std::memory_order_acquire); }
void arm() { core().armed.store(true, std::memory_order_release); }

void request_close(config::Reason reason, const std::wstring& detail, report::Event ev) {
    Core& c = core();
    // The first reason wins, by publishing its request: the worker acts on the request itself, so a
    // requester stopped right after winning (a thread parked there on purpose) still gets its
    // close carried out. Winning by the exit code first, as before, left a window in which every
    // later close was refused and none was ever published. The code and the reason follow before
    // the close is visible as pending: whoever ends a pending close must not find code 0.
    if (c.close.load(std::memory_order_acquire)) return;
    auto* request = new CloseRequest{reason, detail, std::move(ev)};
    CloseRequest* none = nullptr;
    if (!c.close.compare_exchange_strong(none, request, std::memory_order_acq_rel)) {
        delete request;
        return;
    }
    c.reason.store(static_cast<int>(reason));
    c.exit_code.store(config::reason(reason).exit_code);
    c.closing.store(true, std::memory_order_release);
    if (c.wake) SetEvent(c.wake);
}

void close_now(config::Reason reason, const std::wstring& detail, report::Event ev) {
    request_close(reason, detail, std::move(ev));
    Core& c = core();
    // A request is published now — this one or another thread's, which won the race. It is carried
    // out here either way (run_close lets only one thread through): waiting for good on someone
    // else's close hung the start before the worker existed, with nobody left to carry it out.
    run_close(*c.close.load(std::memory_order_acquire));
}

void defer(std::function<void()> fn) {
    Core& c = core();
    AcquireSRWLockExclusive(&c.deferred_lock);
    c.deferred.push_back(std::move(fn));
    ReleaseSRWLockExclusive(&c.deferred_lock);
    if (c.wake) SetEvent(c.wake);
}

void defer_event(report::Event ev) {
    defer([ev]() mutable { report::Reporter::instance().submit(std::move(ev)); });
}

void signal(config::Module m, config::Reason reason, const std::wstring& detail, report::Event ev) {
    switch (config::level(m)) {
        case config::Level::close:
            request_close(reason, detail, std::move(ev));
            break;
        case config::Level::report: {
            // Same payload, marked as a report: the game keeps running.
            if (ev.type.compare(0, 6, "close.") == 0) ev.type = "report." + ev.type.substr(6);
            if (ev.title.compare(0, 8, "Closed: ") == 0) ev.title = "Signal: " + ev.title.substr(8);
            ev.level = report::Level::warning;
            ev.tags.emplace_back("module", config::module(m).id);
            if (ev.dedupe_key.empty() && !ev.fingerprint.empty()) {
                ev.dedupe_key = ev.type;
                for (const auto& f : ev.fingerprint) ev.dedupe_key += "|" + f;
            }
            defer_event(std::move(ev));
            break;
        }
        case config::Level::on:
        case config::Level::off:
            break;
    }
}

void add_periodic(const char* name, unsigned interval_ms, Task task, config::Module m) {
    core().periodic.push_back(Periodic{name, interval_ms, task, m, win::now_ms() + interval_ms, timing::task_counter(name)});
}

void start_worker() {
    Core& c = core();
    HANDLE t = CreateThread(nullptr, 0, &worker_main, nullptr, 0, &c.worker_tid);
    watchdog::start(t);  // watches the worker, and the worker watches it
}

DWORD worker_thread_id() { return core().worker_tid; }

int pending_exit_code() {
    const CloseRequest* r = core().close.load(std::memory_order_acquire);
    return r ? config::reason(r->reason).exit_code : 0;
}

const char* pending_reason_id() {
    const CloseRequest* r = core().close.load(std::memory_order_acquire);
    return r ? config::reason(r->reason).id : nullptr;
}

std::wstring reason_text(config::Reason reason, const std::wstring& detail, std::wstring* title) {
    const auto& d = config::reason(reason);
    const bool ru = russian_ui();
    std::wstring text = ru ? d.text_ru : d.text_en;
    const auto pos = text.find(L"{file}");
    if (pos != std::wstring::npos) text.replace(pos, 6, detail.empty() ? std::wstring(L"?") : detail);
    text += ru ? L"\n\nКод: " : L"\n\nCode: ";
    text += std::to_wstring(d.exit_code);
    if (title) *title = std::wstring(L"Mebet Anticheat — ") + (ru ? d.title_ru : d.title_en);
    return text;
}

}  // namespace mebet::guard
