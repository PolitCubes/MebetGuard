// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Mebet wrapper (ТЗ §4). Replaces javaw.exe: the launcher starts this executable with the
// usual Java command line and JAVA_HOME pointing to the client Java.
//
// The wrapper runs twice. The process the launcher starts is a first stage: it only starts this same
// executable again, as the game, and waits for it (see «Two stages» below). In the game this file does
// only what has to happen before any other DLL is in the process:
//   1. DLL search order, extension points, environment (harden_process);
//   2. verify the agent by the hash embedded at build time and load it by full path;
//   3. hand over to the agent (MebetGuardMain), which runs every other step.
// Imports are kernel32 only; user32 is delay-loaded for the single error box below, so
// AppInit_DLLs and global hooks cannot get in before the policy is set (ТЗ §4).

#include <cstring>
#include <cwchar>
#include <string>

#include "agent_hash.hpp"
#include "boot_info.hpp"
#include "config.hpp"
#include "hardening.hpp"
#include "jvm_args.hpp"
#include "nt.hpp"
#include "pe_hash.hpp"

// Discrete GPU on hybrid laptops (ТЗ §4): drivers read these exports from the exe only.
extern "C" {
__declspec(dllexport) DWORD NvOptimusEnablement = 0x00000001;
__declspec(dllexport) int AmdPowerXpressRequestHighPerformance = 1;
}

namespace {

using mebet::config::Reason;

bool russian_ui() {
    const WORD lang = PRIMARYLANGID(GetUserDefaultUILanguage());
    return lang == LANG_RUSSIAN || lang == LANG_UKRAINIAN || lang == LANG_BELARUSIAN || lang == LANG_KAZAK;
}

std::string utf8(const std::wstring& w);

struct FailBox {
    std::wstring title, text;
};

DWORD WINAPI fail_box_main(void* p) {
    const auto* box = static_cast<const FailBox*>(p);
    MessageBoxW(nullptr, box->text.c_str(), box->title.c_str(), MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND);
    return 0;
}

// The wrapper's own close, before the agent exists: the same rules as the agent's (guard.cpp).
// The reason goes to the launcher log first; the window is skipped in test builds with
// MEBET_TEST_NO_UI (a damaged-files close in a test hung on it), and it waits for the player at most
// close_window_max_ms — a window nobody dismisses no longer keeps the process alive for good.
[[noreturn]] void fail(Reason r, const std::wstring& detail) {
    const auto& d = mebet::config::reason(r);
    const std::string line = std::string("[Mebet] closed: ") + d.id + " (code " + std::to_string(d.exit_code) + ") " +
                             utf8(detail) + "\n";
    DWORD written = 0;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);

    wchar_t no_ui[2] = {};
    const bool skip_ui = mebet::config::kTestBuild && GetEnvironmentVariableW(L"MEBET_TEST_NO_UI", no_ui, 2) > 0;
    if (!skip_ui) {
        const bool ru = russian_ui();
        static FailBox box;  // lives until the process ends: the window thread is not waited for to the end
        box.text = ru ? d.text_ru : d.text_en;
        const auto pos = box.text.find(L"{file}");
        if (pos != std::wstring::npos) box.text.replace(pos, 6, detail);
        box.text += ru ? L"\n\nКод: " : L"\n\nCode: ";
        box.text += std::to_wstring(d.exit_code);
        box.title = L"Mebet Anticheat — ";
        box.title += ru ? d.title_ru : d.title_en;
        // No thread for it (out of resources): no box — shown here it would wait with no time limit.
        if (HANDLE t = CreateThread(nullptr, 0, &fail_box_main, &box, 0, nullptr)) {
            WaitForSingleObject(t, mebet::config::opt().close_window_max_ms);
            CloseHandle(t);
        }
    }
    ExitProcess(static_cast<UINT>(d.exit_code));
}

std::wstring module_path(HMODULE m) {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = GetModuleFileNameW(m, &buf[0], static_cast<DWORD>(buf.size()));
        if (n == 0) return std::wstring();
        if (n < buf.size()) {
            buf.resize(n);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

std::string utf8(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<std::size_t>(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

// Reads the whole file through an already open handle (the handle stays open while the
// agent is loaded, so the file cannot be swapped between the check and the load).
bool read_all(HANDLE f, std::string& out) {
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > (256ll << 20)) return false;
    out.resize(static_cast<std::size_t>(size.QuadPart));
    std::size_t done = 0;
    while (done < out.size()) {
        DWORD got = 0;
        const DWORD want = static_cast<DWORD>(out.size() - done > (1u << 20) ? (1u << 20) : out.size() - done);
        if (!ReadFile(f, &out[done], want, &got, nullptr) || got == 0) return false;
        done += got;
    }
    return true;
}

// ---- Two stages: the launcher's process is not the game (ТЗ §7 «Чужие хэндлы») ----------------------
// CreateProcess gives whoever starts a process a handle with every right on it, before any DACL of the
// game exists, and a DACL takes no handle back. Were the game the process the launcher starts, the
// launcher — and whatever gets into it later, or duplicates its handles — could read and write the
// game's memory for the whole session. So the process the launcher starts is only a first stage: it
// starts the game as its own child, suspended, inside a job that ends the game with it, keeps no more
// than SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION on it, lets it run and hands its exit code back.
//
// Which of the two a process is, is not for whoever starts it to say. A process is the game only when a
// first stage started it: its parent runs this same executable and left its own process id in the
// environment (kGameStageVar). Every other start is a first stage, whatever the environment holds — a
// launcher's start, any other program's, a mark made up or left over from another start. So a program
// that starts this executable holds a handle on a first stage, not on the game: nothing has to be
// caught for that, and a mark in the wrong place breaks nothing.
//
// The limit of it: whoever creates a process owns it from its first instruction, a first stage too, and
// what runs under the guard is chosen by whoever starts it. The two stages keep out those who come
// after the start, and a start that simply goes past the launcher; a handle held on the game all the
// same — by a process of the guard itself as well — is the handle sweep's to find
// (agent/scan/handles.cpp).
//
// While it creates the game the first stage holds that full handle itself: whatever is loaded into it
// then is next to the game. So before it creates anything it stops loading libraries Microsoft did not
// sign (only_system_libraries, where Windows has the rule) — Windows brings a library of its extension
// points into whoever calls CreateProcess.
constexpr wchar_t kGameStageVar[] = L"MEBET_GAME_STAGE";

// PROCESS_BASIC_INFORMATION by its documented layout (the SDK names its last field differently by version).
struct ProcessBasicInfo {
    NTSTATUS exit_status;
    PVOID peb;
    ULONG_PTR affinity;
    LONG priority;
    ULONG_PTR pid;
    ULONG_PTR parent;
};

// True in the game: a first stage started this process — the mark names this process's parent, and the
// parent runs this same executable (both as the kernel has them: the parent's id from this process's own
// record, the executables by process id, with no handle on anyone). False in a first stage: no mark, or
// one that is not about the parent, or a parent that is another program.
// A first stage's own child always passes: the stage wrote its id, is alive, and started the child from
// its own file. So a chain of stages ends at the second process.
bool started_by_first_stage() {
    wchar_t mark[24];
    const DWORD n = GetEnvironmentVariableW(kGameStageVar, mark, 24);
    if (n == 0 || n >= 24) return false;
    wchar_t* end = nullptr;
    const unsigned long long marked = std::wcstoull(mark, &end, 10);
    if (end == mark || *end != L'\0') return false;

    const auto query = mebet::nt::api().NtQueryInformationProcess;
    ProcessBasicInfo self{};
    if (!query || !mebet::nt::ok(query(mebet::nt::current_process(), 0 /* ProcessBasicInformation */, &self,
                                        sizeof(self), nullptr)))
        fail(Reason::internal_error, L"stage: own process");
    if (self.parent == 0 || self.parent != marked) return false;

    // The mark is about the parent. What the parent runs must be told: were it left untold, this process
    // would be one more first stage, and so would the one it starts.
    const std::wstring theirs = mebet::nt::image_name_by_pid(self.parent),
                       ours = mebet::nt::image_name_by_pid(GetCurrentProcessId());
    if (theirs.empty() || ours.empty()) fail(Reason::internal_error, L"stage: parent");
    return CompareStringOrdinal(theirs.c_str(), -1, ours.c_str(), -1, TRUE) == CSTR_EQUAL;
}

// The game was created but may not run: it is ended, and the start is closed with the reason.
[[noreturn]] void stop_game(HANDLE game, const std::wstring& what) {
    TerminateProcess(game, static_cast<UINT>(mebet::config::reason(Reason::internal_error).exit_code));
    fail(Reason::internal_error, what);
}

// An inheritable copy of a standard handle for the game, or nullptr (none, or not a handle).
HANDLE inheritable(DWORD which) {
    const HANDLE h = GetStdHandle(which);
    if (!h || h == INVALID_HANDLE_VALUE) return nullptr;
    HANDLE copy = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &copy, 0, TRUE, DUPLICATE_SAME_ACCESS))
        return nullptr;
    return copy;
}

// Test builds, MEBET_TEST_BORN_HOLD=<file>: the game — created, not yet let run — is named on the log with
// this stage and its thread, and the stage waits until that file is there (a minute at most). A test reads
// what the game's process and first thread are open to before the game has run one instruction — what
// they were created with — and what the stage that holds it is open to.
void hold_newborn(const PROCESS_INFORMATION& born) {
    wchar_t flag[1024];
    const DWORD n = GetEnvironmentVariableW(L"MEBET_TEST_BORN_HOLD", flag, 1024);
    if (n == 0 || n >= 1024) return;
    const std::string line = "[Mebet] game born: pid " + std::to_string(born.dwProcessId) + " thread " +
                             std::to_string(born.dwThreadId) + ", first stage: pid " +
                             std::to_string(GetCurrentProcessId()) + " thread " +
                             std::to_string(GetCurrentThreadId()) + "\n";
    DWORD written = 0;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    for (int i = 0; i < 3000 && GetFileAttributesW(flag) == INVALID_FILE_ATTRIBUTES; ++i) Sleep(20);
}

[[noreturn]] void run_launcher_stage(const std::wstring& exe) {
    // From here on no library that Microsoft did not sign loads into this process (Windows 10 and later;
    // an older Windows has no such rule, and the stage goes on without it).
    mebet::win::only_system_libraries();
    // At the end of a Windows session this process goes after the game: ended first, it would end the
    // game through the job before Windows has asked the game itself.
    SetProcessShutdownParameters(0x100, 0);
    // The game knows its part by this: the id of the first stage that started it.
    if (!SetEnvironmentVariableW(kGameStageVar, std::to_wstring(GetCurrentProcessId()).c_str()))
        fail(Reason::internal_error, L"SetEnvironmentVariable " + std::to_wstring(GetLastError()));
    // Only the standard handles go to the game: the launcher's log pipes, nothing else this process has.
    const HANDLE std_in = inheritable(STD_INPUT_HANDLE), std_out = inheritable(STD_OUTPUT_HANDLE),
                 std_err = inheritable(STD_ERROR_HANDLE);
    HANDLE list[3];
    DWORD count = 0;
    for (HANDLE h : {std_in, std_out, std_err})
        if (h) list[count++] = h;
    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    alignas(void*) static unsigned char attr_buf[256];
    auto* attrs = attr_size <= sizeof(attr_buf) ? reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf) : nullptr;
    const bool have_list = attrs && count && InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size) &&
                           UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list,
                                                     count * sizeof(HANDLE), nullptr, nullptr);
    // Without the list every inheritable handle of this process would go to the game.
    if (count && !have_list) fail(Reason::internal_error, L"handle list " + std::to_wstring(GetLastError()));
    STARTUPINFOEXW si{};
    GetStartupInfoW(&si.StartupInfo);
    si.StartupInfo.cb = have_list ? sizeof(si) : sizeof(si.StartupInfo);
    si.StartupInfo.lpReserved = nullptr;
    si.StartupInfo.cbReserved2 = 0;
    si.StartupInfo.lpReserved2 = nullptr;
    if (count)
        si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
    else
        si.StartupInfo.dwFlags &= ~static_cast<DWORD>(STARTF_USESTDHANDLES);  // started with none: none to pass
    si.StartupInfo.hStdInput = std_in;
    si.StartupInfo.hStdOutput = std_out;
    si.StartupInfo.hStdError = std_err;
    si.lpAttributeList = have_list ? attrs : nullptr;

    // The game is created closed: its process and its first thread get the game's DACLs in the call that
    // makes them. There is no moment — not while the game waits here suspended, not in its first
    // instructions — in which a program of the player's could open them and keep that handle for the whole
    // session. The handles CreateProcess returns have every right whatever the DACL, so the job and the
    // wait below work as before. A game that cannot be created closed is not created.
    static mebet::win::GameSecurity closed;
    SECURITY_ATTRIBUTES process_sa{sizeof(process_sa), nullptr, FALSE}, thread_sa{sizeof(thread_sa), nullptr, FALSE};
    if (mebet::config::enabled(mebet::config::Module::process_dacl)) {
        if (!mebet::win::game_security(closed)) fail(Reason::internal_error, L"game DACL");
        process_sa.lpSecurityDescriptor = &closed.process;
        thread_sa.lpSecurityDescriptor = &closed.thread;
    }

    // The same command line, the same folder, the same environment (with the stage set).
    const wchar_t* cl = GetCommandLineW();
    std::wstring cmd(cl ? cl : L"");
    cmd.push_back(L'\0');
    PROCESS_INFORMATION pi{};
    const DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | (have_list ? EXTENDED_STARTUPINFO_PRESENT : 0);
    // Inheriting is on only when there are standard handles to pass, and then only they go: the list.
    const BOOL started = CreateProcessW(exe.c_str(), &cmd[0], &process_sa, &thread_sa, count != 0 ? TRUE : FALSE,
                                        flags, nullptr, nullptr, &si.StartupInfo, &pi);
    const DWORD error = GetLastError();
    if (have_list) DeleteProcThreadAttributeList(attrs);
    for (HANDLE h : {std_in, std_out, std_err})
        if (h) CloseHandle(h);
    if (!started) fail(Reason::internal_error, L"CreateProcess " + std::to_wstring(error));

    // The game ends with this process: the launcher's "stop" ends this one, and the job ends the game —
    // nothing else would, the launcher holds no handle on the game. Only the game is tied: what the game
    // itself starts (a browser opened by a link) stays out of the job and outlives it, as it did before
    // there was a job. A game that cannot be tied does not run. The one exception is Windows 7, which
    // cannot put a process into a second job: a game already in its launcher's job stays in that one.
    const HANDLE job = CreateJobObjectW(nullptr, nullptr);  // kept open for good: closing it ends the game
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
    li.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) ||
        !AssignProcessToJobObject(job, pi.hProcess)) {
        const DWORD job_error = GetLastError();
        BOOL in_a_job = FALSE;
        if (!IsProcessInJob(pi.hProcess, nullptr, &in_a_job) || !in_a_job)
            stop_game(pi.hProcess, L"job " + std::to_wstring(job_error));
    }
    // Only now may the game run — with no handle left here that reaches into it: on the process
    // SYNCHRONIZE | QUERY_LIMITED, on its first thread the right to let it run and no other. The handle
    // sweep judges a process of the guard as it judges anyone, and it looks at handles on the game's
    // threads as well (agent/scan/handles.cpp): the full handle CreateProcess gave on the thread is
    // closed before the game runs, not a moment after.
    HANDLE game = nullptr;
    HANDLE first_thread = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &game,
                         SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) ||
        !DuplicateHandle(GetCurrentProcess(), pi.hThread, GetCurrentProcess(), &first_thread, THREAD_SUSPEND_RESUME,
                         FALSE, 0))
        stop_game(pi.hProcess, L"DuplicateHandle " + std::to_wstring(GetLastError()));  // nothing to wait on
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (mebet::config::kTestBuild) hold_newborn(pi);
    // From here on a failure ends this process, and the job ends the game with it.
    if (ResumeThread(first_thread) == static_cast<DWORD>(-1))
        fail(Reason::internal_error, L"ResumeThread " + std::to_wstring(GetLastError()));
    CloseHandle(first_thread);
    if (WaitForSingleObject(game, INFINITE) != WAIT_OBJECT_0)
        fail(Reason::internal_error, L"wait " + std::to_wstring(GetLastError()));
    DWORD code = 0;
    if (!GetExitCodeProcess(game, &code))
        code = static_cast<DWORD>(mebet::config::reason(Reason::internal_error).exit_code);
    ExitProcess(code);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    static mebet::BootInfo boot{};
    boot.size = sizeof(boot);
    boot.version = mebet::kBootInfoVersion;
    boot.exe_module = instance;
    boot.start_ms = GetTickCount64();

    // Step 0 — no program of the player may open this process for its memory, or this thread for its
    // context, from the very start. The game is created that way by its first stage (run_launcher_stage);
    // the first stage itself is created by the launcher and closes here. It does not wait for the mode:
    // this protection is the same in every one.
    mebet::win::protect_process_early();

    // The mode (config/<mode>/) — which program this process guards. Every list and every setting read
    // from here on is that mode's, in both stages and in the agent.
    mebet::config::set_mode(mebet::jvmargs::prescan_mode(GetCommandLineA()));
    boot.mode = static_cast<std::uint32_t>(mebet::config::mode());

    // Anything but a first stage's own child is a first stage: it starts the game and waits for it.
    if (!started_by_first_stage()) run_launcher_stage(module_path(nullptr));

    // Step 1 — before anything else.
    mebet::win::harden_process(boot);

    const std::wstring exe = module_path(nullptr);
    const std::wstring dir = exe.substr(0, exe.find_last_of(L"\\/"));
    const std::wstring agent = dir + L"\\" + mebet::generated::kAgentFileNameW;

    // Step 2 — the agent must be byte-for-byte the one this wrapper was built with.
    const HANDLE f = CreateFileW(agent.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) fail(Reason::agent_integrity, agent);
    std::string bytes;
    mebet::Sha256Digest digest{};
    if (!read_all(f, bytes) ||
        !mebet::win::pe_image_hash(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), digest) ||
        std::memcmp(digest.bytes, mebet::generated::kAgentHash, 32) != 0) {
        CloseHandle(f);
        fail(Reason::agent_integrity, agent);
    }
    std::string().swap(bytes);

    const HMODULE module = LoadLibraryExW(agent.c_str(), nullptr, 0);
    CloseHandle(f);
    if (!module) fail(Reason::agent_integrity, agent);
    const auto entry = reinterpret_cast<mebet::MebetGuardMainFn>(
        reinterpret_cast<void*>(GetProcAddress(module, mebet::kAgentEntryName)));
    if (!entry) fail(Reason::agent_integrity, agent);

    static std::string exe_utf8 = utf8(exe);
    boot.exe_path = exe_utf8.c_str();

    // Step 3 — the agent runs the rest of ТЗ §4 and starts the JVM.
    return entry(&boot);
}
