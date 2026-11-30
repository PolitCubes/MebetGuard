// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Mebet wrapper (ТЗ §4). Replaces javaw.exe: the launcher starts this executable with the
// usual Java command line and JAVA_HOME pointing to the client Java.
//
// This file does only what has to happen before any other DLL is in the process:
//   1. DLL search order, extension points, environment (harden_process);
//   2. verify the agent by the hash embedded at build time and load it by full path;
//   3. hand over to the agent (MebetGuardMain), which runs every other step.
// Imports are kernel32 only; user32 is delay-loaded for the single error box below, so
// AppInit_DLLs and global hooks cannot get in before the policy is set (ТЗ §4).

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>

#include "agent_hash.hpp"
#include "boot_info.hpp"
#include "config.hpp"
#include "hardening.hpp"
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
    int result = -1;     // what MessageBoxW answered: IDOK dismissed, 0 the call failed
    DWORD error = 0;     // and why it failed
};

DWORD WINAPI fail_box_main(void* p) {
    auto* box = static_cast<FailBox*>(p);
    SetLastError(0);
    box->result = MessageBoxW(nullptr, box->text.c_str(), box->title.c_str(),
                              MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND);
    box->error = GetLastError();
    return 0;
}

// The wrapper's own close, before the agent exists: the same rules as the agent's (guard.cpp).
// The reason goes to the launcher log first; the window is skipped in test builds with
// MEBET_TEST_NO_UI (a damaged-files close in a test hung on it), and it waits for the player at most
// close_window_max_ms — a window nobody dismisses no longer keeps the process alive for good.
bool reason_to_launcher_stage(const std::wstring& title, const std::wstring& text);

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
        // The game's stage hands its window to the launcher's stage, which shows it once this process
        // is gone (show_game_reason) — the game does not wait for the player.
        if (reason_to_launcher_stage(box.title, box.text)) ExitProcess(static_cast<UINT>(d.exit_code));
        // No thread for it (out of resources): no box — shown here it would wait with no time limit.
        if (HANDLE t = CreateThread(nullptr, 0, &fail_box_main, &box, 0, nullptr)) {
            WaitForSingleObject(t, mebet::config::opt::close_window_max_ms);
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
// launcher — and whatever runs in it, or duplicates its handles — could read and write the game's memory
// for the whole session. So the process the launcher starts only starts the game as its own child,
// suspended, inside a job that ends the game with it, keeps no more than SYNCHRONIZE |
// PROCESS_QUERY_LIMITED_INFORMATION on it, lets it run and hands its exit code back. The game itself
// lets nobody hold more (scan/handles.cpp has no exception for the parent any more).
constexpr wchar_t kGameStageVar[] = L"MEBET_GAME_STAGE";
// The write end of a pipe from the launcher's stage, in the game's environment (its handle value): the
// reason of a close goes there, and the launcher's stage shows the window after the game has ended.
constexpr wchar_t kReasonPipeVar[] = L"MEBET_REASON_PIPE";
// The launcher's session pipe (docs/launcher-integration.md): the read end of an anonymous pipe it made
// inheritable for this process, in hex. Passed on to the game stage, which reads the session's arguments
// from it once the guard's layers are on.
constexpr wchar_t kSessionPipeVar[] = L"MEBET_SESSION_PIPE";

bool reason_to_launcher_stage(const std::wstring& title, const std::wstring& text) {
    wchar_t v[32];
    const DWORD n = GetEnvironmentVariableW(kReasonPipeVar, v, 32);
    if (!n || n >= 32) return false;
    const HANDLE pipe = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(wcstoull(v, nullptr, 16)));
    if (!pipe || GetFileType(pipe) != FILE_TYPE_PIPE) return false;
    std::wstring msg = title;
    msg.push_back(L'\0');
    msg += text;
    DWORD written = 0;
    return WriteFile(pipe, msg.data(), static_cast<DWORD>(msg.size() * sizeof(wchar_t)), &written, nullptr) &&
           written == msg.size() * sizeof(wchar_t);
}

// The game has ended. When it closed itself for a reason, the reason is in the pipe (title, NUL, text):
// the window comes now, from this process — the game no longer runs behind it while it waits for the
// player. The same rules as everywhere: none in test builds with MEBET_TEST_NO_UI, and no wait longer
// than close_window_max_ms. What became of it goes to the launcher log, as the agent said it before.
void show_game_reason(HANDLE pipe) {
    DWORD avail = 0;
    if (!pipe || !PeekNamedPipe(pipe, nullptr, 0, nullptr, &avail, nullptr) || avail < 4 || avail > 64 * 1024) return;
    static std::wstring buf;
    buf.assign(avail / sizeof(wchar_t), L'\0');
    DWORD got = 0;
    if (!ReadFile(pipe, &buf[0], avail, &got, nullptr)) return;
    buf.resize(got / sizeof(wchar_t));
    const auto sep = buf.find(L'\0');
    if (sep == std::wstring::npos) return;
    static FailBox box;  // lives until the process ends: the window thread is not waited for to the end
    box.title = buf.substr(0, sep);
    box.text = buf.substr(sep + 1);
    wchar_t no_ui[2] = {};
    if (mebet::config::kTestBuild && GetEnvironmentVariableW(L"MEBET_TEST_NO_UI", no_ui, 2) > 0) return;
    std::string line;
    const ULONGLONG t0 = GetTickCount64();
    if (HANDLE t = CreateThread(nullptr, 0, &fail_box_main, &box, 0, nullptr)) {
        const bool waited = WaitForSingleObject(t, mebet::config::opt::close_window_max_ms) == WAIT_TIMEOUT;
        CloseHandle(t);
        line = waited            ? "shown, not closed in " + std::to_string(mebet::config::opt::close_window_max_ms / 1000) +
                                       " s: the launcher stage ends without it"
               : box.result == 0 ? "the call failed (error " + std::to_string(box.error) + "), the launcher stage ends without it"
                                 : "shown and dismissed after " + std::to_string(GetTickCount64() - t0) + " ms";
    } else {
        line = "no thread for it, the launcher stage ends without it";
    }
    line = "[Mebet] the reason window: " + line + " (by the launcher stage, the game already ended)\n";
    DWORD written = 0;
    const HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
}

bool game_stage() {
    wchar_t v[4];
    return GetEnvironmentVariableW(kGameStageVar, v, 4) > 0;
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

[[noreturn]] void run_launcher_stage(const std::wstring& exe) {
    SetEnvironmentVariableW(kGameStageVar, L"1");
    // Only the standard handles go to the game: the launcher's log pipes, nothing else this process has —
    // and the write end of the reason pipe. Its buffer holds a reason many times over: the game's write
    // never waits for this process to read.
    const HANDLE std_in = inheritable(STD_INPUT_HANDLE), std_out = inheritable(STD_OUTPUT_HANDLE),
                 std_err = inheritable(STD_ERROR_HANDLE);
    HANDLE reason_read = nullptr, reason_write = nullptr;
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    if (CreatePipe(&reason_read, &reason_write, &inherit, 64 * 1024)) {
        SetHandleInformation(reason_read, HANDLE_FLAG_INHERIT, 0);
        wchar_t v[32];
        swprintf(v, 32, L"%llx", static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(reason_write)));
        SetEnvironmentVariableW(kReasonPipeVar, v);
    } else {
        reason_read = reason_write = nullptr;
    }
    // The launcher's session pipe goes on to the game, as it came: already inheritable, the same value there.
    HANDLE session = nullptr;
    {
        wchar_t v[32];
        if (GetEnvironmentVariableW(kSessionPipeVar, v, 32) > 0) {
            const auto h = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(wcstoull(v, nullptr, 16)));
            DWORD flags = 0;
            if (h && GetHandleInformation(h, &flags) && (flags & HANDLE_FLAG_INHERIT)) session = h;
        }
    }
    HANDLE list[5];
    DWORD count = 0;
    for (HANDLE h : {std_in, std_out, std_err, reason_write, session})
        if (h) list[count++] = h;
    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    alignas(void*) static unsigned char attr_buf[256];
    auto* attrs = attr_size <= sizeof(attr_buf) ? reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf) : nullptr;
    const bool have_list = attrs && count && InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size) &&
                           UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list,
                                                     count * sizeof(HANDLE), nullptr, nullptr);
    STARTUPINFOEXW si{};
    GetStartupInfoW(&si.StartupInfo);
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.lpReserved = nullptr;
    si.StartupInfo.cbReserved2 = 0;
    si.StartupInfo.lpReserved2 = nullptr;
    si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = std_in;
    si.StartupInfo.hStdOutput = std_out;
    si.StartupInfo.hStdError = std_err;
    si.lpAttributeList = have_list ? attrs : nullptr;

    // Created with the game's own DACLs: its process and main thread never have the default one, in which
    // a program of the user's could open them during the moments the game is still suspended here.
    static mebet::win::GameSecurity sec;
    const bool secured = mebet::win::game_security(sec);
    SECURITY_ATTRIBUTES pa{sizeof(pa), secured ? &sec.process : nullptr, FALSE};
    SECURITY_ATTRIBUTES ta{sizeof(ta), secured ? &sec.thread : nullptr, FALSE};

    // The same command line, the same folder, the same environment (with the stage set).
    const wchar_t* cl = GetCommandLineW();
    std::wstring cmd(cl ? cl : L"");
    cmd.push_back(L'\0');
    PROCESS_INFORMATION pi{};
    const DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | (have_list ? EXTENDED_STARTUPINFO_PRESENT : 0);
    // Inheriting is on whenever there are standard handles: restricted to them by the list, and without
    // a list only inheritable handles go — the copies made above and what the launcher itself passed on.
    // The handles CreateProcess returns have every right whatever the DACL: the job and the wait below work.
    const BOOL started = CreateProcessW(exe.c_str(), &cmd[0], &pa, &ta, count != 0 ? TRUE : FALSE, flags,
                                        nullptr, nullptr, &si.StartupInfo, &pi);
    const DWORD error = GetLastError();
    if (have_list) DeleteProcThreadAttributeList(attrs);
    for (HANDLE h : {std_in, std_out, std_err, reason_write, session})
        if (h) CloseHandle(h);  // the game has its own copy of the write end: the pipe ends with the game
    SetEnvironmentVariableW(kReasonPipeVar, nullptr);
    if (!started) fail(Reason::internal_error, L"CreateProcess " + std::to_wstring(error));

    // The game ends with this process (the launcher's "stop" kills this one). Nested jobs need Windows 8;
    // on 7 a launcher's own job keeps the game, and the launcher ends it as before.
    if (const HANDLE job = CreateJobObjectW(nullptr, nullptr)) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li));
        AssignProcessToJobObject(job, pi.hProcess);  // kept open for good: closing it ends the game
    }
    // Only now may the game run — with no full handle on it left here.
    HANDLE game = nullptr;
    DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &game,
                    SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
    if (!game) {
        // Without a handle to wait on, the game cannot be let run: it would outlive this process.
        TerminateProcess(pi.hProcess, static_cast<UINT>(mebet::config::reason(Reason::internal_error).exit_code));
        fail(Reason::internal_error, L"DuplicateHandle");
    }
    CloseHandle(pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    WaitForSingleObject(game, INFINITE);
    DWORD code = 0;
    if (!GetExitCodeProcess(game, &code))
        code = static_cast<DWORD>(mebet::config::reason(Reason::internal_error).exit_code);
    if (code != 0) show_game_reason(reason_read);
    ExitProcess(code);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    static mebet::BootInfo boot{};
    boot.size = sizeof(boot);
    boot.version = mebet::kBootInfoVersion;
    boot.exe_module = instance;
    boot.start_ms = GetTickCount64();

    // Step 0 — no program of the player may open the game for its memory, from the very start.
    mebet::win::protect_process_early();

    // The process the launcher started: it starts the game as its child and waits for it.
    if (!game_stage()) run_launcher_stage(module_path(nullptr));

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

#if defined(_M_X64) || defined(_M_IX86) || defined(_M_ARM64)
    // Test builds: MEBET_TEST_PREEXISTING=1 leaves executable memory here, before the agent and its hooks,
    // shaped as an antivirus's trampoline (a jump to kernel32!Sleep) — what the start-up scan lets be as
    // "preexisting". Its address goes into the environment for the game (e2e preexisting_thread_start).
    if (mebet::config::kTestBuild) {
        wchar_t on[4];
        if (GetEnvironmentVariableW(L"MEBET_TEST_PREEXISTING", on, 4) > 0) {
            auto* p = static_cast<unsigned char*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            const auto target = reinterpret_cast<std::uintptr_t>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep"));
            if (p && target) {
#if defined(_M_X64)
                const unsigned char jmp[6] = {0xFF, 0x25, 0, 0, 0, 0};  // jmp [rip+0]
                std::memcpy(p, jmp, 6);
                std::memcpy(p + 6, &target, 8);
#elif defined(_M_IX86)
                const auto slot = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p) + 6);
                p[0] = 0xFF;
                p[1] = 0x25;  // jmp [abs32]
                std::memcpy(p + 2, &slot, 4);
                const auto t32 = static_cast<std::uint32_t>(target);
                std::memcpy(p + 6, &t32, 4);
#else
                const std::uint32_t code[2] = {0x58000050u, 0xD61F0200u};  // ldr x16, #8 ; br x16
                std::memcpy(p, code, 8);
                std::memcpy(p + 8, &target, 8);
#endif
                FlushInstructionCache(GetCurrentProcess(), p, 16);
                wchar_t at[32];
                swprintf(at, 32, L"%llx", static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(p)));
                SetEnvironmentVariableW(L"MEBET_TEST_PREEXISTING_AT", at);
            }
        }
    }
#endif

    static std::string exe_utf8 = utf8(exe);
    boot.exe_path = exe_utf8.c_str();

    // Step 3 — the agent runs the rest of ТЗ §4 and starts the JVM.
    return entry(&boot);
}
