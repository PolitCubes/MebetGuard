/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 PolitCubes
 *
 * The library the OS itself brings into a process through an extension point (tests/e2e, layer
 * extension_point_disable):
 *
 *   AppCertDlls   kernelbase loads it into every process that *calls* CreateProcess (the creator,
 *                 not the new process): the game gets it the first time it starts a program.
 *   AppInit_DLLs  user32 loads it into every process that loads user32 (Windows 8+ only while
 *                 Secure Boot is off; unsigned only with RequireSignedAppInit_DLLs = 0).
 *
 * Nothing but one line on the process's stdout, which the harness reads: the program that got it and
 * its pid. The helper below gets the AppCert copy itself (it starts the game), and only the pid tells
 * its line from the game's. Plain Win32, no CRT, so it behaves the same however the system brought
 * it in. */

#include <windows.h>
#include <stdlib.h>
#include <stdio.h>

/* The same file is linked as an exe (the helper) and as the DLL the system loads. In the exe nothing
 * calls DllMain, so a release link drops it and its line with it; holding it in a pointer keeps it. */
BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID);
static BOOL(WINAPI *const g_keep_dllmain)(HINSTANCE, DWORD, LPVOID) = DllMain;

static void say(const char *how) {
    char line[512];
    int n = 0;
    const char *head = "ATTACK injected library loaded (";
    for (const char *p = head; *p; ++p) line[n++] = *p;
    for (const char *p = how; *p && n < 120; ++p) line[n++] = *p;
    const char *mid = ") in ";
    for (const char *p = mid; *p; ++p) line[n++] = *p;
    /* The program that got the library, never the full path: the line has to stay one line. */
    const wchar_t *w = GetCommandLineW();
    if (w && *w == L'"') ++w;
    while (w && *w && *w != L'"' && *w != L' ' && n < 480) {
        const wchar_t c = *w++;
        line[n++] = (char)(c < 128 ? c : '?');
    }
    /* And its pid, by hand (no CRT): the harness counts only the game's processes, never the helper. */
    const char *pid_word = " pid ";
    for (const char *p = pid_word; *p; ++p) line[n++] = *p;
    char digits[12];
    int d = 0;
    for (DWORD v = GetCurrentProcessId(); d == 0 || v; v /= 10) digits[d++] = (char)('0' + v % 10);
    while (d) line[n++] = digits[--d];
    line[n++] = '\n';
    DWORD done = 0;
    const HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out && out != INVALID_HANDLE_VALUE) WriteFile(out, line, (DWORD)n, &done, NULL);
}

BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, LPVOID reserved) {
    (void)self;
    (void)reserved;
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    /* AppCertDlls is run before the process' own start-up: the environment block may not be usable
     * yet, so the value is not read and the line just says what this library is. */
    say("an extension point");
    return TRUE;
}

/* ---- the helper side: register the mode, run a game under it, unregister ---------------------- */

#define APPINIT_KEY L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows"
#define APPCERT_KEY L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls"

static DWORD old_init = 0, old_signed = 0;
static int had_signed = 0;
static wchar_t old_init_value[1024];
static int appinit_set = 0;

static int read_value(const wchar_t *key, const wchar_t *name, wchar_t *buf, DWORD *len) {
    DWORD type = 0;
    *len = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &type, buf, len) !=
        ERROR_SUCCESS) {
        buf[0] = 0;
        return 0;
    }
    return 1;
}

static int register_appinit(const wchar_t *dll) {
    /* AppInit on Windows 8+: Secure Boot off (nothing to do about it here, the harness checks), and an
     * unsigned library only with RequireSignedAppInit_DLLs = 0. That value is set for the run too and
     * put back afterwards, as it was (or removed when it was not there). */
    DWORD len = sizeof(old_init_value);
    read_value(APPINIT_KEY, L"AppInit_DLLs", old_init_value, &len);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"LoadAppInit_DLLs", RRF_RT_REG_DWORD, NULL, &old_init,
                     &(DWORD){sizeof(old_init)}) != ERROR_SUCCESS)
        old_init = 0;
    had_signed = RegGetValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"RequireSignedAppInit_DLLs", RRF_RT_REG_DWORD,
                              NULL, &old_signed, &(DWORD){sizeof(old_signed)}) == ERROR_SUCCESS;
    /* One entry at a time (the app's own value first would keep the running processes' copy). */
    if (RegSetKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"AppInit_DLLs", REG_SZ, dll,
                        (DWORD)((wcslen(dll) + 1) * sizeof(wchar_t))) != ERROR_SUCCESS)
        return 0;
    appinit_set = 1;  /* from here on unregister_appinit() puts things back */
    if (RegSetKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"LoadAppInit_DLLs", REG_DWORD, &(DWORD){1},
                        sizeof(DWORD)) != ERROR_SUCCESS)
        return 0;
    if (RegSetKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"RequireSignedAppInit_DLLs", REG_DWORD, &(DWORD){0},
                        sizeof(DWORD)) != ERROR_SUCCESS)
        return 0;
    return 1;
}

static void unregister_appinit(void) {
    if (!appinit_set) return;
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"AppInit_DLLs", REG_SZ, old_init_value,
                    (DWORD)((wcslen(old_init_value) + 1) * sizeof(wchar_t)));
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"LoadAppInit_DLLs", REG_DWORD, &old_init, sizeof(DWORD));
    if (had_signed)
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"RequireSignedAppInit_DLLs", REG_DWORD, &old_signed,
                        sizeof(DWORD));
    else
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, APPINIT_KEY, L"RequireSignedAppInit_DLLs");
    appinit_set = 0;
}

/* AppCertDlls: one value per library, kept by name so the helper removes exactly its own. */
static const wchar_t *APPCERT_NAME = L"MebetE2e";

static int register_appcert(const wchar_t *dll) {
    HKEY k = NULL;
    const LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, APPCERT_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL);
    if (rc != ERROR_SUCCESS) {
        printf("INJECTOR extension: AppCertDlls key open failed (%ld)\n", (long)rc);
        return 0;
    }
    const LONG ok = RegSetValueExW(k, APPCERT_NAME, 0, REG_SZ, (const BYTE *)dll,
                                   (DWORD)((wcslen(dll) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    if (ok != ERROR_SUCCESS) printf("INJECTOR extension: AppCertDlls value set failed (%ld)\n", (long)ok);
    return ok == ERROR_SUCCESS;
}

static void unregister_appcert(void) {
    RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, APPCERT_KEY, APPCERT_NAME);
}

int wmain(int argc, wchar_t **argv) {
    /* extension <mode> <pidfile> <dll> <arg0> [args...] — register <dll>, start arg0.. (the game: plain
     * java or the guard's wrapper, each argument quoted) straight from here, wait for it, unregister
     * again. No shell in between: a cmd.exe would itself start the game and get the AppCert copy, and
     * its line would pass for the game's. The game inherits this stdout, the harness's pipe, so its
     * lines land where the harness reads them; the last line here is the game's exit code. */
    if (argc < 2) return 2;
    const int appinit = wcscmp(argv[1], L"appinit") == 0;
    const int appcert = wcscmp(argv[1], L"appcert") == 0;
    if (!appinit && !appcert) return 2;
    if (argc < 5) {
        wchar_t buf[1024];
        DWORD len = sizeof(buf);
        buf[0] = 0;
        if (appinit) {
            if (!read_value(APPINIT_KEY, L"AppInit_DLLs", buf, &len)) buf[0] = 0;
        } else if (!read_value(APPCERT_KEY, APPCERT_NAME, buf, &len)) {
            buf[0] = 0;
        }
        printf("INJECTOR extension value %ls\n", buf);
        return 0;
    }
    const wchar_t *pidfile = argv[2];
    wchar_t cmd[8192];
    int used = 0;
    cmd[0] = 0;
    for (int i = 4; i < argc && used < 8000; ++i)
        used += _snwprintf_s(cmd + used, 8192 - used, _TRUNCATE, L"\"%ls\" ", argv[i]);
    if (!(appinit ? register_appinit(argv[3]) : register_appcert(argv[3]))) {
        if (appinit) unregister_appinit();
        printf("INJECTOR extension: the value could not be set\n");
        fflush(stdout);
        return 1;
    }
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi = {0};
    const BOOL made = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (made) {
        wchar_t text[32];
        _snwprintf_s(text, 32, _TRUNCATE, L"%lu", pi.dwProcessId);
        const HANDLE f = CreateFileW(pidfile, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD done = 0;
            WriteFile(f, text, (DWORD)(wcslen(text) * sizeof(wchar_t)), &done, NULL);
            CloseHandle(f);
        }
        /* The wrapper's own exit code is the game's (it waits for the second stage and hands it on). */
        DWORD code = 0;
        const int ended = WaitForSingleObject(pi.hProcess, 120000) == WAIT_OBJECT_0;
        if (!ended) TerminateProcess(pi.hProcess, 1);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (appinit) unregister_appinit(); else unregister_appcert();
        printf("INJECTOR extension game %s %lu\n", ended ? "exit" : "timed out, killed", (unsigned long)code);
        fflush(stdout);
        return 0;
    }
    printf("INJECTOR extension start failed: error %lu\n", GetLastError());
    fflush(stdout);
    if (appinit) unregister_appinit(); else unregister_appcert();
    return 1;
}
