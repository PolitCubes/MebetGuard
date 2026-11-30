/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 PolitCubes
 *
 * Test fixture for tests/e2e: brings mebet_inject_marker.dll into the harness's own test game
 * process by one technique at a time, so each scenario can show it works without the guard and
 * is caught with it. Built for the test Java's architecture by the harness, run by its probes.
 *
 *   mebet_injector remote-thread <pid> <dll>   VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW)
 *   mebet_injector hijack <pid> <dll>          a sleeping thread's context redirected to LoadLibraryExW
 *   mebet_injector apc <pid> <dll>             QueueUserAPC(LoadLibraryExW) to the first thread (classic APC)
 *   mebet_injector apc-all <pid> <dll>         the same, to every thread
 *   mebet_injector apc-special <pid> <dll>     NtQueueApcThreadEx(SEM_SPECIAL_USER_APC) — runs at any wait
 *   mebet_injector apc-special-all <pid> <dll> the same, to every thread
 *   mebet_injector exec-thread <pid> <unused>  a page of code + CreateRemoteThread on it
 *   mebet_injector manual-map <pid> <dll>      the image mapped from the file by the kernel, no loader
 *   mebet_injector manual-run <pid> <dll>      loaded by the kernel, then its export started off-loader
 *
 * One command per technique. Prints one "INJECTOR ..." line and exits 0 when the technique was
 * carried out. */

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


/* The section calls, by hand: no nt headers and no ntdll in the import table. */
typedef LONG(NTAPI *NtCreateSectionFn)(HANDLE *, ACCESS_MASK, void *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef LONG(NTAPI *NtMapViewOfSectionFn)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG,
                                          ULONG, ULONG);
typedef LONG(NTAPI *NtUnmapViewOfSectionFn)(HANDLE, PVOID);
typedef LONG(NTAPI *NtQueueApcThreadExFn)(HANDLE, HANDLE, void *, void *, void *, void *);
typedef LONG(NTAPI *NtSetContextThreadFn)(HANDLE, void *);
typedef LONG(NTAPI *NtGetContextThreadFn)(HANDLE, void *);

static DWORD module_base(HANDLE proc, const wchar_t *dll);

/* Thread ids of a process into out (up to cap), the count into *n. False when there are none. */
static int all_tids(HANDLE snap, DWORD pid, DWORD *out, size_t *n, size_t cap) {
    *n = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te = {sizeof(te)};
    for (BOOL ok = Thread32First(snap, &te); ok && *n < cap; ok = Thread32Next(snap, &te))
        if (te.th32OwnerProcessID == pid) out[(*n)++] = te.th32ThreadID;
    return *n > 0;
}

/* Logging: everything is a one-line message under one lock. MSVC's printf with an unbuffered stdout
 * is not safe to call from several threads at once (it crashed while a thread of the target was being
 * traced), and the injector does log from two places. */
static CRITICAL_SECTION g_log;
static void log_line(const char *text) {
    EnterCriticalSection(&g_log);
    fputs(text, stdout);
    fflush(stdout);
    LeaveCriticalSection(&g_log);
}

static int fail(const char *what) {
    printf("INJECTOR failed: %s (error %lu)\n", what, GetLastError());
    return 1;
}

/* The DLL's path written into the target (shared by the techniques that call a loader there). */
static void *write_path(HANDLE proc, const wchar_t *dll) {
    const SIZE_T bytes = (wcslen(dll) + 1) * sizeof(wchar_t);
    void *remote = VirtualAllocEx(proc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote && !WriteProcessMemory(proc, remote, dll, bytes, NULL)) return NULL;
    return remote;
}

/* ---- 1. VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW) ----------------- */

static int remote_thread(DWORD pid, const wchar_t *dll) {
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION |
                                  PROCESS_VM_WRITE,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    void *remote = write_path(proc, dll);
    if (!remote) return fail("write the path");
    LPTHREAD_START_ROUTINE load =
        (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    HANDLE t = CreateRemoteThread(proc, NULL, 0, load, remote, 0, NULL);
    if (!t) return fail("CreateRemoteThread");
    WaitForSingleObject(t, 10000);
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    printf("INJECTOR remote-thread done (LoadLibraryW returned %s)\n", code ? "a module" : "null");
    CloseHandle(t);
    CloseHandle(proc);
    return 0;
}

/* ---- 2. thread hijack: a sleeping thread's context redirected ---------------------------------- */

/* Which threads of the target sleep in the kernel. NtDelayExecution is reached through
 * NtWaitForSingleObject in the same ntdll image; the code between NtDelayExecution and the next
 * export is its delay routine, and a thread standing there is in a timed sleep: it comes back to user
 * mode on its own and takes the changed context. A thread parked for ever (a JVM thread on an event)
 * never comes back and is only a fallback. */
typedef struct ThreadState {
    DWORD tid;
    ULONG_PTR rip;
    int moved; /* the pointer moved between two looks: it really came out of the wait */
} ThreadState;

static int sleepers(HANDLE proc, DWORD pid, ThreadState **out) {
    HMODULE mods[1024];
    DWORD needed = 0;
    ULONG_PTR target_ntdll = 0;
    if (EnumProcessModulesEx(proc, mods, sizeof(mods), &needed, 3)) {
        WCHAR name[64];
        for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i)
            if (GetModuleBaseNameW(proc, mods[i], name, 64) && _wcsicmp(name, L"ntdll.dll") == 0) {
                target_ntdll = (ULONG_PTR)mods[i];
                break;
            }
    }
    if (!target_ntdll) return 0;
    size_t n = 0;
    ThreadState *list = malloc(sizeof(*list));
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    /* Threads that are openable (rights checked by OpenThread), one look each; the second round only
     * notes whether the instruction pointer moved (a timed wait ends and goes round again, a park
     * does not). Nothing is filtered out here: the passes of hijack() take what stands in user mode. */
    for (int round = 0; round < 2; ++round) {
        THREADENTRY32 te = {sizeof(te)};
        for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!t) continue;
            CONTEXT c;
            memset(&c, 0, sizeof(c));
            c.ContextFlags = CONTEXT_CONTROL;
            ULONG_PTR rip = 0;
            if (GetThreadContext(t, &c)) {
#if defined(_M_X64) || defined(__x86_64__)
                rip = (ULONG_PTR)c.Rip;
#elif defined(_M_IX86) || defined(__i386__)
                rip = (ULONG_PTR)c.Eip;
#else
                rip = (ULONG_PTR)c.Pc;
#endif
            }
            CloseHandle(t);
            if (round == 0) {
                list = realloc(list, (n + 1) * sizeof(*list));
                list[n].tid = te.th32ThreadID;
                list[n].rip = rip;
                list[n].moved = 0;
                n++;
            } else {
                for (size_t i = 0; i < n; ++i)
                    if (list[i].tid == te.th32ThreadID) list[i].moved = rip != list[i].rip;
            }
        }
        if (round == 0) Sleep(120);
    }
    const ULONG_PTR ntdll_hi = target_ntdll + 0x200000;
    (void)ntdll_hi;
    CloseHandle(snap);
    /* Threads that moved go first: they come back from a wait by themselves. */
    size_t w = 0;
    for (size_t i = 0; i < n; ++i)
        if (list[i].moved) {
            const ThreadState tmp = list[w];
            list[w++] = list[i];
            list[i] = tmp;
        }
    printf("INJECTOR hijack: %d thread(s), %d of them moving\n", (int)n, (int)w);
    *out = list;
    return (int)n;
}

/* The stub: it announces the end of the loader call by taking one off the done flag, then spins —
 * there the injector stops the thread and puts the found register file back. */
static void stub_bytes(BYTE *s, size_t *n, ULONG_PTR flag) {
#if defined(_M_X64) || defined(__x86_64__)
    if (getenv("MEBET_SPIN_ONLY")) {
        s[(*n)++] = 0xEB;
        s[(*n)++] = 0xFE;
        return;
    }
    s[(*n)++] = 0x48; /* mov rdx, flag */
    s[(*n)++] = 0xBA;
    const ULONG_PTR f = flag;
    memcpy(s + *n, &f, 8);
    *n += 8;
    s[(*n)++] = 0xF0; /* lock dec dword [rdx] */
    s[(*n)++] = 0xFF;
    s[(*n)++] = 0x0A;
    s[(*n)++] = 0xEB; /* jmp $ */
    s[(*n)++] = 0xFE;
#elif defined(_M_IX86) || defined(__i386__)
    s[(*n)++] = 0xBA; /* mov edx, flag */
    const DWORD f = (DWORD)flag;
    memcpy(s + *n, &f, 4);
    *n += 4;
    s[(*n)++] = 0xF0;
    s[(*n)++] = 0xFF;
    s[(*n)++] = 0x0A;
    s[(*n)++] = 0xEB;
    s[(*n)++] = 0xFE;
#elif defined(_M_ARM64) || defined(__aarch64__)
    /* ldr x1, =flag; ldr w2, [x1]; subs w2, w2, #1; str w2, [x1]; b .; nop; .quad flag
     * The flag's address is a literal of the stub itself, as on x64 (mov rdx, imm64): x1 set in the
     * context does not survive LoadLibraryW (x0-x17 are the callee's to clobber), the stub then
     * decremented a word nowhere, the flag never dropped and the injector hung until it was killed. */
    const unsigned insns[] = {0x580000C1u, 0xB9400022u, 0x71000442u, 0xB9000022u, 0x14000000u, 0xD503201Fu};
    memcpy(s + *n, insns, sizeof(insns));
    *n += sizeof(insns);
    const UINT64 f = (UINT64)flag;
    memcpy(s + *n, &f, 8);
    *n += 8;
#else
#error "unknown architecture"
#endif
}

#if defined(_M_ARM64) || defined(__aarch64__)
/* The arm64 CONTEXT has no segment registers: CONTEXT_SEGMENTS is not even defined for it. */
#define CTX_FLAGS (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#else
#define CTX_FLAGS (CONTEXT_CONTROL | CONTEXT_SEGMENTS | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#endif

#define STUB_LEN 0x80
#define FRAME_LEN 0x20

/* Build the context the thread will run with: the loader, its arguments, a frame it returns from
 * into the stub. The stack is the section's own (several free pages under the entry point), and the
 * return address the stub is placed at [rsp], where the callee's `ret` reads it. Each architecture's
 * own calling convention. */
static void shape_context(CONTEXT *c, BYTE *frame, ULONG_PTR remote_frame, ULONG_PTR remote_stack, ULONG_PTR remote_stub, ULONG_PTR stub, void *path, ULONG_PTR flag) {
    (void)flag;
    (void)frame;
    c->ContextFlags = CTX_FLAGS;
#if defined(_M_X64) || defined(__x86_64__)
    c->Rip = (DWORD64)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    c->Rcx = (DWORD64)(ULONG_PTR)path;
    c->Rdx = 0;
    c->R8 = 0;
    c->Rsp = (DWORD64)((ULONG_PTR)remote_stack);
    /* The return slot ([rsp] -> the stub) is written by try_thread: the stack is not in the section. */
    (void)remote_stub;
#elif defined(_M_IX86) || defined(__i386__)
    c->Eip = (DWORD)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    ((DWORD *)frame)[0] = (DWORD)stub; /* the return address: where `ret 0x0C` lands */
    ((DWORD *)frame)[1] = (DWORD)(ULONG_PTR)path;
    ((DWORD *)frame)[2] = 0;
    ((DWORD *)frame)[3] = 0;
    c->Esp = (DWORD)remote_frame + 4; /* the arguments, as the callee reads them */
    (void)remote_stack;
    (void)remote_stub;
#else
    c->Pc = (DWORD64)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    c->X0 = (DWORD64)(ULONG_PTR)path;
    c->X1 = (DWORD64)flag; /* what the stub decrements */
    c->X2 = 0;
    c->Lr = (DWORD64)stub;
    c->Sp = (DWORD64)remote_frame;
    (void)remote_stack;
    (void)remote_stub;
#endif
}

/* The section with the stub, the frame, the path and the flag, mapped into this process and the
 * target: every value the target needs is known before a byte is written there. */
typedef struct HijackCtx {
    HANDLE proc, section;
    BYTE *own, *remote, *remote_stack;
    BYTE *stack_base; /* the call's stack in the target: never freed, a parked thread may sit on it */
    SIZE_T frame_off, path_off, flag_off, stack_size, total;
    int in_flight; /* a thread was left inside the call: the target's view must stay mapped */
} HijackCtx;

static int hijack_setup(HijackCtx *h, HANDLE proc, const wchar_t *dll) {
    const SIZE_T path_bytes = (wcslen(dll) + 1) * sizeof(wchar_t);
    h->frame_off = STUB_LEN;
    h->path_off = h->frame_off + FRAME_LEN;
    h->flag_off = h->path_off + path_bytes;
    const SIZE_T pages = (h->flag_off + 16 + 0xFFF) & ~(SIZE_T)0xFFF;
    /* The stack for the call is memory of its own, read-write and never executable — not a part of
     * the section. The guard stops foreign executable memory by making it read-only; with the stack
     * in the section the thread inside LoadLibraryW then had no writable stack, the fault could not
     * even be dispatched, and the kernel ended the game with 0xC0000005 (no report, no dump) instead
     * of the thread being parked at the stub and the guard closing the game with its own code.
     * A thread's full 1 MB: under the guard the loader runs the library's trust check on this
     * stack (signature checks go deep), and past the end of an allocation there is no guard page —
     * an overflow is the same silent 0xC0000005. Top-down: above every thread stack of the game,
     * so __chkstk (x64: it probes from the TEB's StackLimit down to the new rsp when rsp is below
     * it) never walks the gap between the thread's own stack and this one. */
    h->stack_size = 0x100000;
    const SIZE_T total = pages;
    h->total = total;
    h->stack_base =
        VirtualAllocEx(proc, NULL, h->stack_size, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
    if (!h->stack_base) return fail("VirtualAllocEx(stack)");
    NtCreateSectionFn create =
        (NtCreateSectionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateSection");
    NtMapViewOfSectionFn map =
        (NtMapViewOfSectionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtMapViewOfSection");
    if (!create || !map) return fail("ntdll section calls missing");
    LARGE_INTEGER size = {.QuadPart = (LONGLONG)total};
    if (create(&h->section, SECTION_ALL_ACCESS, NULL, &size, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL))
        return fail("NtCreateSection");
    SIZE_T view = 0;
    if (map(h->section, GetCurrentProcess(), (PVOID *)&h->own, 0, 0, NULL, &view, 2, 0, PAGE_EXECUTE_READWRITE) ||
        map(h->section, proc, (PVOID *)&h->remote, 0, 0, NULL, &view, 2, 0, PAGE_EXECUTE_READWRITE))
        return fail("NtMapViewOfSection");
    size_t sn = 0;
    stub_bytes(h->own, &sn, (ULONG_PTR)(h->remote + h->flag_off));
    memcpy(h->own + h->path_off, dll, path_bytes);
    /* The entry stack: near the end of the last page, and 16-aligned minus the return address. A
     * function is entered with rsp % 16 == 8 (the call pushed it); started at rsp % 16 == 0, the
     * loader's first `and rsp, -16` and the cleanup afterwards disagree by 8, and the return goes
     * to a wrong slot (the stub was never reached, the game died with 0xC0000005). */
    h->remote_stack = (BYTE *)(((ULONG_PTR)(h->stack_base + h->stack_size - 0x100)) & ~(ULONG_PTR)0xF);
#if defined(_M_X64) || defined(__x86_64__)
    h->remote_stack -= 8;
#endif
    h->proc = proc;
    return 0;
}

static void hijack_teardown(HijackCtx *h) {
    NtUnmapViewOfSectionFn unmap =
        (NtUnmapViewOfSectionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtUnmapViewOfSection");
    if (unmap) {
        if (h->remote && !h->in_flight) unmap(h->proc, h->remote);
        if (h->own) unmap(GetCurrentProcess(), h->own);
    }
    if (h->section) CloseHandle(h->section);
}

/* One ResumeThread takes one off the count, and it is enough only for a thread the injector suspended
 * itself: a thread the JVM parks carries suspends of its own, and a single resume left it standing —
 * the context written to it then never ran and every attempt "did not reach the stub". Resumed until
 * it really runs; the extra resumes were all the injector's own, so nothing of the JVM's is lost. */
static DWORD ResumeToRun(HANDLE t) {
    DWORD count = ResumeThread(t);
    for (int i = 0; i < 16 && count > 0; ++i) count = ResumeThread(t);
    return count;
}

static ULONG_PTR ctx_sp(const CONTEXT *c) {
#if defined(_M_X64) || defined(__x86_64__)
    return (ULONG_PTR)c->Rsp;
#elif defined(_M_IX86) || defined(__i386__)
    return (ULONG_PTR)c->Esp;
#else
    return (ULONG_PTR)c->Sp;
#endif
}

static int target_alive(HANDLE proc) {
    DWORD code = 0;
    return !proc || !GetExitCodeProcess(proc, &code) || code == STILL_ACTIVE;
}

/* Run the loader on one thread and put it back: 1 when the call came back through the stub, 2 when the
 * thread took the call but it did not come back (the game ended inside it, or it is still in the
 * loader — the section stays mapped then), 0 when the thread did not take it. */
static int try_thread(HijackCtx *h, DWORD tid, int moved, int strict) {
    /* Not THREAD_ALL_ACCESS: most threads of a JVM do not grant it, and OpenThread failed with
     * ERROR_INVALID_PARAMETER (87) on nearly every one of them. The rights used here are these. */
    HANDLE t = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                          FALSE, tid);
    if (!t) return 0;
    volatile LONG *flag = (volatile LONG *)(h->own + h->flag_off);
    InterlockedExchange(flag, 1);
    CONTEXT found;
    memset(&found, 0, sizeof(found));
    found.ContextFlags = CTX_FLAGS;
    if (SuspendThread(t) == (DWORD)-1 || !GetThreadContext(t, &found)) {
        CloseHandle(t);
        return 0;
    }
#if defined(_M_X64) || defined(__x86_64__)
    const ULONG_PTR caught = (ULONG_PTR)found.Rip;
#elif defined(_M_IX86) || defined(__i386__)
    const ULONG_PTR caught = (ULONG_PTR)found.Eip;
#else
    const ULONG_PTR caught = (ULONG_PTR)found.Pc;
#endif
    /* A context written to a thread standing in a syscall is thrown away when the syscall returns:
     * the change only sticks for a thread caught in user mode. Checked for every attempt now; the
     * passes of hijack() take a thread as soon as one is out of the kernel. */
    ULONG_PTR ntdll_lo = 0;
    if (h->proc) {
        HMODULE mods[1024];
        DWORD needed = 0;
        if (EnumProcessModulesEx(h->proc, mods, sizeof(mods), &needed, 3)) {
            WCHAR name[64];
            for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i)
                if (GetModuleBaseNameW(h->proc, mods[i], name, 64) && _wcsicmp(name, L"ntdll.dll") == 0) {
                    ntdll_lo = (ULONG_PTR)mods[i];
                    break;
                }
        }
    }
    (void)strict;
    if (ntdll_lo && caught >= ntdll_lo && caught < ntdll_lo + 0x200000) {
        ResumeToRun(t);
        CloseHandle(t);
        return 0;
    }
    CONTEXT start = found;
    /* The stub sits at the start of the section, the stack at its end, the frame right after the stub:
     * the loader returns into the stub, which publishes and spins. */
    /* The path pointer is the *remote* one: the loader runs in the target, where our own copy of the
     * section does not exist (a local pointer there is a fault, and the stub is never reached). */
    shape_context(&start, h->own + h->frame_off, (ULONG_PTR)(h->remote + h->frame_off),
                  (ULONG_PTR)h->remote_stack, (ULONG_PTR)h->remote, (ULONG_PTR)h->remote, h->remote + h->path_off,
                  (ULONG_PTR)(h->remote + h->flag_off));
    if (getenv("MEBET_SAMPLE")) {
        FILETIME c, e, k, u;
        GetThreadTimes(t, &c, &e, &k, &u);
        printf("INJECTOR sample: k=%lu u=%lu\n", k.dwLowDateTime, u.dwLowDateTime);
    }
    const CONTEXT after = found;
    /* The stack is our own allocation in the target (several free pages): a thread's own stack top
     * is close to a guard page, and the loader deep down needs far more than those few bytes. */
#if defined(_M_X64) || defined(__x86_64__)
    start.Rsp = (DWORD64)(ULONG_PTR)h->remote_stack;
    start.Rip = (DWORD64)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    start.Rcx = (DWORD64)(ULONG_PTR)(h->remote + h->path_off);
    start.Rdx = 0;
    start.R8 = 0;
    const ULONG_PTR ret_slot = (ULONG_PTR)h->remote; /* [rsp]: the stub */
#elif defined(_M_IX86) || defined(__i386__)
    start.Esp = (DWORD)(ULONG_PTR)h->remote_stack;
    start.Eip = (DWORD)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    const DWORD ret_slot = (DWORD)(ULONG_PTR)h->remote; /* [esp]: the stub */
#endif
#if defined(_M_X64) || defined(__x86_64__) || defined(_M_IX86) || defined(__i386__)
    if (!WriteProcessMemory(h->proc, h->remote_stack, &ret_slot, sizeof(ret_slot), NULL)) {
        ResumeToRun(t);
        CloseHandle(t);
        return 0;
    }
#else
    start.Sp = (DWORD64)(ULONG_PTR)h->remote_stack;
    start.Pc = (DWORD64)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    start.X0 = (DWORD64)(ULONG_PTR)(h->remote + h->path_off);
    start.Lr = (DWORD64)(ULONG_PTR)h->remote; /* the return goes to the stub */
#endif
    NtSetContextThreadFn nt_set = (NtSetContextThreadFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                                               "NtSetContextThread");
    const BOOL set_ok = nt_set ? nt_set(t, &start) == 0 : SetThreadContext(t, &start);
    if (!set_ok || ResumeToRun(t) == (DWORD)-1) {
        ResumeToRun(t);
        CloseHandle(t);
        return 0;
    }
    /* Wait for the stub, then stop the thread in its spin there and put the found register file back.
     * The whole file: the loader's direct-syscall thunks (a 32-bit JVM on WOW64 is full of them)
     * leave ssp / TargetFramePointer / P1Home…P4Home of the context in use, and the thread sits in
     * them once it is put back. The stack pointer is the found one too, not the entry stack in our
     * section — with its own stack the thread no longer depends on a view that is unmapped at the
     * teardown. A thread may carry extra suspensions of its own (the JVM parks threads that way).
     *
     * A thread that never reached the stub (still in its syscall: the written context went with the
     * return) has run on past the found instruction pointer, and writing the found file back would
     * rewind it over work in progress — the game died with 0xC0000005 on that. Its own state is
     * what to keep then, so it is read now and only the stack pointer is put back. */
    const DWORD end = GetTickCount() + (moved ? 2000 : 4000);
    while (*flag && GetTickCount() < end) Sleep(5);
    int reached = *flag == 0;
    SuspendThread(t);
    if (!reached) {
        /* Its stack pointer still in our section: the thread took the call and is inside the loader,
         * which is slow when the guard checks the library (arm64 runners: well past 4 s). Rewinding it
         * there leaves the loader lock held, and unmapping the section takes its stack away — the game
         * died with 0xC0000005 before the guard's own close. Waited for until the call comes back or
         * the game ends. */
        CONTEXT now;
        memset(&now, 0, sizeof(now));
        now.ContextFlags = CTX_FLAGS;
        const ULONG_PTR sp = GetThreadContext(t, &now) ? ctx_sp(&now) : 0;
        if (sp >= (ULONG_PTR)h->stack_base && sp < (ULONG_PTR)h->stack_base + h->stack_size) {
            ResumeThread(t);
            const DWORD long_end = GetTickCount() + 25000;
            while (*flag && target_alive(h->proc) && GetTickCount() < long_end) Sleep(20);
            reached = *flag == 0;
            if (!reached) {
                h->in_flight = 1;
                CloseHandle(t);
                return 2;
            }
            SuspendThread(t);
        }
    }
    BOOL restored = 0;
    if (reached) {
        restored = SetThreadContext(t, &after) != 0;
    } else {
        CONTEXT live;
        memset(&live, 0, sizeof(live));
        live.ContextFlags = CTX_FLAGS;
        if (GetThreadContext(t, &live)) {
#if defined(_M_X64) || defined(__x86_64__)
            live.Rsp = (DWORD64)start.Rsp;
#elif defined(_M_IX86) || defined(__i386__)
            live.Esp = (DWORD)start.Esp;
#else
            live.Sp = (DWORD64)start.Sp;
#endif
            restored = SetThreadContext(t, &live) != 0;
        }
    }
    ResumeToRun(t);
    CloseHandle(t);
    return reached && restored;
}

/* The same, on one named thread: the game prints its own sleeping main thread, so the caller can
 * hand it in and nothing has to be guessed. */
static int hijack_one(DWORD pid, const wchar_t *dll, DWORD tid) {
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                                  PROCESS_VM_READ | PROCESS_SUSPEND_RESUME,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    HijackCtx h;
    memset(&h, 0, sizeof(h));
    if (hijack_setup(&h, proc, dll)) {
        CloseHandle(proc);
        return 1;
    }
    const int ok = try_thread(&h, tid, 1, 1);
    hijack_teardown(&h);
    CloseHandle(proc);
    if (!ok) return fail("the thread did not take the call");
    printf("INJECTOR hijack done (thread %lu moved to LoadLibraryExW and put back)\n", (unsigned long)tid);
    return 0;
}

static int hijack(DWORD pid, const wchar_t *dll) {
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                                  PROCESS_VM_READ | PROCESS_SUSPEND_RESUME,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    ThreadState *list = NULL;
    const int n = sleepers(proc, pid, &list);
    if (n <= 0) {
        free(list);
        CloseHandle(proc);
        return fail("no thread waiting in the kernel");
    }
    HijackCtx h;
    memset(&h, 0, sizeof(h));
    if (hijack_setup(&h, proc, dll)) {
        free(list);
        CloseHandle(proc);
        return 1;
    }
    printf("INJECTOR hijack: %d candidate thread(s)\n", n);
    int rc = 1;
    DWORD done = 0;
    /* A context only sticks on a thread caught in user mode, and the threads are in the kernel most
     * of the time. Several passes: the JDK's own safepoint polls bring a thread out into user code
     * every so often, and that moment is taken. Between passes the thread is suspended and resumed
     * once more, which also lets the JVM move on. */
    for (int pass = 0; pass < 60 && rc; ++pass) {
        for (int i = 0; i < n && rc; ++i)
            if (try_thread(&h, list[i].tid, 0, 0)) {
                rc = 0;
                done = list[i].tid;
            }
        if (rc) Sleep(10);
    }
    hijack_teardown(&h);
    printf("INJECTOR hijack: teardown ok\n");
    fflush(stdout);
    free(list);
    if (rc) {
        CloseHandle(proc);
        return fail("no thread of the game took the call");
    }
    /* The stub said the call came back — but the stub runs before the loader's own work: only the
     * library in the module list means the loader really got in. */
    int loaded = 0;
    for (int i = 0; i < 500 && !loaded; ++i) {
        loaded = module_base(proc, dll) != 0;
        if (!loaded) Sleep(10);
    }
    CloseHandle(proc);
    printf("INJECTOR hijack done (thread %lu moved to LoadLibraryExW and put back%s)\n", (unsigned long)done,
           h.in_flight ? ", the call did not come back: the game ended in it or is still in the loader"
           : loaded    ? ""
                       : ", library not in the list");
    return 0;
}

/* ---- 3. APC: QueueUserAPC and the special user APC --------------------------------------------- */

/* LoadLibraryExW(path, NULL, 0) queued as an APC, by one of two mechanisms:
 *
 *   normal    QueueUserAPC. It runs when the thread next enters an alertable wait (SleepEx,
 *             WaitForSingleObjectEx, ...) — the classic APC injection, seen by an exported function
 *             the guard could hook (and does).
 *   special   NtQueueApcThreadEx with SEM_SPECIAL_USER_APC: the kernel queues a user-mode APC when
 *             the thread waits at all, alertable or not (Windows 10 1809+), and no exported function
 *             is between — only the thread it lands in says so.
 *
 * "one" targets the first thread that takes it, "all" queues to every thread. LoadLibraryExW takes
 * three arguments — what an APC routine receives — so the call is balanced on 32-bit x86 too. */
/* Set the context of one thread straight at the alertable `SleepEx(1, TRUE)` and resume it from a
 * suspend: the thread wakes into the alertable check and runs its APC there. */
static void kick_alertable(HANDLE proc, DWORD tid) {
    (void)proc;
    HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
    if (!t) return;
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CTX_FLAGS;
    if (SuspendThread(t) != (DWORD)-1 && GetThreadContext(t, &c)) {
        CONTEXT s = c;
        const ULONG_PTR entry = (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SleepEx");
#if defined(_M_X64) || defined(__x86_64__)
        s.Rip = entry;
        s.Rcx = 1; /* ms */
        s.Rdx = 1; /* TRUE, alertable */
        s.Rsp = (c.Rsp & ~(DWORD64)0xF) - 0x30; /* room under the original stack, 16-aligned */
        *(ULONG_PTR *)(ULONG_PTR)s.Rsp = (ULONG_PTR)c.Rip; /* return to where it was */
#elif defined(_M_IX86) || defined(__i386__)
        s.Eip = (DWORD)entry;
        s.Esp = (c.Esp & ~(DWORD)3) - 0x10;
        ((DWORD *)(ULONG_PTR)s.Esp)[0] = 1;
        ((DWORD *)(ULONG_PTR)s.Esp)[1] = 1;
        ((DWORD *)(ULONG_PTR)s.Esp)[2] = 0;
        ((DWORD *)(ULONG_PTR)s.Esp)[3] = (DWORD)c.Eip;
        s.Esp += 4;
#else
        s.Pc = entry;
        s.X0 = 1;
        s.X1 = 1;
        s.Lr = c.Pc;
        s.Sp = c.Sp & ~(DWORD64)0xF;
#endif
        SetThreadContext(t, &s);
    }
    ResumeThread(t);
    CloseHandle(t);
}

static int apc(DWORD pid, const wchar_t *dll, int special, int all) {
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                                  PROCESS_SUSPEND_RESUME,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    void *remote = write_path(proc, dll);
    if (!remote) return fail("write the path");
    NtQueueApcThreadExFn special_queue = special
        ? (NtQueueApcThreadExFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueueApcThreadEx")
        : NULL;
    if (special && !special_queue) return fail("NtQueueApcThreadEx missing");
    void *load = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryExW");
    /* Both kinds queue the loader itself, on a fresh thread snapshot, one thread at a time. */
    void *entry = load;
    const ULONG_PTR arg = (ULONG_PTR)remote;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te = {sizeof(te)};
    int queued = 0;
    LONG last = 0;
    for (BOOL ok = Thread32First(snap, &te); ok && (all || !queued); ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid) continue;
        HANDLE t = OpenThread(THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
        if (!t) continue;
        const LONG st = special
            ? special_queue(t, (HANDLE)1 /* QUEUE_USER_APC_SPECIAL_USER_APC */, entry, remote, NULL, NULL)
            : QueueUserAPC((PAPCFUNC)entry, t, arg);
        /* NtQueueApcThreadEx answers an NTSTATUS (0 is success), QueueUserAPC a BOOL (0 is failure). */
        if (special ? st == 0 : st != 0) queued++;
        else last = st;
        CloseHandle(t);
    }
    CloseHandle(snap);
    CloseHandle(proc);
    if (!queued) {
        printf("INJECTOR failed: no thread took the APC (status 0x%lx)\n", (unsigned long)(last & 0xFFFFFFFFu));
        return 1;
    }
    /* A normal APC runs only in an alertable wait, which a JVM thread may not enter at all: the
     * threads are woken here by resuming them (a spurious resume is harmless and takes one off the
     * count), and the library is waited for — the queue alone proves nothing. A special APC needs no
     * such wait, but the wait is harmless there too. */
    int loaded = 0;
    {
        HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, pid);
        for (int round = 0; p && !special && round < 3 && !loaded; ++round) {
            size_t n = 0;
            DWORD *tids = malloc(sizeof(DWORD) * 256);
            HANDLE wsnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (all_tids(wsnap, pid, tids, &n, 256))
                for (size_t i = 0; i < n && !loaded; ++i) {
                    HANDLE t = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tids[i]);
                    if (!t) continue;
                    const DWORD count = SuspendThread(t);
                    if (count != (DWORD)-1) ResumeThread(t);
                    CloseHandle(t);
                    loaded = module_base(p, dll) != 0;
                }
            if (wsnap) CloseHandle(wsnap);
            free(tids);
            for (int i = 0; p && i < 600 && !loaded; ++i) {
                Sleep(10);
                loaded = module_base(p, dll) != 0;
            }
        }
        if (p) CloseHandle(p);
    }
    printf("INJECTOR %s done (queued to %d thread%s, %s)\n",
           special ? (all ? "apc-special-all" : "apc-special") : (all ? "apc-all" : "apc"), queued,
           queued == 1 ? "" : "s", loaded ? "library in the game" : "library not seen in the game");
    return 0;
}

/* ---- 4. a code page and a thread on it --------------------------------------------------------- */

#define EXEC_THREAD_VALUE 0x4D42u
static int exec_thread(DWORD pid) {
#if defined(_M_X64) || defined(__x86_64__)
    static const unsigned char stub[] = {0xB8, 0x42, 0x4D, 0x00, 0x00, 0xC3}; /* mov eax, 0x4d42; ret */
#elif defined(_M_IX86) || defined(__i386__)
    static const unsigned char stub[] = {0xB8, 0x42, 0x4D, 0x00, 0x00, 0xC2, 0x04, 0x00}; /* ...; ret 4 */
#elif defined(_M_ARM64) || defined(__aarch64__)
    static const unsigned char stub[] = {0x40, 0xA8, 0x89, 0x52, 0xC0, 0x03, 0x5F, 0xD6}; /* movz w0, #0x4d42; ret */
#else
#error "unknown architecture"
#endif
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION |
                                  PROCESS_VM_WRITE,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    void *code = VirtualAllocEx(proc, NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code) return fail("VirtualAllocEx");
    if (!WriteProcessMemory(proc, code, stub, sizeof(stub), NULL)) return fail("WriteProcessMemory");
    DWORD old = 0;
    if (!VirtualProtectEx(proc, code, sizeof(stub), PAGE_EXECUTE_READ, &old)) return fail("VirtualProtectEx");
    FlushInstructionCache(proc, code, sizeof(stub));
    HANDLE t = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)code, NULL, 0, NULL);
    if (!t) return fail("CreateRemoteThread");
    const DWORD waited = WaitForSingleObject(t, 10000);
    DWORD rc = 0;
    GetExitCodeThread(t, &rc);
    if (waited == WAIT_OBJECT_0 && rc == EXEC_THREAD_VALUE)
        printf("INJECTOR exec-thread done: ran\n");
    else
        printf("INJECTOR exec-thread done: stopped (%s, exit code 0x%lx)\n",
               waited == WAIT_OBJECT_0 ? "ended" : "still parked", (unsigned long)rc);
    CloseHandle(t);
    CloseHandle(proc);
    return 0;
}

/* ---- the export of the library that takes one pointer, read out of the file -------------------- */

static int rva_to_off(const IMAGE_NT_HEADERS *nt, DWORD size, DWORD rva, DWORD span, DWORD *out) {
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD k = 0; k < nt->FileHeader.NumberOfSections; ++k, ++sec) {
        if (rva < sec->VirtualAddress || rva - sec->VirtualAddress + span > sec->SizeOfRawData) continue;
        const DWORD off = rva - sec->VirtualAddress + sec->PointerToRawData;
        if (off + span > size) return 0;
        *out = off;
        return 1;
    }
    return 0;
}

/* The export's RVA: the same number in the file's tables and in a view the kernel maps from them.
 * A 32-bit __stdcall export is decorated in the table ("_Name@4"): the arguments are matched too. */
static int export_offset(const BYTE *img, DWORD size, const char *want, DWORD *out) {
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)img;
    if (size < sizeof(*dos) || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return 0;
    if ((DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(img + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_DATA_DIRECTORY d = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    DWORD ex_off = 0;
    if (!d.Size || !rva_to_off(nt, size, d.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY), &ex_off)) return 0;
    const IMAGE_EXPORT_DIRECTORY *ex = (const IMAGE_EXPORT_DIRECTORY *)(img + ex_off);
    DWORD names_off = 0, ords_off = 0, fns_off = 0;
    if (!rva_to_off(nt, size, ex->AddressOfNames, ex->NumberOfNames * sizeof(DWORD), &names_off) ||
        !rva_to_off(nt, size, ex->AddressOfNameOrdinals, ex->NumberOfNames * sizeof(WORD), &ords_off) ||
        !rva_to_off(nt, size, ex->AddressOfFunctions, ex->NumberOfFunctions * sizeof(DWORD), &fns_off))
        return 0;
    const DWORD *names = (const DWORD *)(img + names_off);
    const WORD *ords = (const WORD *)(img + ords_off);
    const DWORD *fns = (const DWORD *)(img + fns_off);
    for (DWORD i = 0; i < ex->NumberOfNames; ++i) {
        DWORD name_off = 0;
        if (ords[i] >= ex->NumberOfFunctions) continue;
        if (!rva_to_off(nt, size, names[i], 1, &name_off)) continue;
        DWORD end = name_off;
        while (end < size && img[end]) ++end;
        if (end >= size) continue;
        const char *got = (const char *)img + name_off;
        if (got[0] == '_') ++got;  /* a 32-bit __stdcall export: "_Name@4" */
        if (strncmp(got, want, strlen(want)) != 0) continue;
        const char *at = got + strlen(want);
        if (*at != '\0' && *at != '@') continue;
        *out = fns[ords[i]];
        return 1;
    }
    return 0;
}

static BYTE *read_image(const wchar_t *dll, DWORD *size) {
    const HANDLE f = CreateFileW(dll, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    *size = GetFileSize(f, NULL);
    BYTE *img = *size && *size < (128u << 20) ? malloc(*size) : NULL;
    /* ReadFile takes DWORD* — not SIZE_T* on a 64-bit build under clang. */
    DWORD got = 0;
    const BOOL ok = img && ReadFile(f, img, *size, &got, NULL) && got == *size;
    CloseHandle(f);
    if (!ok) {
        free(img);
        return NULL;
    }
    return img;
}

static DWORD module_base(HANDLE proc, const wchar_t *dll) {
    HMODULE mods[2048];
    DWORD needed = 0;
    const wchar_t *name = wcsrchr(dll, L'\\') ? wcsrchr(dll, L'\\') + 1 : dll;
    if (!EnumProcessModulesEx(proc, mods, sizeof(mods), &needed, 3)) return 0;
    WCHAR got[64];
    for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i)
        if (GetModuleBaseNameW(proc, mods[i], got, 64) && _wcsicmp(got, name) == 0) return (DWORD)(ULONG_PTR)mods[i];
    return 0;
}

/* ---- 5. load, then start the library's export off any loader ----------------------------------- */

/* The module base from the loader call itself: LoadLibraryW's exit code is the HMODULE (a module
 * handle is its base in this process). Asking EnumProcessModules instead loses the race with the
 * guard's close — it answers ERROR_PARTIAL_COPY once the process is going down — while the thread's
 * exit code is already in hand by then. */
/* A few instructions placed into the target: load the library, start its export on this very
 * thread, and only then stop. A second thread is no good there — by the time the loader has
 * returned, the guard has often closed the game, and CreateRemoteThread answers
 * ERROR_ACCESS_DENIED. `args` is [path, slot], `rva` the export's offset from the image base; the
 * loader and the call to the export are patched in as immediates. */
static void run_everything_thunk(BYTE *b, size_t *n, ULONG_PTR load, DWORD rva, ULONG_PTR sleep_fn) {
    const DWORD three_hundred = 300;
#if defined(_M_X64) || defined(__x86_64__)
    b[(*n)++] = 0x53; /* push rbx */
    b[(*n)++] = 0x48; /* mov rbx, [rcx+8] — the slot */
    b[(*n)++] = 0x8B;
    b[(*n)++] = 0x59;
    b[(*n)++] = 0x08;
    b[(*n)++] = 0x48; /* mov rax, load */
    b[(*n)++] = 0xB8;
    memcpy(b + *n, &load, 8);
    *n += 8;
    b[(*n)++] = 0x48; /* mov rcx, [rcx] — the path */
    b[(*n)++] = 0x8B;
    b[(*n)++] = 0x09;
    b[(*n)++] = 0xFF; /* call rax */
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0x48; /* mov [rbx], rax */
    b[(*n)++] = 0x89;
    b[(*n)++] = 0x03;
    /* Sleep(300): the guard closes the game the moment it sees the image, and the export below
     * would then run in a process already tearing down. A short hold lets the marker be printed
     * first, which is what the scenario proves; the close is the guard's either way. */
    b[(*n)++] = 0xB9; /* mov ecx, 300 */
    memcpy(b + *n, &three_hundred, 4);
    *n += 4;
    b[(*n)++] = 0x48; /* mov rax, sleep */
    b[(*n)++] = 0xB8;
    memcpy(b + *n, &sleep_fn, 8);
    *n += 8;
    b[(*n)++] = 0xFF; /* call rax */
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0x48; /* mov rax, [rbx] — the base back from the slot */
    b[(*n)++] = 0x8B;
    b[(*n)++] = 0x03;
    b[(*n)++] = 0x48; /* test rax, rax — no base, no export */
    b[(*n)++] = 0x85;
    b[(*n)++] = 0xC0;
    b[(*n)++] = 0x74; /* je +11 */
    const size_t skip = *n;
    b[(*n)++] = 0;
    b[(*n)++] = 0x48; /* mov rcx, rax — the export's own argument */
    b[(*n)++] = 0x89;
    b[(*n)++] = 0xC1;
    b[(*n)++] = 0x48; /* add rax, rva ; call rax */
    b[(*n)++] = 0x05;
    memcpy(b + *n, &rva, 4);
    *n += 4;
    b[(*n)++] = 0xFF;
    b[(*n)++] = 0xD0;
    b[skip] = (BYTE)(*n - skip - 1);
    b[(*n)++] = 0x5B; /* pop rbx */
    b[(*n)++] = 0xC3;
#elif defined(_M_IX86) || defined(__i386__)
    /* cdecl, the caller cleans: [esp+4] args -> [esp] path, [esp+4] slot. ebx keeps the slot, esi
     * the path, so the loader's own cleanup (it pops its argument) changes nothing here. */
    b[(*n)++] = 0x53; /* push ebx */
    b[(*n)++] = 0x56; /* push esi */
    /* A thread's argument is not in a register here: [esp] is the return address and the argument
     * (our args block) is at [esp+4], which two pushes move to [esp+12] — read it once into edx. */
    b[(*n)++] = 0x8B; /* mov edx, [esp+12] — the args block */
    b[(*n)++] = 0x54;
    b[(*n)++] = 0x24;
    b[(*n)++] = 0x0C;
    b[(*n)++] = 0x8B; /* mov ebx, [edx+4] — the slot */
    b[(*n)++] = 0x5A;
    b[(*n)++] = 0x04;
    b[(*n)++] = 0x8B; /* mov esi, [edx] — the path */
    b[(*n)++] = 0x32;
    b[(*n)++] = 0xB8; /* mov eax, load */
    const DWORD load32 = (DWORD)load;
    memcpy(b + *n, &load32, 4);
    *n += 4;
    b[(*n)++] = 0x56; /* push esi */
    b[(*n)++] = 0xFF; /* call eax */
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0x89; /* mov [ebx], eax — the base */
    b[(*n)++] = 0x03;
    b[(*n)++] = 0xB9; /* mov ecx, 300 */
    memcpy(b + *n, &three_hundred, 4);
    *n += 4;
    b[(*n)++] = 0xBB; /* mov ebx, sleep; call ebx (ebx's slot is in the slot itself, reload after) */
    const DWORD sleep32 = (DWORD)sleep_fn;
    memcpy(b + *n, &sleep32, 4);
    *n += 4;
    b[(*n)++] = 0xFF; /* call ebx */
    b[(*n)++] = 0xD3;
    b[(*n)++] = 0x8B; /* mov ebx, [esp+16] — the slot back (ebx was reused) */
    b[(*n)++] = 0x5C;
    b[(*n)++] = 0x24;
    b[(*n)++] = 0x10;
    b[(*n)++] = 0x8B; /* mov eax, [ebx] — the base */
    b[(*n)++] = 0x03;
    b[(*n)++] = 0x85; /* test eax, eax */
    b[(*n)++] = 0xC0;
    b[(*n)++] = 0x74; /* je */
    const size_t skip32 = *n;
    b[(*n)++] = 0;
    b[(*n)++] = 0x50; /* push eax — the export's argument */
    b[(*n)++] = 0x05; /* add eax, rva */
    memcpy(b + *n, &rva, 4);
    *n += 4;
    b[(*n)++] = 0xFF; /* call eax */
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0x58; /* pop eax — the argument */
    b[skip32] = (BYTE)(*n - skip32 - 1);
    b[(*n)++] = 0x5E; /* pop esi */
    b[(*n)++] = 0x5B; /* pop ebx */
    b[(*n)++] = 0xC3;
#else
    /* arm64, the thread's argument in x0 (our args block: [path, slot]). x19/x20 are callee-saved, so
     * the args block and the base survive both calls; lr is saved, so `ret` goes back to the thread's
     * start. The two addresses are literals after the code — inline between instructions they were
     * executed as code (EXCEPTION_ILLEGAL_INSTRUCTION at +0xc).
     *   00 stp x29, x30, [sp, #-32]!     04 stp x19, x20, [sp, #16]
     *   08 mov x19, x0                   0c ldr x0, [x19]          the path
     *   10 ldr x16, load ; 14 blr x16    18 ldr x1, [x19, #8]      the slot
     *   1c str x0, [x1]                  20 mov x20, x0            the base
     *   24 mov w0, #300 ; 28 ldr x16, sleep ; 2c blr x16
     *   30 cbz x20, 48                   nothing loaded: done
     *   34 mov x0, x20                   the export's argument
     *   38 movz/movk w9, rva ; 40 add x9, x20, x9 ; 44 blr x9
     *   48 mov x0, x20 ; ldp x19, x20, [sp, #16] ; ldp x29, x30, [sp], #32 ; ret
     *   58 .quad load ; 60 .quad sleep
     * The hold lets the marker be printed before the guard's close takes the process down. */
    const unsigned insns[] = {
        0xA9BE7BFDu, 0xA90153F3u, 0xAA0003F3u, 0xF9400260u, 0x58000250u, 0xD63F0200u,
        0xF9400661u, 0xF9000020u, 0xAA0003F4u, 0x52802580u, 0x580001D0u, 0xD63F0200u,
        0xB40000D4u, 0xAA1403E0u, 0x52800009u | ((rva & 0xFFFFu) << 5), 0x72A00009u | ((rva >> 16) << 5),
        0x8B090289u, 0xD63F0120u, 0xAA1403E0u, 0xA94153F3u, 0xA8C27BFDu, 0xD65F03C0u};
    (void)three_hundred;
    memcpy(b + *n, insns, sizeof(insns));
    *n += sizeof(insns);
    const UINT64 lits[2] = {(UINT64)load, (UINT64)sleep_fn};
    memcpy(b + *n, lits, sizeof(lits));
    *n += sizeof(lits);
#endif
}

static ULONG_PTR load_and_start(HANDLE proc, const wchar_t *dll, DWORD rva, int *started) {
    void *remote = write_path(proc, dll);
    if (!remote) return 0;
    /* The base is written by the thread into a slot of its own: a thread's exit code is a DWORD,
     * and on a 64-bit target the loader's HMODULE does not fit (the high half was lost, and the
     * export was then started at an address in nowhere). */
    /* A pointer of the *target*: ULONG_PTR here would be 32 bits from a 32-bit injector into a
     * 64-bit game, and only half of the address would be stored. */
    ULONG_PTR *slot = VirtualAllocEx(proc, NULL, sizeof(UINT64), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!slot) return 0;
    const ULONG_PTR load = (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    UINT64 args[2] = {(UINT64)(ULONG_PTR)remote, (UINT64)(ULONG_PTR)slot};
    BYTE code[160];  // the thunk is ~50 bytes on x86 and ~60 on x64
    size_t n = 0;
    const ULONG_PTR sleep_fn = (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep");
    run_everything_thunk(code, &n, load, rva, sleep_fn);
    void *code_remote = VirtualAllocEx(proc, NULL, sizeof(code), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    ULONG_PTR *args_remote =
        VirtualAllocEx(proc, NULL, sizeof(args), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    UINT64 base = 0;
    if (code_remote && args_remote && WriteProcessMemory(proc, code_remote, code, n, NULL) &&
        WriteProcessMemory(proc, args_remote, args, sizeof(args), NULL)) {
        HANDLE t = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)code_remote, args_remote, 0, NULL);
        if (t) {
            *started = 1;
            /* Wait for the base to appear in the slot rather than for the thread to end: the guard
             * closes the game while the thunk still runs, and the thread then often never ends. The
             * process dying is a reason to stop waiting, not to give up: the export ran by then. */
            for (int i = 0; i < 100 && !base; ++i) {
                Sleep(20);
                if (!ReadProcessMemory(proc, slot, &base, sizeof(base), NULL)) break;
            }
            /* Not 10 s: the guard closes the game while the thunk still runs. A thread that has gone
             * already left its base in the exit code (the low 32 bits — enough to reach the export). */
            const DWORD ended = WaitForSingleObject(t, 4000);
            DWORD exit_code = 0;
            const BOOL got_code = ended == WAIT_OBJECT_0 && GetExitCodeThread(t, &exit_code) && exit_code > 0x10000;
            CloseHandle(t);
            if (!base && !ReadProcessMemory(proc, slot, &base, sizeof(base), NULL)) {
            }
            /* A thread still running has not stored anything yet; the exit code is its base (a
             * module handle is a large number, 1 is just "still running" from some other API). */
            if (!base && got_code) base = exit_code;
        }
    } else {
    }
    if (code_remote) VirtualFreeEx(proc, code_remote, 0, MEM_RELEASE);
    if (args_remote) VirtualFreeEx(proc, args_remote, 0, MEM_RELEASE);
    if (slot) VirtualFreeEx(proc, slot, 0, MEM_RELEASE);
    return (ULONG_PTR)base;
}

static int load_and_run(DWORD pid, const wchar_t *dll) {
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION |
                                  PROCESS_VM_WRITE | PROCESS_VM_READ,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    DWORD size = 0, off = 0;
    BYTE *img = read_image(dll, &size);
    const int exported = img && export_offset(img, size, "MebetMarkerAttach", &off);
    free(img);
    if (!exported) {
        CloseHandle(proc);
        return fail("no MebetMarkerAttach export");
    }
    int started = 0;
    ULONG_PTR base = load_and_start(proc, dll, off, &started);
    if (!base) {
        const DWORD enum_base = module_base(proc, dll);  // a loader that does not answer in the exit code
        if (!enum_base && !started) {
            CloseHandle(proc);
            printf("INJECTOR failed: the library did not load (error %lu)\n", GetLastError());
            return 1;
        }
        /* The thread ran and the export was called in it; the base could not be read back only
         * because the game was already going down. The marker the export prints is the proof. */
        if (!enum_base) {
            CloseHandle(proc);
            printf("INJECTOR manual-run done (the loader and the export ran in one foreign thread)\n");
            return 0;
        }
        base = enum_base;
    }
    /* The export was started by the loading thread itself (the thunk): by the time the loader
     * returns, the guard has usually closed the game already (210 at the moment the image was
     * mapped), and a second CreateRemoteThread then fails with ERROR_ACCESS_DENIED while the
     * process is tearing down. */
    CloseHandle(proc);
    printf("INJECTOR manual-run done (the loader and the export ran in one foreign thread, image %p)\n",
           (void *)base);
    return 0;
}

/* ---- 6. the image mapped from the file by the kernel, no loader -------------------------------- */

/* Every call is made from here, on the target's handle: no code of the injector runs inside the
 * target, so nothing of its imports means anything there. The kernel maps the image from the file
 * and the marker export is called on a thread. Nothing of the loader runs: no module list entry, no
 * load notification. Under WOW64 the same works for a 32-bit target (both sides are the WOW64
 * process's 32-bit address space); on native 32-bit Windows the kernel still maps an x86 image the
 * same way. Nothing in it is architecture-specific — the same view is mapped with the target's own
 * NtMapViewOfSection, whatever host the injector itself was built for. */
static int manual_map(DWORD pid, const wchar_t *dll) {
#if !defined(_M_X64) && !defined(__x86_64__) && !defined(_M_IX86) && !defined(__i386__) && \
    !defined(_M_ARM64) && !defined(__aarch64__)
    (void)pid;
    (void)dll;
    printf("INJECTOR manual-map skipped (unknown host architecture)\n");
    return 3;
#else
    static const ACCESS_MASK section_all = 0x000F001F; /* SECTION_ALL_ACCESS */
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION |
                                  PROCESS_VM_WRITE | PROCESS_VM_READ,
                              FALSE, pid);
    if (!proc) return fail("OpenProcess");
    DWORD size = 0, off = 0;
    BYTE *img = read_image(dll, &size);
    int rc = 1;
    if (!img) {
        CloseHandle(proc);
        return fail("read the dll");
    }
    if (!export_offset(img, size, "MebetMarkerAttach", &off)) {
        fail("no MebetMarkerThread export in the dll");
        goto out;
    }
    {
        NtCreateSectionFn create =
            (NtCreateSectionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateSection");
        NtMapViewOfSectionFn map =
            (NtMapViewOfSectionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtMapViewOfSection");
        if (!create || !map) {
            fail("ntdll section calls missing");
            goto out;
        }
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)img;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(img + dos->e_lfanew);
        /* A reservation of the image's size makes the address space ready and is given back at once,
         * so the view lands in a hole the kernel chooses. */
        void *scratch = VirtualAllocEx(proc, NULL, nt->OptionalHeader.SizeOfImage, MEM_RESERVE, PAGE_NOACCESS);
        if (scratch) VirtualFreeEx(proc, scratch, 0, MEM_RELEASE);
        const HANDLE f =
            CreateFileW(dll, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) {
            fail("open the dll");
            goto out;
        }
        HANDLE section = NULL;
        const LONG made = create(&section, section_all, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f);
        CloseHandle(f);
        if (made || !section) {
            printf("INJECTOR failed: NtCreateSection(SEC_IMAGE) 0x%lx (step 1)\n",
                   (unsigned long)(made & 0xFFFFFFFFu));
            if (section) CloseHandle(section);
            goto out;
        }
        void *base = NULL;
        SIZE_T view = (SIZE_T)nt->OptionalHeader.SizeOfImage; /* exactly the image, or INVALID_VIEW_SIZE */
        const LONG mapped = map(section, proc, &base, 0, 0, NULL, &view, 2 /* ViewUnmap */, 0, PAGE_READONLY);
        CloseHandle(section);
        if (mapped || !base) {
            printf("INJECTOR failed: NtMapViewOfSection 0x%lx (step 2)\n", (unsigned long)(mapped & 0xFFFFFFFFu));
            goto out;
        }
        HANDLE t = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)((BYTE *)base + off), base, 0, NULL);
        if (!t) {
            fail("CreateRemoteThread(marker)");
            goto out;
        }
        /* The marker thread says its line and then stays: a little wait is enough for the line. */
        const DWORD waited = WaitForSingleObject(t, 5000);
        CloseHandle(t);
        (void)waited;
        printf("INJECTOR manual-map done (image mapped from the file by the kernel, no loader)\n");
        rc = 0;
    }
out:
    free(img);
    CloseHandle(proc);
    return rc;
#endif
}

int wmain(int argc, wchar_t **argv) {
    InitializeCriticalSection(&g_log);
    /* Unbuffered: a pipe makes stdout fully buffered, and an injector killed by the harness's timeout
     * then left "(no output)" instead of the line it got to. */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 4) {
        printf("INJECTOR usage: mebet_injector <technique> <pid> <dll>\n");
        return 2;
    }
    const DWORD pid = (DWORD)wcstoul(argv[2], NULL, 10);
    if (!pid) {
        printf("INJECTOR usage: mebet_injector <technique> <pid> <dll>\n");
        return 2;
    }
    const wchar_t *dll = argv[3];
    if (wcscmp(argv[1], L"remote-thread") == 0) return remote_thread(pid, dll);
    if (wcscmp(argv[1], L"hijack") == 0) return hijack(pid, dll);
    if (wcscmp(argv[1], L"hijack-one") == 0) return hijack_one(pid, dll, (DWORD)wcstoul(argv[4], NULL, 10));
    if (wcscmp(argv[1], L"apc") == 0) return apc(pid, dll, 0, 0);
    if (wcscmp(argv[1], L"apc-all") == 0) return apc(pid, dll, 0, 1);
    if (wcscmp(argv[1], L"apc-special") == 0) return apc(pid, dll, 1, 0);
    if (wcscmp(argv[1], L"apc-special-all") == 0) return apc(pid, dll, 1, 1);
    if (wcscmp(argv[1], L"exec-thread") == 0) return exec_thread(pid);
    if (wcscmp(argv[1], L"manual-map") == 0) return manual_map(pid, dll);
    if (wcscmp(argv[1], L"manual-run") == 0) return load_and_run(pid, dll);
    printf("INJECTOR unknown technique\n");
    return 2;
}
