/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 PolitCubes
 *
 * Test fixture for tests/e2e: brings mebet_inject_marker.dll into the harness's own test game
 * process by one technique at a time, so each scenario can show it works without the guard and
 * is caught with it. Built for the test Java's architecture by the harness, run by its probes.
 *
 *   mebet_injector remote-thread <pid> <dll>   VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW)
 *   mebet_injector hijack <pid> <dll>          a sleeping thread's context redirected to LoadLibraryExW
 *   mebet_injector apc <pid> <dll> [tid]       QueueUserAPC(LoadLibraryW) to one thread (classic APC):
 *                                              the given one, else the first that takes it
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
#include <stdarg.h>


/* The section calls, by hand: no nt headers and no ntdll in the import table. */
typedef LONG(NTAPI *NtCreateSectionFn)(HANDLE *, ACCESS_MASK, void *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef LONG(NTAPI *NtMapViewOfSectionFn)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG,
                                          ULONG, ULONG);
typedef LONG(NTAPI *NtUnmapViewOfSectionFn)(HANDLE, PVOID);
typedef LONG(NTAPI *NtQueueApcThreadExFn)(HANDLE, HANDLE, void *, void *, void *, void *);
typedef LONG(NTAPI *NtSetContextThreadFn)(HANDLE, void *);
typedef LONG(NTAPI *NtGetContextThreadFn)(HANDLE, void *);

/* ULONG_PTR, not DWORD: a base on a 64-bit target is 64 bits, and only its "is there one at all"
 * is asked here anyway. */
static ULONG_PTR module_base(HANDLE proc, const wchar_t *dll);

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

static void trace(const char *fmt, ...) {
    if (!getenv("MEBET_SAMPLE")) return;
    FILE *f = fopen("C:\\Users\\Public\\mebet-injector.log", "a");
    if (!f) return;
    va_list a;
    va_start(a, fmt);
    vfprintf(f, fmt, a);
    va_end(a);
    fflush(f);
    fclose(f);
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
 * there the injector stops the thread and puts the found register file back. The flag's address is
 * baked in as a literal, so nothing depends on what the loader left in the argument registers (its
 * own paths run through the KiFastSystemCall thunks, where rcx/x1/ecx are reused). */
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
    s[(*n)++] = 0xF0; /* lock dec dword [edx] */
    s[(*n)++] = 0xFF;
    s[(*n)++] = 0x0A;
    s[(*n)++] = 0xEB; /* jmp $ */
    s[(*n)++] = 0xFE;
#elif defined(_M_ARM64) || defined(__aarch64__)
    /* The literal at #8 must sit 8-aligned (the stub starts 16-aligned) — the word after the jump is
     * a nop, then the quad:
     *   ldr x2, #12 ; ldr w3, [x2] ; sub w3, w3, #1 ; str w3, [x2] ; b . ; nop ; .quad flag
     * Every instruction here is a word and the quad starts at word 4 (16 bytes in). */
    const ULONG_PTR f = flag;
    const unsigned head[] = {0x580000C2u, 0xB9400043u, 0x51000463u, 0xB9000043u, 0x14000000u, 0xD503201Fu,
                             (unsigned)f, (unsigned)(f >> 32)};
    memcpy(s + *n, head, sizeof(head));
    *n += sizeof(head);
#else
#error "unknown architecture"
#endif
}

#if defined(_M_ARM64) || defined(__aarch64__)
/* The arm64 CONTEXT has no segment registers: CONTEXT_SEGMENTS is not even defined for it. The
 * values are the fixed 0x400001 / 0x400002 / 0x400004, not the CONTEXT_ARM64 base an x64 header
 * spells — flags without that base are x64's and NtSetContextThread answers STATUS_INVALID_PARAMETER
 * (87), which is how every arm64 attempt here failed. */
#define CTX_FLAGS (0x400001u | 0x400002u | 0x400004u)
/* Writing back needs the debug registers too: a file read with them unset and written the same way
 * makes the kernel leave whatever the debug-register part held not restored (dr0-dr3 ride in the
 * file, and a thread whose dr7 is not put back is not the thread it was). */
#define CTX_SET_FLAGS (CTX_FLAGS | 0x400008u)
/* The instruction pointer's member name differs and only x86 headers carry SegFs. */
#define CTX_PC(c) ((c).Pc)
#define CTX_FS_FMT " fs=%04X"
#define CTX_FS(c) 0u
#define CTX_SP(c) ((c).Sp)
#define CTX_RCX(c) ((c).X0)
#define CTX_BX(c) ((c).X1)
#elif defined(_M_IX86) || defined(__i386__)
#define CTX_FLAGS (CONTEXT_CONTROL | CONTEXT_SEGMENTS | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#define CTX_SET_FLAGS (CTX_FLAGS | CONTEXT_DEBUG_REGISTERS)
#define CTX_PC(c) ((c).Eip)
#define CTX_FS_FMT " fs=%04X"
#define CTX_FS(c) ((unsigned)(c).SegFs)
#define CTX_SP(c) ((c).Esp)
#define CTX_RCX(c) ((c).Ecx)
#define CTX_BX(c) ((c).Ebx)
#else
#define CTX_FLAGS (CONTEXT_CONTROL | CONTEXT_SEGMENTS | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#define CTX_SET_FLAGS (CTX_FLAGS | CONTEXT_DEBUG_REGISTERS)
#define CTX_PC(c) ((c).Rip)
#define CTX_FS_FMT ""
#define CTX_FS(c) 0
#define CTX_SP(c) ((c).Rsp)
#define CTX_RCX(c) ((c).Rcx)
#define CTX_BX(c) ((c).Rbx)
#endif

#define STUB_LEN 0x80
#define FRAME_LEN 0x20

/* LoadLibraryExW(path, NULL, 0): the same call every other technique of this injector makes — a
 * cheat's way in (no file validation), and the three arguments keep the frame identical between
 * architectures, which one argument would not (only x64 tolerates a missing one for free). */
static ULONG_PTR loader(void) {
#if defined(_M_X64) || defined(__x86_64__)
    return (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
#else
    return (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryExW");
#endif
}

/* The thread cannot be pointed straight at a loader export: its paths run through a jmp to
 * KiFastSystemCall and return into whatever the stack top held. So it enters a small block of our
 * own that does the call properly and then jumps to the stub — the stub is where the loader comes
 * back to, announces and spins, and nothing is ever read off the stack after that. The block also
 * sets what is not an argument this technique uses: rdx/r8 (x64), nothing (x86, cdecl), or the two
 * spare argument registers on arm64.
 *
 * x64:  mov rcx, path ; mov rax, load ; xor edx, edx ; xor r8d, r8d ; sub rsp, 8 ; call rax ;
 *       jmp stub. The path is an immediate, not taken from rcx: a context written to a thread
 *       standing in a syscall (the game's spinner is in NtTestAlert most of the time) sticks, but the
 *       kernel returns into it with sysret, which takes the new rip from rcx — the loader got the
 *       block's own address as the path, found no such file, and the stub reported a call that loaded
 *       nothing ("library not in the list").
 * x86:  mov edi, esp ; mov eax, load ; and esp, -16 ; sub esp, 4 ;
 *       push 0 (dwFlags) ; push 0 (hFile) ; push path ; call eax ; mov esp, edi ; jmp stub
 *       A cdecl call in the thread's own frame: esp is cut to 16 only for the loader and put back
 *       from edi (callee-saved) after it, the cleanup is the caller's `ret`. x86 entry is the one
 *       where the stack has to be right even with no frame above: the JVM sets it up, not us.
 * arm64: ldr x16, =x0_slot ; str x0, [x16] ; ldr x0, =path ; ldr x16, =load ;
 *       mov x1, xzr ; mov x2, xzr ; blr x16 ; b stub ; .quad path, x0_slot, load
 *       The path is a literal, not taken from x0: on arm64 a context written to a thread standing
 *       in a syscall does stick, but the syscall's return puts its status into x0 on top of it (a
 *       JVM thread in Thread.sleep came in with 0x102, STATUS_TIMEOUT, and the loader faulted
 *       reading it as the path). That incoming x0 is kept in the slot first: it is the value the
 *       thread's own code expects when it is put back — the syscall's status if it was caught in
 *       the kernel, its own x0 otherwise. The literals sit 8-aligned (the block starts 16-aligned)
 *       after the code. lr is set by the block's `blr`, so the loader returns into `b stub`.
 * The jump to the stub is always the block's last instruction, so no byte is added between working
 * out a distance and writing it. */
static void redirect_block(BYTE *s, size_t *n, ULONG_PTR load, ULONG_PTR path, ULONG_PTR remote_stub,
                           ULONG_PTR block_remote, ULONG_PTR result, ULONG_PTR x0_slot) {
    (void)x0_slot; /* arm64 only */
    /* Every distance is worked out from the block's own address (`at`), which is given as the
     * target's — the block runs in the target, not here. No new byte is added by the time of each
     * jump, so `*n` at that point is the block's length so far. */
    const ULONG_PTR at = block_remote;
    (void)at; /* only the jumps need it, and arm64 works its own offsets out */
#if defined(_M_X64) || defined(__x86_64__)
    s[(*n)++] = 0x48; /* mov rcx, path */
    s[(*n)++] = 0xB9;
    memcpy(s + *n, &path, 8);
    *n += 8;
    s[(*n)++] = 0x48; /* mov rax, load */
    s[(*n)++] = 0xB8;
    memcpy(s + *n, &load, 8);
    *n += 8;
    s[(*n)++] = 0x31; /* xor edx, edx */
    s[(*n)++] = 0xD2;
    s[(*n)++] = 0x45; /* xor r8d, r8d */
    s[(*n)++] = 0x31;
    s[(*n)++] = 0xC0;
    /* The block is entered as if it had been called (rsp % 16 == 8): the usual `sub rsp, 8` makes
     * the stack 16-aligned for its own `call`. */
    s[(*n)++] = 0x48;
    s[(*n)++] = 0x83;
    s[(*n)++] = 0xEC;
    s[(*n)++] = 0x08;
    s[(*n)++] = 0xFF; /* call rax */
    s[(*n)++] = 0xD0;
    s[(*n)++] = 0x48; /* mov rcx, result ; mov [rcx], rax — the base is kept apart from the stub flags */
    s[(*n)++] = 0xB9;
    memcpy(s + *n, &result, 8);
    *n += 8;
    s[(*n)++] = 0x48;
    s[(*n)++] = 0x89;
    s[(*n)++] = 0x01;
    /* jmp rel32 to the stub: both addresses are in the same view, so the distance is known here.
     * The opcode has not been written yet when this is worked out, so the instruction's next byte is
     * at at+*n+5 (opcode + the four of the operand). */
    long rel = (long)(remote_stub - (at + *n + 5));
    s[(*n)++] = 0xE9;
    memcpy(s + *n, &rel, 4);
    *n += 4;
#elif defined(_M_IX86) || defined(__i386__)
    /* edi keeps the thread's own frame: the loader needs a 16-aligned stack, which the thread's
     * own one is not here, so esp is cut down for the call and put back from edi (a callee-saved
     * register) with `mov esp, edi` right after. Then `add esp, 12` is the cdecl cleanup. */
    s[(*n)++] = 0x89; /* mov edi, esp — edi is callee-saved and the stub never needs the old one */
    s[(*n)++] = 0xE7;
    s[(*n)++] = 0xB8; /* mov eax, load */
    const DWORD load32 = (DWORD)load;
    memcpy(s + *n, &load32, 4);
    *n += 4;
    s[(*n)++] = 0x83; /* and esp, 0xFFFFFFF0 */
    s[(*n)++] = 0xE4;
    s[(*n)++] = 0xF0;
    /* One slot: after the three pushes below esp is 16-aligned at the `call`, so the loader is
     * entered with esp % 16 == 12, as a __stdcall caller leaves it. */
    /* No extra slot: the entry esp is 12 mod 16 already (shape_context took it so), and the three
     * pushes plus the call leave the loader on a 0 stack, which is what it wants here. */
    /* The three arguments, right to left as a __stdcall caller pushes them: dwFlags, hFile, path.
     * The path is an immediate — a thread start leaves no register with it, and the address is
     * known here. */
    s[(*n)++] = 0x6A; /* push 0 */
    s[(*n)++] = 0x00;
    s[(*n)++] = 0x6A; /* push 0 */
    s[(*n)++] = 0x00;
    s[(*n)++] = 0x68;
    const DWORD path32 = (DWORD)path;
    memcpy(s + *n, &path32, 4);
    *n += 4;
    s[(*n)++] = 0xFF; /* call eax */
    s[(*n)++] = 0xD0;
    s[(*n)++] = 0x89; /* mov esp, edi — the thread's frame back */
    s[(*n)++] = 0xFC;
    /* rel8 here, not rel32: the stub is at the section start and the block 0x10 in, so the distance
     * is always within -128. The opcode is not written yet, so the next byte is at at+*n+2. */
    const long rel = (long)(remote_stub - (at + *n + 2));
    if (rel < -128 || rel > 127) return; /* the block's size is fixed; guard the assumption */
    s[(*n)++] = 0xEB;
    s[(*n)++] = (BYTE)rel;
#else
    (void)result;
    unsigned insns[] = {
        0x58000150u, /*  0: ldr x16, #40  (x0_slot) */
        0xF9000200u, /*  4: str x0, [x16] */
        0x580000C0u, /*  8: ldr x0, #24   (path) */
        0x58000130u, /* 12: ldr x16, #36  (load) */
        0xAA1F03E1u, /* 16: mov x1, xzr */
        0xAA1F03E2u, /* 20: mov x2, xzr */
        0xD63F0200u, /* 24: blr x16 */
        0x14000000u, /* 28: b stub — the offset is filled in below */
        (unsigned)path,    (unsigned)(path >> 32),    /* 32 */
        (unsigned)x0_slot, (unsigned)(x0_slot >> 32), /* 40 */
        (unsigned)load,    (unsigned)(load >> 32),    /* 48 */
    };
    /* `b stub` is word 7: its offset counts words from that address. */
    const long words = (long)(remote_stub - (at + 4 * 7)) / 4;
    insns[7] = 0x14000000u | ((unsigned)words & 0x03FFFFFFu);
    memcpy(s + *n, insns, sizeof(insns));
    *n += sizeof(insns);
#endif
}

/* The context the thread will run with: the block, the path and an entry stack. The block is the
 * first thing run; it calls the loader and jumps to the stub, which spins there for the injector.
 *
 * The stack is the section's own and 16-aligned at the block's entry: on x64 the entry must look
 * like a `call` (rsp % 16 == 8), so a `ret` — what a thread start is — takes the eight off by hand
 * and the block's own `call` presses another eight in. On x86 and arm64 the thread start uses no
 * stack at all (`eip` / `pc` set, not a far `ret`). */
static void shape_context(CONTEXT *c, ULONG_PTR remote_stack, void *block, void *path) {
    (void)path;
    c->ContextFlags = CTX_FLAGS;
#if defined(_M_X64) || defined(__x86_64__)
    c->Rip = (DWORD64)(ULONG_PTR)block; /* the path: an immediate in the block (redirect_block) */
    c->Rsp = (DWORD64)remote_stack - 8; /* the far  off it starts the loader */
#elif defined(_M_IX86) || defined(__i386__)
    /* esp stays on the thread's own stack, only taken a few slots below its current value: on a
     * private (section) stack the loader does not run in any configuration tried, on its own it
     * does. Taken to a 16-aligned address: the block's three pushes and its call start the loader
     * at a 0 stack (a 12 there faults). */
    c->Esp = (DWORD)(((ULONG_PTR)c->Esp & ~(ULONG_PTR)0x3)) - 0x400; /* a page of room below the
                                          * thread's own frames: the loader needs far more than the
                                          * few slots a context save sits on */
    c->Eip = (DWORD)(ULONG_PTR)block;
    (void)remote_stack;
#else
    /* x0 stays the thread's own: the block takes the path from its literal and keeps the x0 it comes
     * in with for the restore (see redirect_block). */
    c->Pc = (DWORD64)(ULONG_PTR)block;
    c->Sp = (DWORD64)remote_stack;
#endif
}

/* The section with the block, the stub, the path and the flag, mapped into this process and the
 * target: every value the target needs is known before a byte is written there. */
typedef struct HijackCtx {
    HANDLE proc, section;
    BYTE *own, *remote, *remote_stack;
    SIZE_T block_off, path_off, flag_off, stack_size, result_off;
    SIZE_T total; /* the view's size in the target: a pc inside [remote, remote + total) is ours */
    SIZE_T x0_off; /* arm64: the x0 the thread entered the block with, given back at the restore */
    int pass; /* which pass of hijack() is running: try_thread is looser once the early ones are done */
    BYTE *stack_base;  /* arm64: the call's own stack in the target, never freed (see hijack_setup) */
    SIZE_T stack_alloc;
    int in_flight; /* a thread was left inside the call: the target's view must stay mapped */
} HijackCtx;

static int hijack_setup(HijackCtx *h, HANDLE proc, const wchar_t *dll) {
    const SIZE_T path_bytes = (wcslen(dll) + 1) * sizeof(wchar_t);
    /* The stub is at the section start (nothing jumps to it from outside, so it may sit at offset
     * 0); the block follows 16-aligned, since the thread is entered there and on arm64 its literal
     * is loaded from an aligned address. */
    h->block_off = 0x40; /* clear of the stub and its room: the stub is the last thing written below */
    h->path_off = h->block_off + 0x40;
    h->flag_off = h->path_off + path_bytes;
    h->result_off = (h->flag_off + 16 + 0xF) & ~(SIZE_T)0xF;
    h->x0_off = h->result_off + 16;
    const SIZE_T pages = (h->x0_off + 16 + 0xFFF) & ~(SIZE_T)0xFFF;
    /* The stack for the call goes at the end of the section: the call itself may push below it, so
     * several pages are kept free under the entry point. */
    h->stack_size = 0x4000;
    const SIZE_T total = pages + h->stack_size;
    h->total = total;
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
    /* The stub sits at the section start: it needs no jump of its own and every jump to it is a
     * short, known distance. */
    size_t sn = 0;
    stub_bytes(h->own, &sn, (ULONG_PTR)(h->remote + h->flag_off));
    /* The block is built last, once the path and the flag are placed: it carries their addresses and
     * jumps to the stub and to the loader. */
    if (sn > h->block_off) return fail("the stub overran its room");
    memcpy(h->own + h->path_off, dll, path_bytes);
    size_t bn = 0;
    const ULONG_PTR load = loader();
    redirect_block(h->own + h->block_off, &bn, load, (ULONG_PTR)(h->remote + h->path_off),
                   (ULONG_PTR)h->remote /* the stub */, (ULONG_PTR)(h->remote + h->block_off),
                   (ULONG_PTR)(h->remote + h->result_off), (ULONG_PTR)(h->remote + h->x0_off));
    if (bn > h->path_off - h->block_off) return fail("the block overran its room");
    /* The entry stack: near the end of the last page and 16-aligned; shape_context takes what each
     * architecture's entry needs off it. */
    h->remote_stack = (BYTE *)(((ULONG_PTR)(h->remote + total - 0x100)) & ~(ULONG_PTR)0xF);
#if defined(_M_ARM64) || defined(__aarch64__)
    /* arm64: the stack is memory of its own — 1 MB, read-write, never executable, top-down — not the
     * 16 KB at the end of the section. Under the guard the loader runs the library's trust check on
     * this stack, which goes deeper than 16 KB on arm64, and past the end of the section there is no
     * guard page; and the guard stops foreign executable memory by making it read-only, which took the
     * stack in the section with it. Either way the thread had no writable stack, the fault could not
     * be dispatched, and the kernel ended the game with 0xC0000005 (no report, no dump) instead of the
     * guard closing it with its own code. Never freed: a thread the guard parks may sit on it. */
    h->stack_alloc = 0x100000;
    h->stack_base =
        VirtualAllocEx(proc, NULL, h->stack_alloc, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
    if (!h->stack_base) return fail("VirtualAllocEx(stack)");
    h->remote_stack = (BYTE *)(((ULONG_PTR)(h->stack_base + h->stack_alloc - 0x100)) & ~(ULONG_PTR)0xF);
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

/* Run the loader on one thread and put it back: true when the call came back through the stub. */
static int try_thread(HijackCtx *h, DWORD tid, int moved, int strict) {
    trace("try tid=%lu|", (unsigned long)tid);
    /* Not THREAD_ALL_ACCESS: most threads of a JVM do not grant it, and OpenThread failed with
     * ERROR_INVALID_PARAMETER (87) on nearly every one of them. The rights used here are these. */
    HANDLE t = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                          FALSE, tid);
    if (!t) return 0;
    volatile LONG *flag = (volatile LONG *)(h->own + h->flag_off);
    InterlockedExchange(flag, 1);
    CONTEXT found;
    memset(&found, 0, sizeof(found));
    found.ContextFlags = CTX_SET_FLAGS;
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
    /* Inside the kernel: the context will be thrown away, so skip — unless the thread is the game's
     * busy spinner, which stands in user code but where it explicitly asks not to be cut (see the
     * `busy` action: a `spin_probe` loop around a `NtTestAlert` call, chosen by the JVM on x64 too).
     *
     * A `Sleep` inside ntdll is not the only case and not the one to insist on: the JVM parks every
     * thread in a wait, and on a machine without a spinner (plain `action: none`) ntdll is where all
     * of them are all the time. The passes of hijack() are what pick the moment; a thread caught in
     * ntdll is let through once every pass has run a few times, so a game without a spinner still
     * has an attempt rather than a guaranteed failure. */
    const int loose = h->pass > 8;
    if (!loose && h->pass && ntdll_lo && caught >= ntdll_lo && caught < ntdll_lo + 0x200000) {
        ResumeToRun(t);
        CloseHandle(t);
        return 0;
    }
    CONTEXT start = found;
    /* The pointers are the *remote* ones: the loader runs in the target, where our own copy of the
     * section does not exist (a local pointer there is a fault, and the stub is never reached). */
#if defined(_M_IX86) || defined(__i386__)
    start.Ebx = 0; /* the TEB is unknown yet; the block reads it from fs:[0x18] itself */
#endif
    shape_context(&start, (ULONG_PTR)h->remote_stack, h->remote + h->block_off, h->remote + h->path_off);
#if defined(_M_X64) || defined(__x86_64__)
    { /* the far  reads its address here: the stub; the block (jumping to it) is what the
       * hijack actually runs, so the return lands in the spin the injector waits for */
        const ULONG_PTR was = (ULONG_PTR)h->remote + h->block_off;
        (void)was;
        ULONG_PTR ret_at = (ULONG_PTR)h->remote_stack - 8;
        ULONG_PTR there = (ULONG_PTR)h->remote;
        WriteProcessMemory(h->proc, (void *)ret_at, &there, 8, NULL);
    }
#endif
    {
        FILETIME c, e, k, u;
        GetThreadTimes(t, &c, &e, &k, &u);
        printf("INJECTOR sample: k=%lu u=%lu\n", k.dwLowDateTime, u.dwLowDateTime);
    }
    CONTEXT after = found;
    NtSetContextThreadFn nt_set = (NtSetContextThreadFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                                               "NtSetContextThread");
    start.ContextFlags = CTX_SET_FLAGS;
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
    /* Not one instruction of the block run: the pc is exactly the entry that was written. The thread
     * still stands in its wait with the written context pending (a 32-bit thread on WOW64, and an
     * arm64 thread, keep it and take it when the wait ends) — it is not "in the loader" although its
     * sp is on our stack already, and waiting for it is pointless: it may wake only when the game
     * ends. On arm64 that wait marked it in flight; it then ran the block at the JVM's shutdown, the
     * library loaded after "TARGET exit" and the game ended with 1 (CI). */
    int pending = 0;
    if (!reached) {
        CONTEXT now;
        memset(&now, 0, sizeof(now));
        now.ContextFlags = CTX_FLAGS;
        pending = GetThreadContext(t, &now) && (ULONG_PTR)CTX_PC(now) == (ULONG_PTR)(h->remote + h->block_off);
    }
    if (!reached && !pending && h->stack_base) {
        /* Its stack pointer still on our stack: the thread took the call and is inside the loader,
         * which is slow when the guard checks the library. Rewinding it there leaves the loader lock
         * held and unmapping the section takes its code away; waited for until the call comes back or
         * the game ends (the guard's close), and then the section is left mapped. */
        CONTEXT now;
        memset(&now, 0, sizeof(now));
        now.ContextFlags = CTX_FLAGS;
        const ULONG_PTR sp = GetThreadContext(t, &now) ? (ULONG_PTR)CTX_SP(now) : 0;
        if (sp >= (ULONG_PTR)h->stack_base && sp < (ULONG_PTR)h->stack_base + h->stack_alloc) {
            ResumeThread(t);
            DWORD code = STILL_ACTIVE;
            const DWORD long_end = GetTickCount() + 25000;
            while (*flag && GetTickCount() < long_end &&
                   (!GetExitCodeProcess(h->proc, &code) || code == STILL_ACTIVE))
                Sleep(20);
            reached = *flag == 0;
            if (!reached) {
                h->in_flight = 1;
                CloseHandle(t);
                printf("INJECTOR try %lu: took the call, it did not come back\n", (unsigned long)tid);
                return 2;
            }
            SuspendThread(t);
        }
    }
    /* The context is put back *first*, while the stub is still being spun in and the target and the
     * injector are certainly alive; only then is anything asked of the target. A `GetThreadContext`
     * taken before the restore leaves the target before the work is done, and a target that is
     * going down (the guard's close of a game) cost the attempt its restore otherwise. */
    BOOL restored = 0;
    if (reached) {
#if defined(_M_ARM64) || defined(__aarch64__)
        /* x0 as the block found it: for a thread caught in a syscall that is the syscall's status,
         * which the found file (read while it was still in the kernel) does not hold. */
        after.X0 = *(volatile DWORD64 *)(h->own + h->x0_off);
#endif
        restored = SetThreadContext(t, &after) != 0;
    } else {
        CONTEXT live;
        memset(&live, 0, sizeof(live));
        live.ContextFlags = CTX_SET_FLAGS;
        restored = GetThreadContext(t, &live) != 0;
        const ULONG_PTR live_pc = restored ? (ULONG_PTR)CTX_PC(live) : 0;
        if (restored && (pending || (live_pc >= (ULONG_PTR)h->remote && live_pc < (ULONG_PTR)h->remote + h->total))) {
            /* The written context is still there, waiting: a 32-bit thread on WOW64 keeps a context
             * set while it stands in a wait and takes it when the wait ends — nothing was thrown
             * away, and the thread has not run one instruction since it was found. The found file
             * goes back whole. Left pointing into the section, such a thread woke at the JVM's
             * shutdown into a view already unmapped, and the game died with 0xC0000005 after
             * "TARGET exit" (x86, the admin injector that tried many threads). */
            found.ContextFlags = CTX_SET_FLAGS;
            restored = SetThreadContext(t, &found) != 0;
        } else if (restored) {
            /* It stayed in its syscall and ran on past the found point: the found file would rewind
             * live work, so only rsp goes back — its own frame is still where it was, untouched. */
#if defined(_M_X64) || defined(__x86_64__)
            live.Rsp = (DWORD64)(ULONG_PTR)found.Rsp;
#elif defined(_M_IX86) || defined(__i386__)
            live.Esp = (DWORD)found.Esp;
#else
            live.Sp = (DWORD64)(ULONG_PTR)found.Sp;
            live.Lr = (DWORD64)(ULONG_PTR)found.Lr;
#endif
            restored = SetThreadContext(t, &live) != 0;
        }
    }
    ResumeToRun(t);
    CloseHandle(t);
    /* The attempt's own trace, one line: which thread, whether the loader got back and whether the
     * found state was put back. A `reached=0` here is a skip (the context went with the syscall), not
     * a failure. */
    printf("INJECTOR try %lu: reached=%d restored=%d\n", (unsigned long)tid, reached, restored);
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
    const int setup = hijack_setup(&h, proc, dll);
    CloseHandle(proc);
    if (setup) return 1;
    const int ok = try_thread(&h, tid, 1, 1);
    hijack_teardown(&h);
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
        h.pass = pass;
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

/* only_tid: queue to that thread alone (the game's alertable one, which the game names itself);
 * 0 for the first thread that takes it, or every thread with `all`. */
static int apc(DWORD pid, const wchar_t *dll, int special, int all, DWORD only_tid) {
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
    void *load = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    /* Both kinds queue the loader itself, on a fresh thread snapshot, one thread at a time. */
    void *entry = load;
    const ULONG_PTR arg = (ULONG_PTR)remote;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te = {sizeof(te)};
    int queued = 0;
    LONG last = 0;
    for (BOOL ok = Thread32First(snap, &te); ok && (all || !queued); ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid) continue;
        if (only_tid && te.th32ThreadID != only_tid) continue;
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

static ULONG_PTR module_base(HANDLE proc, const wchar_t *dll) {
    HMODULE mods[2048];
    DWORD needed = 0;
    const wchar_t *name = wcsrchr(dll, L'\\') ? wcsrchr(dll, L'\\') + 1 : dll;
    if (!EnumProcessModulesEx(proc, mods, sizeof(mods), &needed, 3)) return 0;
    WCHAR got[64];
    for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i)
        if (GetModuleBaseNameW(proc, mods[i], got, 64) && _wcsicmp(got, name) == 0) return (ULONG_PTR)mods[i];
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
static void run_everything_thunk(BYTE *b, size_t *n, ULONG_PTR load, DWORD rva, ULONG_PTR sleep_fn, ULONG_PTR path, ULONG_PTR slot_remote) {
    const ULONG_PTR path_imm = path, slot_imm = slot_remote;
    (void)path_imm; (void)slot_imm; /* x86 and x64 read them; arm64 keeps ABI from the context */

    const DWORD three_hundred = 300;
    (void)three_hundred; /* arm64 sets 300 as an immediate */
#if defined(_M_X64) || defined(__x86_64__)
    /* As on x86 (see below): a deoptimized TEB has fs:[0] and fs:[0x18] zero, and the loader reads
     * fs:[0] (the TLS array) — put the TEB's own address there first, from gs:[0x30], where the TEB
     * is on x64, and from rbx it goes back at the end. */
    b[(*n)++] = 0x53; /* push rbx */
    b[(*n)++] = 0x48; /* mov rbx, slot_imm — nothing of the thread's registers is read */
    b[(*n)++] = 0xBB;
    memcpy(b + *n, &slot_imm, 8);
    *n += 8;
    b[(*n)++] = 0x48; /* mov rcx, path_imm */
    b[(*n)++] = 0xB9;
    memcpy(b + *n, &path_imm, 8);
    *n += 8;
    b[(*n)++] = 0x48; /* mov rax, load */
    b[(*n)++] = 0xB8;
    memcpy(b + *n, &load, 8);
    *n += 8;
    /* LoadLibraryExW(path, NULL, 0), not LoadLibraryW(path): the loader thunks call through a jmp to
     * KiFastSystemCall and read past the argument list, the Ex form is what every other technique here
     * calls and takes the same three slots. */
    b[(*n)++] = 0x31; /* xor edx, edx */
    b[(*n)++] = 0xD2;
    b[(*n)++] = 0x45; /* xor r8d, r8d */
    b[(*n)++] = 0x31;
    b[(*n)++] = 0xC0;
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
    /* The TEB is repaired first. A thread created on Windows 11 22H2+ (the JVM parks its own) has a
     * "deoptimized" TEB until its first debug exception: fs:[0] — the TLS array the loader reads —
     * is zero, and the loader takes an access violation on it. fs:[0x18] is the TEB's own address;
     * that is what the kernel's instrumentation writes, and the thread's original value is put back
     * at the end (0 on such a thread). ebx holds the TEB all along, so it is never the slot. esi the
     * path and edi the slot, both callee-saved so no loader disturbs them.
     *
     * Every call here is __stdcall: the arguments go on the stack and the callee takes them back off
     * (LoadLibraryExW `ret 12`, Sleep and the export `ret 4`). Sleep's 300 once went in ecx, and
     * Sleep then slept for whatever was on the stack — the return address, days — so the export
     * never ran while the injector had the base and said "done".
     *
     * eip was set straight (no RtlUserThreadStart under it): [esp] is the `jmp $` at the block's end,
     * [esp+4] the args block. There is nothing to return to, so the thread ends itself — ExitThread
     * with the base as its exit code, which load_and_start reads when the slot is gone. */
    b[(*n)++] = 0x64; /* mov ebx, fs:[0x18] — the TEB */
    b[(*n)++] = 0x8B;
    b[(*n)++] = 0x1D;
    b[(*n)++] = 0x18; b[(*n)++] = 0; b[(*n)++] = 0; b[(*n)++] = 0;
    b[(*n)++] = 0x64; /* mov fs:[0], ebx */
    b[(*n)++] = 0x89;
    b[(*n)++] = 0x1D;
    b[(*n)++] = 0; b[(*n)++] = 0; b[(*n)++] = 0; b[(*n)++] = 0;
    b[(*n)++] = 0xBF; /* mov edi, slot */
    { const DWORD es = (DWORD)(ULONG_PTR)slot_remote; memcpy(b + *n, &es, 4); *n += 4; }
    b[(*n)++] = 0xBE; /* mov esi, path — baked in, no args block on this path */
    { const DWORD ep = (DWORD)(ULONG_PTR)path; memcpy(b + *n, &ep, 4); *n += 4; }
    b[(*n)++] = 0xB8; /* mov eax, load */
    { const DWORD ld = (DWORD)load; memcpy(b + *n, &ld, 4); *n += 4; }
    /* LoadLibraryExW(path, NULL, 0) is __stdcall on every build: the arguments go right to left and
     * the callee takes the three slots back off (`ret 12`), so nothing is cleaned here. */
    b[(*n)++] = 0x6A; /* push 0 (dwFlags) */
    b[(*n)++] = 0x00;
    b[(*n)++] = 0x6A; /* push 0 (hFile) */
    b[(*n)++] = 0x00;
    b[(*n)++] = 0x56; /* push esi (path) */
    b[(*n)++] = 0xFF; /* call eax */
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0x89; /* mov [edi], eax — the base */
    b[(*n)++] = 0x07;
    b[(*n)++] = 0x68; /* push 300 — Sleep's argument, on the stack (its `ret 4` takes it) */
    memcpy(b + *n, &three_hundred, 4);
    *n += 4;
    b[(*n)++] = 0xB8; /* mov eax, sleep */
    const DWORD sleep32 = (DWORD)sleep_fn;
    memcpy(b + *n, &sleep32, 4);
    *n += 4;
    b[(*n)++] = 0xFF; /* call eax */
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0x8B; /* mov eax, [edi] — the base; a loader that failed gives NULL */
    b[(*n)++] = 0x07;
    b[(*n)++] = 0x85; /* test eax, eax */
    b[(*n)++] = 0xC0;
    b[(*n)++] = 0x74; /* je — nothing loaded, no export */
    const size_t skip32 = *n;
    b[(*n)++] = 0;
    b[(*n)++] = 0x50; /* push eax — the export's argument (its `ret 4` takes it) */
    b[(*n)++] = 0x05; /* add eax, rva */
    memcpy(b + *n, &rva, 4);
    *n += 4;
    b[(*n)++] = 0xFF; /* call eax */
    b[(*n)++] = 0xD0;
    b[skip32] = (BYTE)(*n - skip32 - 1);
    b[(*n)++] = 0xFF; /* push dword [edi] — the base, the thread's exit code */
    b[(*n)++] = 0x37;
    b[(*n)++] = 0xB8; /* mov eax, ExitThread ; call eax — never comes back */
    const DWORD exit32 = (DWORD)(ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ExitThread");
    memcpy(b + *n, &exit32, 4);
    *n += 4;
    b[(*n)++] = 0xFF;
    b[(*n)++] = 0xD0;
    b[(*n)++] = 0xEB; /* jmp $ — where [esp] points (load_and_start); never reached */
    b[(*n)++] = 0xFE;
#else
    /* arm64, the thread's argument in x0 (the args block: [path, slot]). x19/x20 are callee-saved, so
     * the args block and the base survive both calls; lr is saved, so `ret` goes back to the thread's
     * start. Both addresses are literals after the code, never between instructions. The previous
     * version called the loader with x0 = the args block (not the path), used x3/x4/lr after calls
     * that clobber them, passed Sleep its argument in x1 and called the image base instead of the
     * export — the library never loaded and the thread faulted.
     *   00 stp x29, x30, [sp, #-32]!     04 stp x19, x20, [sp, #16]
     *   08 mov x19, x0                   0c ldr x0, [x19]           the path
     *   10 mov x1, xzr ; 14 mov x2, xzr  LoadLibraryExW(path, NULL, 0)
     *   18 ldr x16, load ; 1c blr x16    20 ldr x1, [x19, #8]       the slot
     *   24 str x0, [x1]                  28 mov x20, x0             the base
     *   2c mov w0, #300 ; 30 ldr x16, sleep ; 34 blr x16
     *   38 cbz x20, 50                   nothing loaded: done
     *   3c mov x0, x20                   the export's argument
     *   40 movz/movk w9, rva ; 48 add x9, x20, x9 ; 4c blr x9
     *   50 mov x0, x20 ; ldp x19, x20, [sp, #16] ; ldp x29, x30, [sp], #32 ; ret
     *   60 .quad load ; 68 .quad sleep
     * The hold lets the marker be printed before the guard's close takes the process down. */
    const unsigned insns[] = {
        0xA9BE7BFDu, 0xA90153F3u, 0xAA0003F3u, 0xF9400260u, 0xAA1F03E1u, 0xAA1F03E2u,
        0x58000250u, 0xD63F0200u, 0xF9400661u, 0xF9000020u, 0xAA0003F4u, 0x52802580u,
        0x580001D0u, 0xD63F0200u, 0xB40000D4u, 0xAA1403E0u,
        0x52800009u | ((rva & 0xFFFFu) << 5), 0x72A00009u | ((rva >> 16) << 5),
        0x8B090289u, 0xD63F0120u, 0xAA1403E0u, 0xA94153F3u, 0xA8C27BFDu, 0xD65F03C0u};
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
    /* Zeroed once here: a fresh page arrives zeroed, but the read-back below is "the thread wrote
     * a base", and the page is not re-allocated if `VirtualAllocEx` ever hands an old one over. */
    {
        const UINT64 zero = 0;
        WriteProcessMemory(proc, slot, &zero, sizeof(zero), NULL);
    }
    const ULONG_PTR load = (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryExW");
    UINT64 args[2] = {(UINT64)(ULONG_PTR)remote, (UINT64)(ULONG_PTR)slot};
    BYTE code[192]; /* ~60-72 bytes on x86/x64 and ~100 on arm64; the size is checked below */
    size_t n = 0;
    const ULONG_PTR sleep_fn = (ULONG_PTR)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep");
    if (getenv("MEBET_EX_ONLY")) {
#if defined(_M_X64) || defined(__x86_64__)
        /* mov rcx, remote (the path, as the thread's argument) ; mov rax, load ; jmp rax */
        const DWORD uninlined = 0;
        (void)uninlined;
        code[n++] = 0x48; code[n++] = 0xB9;
        memcpy(code + n, remote, 8); n += 8;
        code[n++] = 0x48; code[n++] = 0xB8;
        memcpy(code + n, &load, 8); n += 8;
        code[n++] = 0xFF; code[n++] = 0xE0;
#else
        /* The loader walks fs:[0] (the TLS array), which is zero on a thread the JVM created on
         * Windows 11 22H2+ (a deoptimized TEB): put the TEB's own address there first. Then
         * push remote (path) ; mov eax, load ; jmp eax. */
        code[n++] = 0x64; code[n++] = 0x8B; code[n++] = 0x1D; code[n++] = 0x18; code[n++] = 0; code[n++] = 0; code[n++] = 0;
        code[n++] = 0x64; code[n++] = 0x89; code[n++] = 0x1D; code[n++] = 0; code[n++] = 0; code[n++] = 0; code[n++] = 0;
        /* __stdcall pushes right to left: push 0 (dwFlags), push 0 (hFile), push path, then the
         * loader itself. LoadLibraryExW's own `ret 12` takes the three back off, so nothing is
         * cleaned here. */
        code[n++] = 0x6A; code[n++] = 0x00;
        code[n++] = 0x6A; code[n++] = 0x00;
        code[n++] = 0x68;
        const DWORD r32 = (DWORD)(ULONG_PTR)remote;
        memcpy(code + n, &r32, 4); n += 4;
        code[n++] = 0xB8;
        const DWORD l32 = (DWORD)load;
        memcpy(code + n, &l32, 4); n += 4;
        code[n++] = 0xFF; code[n++] = 0xE0;
#endif
    } else {
        run_everything_thunk(code, &n, load, rva, sleep_fn, (ULONG_PTR)remote, (ULONG_PTR)slot);
    }
    if (n > sizeof(code)) return 0; /* a thunk that outgrew its buffer would be cut off silently */
    void *code_remote = VirtualAllocEx(proc, NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    ULONG_PTR *args_remote =
        VirtualAllocEx(proc, NULL, sizeof(args), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    trace("manual-run: args=%p code=%p n=%zu load=%p\n", args_remote, code_remote, n, (void *)load);
    if (getenv("MEBET_SAMPLE")) {
        char hex[3 * 128 + 1] = {0};
        for (size_t i = 0; i < n && i < 128; ++i) _snprintf(hex + 3 * i, 4, "%02X ", code[i]);
    }
    UINT64 base = 0;
    if (code_remote && args_remote && WriteProcessMemory(proc, code_remote, code, n, NULL) &&
        WriteProcessMemory(proc, args_remote, args, sizeof(args), NULL)) {
#if defined(_M_IX86) || defined(__i386__)
        /* The thread is made suspended on the block with the args block handed in the Win32 way, then
         * re-pointed at the very same place with the thread's *own* stack: on this ABI the loader runs
         * on the own stack of a used thread but faults on a fresh one, and the args block has to be
         * where the block reads it — at [esp + 4], which a plain CreateRemoteThread sets up. */
        HANDLE t = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)code_remote, args_remote,
                                      CREATE_SUSPENDED, NULL);
        if (t) {
            CONTEXT c;
            memset(&c, 0, sizeof(c));
            c.ContextFlags = CTX_FLAGS;
            if (GetThreadContext(t, &c)) {
                const ULONG_PTR sp = (((ULONG_PTR)c.Esp & ~(ULONG_PTR)0xF)) - 8; /* 16-aligned, as when the probe won */
                ULONG_PTR ret = (ULONG_PTR)code_remote + n - 2; /* the block ends with `jmp $` — that is the return */
                WriteProcessMemory(proc, (void *)sp, &ret, 4, NULL);           /* [esp]: a return address */
                WriteProcessMemory(proc, (void *)(sp + 4), &args_remote, 4, NULL); /* [esp+4]: the args */
                c.Esp = (DWORD)sp;
                c.Ebx = 0; /* the block reads the TEB from fs:[0x18] itself */
                c.Eip = (DWORD)(ULONG_PTR)code_remote;
                SetThreadContext(t, &c);
            }
            ResumeThread(t);
        }
#else
        HANDLE t = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)code_remote, args_remote, 0, NULL);
#endif
        trace("manual-run: thread %p err %lu\n", t, GetLastError());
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
            CONTEXT tc;
            memset(&tc, 0, sizeof(tc));
            tc.ContextFlags = CTX_FLAGS;
            const BOOL g = GetThreadContext(t, &tc);
            trace("manual-run: ended=%lu exit=%lu base=%p got=%d pc=%p" CTX_FS_FMT "\n", (unsigned long)ended,
                  (unsigned long)exit_code, (void *)(ULONG_PTR)base, g, (void *)(ULONG_PTR)CTX_PC(tc), CTX_FS(tc));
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
        const ULONG_PTR enum_base = module_base(proc, dll);  // an exit code that was not readable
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
        /* The marker says its line at once and then stays in it; the small hold lets the line out
         * before the guard's close of the game takes the process down. The image is never unmapped:
         * the thread stays on it. */
        const DWORD waited = WaitForSingleObject(t, 300);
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
    trace("start argc=%d\n", argc);
    InitializeCriticalSection(&g_log);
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
    const DWORD tid_arg = argc > 4 ? (DWORD)wcstoul(argv[4], NULL, 10) : 0; /* hijack-one, apc */
    if (wcscmp(argv[1], L"remote-thread") == 0) return remote_thread(pid, dll);
    if (wcscmp(argv[1], L"hijack") == 0) return hijack(pid, dll);
    if (wcscmp(argv[1], L"hijack-one") == 0) return hijack_one(pid, dll, tid_arg);
    if (wcscmp(argv[1], L"apc") == 0) return apc(pid, dll, 0, 0, tid_arg);
    if (wcscmp(argv[1], L"apc-all") == 0) return apc(pid, dll, 0, 1, 0);
    if (wcscmp(argv[1], L"apc-special") == 0) return apc(pid, dll, 1, 0, 0);
    if (wcscmp(argv[1], L"apc-special-all") == 0) return apc(pid, dll, 1, 1, 0);
    if (wcscmp(argv[1], L"exec-thread") == 0) return exec_thread(pid);
    if (wcscmp(argv[1], L"manual-map") == 0) return manual_map(pid, dll);
    if (wcscmp(argv[1], L"manual-run") == 0) return load_and_run(pid, dll);
    printf("INJECTOR unknown technique\n");
    return 2;
}
