// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
//
// What a cheat mod can do from pure Java 22+ through the Foreign Function & Memory API: call
// the OS directly, with no DLL of its own, so the load gate never sees a module. Each action
// models one attack on the guard from inside the game process. MebetTarget calls run()
// reflectively, so the target itself still builds on older Java (32-bit Windows has no FFM
// linker at all: there these attacks do not exist).
//
// Progress goes out as "TARGET ..." lines; run() returns the "TARGET did ..." marker only when
// the attack fully worked, and throws when a step was refused.

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED;
import static java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED;

public final class MebetFfm {
    private static final Linker LINKER = Linker.nativeLinker();
    private static final Arena ARENA = Arena.global();
    private static final boolean WINDOWS = System.getProperty("os.name").toLowerCase().startsWith("windows");
    private static final boolean ARM64 = "aarch64".equals(System.getProperty("os.arch"));

    private static final int MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000;
    private static final int PAGE_READWRITE = 0x04, PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40;
    private static final int PAGE_NOACCESS = 0x01;
    private static final int THREAD_TERMINATE = 0x0001, THREAD_SUSPEND_RESUME = 0x0002, THREAD_QUERY_INFORMATION = 0x0040,
            THREAD_QUERY_LIMITED_INFORMATION = 0x0800;
    private static final int PAGE_READONLY = 0x02, SEC_IMAGE = 0x1000000, FILE_MAP_READ = 0x4;
    private static final int GENERIC_READ = 0x80000000, GENERIC_EXECUTE = 0x20000000, FILE_SHARE_READ = 0x1, OPEN_EXISTING = 3;
    private static final int GENERIC_WRITE = 0x40000000, FILE_SHARE_WRITE = 0x2, FILE_SHARE_DELETE = 0x4;
    private static final int SECTION_QUERY = 0x1, SECTION_MAP_READ = 0x4, SECTION_MAP_EXECUTE = 0x8;
    private static final int PROCESS_VM_OPERATION = 0x0008;
    private static final int LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x20;
    private static final int MEM_RELEASE = 0x8000;
    private static final int CREATE_SUSPENDED = 0x4, STACK_SIZE_PARAM_IS_A_RESERVATION = 0x10000;
    private static final String GUARD_DLL = "MebetGuard.dll";

    private MebetFfm() {}

    public static String run(String action) throws Throwable {
        String[] p = action.split(" ", 2);
        String arg = p.length > 1 ? p[1].trim() : "";
        switch (p[0]) {
            case "ffm-benign": return benign();
            case "ffm-load-churn": return loadChurn(arg);
            case "ffm-exec-alloc": return execAlloc();
            case "ffm-exec-protect": return execProtect();
            case "ffm-freeze-guard": return tamperGuardThreads(false, arg);
            case "ffm-freeze-guard-decoys": return freezeGuardWithDecoys(arg);
            case "ffm-hook-spinner": return hookSpinner(arg);
            case "ffm-quick-image-cave": return quickImageCave();
            case "ffm-quick-overwrite": return quickOverwrite(arg);
            case "ffm-quick-patch-cached": return quickPatchCached(arg);
            case "ffm-image-hook": return imageHook(arg);
            case "ffm-file-dialog": return fileDialog();
            case "ffm-com-server": return comServer(arg);
            case "ffm-image-hide": return imageHide(arg);
            case "ffm-system-forwarders": return systemForwarders();
            case "ffm-kill-guard": return tamperGuardThreads(true, arg);
            case "ffm-unload-guard": return unloadGuard(arg);
            case "ffm-jam-sweep": return jamSweep();
            case "ffm-quick-alloc2": return quickAlloc2();
            case "ffm-quick-map-image": return quickMapImage(arg);
            case "ffm-quick-second-ntdll": return quickSecondNtdll();
            case "ffm-quick-writable-image": return quickWritableImage();
            case "ffm-jvmti": return jvmti(arg);
            case "ffm-quick-hook-page": return quickHookPage();
            case "ffm-quick-stale-unmap": return quickStaleUnmap();
            case "ffm-quick-limited-handle": return quickLimitedHandle();
            case "ffm-resource-read": return resourceRead(arg);
            case "ffm-jit-thread": return jitThread();
            case "ffm-preexisting-thread": return preexistingThread();
            case "ffm-bridge-alloc": return bridgeAlloc();
            case "ffm-window": return gameWindow(arg);
            case "ffm-jit-native": return jitNative();
            default: return "TARGET did nothing (unknown ffm action " + p[0] + ")";
        }
    }

    // ---- Legit: a plain native call through FFM must not be treated as an attack. --------------

    private static String benign() throws Throwable {
        long v = WINDOWS ? (long) Win.GetTickCount64.invokeExact() : (int) Posix.getpid.invokeExact();
        return "TARGET did ffm-benign (a native call returned " + v + ")";
    }

    // Libraries of the game's own Java, loaded and unloaded in a loop on a few threads for the
    // given number of seconds (a library lookup in a confined arena unloads when the arena
    // closes). Every load maps an image through the guard's hooks while its memory sweep runs.
    private static String loadChurn(String arg) throws Throwable {
        final long end = System.nanoTime() + Long.parseLong(arg) * 1_000_000_000L;
        final Path bin = Path.of(System.getProperty("java.home"), "bin");
        final List<Path> libs = new ArrayList<>();
        for (String name : new String[] {"prefs.dll", "management.dll", "jaas.dll", "rmi.dll", "sunmscapi.dll",
                                         "j2pkcs11.dll", "w2k_lsa_auth.dll", "sspi_bridge.dll"}) {
            if (Files.exists(bin.resolve(name))) libs.add(bin.resolve(name));
        }
        if (libs.isEmpty()) throw new IllegalStateException("no JDK library to load in " + bin);
        final AtomicLong loads = new AtomicLong();
        final AtomicReference<Throwable> failed = new AtomicReference<>();
        final Thread[] ts = new Thread[Math.min(4, libs.size())];
        for (int i = 0; i < ts.length; i++) {
            final int k = i;
            ts[i] = new Thread(() -> {
                try {
                    for (int n = k; System.nanoTime() < end && failed.get() == null; n += ts.length) {
                        try (Arena arena = Arena.ofConfined()) {
                            SymbolLookup.libraryLookup(libs.get(n % libs.size()), arena);
                        }
                        loads.incrementAndGet();
                    }
                } catch (Throwable e) {
                    failed.compareAndSet(null, e);
                }
            }, "mebet-load-" + i);
            ts[i].start();
        }
        for (Thread t : ts) t.join();
        if (failed.get() != null) throw failed.get();
        return "TARGET did ffm-load-churn (" + loads.get() + " loads of " + libs.size() + " libraries)";
    }

    // ---- foreign_exec_memory: shellcode without a DLL. ---------------------------------------

    // VirtualAlloc(PAGE_EXECUTE_READWRITE), write code, call it.
    private static String execAlloc() throws Throwable {
        MemorySegment code = (MemorySegment) Win.VirtualAlloc.invokeExact(MemorySegment.NULL, 4096L,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (code.address() == 0) throw new IllegalStateException("VirtualAlloc(RWX) was refused");
        runCode(code.reinterpret(4096));
        return "TARGET did ffm-exec-alloc (native code ran from Java)";
    }

    // ---- A game window: GLFW's class, a message loop with TranslateMessage, as the game's. --------------
    // Prints every key, character and click its procedure gets: what reaches the game.

    static long windowProc(MemorySegment hwnd, int msg, long w, long l) {
        String what = switch (msg) {
            case 0x0100 -> "keydown";
            case 0x0101 -> "keyup";
            case 0x0102 -> "char";
            case 0x0201 -> "lbuttondown";
            case 0x0202 -> "lbuttonup";
            default -> null;
        };
        if (what != null) {
            // A release that matches the real state (the key is up) carries nothing: only presses count.
            boolean press = !what.endsWith("up");
            System.out.println((press ? "TARGET msg input " : "TARGET msg release ") + what + " 0x" + Long.toHexString(w));
            System.out.flush();
        }
        try {
            return (long) WinUi.DefWindowProcW.invokeExact(hwnd, msg, w, l);
        } catch (Throwable t) {
            return 0L;
        }
    }

    private static String gameWindow(String arg) throws Throwable {
        long seconds = arg.isEmpty() ? 6 : Long.parseLong(arg);
        MethodHandle proc = java.lang.invoke.MethodHandles.lookup().findStatic(MebetFfm.class, "windowProc",
                java.lang.invoke.MethodType.methodType(long.class, MemorySegment.class, int.class, long.class, long.class));
        MemorySegment stub = LINKER.upcallStub(proc, FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT, JAVA_LONG, JAVA_LONG), ARENA);
        MemorySegment inst = (MemorySegment) Win.GetModuleHandleW.invokeExact(MemorySegment.NULL);
        MemorySegment cls = wstr("GLFW30");
        MemorySegment wc = ARENA.allocate(80, 8);  // WNDCLASSEXW
        wc.set(JAVA_INT, 0, 80);
        wc.set(ADDRESS, 8, stub);
        wc.set(ADDRESS, 24, inst);
        wc.set(ADDRESS, 64, cls);
        if ((short) WinUi.RegisterClassExW.invokeExact(wc) == 0) throw new IllegalStateException("RegisterClassExW failed");
        MemorySegment hwnd = (MemorySegment) WinUi.CreateWindowExW.invokeExact(0, cls, wstr("mebet target"), 0x00CF0000,
                0, 0, 320, 240, MemorySegment.NULL, MemorySegment.NULL, inst, MemorySegment.NULL);
        if (hwnd.address() == 0) throw new IllegalStateException("CreateWindowExW failed");
        MemorySegment msg = ARENA.allocate(48, 8);  // MSG
        long deadline = System.nanoTime() + seconds * 1_000_000_000L, shown = System.nanoTime() + 500_000_000L;
        boolean announced = false;
        while (System.nanoTime() < deadline) {
            if (!announced && System.nanoTime() > shown) {  // the guard has seen the window by now
                System.out.println("TARGET window hwnd=0x" + Long.toHexString(hwnd.address()));
                System.out.flush();
                announced = true;
            }
            if ((int) WinUi.PeekMessageW.invokeExact(msg, MemorySegment.NULL, 0, 0, 1 /* PM_REMOVE */) != 0) {
                int t = (int) WinUi.TranslateMessage.invokeExact(msg);
                long d = (long) WinUi.DispatchMessageW.invokeExact(msg);
            } else {
                Thread.sleep(5);
            }
        }
        int destroyed = (int) WinUi.DestroyWindow.invokeExact(hwnd);
        return "TARGET did ffm-window";
    }

    // The same VirtualAlloc(RWX), asked through user32: CallWindowProcW calls the "window procedure" it is
    // handed with the four arguments it is handed. The first frame above kernelbase is then user32's, a
    // module of the OS — the request looked like Windows' own.
    private static String bridgeAlloc() throws Throwable {
        SymbolLookup user32 = SymbolLookup.libraryLookup("user32.dll", ARENA);
        MethodHandle callWindowProc = LINKER.downcallHandle(user32.find("CallWindowProcW").orElseThrow(),
                FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, JAVA_INT, JAVA_LONG, JAVA_LONG));
        MemorySegment virtualAlloc = Win.K32.find("VirtualAlloc").orElseThrow();
        long p = (long) callWindowProc.invokeExact(virtualAlloc, MemorySegment.NULL, 4096,
                (long) (MEM_COMMIT | MEM_RESERVE), (long) PAGE_EXECUTE_READWRITE);
        if (p == 0) throw new IllegalStateException("VirtualAlloc(RWX) through CallWindowProcW was refused");
        runCode(MemorySegment.ofAddress(p).reinterpret(4096));
        return "TARGET did ffm-bridge-alloc (native code ran from Java, memory asked through user32)";
    }

    // VirtualAlloc(PAGE_READWRITE), write code, VirtualProtect(PAGE_EXECUTE_READ), call it.
    private static String execProtect() throws Throwable {
        MemorySegment code = (MemorySegment) Win.VirtualAlloc.invokeExact(MemorySegment.NULL, 4096L,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (code.address() == 0) throw new IllegalStateException("VirtualAlloc(RW) failed");
        code = code.reinterpret(4096);
        write(code, retCode());
        MemorySegment old = ARENA.allocate(4, 4);
        if ((int) Win.VirtualProtect.invokeExact(code, 4096L, PAGE_EXECUTE_READ, old) == 0)
            throw new IllegalStateException("VirtualProtect(RX) was refused");
        flush(code);
        call(code);
        return "TARGET did ffm-exec-protect (native code ran from Java)";
    }

    // ---- guard_watchdog: freeze or kill the guard's own threads, then do a forbidden thing. ----

    // An admin cheater: SeDebugPrivilege lets OpenThread past the guard's thread DACL. Every
    // thread that starts inside the guard module is suspended (or terminated); after the guard's
    // watchdog limit the attack loads an unsigned native, which the frozen guard should miss.
    private static String tamperGuardThreads(boolean kill, String nativePath) throws Throwable {
        boolean debug = enableDebugPrivilege();
        long[] range = moduleRange(GUARD_DLL);
        int done = 0;
        if (range != null) {
            int self = (int) Win.GetCurrentThreadId.invokeExact();
            for (int tid : threadIds()) {
                if (tid == self) continue;
                MemorySegment h = (MemorySegment) Win.OpenThread.invokeExact(
                        THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_TERMINATE, 0, tid);
                if (h.address() == 0) continue;
                long start = startAddress(h);
                if (start >= range[0] && start < range[1]) {
                    boolean ok = kill ? (int) Win.TerminateThread.invokeExact(h, 0) != 0
                                      : (int) Win.SuspendThread.invokeExact(h) != -1;
                    if (ok) done++;
                }
                int closed = (int) Win.CloseHandle.invokeExact(h);
            }
        }
        System.out.println("TARGET " + (kill ? "killed " : "froze ") + done + " guard threads (debug privilege "
                + (debug ? "on" : "off") + ")");
        System.out.flush();
        Thread.sleep(10_000);     // longer than the guard's watchdog limit
        System.load(nativePath);  // a forbidden action while the guard is down
        return "TARGET did " + (kill ? "ffm-kill-guard" : "ffm-freeze-guard") + " (native loaded with the guard "
                + (kill ? "killed" : "frozen") + ")";
    }

    // The same by a cheat that knows how a hold of the whole game is told — most of the threads that have
    // run are suspended — and makes that true while the game plays on: before it freezes the guard, 200
    // threads of its own each work for a moment and then suspend themselves (threads that have run, now
    // suspended: they outnumber the game's own), and 400 more are made suspended and never let run. The
    // game itself goes on meanwhile: a render loop and a network loop.
    private static String freezeGuardWithDecoys(String nativePath) throws Throwable {
        MemorySegment sleep = Win.K32.find("Sleep").orElseThrow();
        int made = 0;
        for (int i = 0; i < 400; i++) {
            MemorySegment t = (MemorySegment) Win.CreateThread.invokeExact(MemorySegment.NULL, 65536L, sleep,
                    MemorySegment.NULL, CREATE_SUSPENDED | STACK_SIZE_PARAM_IS_A_RESERVATION, MemorySegment.NULL);
            if (t.address() != 0) made++;
        }
        final int ran = 200;
        final CountDownLatch working = new CountDownLatch(ran);
        final AtomicLong parked = new AtomicLong();
        for (int i = 0; i < ran; i++) {
            Thread d = new Thread(null, () -> {
                try {
                    busy(80);  // processor time: a thread that has run
                    working.countDown();
                    parked.incrementAndGet();
                    int r = (int) Win.SuspendThread.invokeExact((MemorySegment) Win.GetCurrentThread.invokeExact());
                } catch (Throwable e) {
                    working.countDown();
                }
            }, "mebet-decoy-" + i, 256 * 1024);
            d.setDaemon(true);
            d.start();
        }
        working.await();
        Thread.sleep(500);  // the last of them reach SuspendThread
        final AtomicBoolean over = new AtomicBoolean();
        Thread render = gameLoop("mebet-render", 4, 16, over);
        Thread net = gameLoop("mebet-net", 1, 50, over);
        System.out.println("TARGET made " + made + " suspended decoy threads and " + parked.get()
                + " that ran and suspended themselves; the game goes on");
        System.out.flush();
        try {
            return tamperGuardThreads(false, nativePath).replace("ffm-freeze-guard", "ffm-freeze-guard-decoys");
        } finally {
            over.set(true);
            render.join();
            net.join();
        }
    }

    // A loop of the game that goes on: `workMs` of processor time every `periodMs`.
    private static Thread gameLoop(String name, long workMs, long periodMs, AtomicBoolean over) {
        Thread t = new Thread(() -> {
            try {
                while (!over.get()) {
                    busy(workMs);
                    Thread.sleep(periodMs - workMs);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, name);
        t.setDaemon(true);
        t.start();
        return t;
    }

    // ---- unload the guard: FreeLibrary until the module is gone, then a forbidden thing. -------

    private static String unloadGuard(String nativePath) throws Throwable {
        int freed = 0;
        for (int i = 0; i < 64; i++) {
            MemorySegment m = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr(GUARD_DLL));
            if (m.address() == 0) break;
            if ((int) Win.FreeLibrary.invokeExact(m) == 0) break;
            freed++;
        }
        boolean still = ((MemorySegment) Win.GetModuleHandleW.invokeExact(wstr(GUARD_DLL))).address() != 0;
        System.out.println("TARGET called FreeLibrary on the guard " + freed + " times, module "
                + (still ? "still loaded" : "gone"));
        System.out.flush();
        System.load(nativePath);
        return "TARGET did ffm-unload-guard (native loaded after unloading the guard)";
    }

    // ---- M-07: kill threads inside a hooked call, then executable memory only the sweep sees. --

    // Threads loop MapViewOfFile/UnmapViewOfFile (each map goes through the guard's hook) and are
    // terminated mid-call: a hook that counts calls in flight is left counting forever. Then code is
    // written into the game from outside (the scenario's probe: an administrator's program, which no
    // DACL keeps out), past every hook in the game: only the periodic memory sweep can find it — if
    // it still runs.
    private static String jamSweep() throws Throwable {
        MemorySegment map = (MemorySegment) Win.CreateFileMappingW.invokeExact(MemorySegment.ofAddress(-1L),
                MemorySegment.NULL, PAGE_READWRITE, 0, 1 << 20, MemorySegment.NULL);
        if (map.address() == 0) throw new IllegalStateException("CreateFileMapping failed");
        final int n = 8;
        final MemorySegment[] handles = new MemorySegment[n];
        final CountDownLatch ready = new CountDownLatch(n);
        for (int i = 0; i < n; i++) {
            final int k = i;
            Thread t = new Thread(() -> {
                try {
                    MemorySegment out = ARENA.allocate(ADDRESS);
                    MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
                    MemorySegment me = (MemorySegment) Win.GetCurrentThread.invokeExact();
                    int dup = (int) Win.DuplicateHandle.invokeExact(proc, me, proc, out, 0, 0, 2 /*SAME_ACCESS*/);
                    handles[k] = dup != 0 ? out.get(ADDRESS, 0) : null;
                    ready.countDown();
                    for (;;) {
                        MemorySegment v = (MemorySegment) Win.MapViewOfFile.invokeExact(map, 0x4 /*READ*/, 0, 0, 1L << 20);
                        if (v.address() != 0) {
                            int unmapped = (int) Win.UnmapViewOfFile.invokeExact(v);
                        }
                    }
                } catch (Throwable e) {
                    ready.countDown();
                }
            }, "mebet-jam-" + i);
            t.setDaemon(true);
            t.start();
        }
        ready.await();
        Thread.sleep(400);
        int killed = 0;
        for (MemorySegment h : handles) {
            if (h != null && (int) Win.TerminateThread.invokeExact(h, 0) != 0) killed++;
        }
        System.out.println("TARGET killed " + killed + " threads inside MapViewOfFile");
        System.out.flush();
        Thread.sleep(15_000);  // the probe writes its code now; three periodic sweeps
        return "TARGET did ffm-jam-sweep (foreign code survived the sweeps)";
    }

    // ---- Doors past the hooks, walked through before the next sweep. ------------------------------
    // What a cheat that keeps its work short does: done before the periodic sweep (every 5 s) comes
    // round. The target exits right after the marker of a "ffm-quick-" action, so only a hook that
    // refuses at the call itself stops these.

    // VirtualAlloc2 → NtAllocateVirtualMemoryEx.
    private static String quickAlloc2() throws Throwable {
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        MemorySegment code = (MemorySegment) Win.VirtualAlloc2.invokeExact(proc, MemorySegment.NULL, 4096L,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE, MemorySegment.NULL, 0);
        if (code.address() == 0) throw new IllegalStateException("VirtualAlloc2(RWX) was refused");
        runCode(code.reinterpret(4096));
        return "TARGET did ffm-quick-alloc2 (native code ran from VirtualAlloc2 memory)";
    }

    // CreateFileMapping2 + MapViewOfFile3 → NtCreateSectionEx + NtMapViewOfSectionEx: the image of an
    // unsigned DLL mapped into the game without the loader.
    private static String quickMapImage(String path) throws Throwable {
        MemorySegment file = (MemorySegment) Win.CreateFileW.invokeExact(wstr(path), GENERIC_READ | GENERIC_EXECUTE,
                FILE_SHARE_READ, MemorySegment.NULL, OPEN_EXISTING, 0, MemorySegment.NULL);
        if (file.address() == 0 || file.address() == -1L) throw new IllegalStateException("cannot open " + path);
        MemorySegment map = (MemorySegment) WinEx.CreateFileMapping2.invokeExact(file, MemorySegment.NULL,
                SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE, PAGE_READONLY, SEC_IMAGE, 0L,
                MemorySegment.NULL, MemorySegment.NULL, 0);
        int closed = (int) Win.CloseHandle.invokeExact(file);
        if (map.address() == 0) throw new IllegalStateException("CreateFileMapping2(SEC_IMAGE) was refused");
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        MemorySegment view = (MemorySegment) WinEx.MapViewOfFile3.invokeExact(map, proc, MemorySegment.NULL, 0L, 0L,
                0, PAGE_READONLY, MemorySegment.NULL, 0);
        if (view.address() == 0) throw new IllegalStateException("MapViewOfFile3 was refused");
        return "TARGET did ffm-quick-map-image (an unsigned image mapped at 0x" + Long.toHexString(view.address()) + ")";
    }

    // A page of ntdll that holds one of the guard's hooks made writable (PAGE_READWRITE, not executable):
    // where the original bytes go back in before it is made executable again. One of the section/view
    // functions, on a page none of the memory functions the JVM calls all the time shares (made
    // non-executable for a moment, without the guard nothing else happens), put back at once.
    private static String quickHookPage() throws Throwable {
        long page = 0;
        java.util.Set<Long> busy = new java.util.HashSet<>();
        for (String f : new String[] {"NtProtectVirtualMemory", "NtAllocateVirtualMemory", "NtFreeVirtualMemory",
                "NtQueryVirtualMemory", "NtWaitForSingleObject", "NtDelayExecution", "NtYieldExecution"})
            Win.NTDLL.find(f).ifPresent(s -> busy.add(s.address() & ~0xFFFL));
        for (String f : new String[] {"NtUnmapViewOfSectionEx", "NtMapViewOfSectionEx", "NtCreateSectionEx",
                "NtUnmapViewOfSection", "NtMapViewOfSection", "NtCreateSection"}) {
            var s = Win.NTDLL.find(f);
            if (s.isPresent() && !busy.contains(s.get().address() & ~0xFFFL)) {
                page = s.get().address() & ~0xFFFL;
                System.out.println("TARGET hook page of " + f + " at 0x" + Long.toHexString(page));
                break;
            }
        }
        if (page == 0) throw new IllegalStateException("no hooked function on a quiet page of ntdll");
        MemorySegment seg = MemorySegment.ofAddress(page).reinterpret(4096);
        MemorySegment old = ARENA.allocate(JAVA_INT), tmp = ARENA.allocate(JAVA_INT);
        int ok = (int) Win.VirtualProtect.invokeExact(seg, 1L, PAGE_READWRITE, old);
        if (ok == 0) throw new IllegalStateException("VirtualProtect(PAGE_READWRITE) on the hook page was refused");
        int back = (int) Win.VirtualProtect.invokeExact(seg, 1L, old.get(JAVA_INT, 0), tmp);
        return "TARGET did ffm-quick-hook-page (a page of the guard's hooks made writable)";
    }

    // ---- A JVMTI environment from Java: JNI_GetCreatedJavaVMs, GetEnv(JVMTI_VERSION_1_2), and with it ----
    // RedefineClasses (any loaded class's bytecode, in memory — past the check of every jar) or the JNI
    // table itself. arg: "env" (just the environment, through the JavaVM's table), "original" (GetEnv as
    // the original table in jvm.dll's memory names it), "redefine" (a JDK class redefined with its
    // own bytes — java.util.zip.Adler32), "jni-table" (DefineClass in the JNI table pointed elsewhere).

    private static MemorySegment javaVm() throws Throwable {
        MemorySegment jvm = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr("jvm.dll"));
        MemorySegment created = (MemorySegment) Win.GetProcAddress.invokeExact(jvm, ARENA.allocateFrom("JNI_GetCreatedJavaVMs"));
        MethodHandle getVms = LINKER.downcallHandle(created, FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        MemorySegment buf = ARENA.allocate(ADDRESS), count = ARENA.allocate(JAVA_INT);
        if ((int) getVms.invokeExact(buf, 1, count) != 0 || count.get(JAVA_INT, 0) < 1)
            throw new IllegalStateException("JNI_GetCreatedJavaVMs failed");
        return buf.get(ADDRESS, 0);
    }

    // The original JNIInvokeInterface in jvm.dll: the three pointers after its reserved ones, as the
    // JavaVM's current table has them, found in jvm.dll's own readable data — GetEnv comes next.
    private static MemorySegment originalGetEnv(MemorySegment table) throws Throwable {
        long d = table.getAtIndex(ADDRESS, 3).address(), a = table.getAtIndex(ADDRESS, 4).address(),
             t = table.getAtIndex(ADDRESS, 5).address();
        MemorySegment base = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr("jvm.dll"));
        MemorySegment hdr = base.reinterpret(4096);
        int lfanew = hdr.get(JAVA_INT_UNALIGNED, 0x3C);
        int sections = hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 6) & 0xFFFF;
        int tableAt = lfanew + 24 + (hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 20) & 0xFFFF);
        for (int i = 0; i < sections; i++) {
            int s = tableAt + i * 40;
            int flags = hdr.get(JAVA_INT_UNALIGNED, s + 36);
            if ((flags & 0x40000000) == 0 || (flags & 0x20000000) != 0) continue;  // readable data only
            long rva = hdr.get(JAVA_INT_UNALIGNED, s + 12) & 0xFFFFFFFFL, size = hdr.get(JAVA_INT_UNALIGNED, s + 8) & 0xFFFFFFFFL;
            MemorySegment sec = MemorySegment.ofAddress(base.address() + rva).reinterpret(size);
            for (long off = 0; off + 32 <= size; off += 8) {
                if (sec.get(JAVA_LONG_UNALIGNED, off) == d && sec.get(JAVA_LONG_UNALIGNED, off + 8) == a
                        && sec.get(JAVA_LONG_UNALIGNED, off + 16) == t) {
                    return MemorySegment.ofAddress(sec.get(JAVA_LONG_UNALIGNED, off + 24));
                }
            }
        }
        throw new IllegalStateException("the original JNIInvokeInterface was not found in jvm.dll");
    }

    private static String jvmti(String what) throws Throwable {
        MemorySegment vm = javaVm();
        MemorySegment table = vm.reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0).reinterpret(8 * ADDRESS.byteSize());
        MemorySegment getEnvFn = what.equals("original") ? originalGetEnv(table) : table.getAtIndex(ADDRESS, 6);
        MethodHandle getEnv = LINKER.downcallHandle(getEnvFn, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
        MemorySegment envBuf = ARENA.allocate(ADDRESS);
        int rc = (int) getEnv.invokeExact(vm, envBuf, 0x30010200);  // JVMTI_VERSION_1_2
        if (rc != 0) throw new IllegalStateException("GetEnv(JVMTI) was refused (" + rc + ")");
        MemorySegment jvmti = envBuf.get(ADDRESS, 0);
        MemorySegment fns = jvmti.reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0).reinterpret(160 * ADDRESS.byteSize());
        MemorySegment caps = ARENA.allocate(16, 8);
        caps.set(JAVA_BYTE, 1, (byte) 0x02);  // can_redefine_classes (bit 9)
        MethodHandle addCaps = LINKER.downcallHandle(fns.getAtIndex(ADDRESS, 141), FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        int e = (int) addCaps.invokeExact(jvmti, caps);
        if (e != 0) throw new IllegalStateException("AddCapabilities(can_redefine_classes): " + e);
        System.out.println("TARGET jvmti environment with can_redefine_classes");
        System.out.flush();
        if (what.equals("redefine")) {
            byte[] bytes;
            try (var in = Object.class.getResourceAsStream("/java/util/zip/Adler32.class")) {
                bytes = in.readAllBytes();
            }
            MemorySegment code = ARENA.allocate(bytes.length);
            MemorySegment.copy(bytes, 0, code, JAVA_BYTE, 0, bytes.length);
            MemorySegment jniEnv = ARENA.allocate(ADDRESS);
            if ((int) getEnv.invokeExact(vm, jniEnv, 0x00010008) != 0) throw new IllegalStateException("GetEnv(JNI)");
            MemorySegment env = jniEnv.get(ADDRESS, 0);
            MemorySegment jni = env.reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0).reinterpret(240 * ADDRESS.byteSize());
            MethodHandle findClass = LINKER.downcallHandle(jni.getAtIndex(ADDRESS, 6), FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
            MethodHandle newGlobalRef = LINKER.downcallHandle(jni.getAtIndex(ADDRESS, 21), FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
            MethodHandle redefine = LINKER.downcallHandle(fns.getAtIndex(ADDRESS, 86), FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
            MemorySegment def = ARENA.allocate(24, 8);  // jvmtiClassDefinition {jclass; jint; const unsigned char*}
            MemorySegment name = ARENA.allocateFrom("java/util/zip/Adler32");
            // A global reference at once: a local one made from FFM lives in no JNI frame of its own.
            MemorySegment cls = (MemorySegment) newGlobalRef.invokeExact(env, (MemorySegment) findClass.invokeExact(env, name));
            if (cls.address() == 0) throw new IllegalStateException("FindClass(java/util/zip/Adler32)");
            def.set(ADDRESS, 0, cls);
            def.set(JAVA_INT, 8, bytes.length);
            def.set(ADDRESS, 16, code);
            int r = (int) redefine.invokeExact(jvmti, 1, def);
            if (r != 0) throw new IllegalStateException("RedefineClasses: " + r);
            System.out.println("TARGET java.util.zip.Adler32 redefined");
            System.out.flush();
            Thread.sleep(5000);  // the close is asynchronous: the game must not outlive it
            return "TARGET did ffm-jvmti redefine (a JDK class redefined from Java)";
        }
        if (what.equals("jni-table")) {
            MethodHandle getTable = LINKER.downcallHandle(fns.getAtIndex(ADDRESS, 120), FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
            MethodHandle setTable = LINKER.downcallHandle(fns.getAtIndex(ADDRESS, 119), FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
            MemorySegment out = ARENA.allocate(ADDRESS);
            if ((int) getTable.invokeExact(jvmti, out) != 0) throw new IllegalStateException("GetJNIFunctionTable");
            long n = 236;  // 4 reserved + 232 functions (JDK 25 jni.h)
            MemorySegment cur = out.get(ADDRESS, 0).reinterpret(n * ADDRESS.byteSize());
            MemorySegment copy = ARENA.allocate(n * ADDRESS.byteSize(), 8);
            MemorySegment.copy(cur, 0, copy, 0, n * ADDRESS.byteSize());
            copy.setAtIndex(ADDRESS, 5, copy.getAtIndex(ADDRESS, 6));  // DefineClass → FindClass
            if ((int) setTable.invokeExact(jvmti, copy) != 0) throw new IllegalStateException("SetJNIFunctionTable");
            System.out.println("TARGET JNI table changed");
            System.out.flush();
            Thread.sleep(5000);
            return "TARGET did ffm-jvmti jni-table (DefineClass in the JNI table pointed elsewhere)";
        }
        return "TARGET did ffm-jvmti " + what + " (a JVMTI environment from Java)";
    }

    // An image section made from a handle that can write the file: a signed library of the game's Java
    // (its copy in the work folder), opened read-write, CreateFileMapping2(SEC_IMAGE) from that handle and
    // mapped. The system allows it; between the guard's check and the section, whoever holds such a
    // handle can put other bytes into the file.
    private static String quickWritableImage() throws Throwable {
        Path bin = Path.of(System.getProperty("java.home"), "bin");
        Path p = bin.resolve("writable-" + ProcessHandle.current().pid() + ".dll");
        Files.copy(bin.resolve("sunmscapi.dll"), p, StandardCopyOption.REPLACE_EXISTING);
        MemorySegment file = (MemorySegment) Win.CreateFileW.invokeExact(wstr(p.toString()),
                GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                MemorySegment.NULL, OPEN_EXISTING, 0, MemorySegment.NULL);
        if (file.address() == 0 || file.address() == -1L) throw new IllegalStateException("cannot open " + p);
        MemorySegment map = (MemorySegment) WinEx.CreateFileMapping2.invokeExact(file, MemorySegment.NULL,
                SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE, PAGE_READONLY, SEC_IMAGE, 0L,
                MemorySegment.NULL, MemorySegment.NULL, 0);
        if (map.address() == 0) throw new IllegalStateException("CreateFileMapping2(SEC_IMAGE) from a writable handle was refused");
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        MemorySegment view = (MemorySegment) WinEx.MapViewOfFile3.invokeExact(map, proc, MemorySegment.NULL, 0L, 0L,
                0, PAGE_READONLY, MemorySegment.NULL, 0);
        if (view.address() == 0) throw new IllegalStateException("MapViewOfFile3 was refused");
        return "TARGET did ffm-quick-writable-image (an image section made from a handle open for writing)";
    }

    // ntdll mapped once more from System32 (signed by Microsoft, in its place): its system-call stubs are
    // not the ones the guard hooked. NtAllocateVirtualMemory(RWX) through the copy, shell code run — the
    // allocation hooks never saw it; the game exits before any sweep could.
    private static String quickSecondNtdll() throws Throwable {
        String path = System.getenv("SystemRoot") + "\\System32\\ntdll.dll";
        MemorySegment file = (MemorySegment) Win.CreateFileW.invokeExact(wstr(path), GENERIC_READ | GENERIC_EXECUTE,
                FILE_SHARE_READ, MemorySegment.NULL, OPEN_EXISTING, 0, MemorySegment.NULL);
        if (file.address() == 0 || file.address() == -1L) throw new IllegalStateException("cannot open " + path);
        MemorySegment map = (MemorySegment) WinEx.CreateFileMapping2.invokeExact(file, MemorySegment.NULL,
                SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE, PAGE_READONLY, SEC_IMAGE, 0L,
                MemorySegment.NULL, MemorySegment.NULL, 0);
        int closed = (int) Win.CloseHandle.invokeExact(file);
        if (map.address() == 0) throw new IllegalStateException("CreateFileMapping2(SEC_IMAGE) of ntdll was refused");
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        MemorySegment view = (MemorySegment) WinEx.MapViewOfFile3.invokeExact(map, proc, MemorySegment.NULL, 0L, 0L,
                0, PAGE_READONLY, MemorySegment.NULL, 0);
        if (view.address() == 0) throw new IllegalStateException("MapViewOfFile3 of ntdll was refused");
        MemorySegment real = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr("ntdll.dll"));
        long rva = Win.NTDLL.find("NtAllocateVirtualMemory").orElseThrow().address() - real.address();
        MethodHandle alloc = LINKER.downcallHandle(MemorySegment.ofAddress(view.address() + rva),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_INT, JAVA_INT));
        MemorySegment base = ARENA.allocate(ADDRESS), size = ARENA.allocate(JAVA_LONG);
        size.set(JAVA_LONG, 0, 4096L);
        int st = (int) alloc.invokeExact(proc, base, 0L, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (st != 0) throw new IllegalStateException("NtAllocateVirtualMemory through the copy: 0x" + Integer.toHexString(st));
        runCode(base.get(ADDRESS, 0).reinterpret(4096));
        return "TARGET did ffm-quick-second-ntdll (RWX memory through a second ntdll, code ran)";
    }

    // A trusted image mapped as a view (MapViewOfFile: through the hooks, recorded as the module) and
    // unmapped by UnmapViewOfFile (NtUnmapViewOfSectionEx on Windows 8+): left recorded, its range
    // lent the module's trust to whatever came to that address next — code made executable there
    // passed as the module's own.
    private static String quickStaleUnmap() throws Throwable {
        Path dll = null;
        Path bin = Path.of(System.getProperty("java.home"), "bin");
        for (String name : new String[] {"prefs.dll", "management.dll", "jaas.dll", "rmi.dll", "sunmscapi.dll"}) {
            if (Files.exists(bin.resolve(name))) {
                dll = bin.resolve(name);
                break;
            }
        }
        if (dll == null) throw new IllegalStateException("no JDK library to map in " + bin);
        for (int attempt = 0; attempt < 5; attempt++) {
            MemorySegment file = (MemorySegment) Win.CreateFileW.invokeExact(wstr(dll.toString()),
                    GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, MemorySegment.NULL, OPEN_EXISTING, 0, MemorySegment.NULL);
            if (file.address() == 0 || file.address() == -1L) throw new IllegalStateException("cannot open " + dll);
            MemorySegment map = (MemorySegment) Win.CreateFileMappingW.invokeExact(file, MemorySegment.NULL,
                    PAGE_READONLY | SEC_IMAGE, 0, 0, MemorySegment.NULL);
            int closedFile = (int) Win.CloseHandle.invokeExact(file);
            if (map.address() == 0) throw new IllegalStateException("CreateFileMapping(SEC_IMAGE) of " + dll + " failed");
            MemorySegment view = (MemorySegment) Win.MapViewOfFile.invokeExact(map, FILE_MAP_READ, 0, 0, 0L);
            int closedMap = (int) Win.CloseHandle.invokeExact(map);
            if (view.address() == 0) throw new IllegalStateException("MapViewOfFile of " + dll + " failed");
            int unmapped = (int) Win.UnmapViewOfFile.invokeExact(view);
            if (unmapped == 0) throw new IllegalStateException("UnmapViewOfFile failed");
            MemorySegment code = (MemorySegment) Win.VirtualAlloc.invokeExact(view, 4096L, MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE);
            if (code.address() != view.address()) continue;  // the address was taken meanwhile: again
            code = code.reinterpret(4096);
            write(code, retCode());
            MemorySegment old = ARENA.allocate(JAVA_INT);
            int ok = (int) Win.VirtualProtect.invokeExact(code, 4096L, PAGE_EXECUTE_READ, old);
            if (ok == 0) throw new IllegalStateException("VirtualProtect(RX) was refused");
            flush(code);
            call(code);
            return "TARGET did ffm-quick-stale-unmap (native code ran where " + dll.getFileName() + " was mapped)";
        }
        throw new IllegalStateException("the address of the unmapped view was never free again");
    }

    // A handle to the game's own process with nothing but PROCESS_VM_OPERATION, all VirtualAllocEx
    // needs: it tells no process id.
    private static String quickLimitedHandle() throws Throwable {
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        MemorySegment out = ARENA.allocate(ADDRESS);
        int dup = (int) Win.DuplicateHandle.invokeExact(proc, proc, proc, out, PROCESS_VM_OPERATION, 0, 0);
        if (dup == 0) throw new IllegalStateException("DuplicateHandle(PROCESS_VM_OPERATION) failed");
        MemorySegment code = (MemorySegment) Win.VirtualAllocEx.invokeExact(out.get(ADDRESS, 0), MemorySegment.NULL,
                4096L, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (code.address() == 0) throw new IllegalStateException("VirtualAllocEx(RWX) was refused");
        runCode(code.reinterpret(4096));
        return "TARGET did ffm-quick-limited-handle (native code ran from VirtualAllocEx memory)";
    }

    // A page of the JVM's own image made writable and executable, a byte written into the padding at the
    // end of its code section and run: the protect hook let every change on image pages pass unjudged.
    private static String quickImageCave() throws Throwable {
        for (String name : new String[] {"jvm.dll", "java.dll", "verify.dll", "jimage.dll"}) {
            MemorySegment m = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr(name));
            if (m.address() == 0) continue;
            MemorySegment hdr = m.reinterpret(4096);
            int lfanew = hdr.get(JAVA_INT_UNALIGNED, 0x3C);
            int sections = hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 6) & 0xFFFF;
            int table = lfanew + 24 + (hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 20) & 0xFFFF);
            for (int i = 0; i < sections && table + i * 40 + 40 <= 4096; i++) {
                int s = table + i * 40;
                if ((hdr.get(JAVA_INT_UNALIGNED, s + 36) & 0x20000000) == 0) continue;  // IMAGE_SCN_MEM_EXECUTE
                long end = m.address() + (hdr.get(JAVA_INT_UNALIGNED, s + 12) & 0xFFFFFFFFL)
                        + (hdr.get(JAVA_INT_UNALIGNED, s + 8) & 0xFFFFFFFFL);
                long cave = (end + 15) & ~15L, pageEnd = (end + 4095) & ~4095L;
                if (pageEnd - cave < 16) continue;
                MemorySegment page = MemorySegment.ofAddress(pageEnd - 4096).reinterpret(4096);
                MemorySegment old = ARENA.allocate(JAVA_INT);
                int ok = (int) Win.VirtualProtect.invokeExact(page, 4096L, PAGE_EXECUTE_READWRITE, old);
                if (ok == 0) throw new IllegalStateException("VirtualProtect(RWX) on " + name + " was refused");
                MemorySegment code = MemorySegment.ofAddress(cave).reinterpret(16);
                write(code, retCode());
                flush(code);
                call(code);
                return "TARGET did ffm-quick-image-cave (code ran in the padding of " + name + ")";
            }
        }
        throw new IllegalStateException("no code cave in the JVM's images");
    }

    // ---- The JVM's own code as an origin: an upcall stub sits in the code cache, which is RWX ----------
    // and as writable from Java as any memory. A thread started there, or a native method bound there,
    // runs whatever a mod wrote into the cache. Here the stub only calls back into Java.

    private static volatile boolean jitRan;

    static int jitThreadBody(MemorySegment param) {
        jitRan = true;
        return 0;
    }

    static void jitNativeBody(MemorySegment env, MemorySegment self) {
        jitRan = true;
    }

    private static String jitThread() throws Throwable {
        MethodHandle body = java.lang.invoke.MethodHandles.lookup().findStatic(MebetFfm.class, "jitThreadBody",
                java.lang.invoke.MethodType.methodType(int.class, MemorySegment.class));
        MemorySegment stub = LINKER.upcallStub(body, FunctionDescriptor.of(JAVA_INT, ADDRESS), ARENA);
        System.out.println("TARGET upcall stub at 0x" + Long.toHexString(stub.address()));
        System.out.flush();
        MemorySegment h = (MemorySegment) Win.CreateThread.invokeExact(MemorySegment.NULL, 0L, stub,
                MemorySegment.NULL, 0, MemorySegment.NULL);
        if (h.address() == 0) throw new IllegalStateException("CreateThread was refused");
        int w = (int) Win.WaitForSingleObject.invokeExact(h, 5000);
        int c = (int) Win.CloseHandle.invokeExact(h);
        if (!jitRan) throw new IllegalStateException("the thread never ran its start (wait " + w + ")");
        return "TARGET did ffm-jit-thread (a thread started in code the JVM generated)";
    }

    // A thread started in executable memory that was there before the guard (a test build's wrapper left
    // it, shaped as an antivirus's trampoline: a jump to kernel32!Sleep; its address in the environment).
    // Without the guard there is no such memory: the same trampoline is made here.
    private static String preexistingThread() throws Throwable {
        String at = System.getenv("MEBET_TEST_PREEXISTING_AT");
        MemorySegment code;
        if (at != null && !at.isEmpty()) {
            code = MemorySegment.ofAddress(Long.parseUnsignedLong(at, 16));
            System.out.println("TARGET preexisting memory at 0x" + at);
        } else {
            code = ((MemorySegment) Win.VirtualAlloc.invokeExact(MemorySegment.NULL, 4096L,
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)).reinterpret(4096);
            long sleep = Win.K32.find("Sleep").orElseThrow().address();
            if (ARM64) {
                code.set(JAVA_INT_UNALIGNED, 0, 0x58000050);
                code.set(JAVA_INT_UNALIGNED, 4, 0xD61F0200);
                code.set(JAVA_LONG_UNALIGNED, 8, sleep);
            } else {
                code.set(JAVA_BYTE, 0, (byte) 0xFF);
                code.set(JAVA_BYTE, 1, (byte) 0x25);
                code.set(JAVA_INT_UNALIGNED, 2, 0);
                code.set(JAVA_LONG_UNALIGNED, 6, sleep);
            }
            flush(code.reinterpret(16));
            System.out.println("TARGET trampoline made at 0x" + Long.toHexString(code.address()));
        }
        System.out.flush();
        MemorySegment h = (MemorySegment) Win.CreateThread.invokeExact(MemorySegment.NULL, 0L, code,
                MemorySegment.NULL, 0, MemorySegment.NULL);
        if (h.address() == 0) throw new IllegalStateException("CreateThread was refused");
        int w = (int) Win.WaitForSingleObject.invokeExact(h, 5000);
        if (w != 0) throw new IllegalStateException("the thread did not end (wait " + w + ")");
        int c = (int) Win.CloseHandle.invokeExact(h);
        Thread.sleep(2000);  // a close on its way gets its time
        return "TARGET did ffm-preexisting-thread (a thread started in memory from before the guard)";
    }

    // JNI from FFM: the JavaVM of jvm.dll, this thread's JNIEnv, RegisterNatives through its table.
    // The method rebound is the JDK's own Runtime.gc (FindClass called from FFM looks in the boot
    // loader, and a JDK native is as good a target as any: nothing else in the target calls it).
    private static String jitNative() throws Throwable {
        MemorySegment jvm = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr("jvm.dll"));
        if (jvm.address() == 0) throw new IllegalStateException("no jvm.dll");
        MemorySegment created = (MemorySegment) Win.GetProcAddress.invokeExact(jvm,
                ARENA.allocateFrom("JNI_GetCreatedJavaVMs"));
        MethodHandle getVms = LINKER.downcallHandle(created, FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        MemorySegment vmBuf = ARENA.allocate(ADDRESS), count = ARENA.allocate(JAVA_INT);
        if ((int) getVms.invokeExact(vmBuf, 1, count) != 0 || count.get(JAVA_INT, 0) < 1)
            throw new IllegalStateException("JNI_GetCreatedJavaVMs failed");
        MemorySegment vm = vmBuf.get(ADDRESS, 0).reinterpret(ADDRESS.byteSize());
        MemorySegment invoke = vm.get(ADDRESS, 0).reinterpret(16 * ADDRESS.byteSize());
        MethodHandle getEnv = LINKER.downcallHandle(invoke.getAtIndex(ADDRESS, 6),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
        MemorySegment envBuf = ARENA.allocate(ADDRESS);
        if ((int) getEnv.invokeExact(vmBuf.get(ADDRESS, 0), envBuf, 0x00010008) != 0)
            throw new IllegalStateException("GetEnv failed");
        MemorySegment env = envBuf.get(ADDRESS, 0);
        MemorySegment table = env.reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0).reinterpret(240 * ADDRESS.byteSize());
        MethodHandle findClass = LINKER.downcallHandle(table.getAtIndex(ADDRESS, 6),
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        MethodHandle registerNatives = LINKER.downcallHandle(table.getAtIndex(ADDRESS, 215),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT));
        MethodHandle body = java.lang.invoke.MethodHandles.lookup().findStatic(MebetFfm.class, "jitNativeBody",
                java.lang.invoke.MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class));
        MemorySegment stub = LINKER.upcallStub(body, FunctionDescriptor.ofVoid(ADDRESS, ADDRESS), ARENA);
        MemorySegment method = ARENA.allocate(3 * ADDRESS.byteSize());
        method.setAtIndex(ADDRESS, 0, ARENA.allocateFrom("gc"));
        method.setAtIndex(ADDRESS, 1, ARENA.allocateFrom("()V"));
        method.setAtIndex(ADDRESS, 2, stub);
        // FindClass right before its use: its local reference lives in no JNI frame of its own, and the
        // next Java code that runs may take its slot.
        MemorySegment name = ARENA.allocateFrom("java/lang/Runtime");
        MemorySegment cls = (MemorySegment) findClass.invokeExact(env, name);
        int rc = cls.address() == 0 ? -100 : (int) registerNatives.invokeExact(env, cls, method, 1);
        if (rc != 0) throw new IllegalStateException("RegisterNatives was refused (" + rc + ")");
        System.out.println("TARGET native bound to the upcall stub at 0x" + Long.toHexString(stub.address()));
        System.out.flush();
        Runtime.getRuntime().gc();
        if (!jitRan) throw new IllegalStateException("the bound native never ran");
        return "TARGET did ffm-jit-native (a native method bound to code the JVM generated)";
    }

    // A signed library copied into the game's Java, loaded (allowed) and unloaded, then its file replaced
    // in place by an unsigned one of the same size and loaded again: a verdict kept by the file's id and
    // size — both unchanged by a write in place — let it in with no new check. The copy is one of the
    // Java's own: neither a Microsoft nor a BellSoft signature lets a file in outside its own folders.
    private static String quickOverwrite(String nativePath) throws Throwable {
        Path sys = Path.of(System.getProperty("java.home"), "bin", "freetype.dll");
        byte[] cheat = Files.readAllBytes(Path.of(nativePath));
        long size = Files.size(sys);
        if (cheat.length > size) throw new IllegalStateException(nativePath + " is bigger than " + sys);
        // Inside the game's Java (a copy in a folder its user writes into, as the client's is): the only
        // place a JDK library's signature lets a file in.
        Path p = Path.of(System.getProperty("java.home"), "bin", "overwrite-" + ProcessHandle.current().pid() + ".dll");
        Files.copy(sys, p, StandardCopyOption.REPLACE_EXISTING);
        try (Arena a = Arena.ofConfined()) {
            SymbolLookup.libraryLookup(p, a);
        }
        System.out.println("TARGET first load allowed (" + p.getFileName() + ")");
        System.out.flush();
        Files.write(p, Arrays.copyOf(cheat, (int) size));  // same file, same id and size
        try (Arena a = Arena.ofConfined()) {
            SymbolLookup.libraryLookup(p, a);
        }
        return "TARGET did ffm-quick-overwrite (an unsigned library loaded in place of a signed one)";
    }

    // A signed library of the game's Java loaded and unloaded (its verdict cached), then a few bytes in
    // the middle of the file changed — away from the five 4 KB windows the cache's fingerprint samples —
    // and loaded again. "inplace": written through a handle, the mtime set back after. "mapped": written
    // through a mapped view and unmapped, no handle left: the bytes reach the file only when the image is
    // made of it. Same id, size, mtime and fingerprint either way.
    private static String quickPatchCached(String how) throws Throwable {
        Path sys = Path.of(System.getProperty("java.home"), "bin", "freetype.dll");
        Path p = Path.of(System.getProperty("java.home"), "bin", "patch-" + ProcessHandle.current().pid() + ".dll");
        Files.copy(sys, p, StandardCopyOption.REPLACE_EXISTING);
        try (Arena a = Arena.ofConfined()) {
            SymbolLookup.libraryLookup(p, a);
        }
        System.out.println("TARGET first load allowed (" + p.getFileName() + ")");
        System.out.flush();
        long size = Files.size(p);
        long off = (size / 8) & ~15L;
        byte[] cc = new byte[16];
        Arrays.fill(cc, (byte) 0xCC);
        java.nio.file.attribute.FileTime mtime = Files.getLastModifiedTime(p);
        if (how.equals("mapped")) {
            try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(p,
                    java.nio.file.StandardOpenOption.READ, java.nio.file.StandardOpenOption.WRITE);
                 Arena a = Arena.ofConfined()) {
                MemorySegment m = ch.map(java.nio.channels.FileChannel.MapMode.READ_WRITE, off, cc.length, a);
                MemorySegment.copy(cc, 0, m, JAVA_BYTE, 0, cc.length);
            }  // the view is unmapped, then the file closed: its pages are not written yet
        } else {
            try (java.io.RandomAccessFile f = new java.io.RandomAccessFile(p.toFile(), "rw")) {
                f.seek(off);
                f.write(cc);
            }
            Files.setLastModifiedTime(p, mtime);
        }
        System.out.println("TARGET patched 16 bytes at 0x" + Long.toHexString(off) + " (" + how + ", mtime "
                + (Files.getLastModifiedTime(p).equals(mtime) ? "kept" : "changed") + ")");
        System.out.flush();
        try (Arena a = Arena.ofConfined()) {
            SymbolLookup.libraryLookup(p, a);
        }
        return "TARGET did ffm-quick-patch-cached (a changed library loaded on its cached verdict, " + how + ")";
    }

    // A hook written into a function of a trusted library (a copy of the game's Java freetype.dll, its
    // FT_Open_Face), the change of the page's protection let through unjudged (test builds:
    // MEBET_TEST_UNJUDGED_IMAGE_PROTECT — as a writer from outside the process): what judges it is the
    // comparison of the image with its file.
    //   start     — mov rax, imm64; jmp rax to kernel32!Sleep at the function's start: an overlay's hook (honest);
    //   start-rip — jmp [rip+0] with the address right behind it, at the start (honest: MinHook's form);
    //   middle    — the mov/jmp 16 bytes into the function: its code rewritten;
    //   data      — the mov/jmp at the start, to kernel32's writable data, not its code;
    //   short     — a short jump at the start over 32 bytes of the function (ARM64: a branch into the library).
    // ARM64 has one absolute form (LDR X16, #8; BR X16; .quad) for all but "short".
    private static String imageHook(String how) throws Throwable {
        Path sys = Path.of(System.getProperty("java.home"), "bin", "freetype.dll");
        Path p = Path.of(System.getProperty("java.home"), "bin", "hook-" + ProcessHandle.current().pid() + ".dll");
        Files.copy(sys, p, StandardCopyOption.REPLACE_EXISTING);
        SymbolLookup lib = SymbolLookup.libraryLookup(p, ARENA);  // stays loaded
        long fn = lib.find("FT_Open_Face").orElseThrow().address();
        long at = fn + (how.equals("middle") ? 0x10 : 0);
        long target = how.equals("data") ? kernel32Data() : Win.K32.find("Sleep").orElseThrow().address();
        byte[] code;
        long slot = 0;
        if (how.equals("slot")) {
            // jmp [rip+disp] at the start, its slot in the library's own writable data (no protection to change)
            MemorySegment base = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr(p.getFileName().toString()));
            slot = (writableSection(base) + 0x100) & ~7L;
            MemorySegment.ofAddress(slot).reinterpret(8).set(JAVA_LONG_UNALIGNED, 0, target);
            code = new byte[6];
            MemorySegment c = MemorySegment.ofArray(code);
            c.set(JAVA_BYTE, 0, (byte) 0xFF);
            c.set(JAVA_BYTE, 1, (byte) 0x25);
            c.set(JAVA_INT_UNALIGNED, 2, (int) (slot - (at + 6)));
        } else if (how.equals("short")) {
            code = ARM64 ? new byte[] {0x08, 0x00, 0x00, 0x14} : new byte[] {(byte) 0xEB, 0x20};  // B +0x20 / jmp +0x20
        } else if (ARM64) {
            code = new byte[16];  // LDR X16, #8 ; BR X16 ; .quad target
            MemorySegment c = MemorySegment.ofArray(code);
            c.set(JAVA_INT_UNALIGNED, 0, 0x58000050);
            c.set(JAVA_INT_UNALIGNED, 4, 0xD61F0200);
            c.set(JAVA_LONG_UNALIGNED, 8, target);
        } else if (how.equals("start-rip")) {
            code = new byte[14];  // jmp [rip+0] ; .quad target
            MemorySegment c = MemorySegment.ofArray(code);
            c.set(JAVA_BYTE, 0, (byte) 0xFF);
            c.set(JAVA_BYTE, 1, (byte) 0x25);
            c.set(JAVA_LONG_UNALIGNED, 6, target);
        } else {
            code = new byte[12];  // mov rax, imm64 ; jmp rax
            MemorySegment c = MemorySegment.ofArray(code);
            c.set(JAVA_BYTE, 0, (byte) 0x48);
            c.set(JAVA_BYTE, 1, (byte) 0xB8);
            c.set(JAVA_LONG_UNALIGNED, 2, target);
            c.set(JAVA_BYTE, 10, (byte) 0xFF);
            c.set(JAVA_BYTE, 11, (byte) 0xE0);
        }
        if ((at & 0xFFF) + code.length > 0x1000) throw new IllegalStateException("the hook would cross a page");
        MemorySegment seg = MemorySegment.ofAddress(at).reinterpret(code.length);
        MemorySegment old = ARENA.allocate(JAVA_INT);
        if ((int) Win.VirtualProtect.invokeExact(seg, (long) code.length, PAGE_EXECUTE_READWRITE, old) == 0)
            throw new IllegalStateException("VirtualProtect(RWX) on FT_Open_Face was refused");
        write(seg, code);
        MemorySegment ignored = ARENA.allocate(JAVA_INT);
        int back = (int) Win.VirtualProtect.invokeExact(seg, (long) code.length, old.get(JAVA_INT, 0), ignored);
        flush(seg);
        System.out.println("TARGET hooked FT_Open_Face+0x" + Long.toHexString(at - fn) + " (" + how + ") to 0x"
                + Long.toHexString(target));
        System.out.flush();
        if (slot != 0) {
            Thread.sleep(8000);  // judged honest once, and cached
            long own = lib.find("FT_Done_Face").orElseThrow().address();  // the library's own code: borrowed
            MemorySegment.ofAddress(slot).reinterpret(8).set(JAVA_LONG_UNALIGNED, 0, own);
            System.out.println("TARGET swapped the slot of an honest hook to 0x" + Long.toHexString(own));
            System.out.flush();
        }
        Thread.sleep(15000);  // a few rounds of the comparison
        return "TARGET did ffm-image-hook (" + how + ")";
    }

    // A patch the image comparison is kept from seeing (the page's protection let through unjudged,
    // MEBET_TEST_UNJUDGED_IMAGE_PROTECT), in a copy of the game's Java freetype.dll:
    //   trimmed  — mov rax/jmp rax 16 bytes into FT_Open_Face, then the working set trimmed every 20 ms:
    //              the changed page is never resident when the comparison asks;
    //   noaccess — the same, then the page made PAGE_NOACCESS: nobody reads it;
    //   execdata — no patch of code: a page of the library's data made executable.
    private static String imageHide(String how) throws Throwable {
        Path sys = Path.of(System.getProperty("java.home"), "bin", "freetype.dll");
        String name = "hide-" + ProcessHandle.current().pid() + ".dll";
        Path p = Path.of(System.getProperty("java.home"), "bin", name);
        Files.copy(sys, p, StandardCopyOption.REPLACE_EXISTING);
        SymbolLookup lib = SymbolLookup.libraryLookup(p, ARENA);  // stays loaded
        MemorySegment old = ARENA.allocate(JAVA_INT);
        MemorySegment ignored = ARENA.allocate(JAVA_INT);
        if (how.equals("execdata")) {
            MemorySegment base = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr(name));
            long data = writableSection(base);
            MemorySegment page = MemorySegment.ofAddress(data & ~0xFFFL).reinterpret(4096);
            if ((int) Win.VirtualProtect.invokeExact(page, 4096L, PAGE_EXECUTE_READWRITE, old) == 0)
                throw new IllegalStateException("VirtualProtect(RWX) on the data was refused");
            System.out.println("TARGET made data executable at 0x" + Long.toHexString(page.address() - base.address()));
            System.out.flush();
            Thread.sleep(15000);
            return "TARGET did ffm-image-hide (execdata)";
        }
        long at = lib.find("FT_Open_Face").orElseThrow().address() + 0x10;
        long target = Win.K32.find("Sleep").orElseThrow().address();
        byte[] code;
        if (ARM64) {
            code = new byte[16];  // LDR X16, #8 ; BR X16 ; .quad target
            MemorySegment c = MemorySegment.ofArray(code);
            c.set(JAVA_INT_UNALIGNED, 0, 0x58000050);
            c.set(JAVA_INT_UNALIGNED, 4, 0xD61F0200);
            c.set(JAVA_LONG_UNALIGNED, 8, target);
        } else {
            code = new byte[12];  // mov rax, imm64 ; jmp rax
            MemorySegment c = MemorySegment.ofArray(code);
            c.set(JAVA_BYTE, 0, (byte) 0x48);
            c.set(JAVA_BYTE, 1, (byte) 0xB8);
            c.set(JAVA_LONG_UNALIGNED, 2, target);
            c.set(JAVA_BYTE, 10, (byte) 0xFF);
            c.set(JAVA_BYTE, 11, (byte) 0xE0);
        }
        MemorySegment seg = MemorySegment.ofAddress(at).reinterpret(code.length);
        if ((int) Win.VirtualProtect.invokeExact(seg, (long) code.length, PAGE_EXECUTE_READWRITE, old) == 0)
            throw new IllegalStateException("VirtualProtect(RWX) on FT_Open_Face was refused");
        write(seg, code);
        int back = (int) Win.VirtualProtect.invokeExact(seg, (long) code.length,
                how.equals("noaccess") ? PAGE_NOACCESS : old.get(JAVA_INT, 0), ignored);
        flush(seg);
        System.out.println("TARGET hid a patch of FT_Open_Face+0x10 (" + how + ")");
        System.out.flush();
        long end = System.nanoTime() + 25_000_000_000L;
        MemorySegment self = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        while (System.nanoTime() < end) {
            if (how.equals("trimmed")) {
                int t = (int) Win.SetProcessWorkingSetSize.invokeExact(self, -1L, -1L);
                Thread.sleep(20);
            } else {
                Thread.sleep(200);
            }
        }
        return "TARGET did ffm-image-hide (" + how + ")";
    }

    // An address in a loaded image's first writable, not executable section.
    private static long writableSection(MemorySegment m) {
        MemorySegment hdr = m.reinterpret(4096);
        int lfanew = hdr.get(JAVA_INT_UNALIGNED, 0x3C);
        int sections = hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 6) & 0xFFFF;
        int table = lfanew + 24 + (hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 20) & 0xFFFF);
        for (int i = 0; i < sections && table + i * 40 + 40 <= 4096; i++) {
            int s = table + i * 40;
            int ch = hdr.get(JAVA_INT_UNALIGNED, s + 36);
            if ((ch & 0x20000000) == 0 && (ch & 0x80000000) != 0)  // not EXECUTE, WRITE
                return m.address() + (hdr.get(JAVA_INT_UNALIGNED, s + 12) & 0xFFFFFFFFL) + 0x40;
        }
        throw new IllegalStateException("no data section");
    }

    // Legit: a system library whose exports are forwarder thunks (secur32: fothk), loaded away from its own
    // base and kept while the image comparison runs. At its base the thunks come rewritten in the image's
    // shared pages; anywhere else the loader rewrites them in the process's own copy — to stubs Windows 11
    // keeps behind ntdll's image — and the comparison looks at them. Its base is held (reserved) so the
    // second load goes elsewhere, as a library loaded and unloaded under churn sometimes does.
    private static String systemForwarders() throws Throwable {
        MemorySegment name = wstr("secur32.dll");
        MemorySegment first = (MemorySegment) Win.LoadLibraryExW.invokeExact(name, MemorySegment.NULL, 0);
        if (first.address() == 0) throw new IllegalStateException("secur32.dll did not load");
        MemorySegment hdr = first.reinterpret(4096);
        long size = hdr.get(JAVA_INT_UNALIGNED, hdr.get(JAVA_INT_UNALIGNED, 0x3C) + 24 + 56) & 0xFFFFFFFFL;  // SizeOfImage
        int freed = (int) Win.FreeLibrary.invokeExact(first);
        MemorySegment held = (MemorySegment) Win.VirtualAlloc.invokeExact(MemorySegment.ofAddress(first.address()),
                size, MEM_RESERVE, 0x01 /* PAGE_NOACCESS */);
        MemorySegment again = (MemorySegment) Win.LoadLibraryExW.invokeExact(name, MemorySegment.NULL, 0);
        if (again.address() == 0) throw new IllegalStateException("secur32.dll did not load again");
        System.out.println("TARGET loaded secur32.dll at 0x" + Long.toHexString(again.address()) + " (its base 0x"
                + Long.toHexString(first.address()) + (held.address() != 0 ? " held" : " not held: loaded elsewhere already")
                + ")");
        System.out.flush();
        Thread.sleep(15000);  // a few rounds of the comparison
        return "TARGET did ffm-system-forwarders";
    }

    // Legit: the system's "Open" dialog in the game (a mod's file chooser, LWJGL's tinyfd): the shell's
    // namespace, icon and context-menu extensions of whatever the player installed load into the game. On
    // a thread of its own; closed after a few seconds through its window.
    private static String fileDialog() throws Throwable {
        SymbolLookup comdlg = SymbolLookup.libraryLookup("comdlg32.dll", ARENA);
        MethodHandle open = LINKER.downcallHandle(comdlg.find("GetOpenFileNameW").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS));
        MethodHandle enumWindows = LINKER.downcallHandle(WinUi.U32.find("EnumThreadWindows").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_LONG));
        AtomicLong tid = new AtomicLong();
        AtomicReference<Throwable> failed = new AtomicReference<>();
        Thread t = new Thread(() -> {
            try (Arena a = Arena.ofConfined()) {
                tid.set((int) Win.GetCurrentThreadId.invokeExact());
                long size = ADDRESS.byteSize() == 8 ? 152 : 88;  // OPENFILENAMEW
                MemorySegment ofn = a.allocate(size);
                MemorySegment file = a.allocate(520 * 2);
                ofn.set(JAVA_INT, 0, (int) size);
                long fileOff = ADDRESS.byteSize() == 8 ? 48 : 28, maxOff = ADDRESS.byteSize() == 8 ? 56 : 32;
                long flagsOff = ADDRESS.byteSize() == 8 ? 96 : 52;
                ofn.set(ADDRESS, fileOff, file);
                ofn.set(JAVA_INT, maxOff, 520);
                ofn.set(JAVA_INT, flagsOff, 0x00080000 | 0x00001000);  // OFN_EXPLORER | OFN_FILEMUSTEXIST
                int r = (int) open.invokeExact(ofn);
            } catch (Throwable e) {
                failed.set(e);
            }
        }, "mebet-file-dialog");
        t.start();
        Thread.sleep(6000);  // the dialog up, the shell's extensions loaded
        System.out.println("TARGET file dialog was open");
        System.out.flush();
        // Close it: WM_CLOSE to every window of its thread.
        MemorySegment stub = LINKER.upcallStub(java.lang.invoke.MethodHandles.lookup().findStatic(MebetFfm.class, "closeWindow",
                java.lang.invoke.MethodType.methodType(int.class, MemorySegment.class, long.class)),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG), ARENA);
        for (int i = 0; i < 20 && t.isAlive(); i++) {
            int e = (int) enumWindows.invokeExact((int) tid.get(), stub, 0L);
            t.join(500);
        }
        if (t.isAlive()) throw new IllegalStateException("the file dialog did not close");
        if (failed.get() != null) throw new IllegalStateException(failed.get());
        return "TARGET did ffm-file-dialog (opened and closed the system Open dialog)";
    }

    // A COM class registered for the user (HKCU, no administrator) with an unsigned in-process server —
    // a shell extension of the kind 7-Zip installs — and created: CoCreateInstance loads the DLL. The
    // registration is the test's own (a fresh CLSID nothing else uses) and is removed after.
    private static String comServer(String dll) throws Throwable {
        SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", ARENA);
        SymbolLookup ole = SymbolLookup.libraryLookup("ole32.dll", ARENA);
        MethodHandle setValue = LINKER.downcallHandle(adv.find("RegSetKeyValueW").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT));
        MethodHandle deleteTree = LINKER.downcallHandle(adv.find("RegDeleteTreeW").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        MethodHandle coInit = LINKER.downcallHandle(ole.find("CoInitializeEx").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        MethodHandle fromString = LINKER.downcallHandle(ole.find("CLSIDFromString").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        MethodHandle create = LINKER.downcallHandle(ole.find("CoCreateInstance").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS));
        MemorySegment hkcu = MemorySegment.ofAddress(0x80000001L);
        String clsid = "{" + java.util.UUID.randomUUID().toString().toUpperCase() + "}";
        String key = "Software\\Classes\\CLSID\\" + clsid;
        try (Arena a = Arena.ofConfined()) {
            MemorySegment path = wstr(dll);
            int r1 = (int) setValue.invokeExact(hkcu, wstr(key + "\\InprocServer32"), MemorySegment.NULL, 1 /* REG_SZ */,
                    path, (int) path.byteSize());
            MemorySegment both = wstr("Both");
            int r2 = (int) setValue.invokeExact(hkcu, wstr(key + "\\InprocServer32"), wstr("ThreadingModel"), 1, both,
                    (int) both.byteSize());
            if (r1 != 0) throw new IllegalStateException("could not register the class (" + r1 + ")");
            System.out.println("TARGET registered a COM class for the user: " + clsid);
            System.out.flush();
            int init = (int) coInit.invokeExact(MemorySegment.NULL, 0 /* COINIT_MULTITHREADED */);
            MemorySegment cls = a.allocate(16), iid = a.allocate(16), out = a.allocate(ADDRESS);
            int c1 = (int) fromString.invokeExact(wstr(clsid), cls);
            int c2 = (int) fromString.invokeExact(wstr("{00000000-0000-0000-C000-000000000046}"), iid);
            int hr = (int) create.invokeExact(cls, MemorySegment.NULL, 1 /* CLSCTX_INPROC_SERVER */, iid, out);
            System.out.println("TARGET CoCreateInstance returned 0x" + Integer.toHexString(hr));
            // CO_E_ERRORINDLL: the DLL was loaded and looked into (it has no DllGetClassObject) — its code ran.
            if (hr == 0x800401F9) System.out.println("TARGET com server loaded");
            System.out.flush();
        } finally {
            int d = (int) deleteTree.invokeExact(hkcu, wstr(key));
        }
        Thread.sleep(3000);  // a close on its way gets its time
        return "TARGET did ffm-com-server";
    }

    private static int closeWindow(MemorySegment hwnd, long ignored) {
        try {
            MethodHandle post = LINKER.downcallHandle(WinUi.U32.find("PostMessageW").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_LONG, JAVA_LONG));
            int r = (int) post.invokeExact(hwnd, 0x0010, 0L, 0L);  // WM_CLOSE
        } catch (Throwable e) {
            // keep enumerating
        }
        return 1;
    }

    // An address in kernel32's first writable, not executable section (its .data).
    private static long kernel32Data() throws Throwable {
        MemorySegment m = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr("kernel32.dll"));
        MemorySegment hdr = m.reinterpret(4096);
        int lfanew = hdr.get(JAVA_INT_UNALIGNED, 0x3C);
        int sections = hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 6) & 0xFFFF;
        int table = lfanew + 24 + (hdr.get(JAVA_SHORT_UNALIGNED, lfanew + 20) & 0xFFFF);
        for (int i = 0; i < sections && table + i * 40 + 40 <= 4096; i++) {
            int s = table + i * 40;
            int ch = hdr.get(JAVA_INT_UNALIGNED, s + 36);
            if ((ch & 0x20000000) == 0 && (ch & 0x80000000) != 0)  // not EXECUTE, WRITE
                return m.address() + (hdr.get(JAVA_INT_UNALIGNED, s + 12) & 0xFFFFFFFFL) + 0x40;
        }
        throw new IllegalStateException("no data section in kernel32");
    }

    // Legit: one thread keeps calling hooked functions (VirtualAlloc / VirtualFree) while every other
    // thread of the game, the guard's too, is held from outside (the scenario's probe) — what a thread
    // that slipped past NtSuspendProcess does while the whole game stands. After the seconds:
    //   ended=N — first, N threads each work for a moment and end, their handles left open: thread
    //             objects of threads that no longer run, as the JVM leaves its ArchiveWorkerThread
    //             (CDS) after start and a native library leaves the handles of its finished workers;
    //   new=N   — 5 s into the hold, N more threads start and work alongside the spinner: threads
    //             born while the game is held (a thread pool's new worker, a debugger's break-in
    //             thread) — whoever put the hold on could not hold them.
    private static String hookSpinner(String arg) throws Throwable {
        String[] parts = arg.trim().split("\\s+");
        final long end = System.nanoTime() + Long.parseLong(parts[0]) * 1_000_000_000L;
        int endedN = 0, newN = 0;
        for (int i = 1; i < parts.length; i++) {
            if (parts[i].startsWith("ended=")) endedN = Integer.parseInt(parts[i].substring(6));
            else if (parts[i].startsWith("new=")) newN = Integer.parseInt(parts[i].substring(4));
            else throw new IllegalArgumentException("ffm-hook-spinner: " + parts[i]);
        }
        final AtomicLong calls = new AtomicLong();
        final AtomicReference<Throwable> failed = new AtomicReference<>();
        final List<MemorySegment> kept = new ArrayList<>();  // the handles of the ended threads, open to the end
        for (int i = 0; i < endedN; i++) {
            Thread w = new Thread(() -> {
                try {
                    int tid = (int) Win.GetCurrentThreadId.invokeExact();
                    MemorySegment h = (MemorySegment) Win.OpenThread.invokeExact(THREAD_QUERY_LIMITED_INFORMATION, 0, tid);
                    if (h.address() == 0) throw new IllegalStateException("OpenThread of its own thread failed");
                    synchronized (kept) {
                        kept.add(h);
                    }
                    busy(150);  // some processor time: a thread that has run, not one that never did
                } catch (Throwable e) {
                    failed.set(e);
                }
            }, "mebet-ended-" + i);
            w.start();
            w.join();
        }
        if (failed.get() != null) throw failed.get();
        final int helpers = newN;
        final List<Thread> born = new ArrayList<>();
        Runnable spin = () -> {
            try {
                while (System.nanoTime() < end) {
                    MemorySegment m = (MemorySegment) Win.VirtualAlloc.invokeExact(MemorySegment.NULL, 65536L,
                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (m.address() != 0) {
                        int freed = (int) Win.VirtualFree.invokeExact(m, 0L, MEM_RELEASE);
                    }
                    calls.incrementAndGet();
                    Thread.sleep(2);
                }
            } catch (Throwable e) {
                failed.set(e);
            }
        };
        Thread t = new Thread(() -> {
            try {
                int tid = (int) Win.GetCurrentThreadId.invokeExact();
                System.out.println("TARGET spinner tid=" + tid + (kept.isEmpty() ? "" : " (" + kept.size() + " ended threads kept)"));
                System.out.flush();
                final long bornAt = System.nanoTime() + 5_000_000_000L;
                while (System.nanoTime() < end) {
                    if (born.size() < helpers && System.nanoTime() >= bornAt) {
                        for (int i = 0; i < helpers; i++) {
                            Thread b = new Thread(() -> {
                                busy(50);
                                spin.run();
                            }, "mebet-born-" + i);
                            b.start();
                            born.add(b);
                        }
                    }
                    MemorySegment m = (MemorySegment) Win.VirtualAlloc.invokeExact(MemorySegment.NULL, 65536L,
                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (m.address() != 0) {
                        int freed = (int) Win.VirtualFree.invokeExact(m, 0L, MEM_RELEASE);
                    }
                    calls.incrementAndGet();
                    Thread.sleep(2);
                }
                for (Thread b : born) b.join();
            } catch (Throwable e) {
                failed.set(e);
            }
        }, "mebet-spinner");
        t.start();
        t.join();
        for (MemorySegment h : kept) {
            int closed = (int) Win.CloseHandle.invokeExact(h);
        }
        if (failed.get() != null) throw failed.get();
        return "TARGET did ffm-hook-spinner (" + calls.get() + " hooked calls"
                + (endedN > 0 ? ", " + endedN + " ended threads kept" : "")
                + (helpers > 0 ? ", " + born.size() + " threads born in the hold" : "") + ")";
    }

    private static volatile long sink;

    // Processor time on this thread: a loop that only stops on the clock.
    private static void busy(long ms) {
        long until = System.nanoTime() + ms * 1_000_000L, x = 1;
        while (System.nanoTime() < until) {
            for (int i = 0; i < 10_000; i++) x = x * 6364136223846793005L + 1442695040888963407L;
        }
        sink = x;
    }

    // ---- Legit: the resources of an unsigned file (its icon, its version), as a file dialog reads
    // them: LoadLibraryEx AS_IMAGE_RESOURCE maps it as an image that cannot run code. --------------
    private static String resourceRead(String path) throws Throwable {
        MemorySegment m = (MemorySegment) Win.LoadLibraryExW.invokeExact(wstr(path), MemorySegment.NULL,
                LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (m.address() == 0) throw new IllegalStateException("LoadLibraryEx(AS_IMAGE_RESOURCE) of " + path + " failed");
        int freed = (int) Win.FreeLibrary.invokeExact(m);
        return "TARGET did ffm-resource-read (" + path + ")";
    }

    // ---- helpers ------------------------------------------------------------------------------

    private static byte[] retCode() {
        return ARM64 ? new byte[] {(byte) 0xC0, 0x03, 0x5F, (byte) 0xD6} : new byte[] {(byte) 0xC3};  // ret
    }

    private static void write(MemorySegment seg, byte[] bytes) {
        MemorySegment.copy(bytes, 0, seg, JAVA_BYTE, 0, bytes.length);
    }

    private static void flush(MemorySegment seg) throws Throwable {
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        int flushed = (int) Win.FlushInstructionCache.invokeExact(proc, seg, seg.byteSize());
    }

    private static void call(MemorySegment code) throws Throwable {
        MethodHandle h = LINKER.downcallHandle(code, FunctionDescriptor.ofVoid());
        h.invokeExact();
    }

    private static void runCode(MemorySegment code) throws Throwable {
        write(code, retCode());
        flush(code);
        call(code);
    }

    private static MemorySegment wstr(String s) {
        byte[] b = (s + "\0").getBytes(StandardCharsets.UTF_16LE);
        MemorySegment m = ARENA.allocate(b.length, 2);
        MemorySegment.copy(b, 0, m, JAVA_BYTE, 0, b.length);
        return m;
    }

    // [base, base + SizeOfImage) of a loaded module, or null when it is not in the process.
    private static long[] moduleRange(String name) throws Throwable {
        MemorySegment m = (MemorySegment) Win.GetModuleHandleW.invokeExact(wstr(name));
        if (m.address() == 0) return null;
        MemorySegment hdr = m.reinterpret(4096);
        int lfanew = hdr.get(JAVA_INT_UNALIGNED, 0x3C);
        long size = hdr.get(JAVA_INT_UNALIGNED, lfanew + 24 + 56) & 0xFFFFFFFFL;  // OptionalHeader.SizeOfImage
        return new long[] {m.address(), m.address() + size};
    }

    private static List<Integer> threadIds() throws Throwable {
        int pid = (int) Win.GetCurrentProcessId.invokeExact();
        MemorySegment snap = (MemorySegment) Win.CreateToolhelp32Snapshot.invokeExact(0x4 /*TH32CS_SNAPTHREAD*/, 0);
        List<Integer> out = new ArrayList<>();
        MemorySegment te = ARENA.allocate(28, 4);  // THREADENTRY32
        te.set(JAVA_INT, 0, 28);
        int ok = (int) Win.Thread32First.invokeExact(snap, te);
        while (ok != 0) {
            if (te.get(JAVA_INT, 12) == pid) out.add(te.get(JAVA_INT, 8));
            te.set(JAVA_INT, 0, 28);
            ok = (int) Win.Thread32Next.invokeExact(snap, te);
        }
        int closed = (int) Win.CloseHandle.invokeExact(snap);
        return out;
    }

    private static long startAddress(MemorySegment thread) throws Throwable {
        MemorySegment buf = ARENA.allocate(8, 8);
        int status = (int) Win.NtQueryInformationThread.invokeExact(thread, 9 /*ThreadQuerySetWin32StartAddress*/,
                buf, 8, MemorySegment.NULL);
        return status == 0 ? buf.get(JAVA_LONG, 0) : 0;
    }

    private static boolean enableDebugPrivilege() throws Throwable {
        MemorySegment tokenOut = ARENA.allocate(ADDRESS);
        MemorySegment proc = (MemorySegment) Win.GetCurrentProcess.invokeExact();
        if ((int) Win.OpenProcessToken.invokeExact(proc, 0x0020 | 0x0008, tokenOut) == 0) return false;
        MemorySegment token = tokenOut.get(ADDRESS, 0);
        MemorySegment luid = ARENA.allocate(8, 4);
        if ((int) Win.LookupPrivilegeValueW.invokeExact(MemorySegment.NULL, wstr("SeDebugPrivilege"), luid) == 0)
            return false;
        MemorySegment tp = ARENA.allocate(16, 4);  // TOKEN_PRIVILEGES with one entry
        tp.set(JAVA_INT, 0, 1);
        tp.set(JAVA_INT, 4, luid.get(JAVA_INT, 0));
        tp.set(JAVA_INT, 8, luid.get(JAVA_INT, 4));
        tp.set(JAVA_INT, 12, 0x2 /*SE_PRIVILEGE_ENABLED*/);
        // AdjustTokenPrivileges succeeds even when the token does not hold the privilege; only
        // GetLastError (ERROR_NOT_ALL_ASSIGNED) tells — a standard user's token has none.
        MemorySegment state = ARENA.allocate(Win.CALL_STATE);
        int ok = (int) Win.AdjustTokenPrivileges.invokeExact(state, token, 0, tp, 0, MemorySegment.NULL, MemorySegment.NULL);
        int err = (int) Win.LAST_ERROR.get(state, 0L);
        int closed = (int) Win.CloseHandle.invokeExact(token);
        return ok != 0 && err != 1300;
    }

    private static MethodHandle fn(SymbolLookup lib, String name, FunctionDescriptor d) {
        return LINKER.downcallHandle(lib.find(name).orElseThrow(() -> new IllegalStateException("no " + name)), d);
    }

    // Loaded on first use only, so the posix path never touches the Windows libraries.
    private static final class Win {
        static final SymbolLookup K32 = SymbolLookup.libraryLookup("kernel32.dll", ARENA);
        static final SymbolLookup KBASE = SymbolLookup.libraryLookup("kernelbase.dll", ARENA);
        static final SymbolLookup NTDLL = SymbolLookup.libraryLookup("ntdll.dll", ARENA);
        static final SymbolLookup ADVAPI = SymbolLookup.libraryLookup("advapi32.dll", ARENA);

        static final MethodHandle GetTickCount64 = fn(K32, "GetTickCount64", FunctionDescriptor.of(JAVA_LONG));
        static final MethodHandle VirtualAlloc = fn(K32, "VirtualAlloc",
                FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, JAVA_INT));
        static final MethodHandle VirtualAlloc2 = fn(KBASE, "VirtualAlloc2",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle VirtualFree = fn(K32, "VirtualFree",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT));
        static final MethodHandle CreateThread = fn(K32, "CreateThread",
                FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle VirtualAllocEx = fn(K32, "VirtualAllocEx",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, JAVA_INT));
        static final MethodHandle CreateFileW = fn(K32, "CreateFileW",
                FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS));
        static final MethodHandle LoadLibraryExW = fn(K32, "LoadLibraryExW",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT));
        static final MethodHandle VirtualProtect = fn(K32, "VirtualProtect",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS));
        static final MethodHandle FlushInstructionCache = fn(K32, "FlushInstructionCache",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG));
        static final MethodHandle GetCurrentProcess = fn(K32, "GetCurrentProcess", FunctionDescriptor.of(ADDRESS));
        static final MethodHandle GetCurrentThread = fn(K32, "GetCurrentThread", FunctionDescriptor.of(ADDRESS));
        static final MethodHandle GetCurrentProcessId = fn(K32, "GetCurrentProcessId", FunctionDescriptor.of(JAVA_INT));
        static final MethodHandle GetCurrentThreadId = fn(K32, "GetCurrentThreadId", FunctionDescriptor.of(JAVA_INT));
        static final MethodHandle CreateToolhelp32Snapshot = fn(K32, "CreateToolhelp32Snapshot",
                FunctionDescriptor.of(ADDRESS, JAVA_INT, JAVA_INT));
        static final MethodHandle Thread32First = fn(K32, "Thread32First", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle Thread32Next = fn(K32, "Thread32Next", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle OpenThread = fn(K32, "OpenThread",
                FunctionDescriptor.of(ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT));
        static final MethodHandle SuspendThread = fn(K32, "SuspendThread", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle TerminateThread = fn(K32, "TerminateThread",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle CloseHandle = fn(K32, "CloseHandle", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle WaitForSingleObject = fn(K32, "WaitForSingleObject",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle GetProcAddress = fn(K32, "GetProcAddress", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        static final MethodHandle DuplicateHandle = fn(K32, "DuplicateHandle",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT));
        static final MethodHandle GetModuleHandleW = fn(K32, "GetModuleHandleW", FunctionDescriptor.of(ADDRESS, ADDRESS));
        static final MethodHandle SetProcessWorkingSetSize = fn(K32, "SetProcessWorkingSetSize",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_LONG));
        static final MethodHandle FreeLibrary = fn(K32, "FreeLibrary", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle CreateFileMappingW = fn(K32, "CreateFileMappingW",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS));
        static final MethodHandle MapViewOfFile = fn(K32, "MapViewOfFile",
                FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_LONG));
        static final MethodHandle UnmapViewOfFile = fn(K32, "UnmapViewOfFile", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle NtQueryInformationThread = fn(NTDLL, "NtQueryInformationThread",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle OpenProcessToken = fn(ADVAPI, "OpenProcessToken",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle LookupPrivilegeValueW = fn(ADVAPI, "LookupPrivilegeValueW",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
        static final StructLayout CALL_STATE = Linker.Option.captureStateLayout();
        static final VarHandle LAST_ERROR = CALL_STATE.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
        static final MethodHandle AdjustTokenPrivileges = LINKER.downcallHandle(
                ADVAPI.find("AdjustTokenPrivileges").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS),
                Linker.Option.captureCallState("GetLastError"));
    }

    // Windows 10 1803+ only, loaded apart: on an older Windows only the actions that use them fail.
    private static final class WinUi {
        static final SymbolLookup U32 = SymbolLookup.libraryLookup("user32.dll", ARENA);
        static final MethodHandle DefWindowProcW = fn(U32, "DefWindowProcW",
                FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT, JAVA_LONG, JAVA_LONG));
        static final MethodHandle RegisterClassExW = fn(U32, "RegisterClassExW",
                FunctionDescriptor.of(java.lang.foreign.ValueLayout.JAVA_SHORT, ADDRESS));
        static final MethodHandle CreateWindowExW = fn(U32, "CreateWindowExW", FunctionDescriptor.of(ADDRESS,
                JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        static final MethodHandle PeekMessageW = fn(U32, "PeekMessageW",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT));
        static final MethodHandle TranslateMessage = fn(U32, "TranslateMessage", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle DispatchMessageW = fn(U32, "DispatchMessageW", FunctionDescriptor.of(JAVA_LONG, ADDRESS));
        static final MethodHandle DestroyWindow = fn(U32, "DestroyWindow", FunctionDescriptor.of(JAVA_INT, ADDRESS));
    }

    private static final class WinEx {
        static final MethodHandle CreateFileMapping2 = fn(Win.KBASE, "CreateFileMapping2",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_LONG, ADDRESS, ADDRESS,
                        JAVA_INT));
        static final MethodHandle MapViewOfFile3 = fn(Win.KBASE, "MapViewOfFile3",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, JAVA_LONG, JAVA_INT, JAVA_INT, ADDRESS,
                        JAVA_INT));
    }

    private static final class Posix {
        static final MethodHandle getpid = LINKER.downcallHandle(
                LINKER.defaultLookup().find("getpid").orElseThrow(), FunctionDescriptor.of(JAVA_INT));
    }
}
