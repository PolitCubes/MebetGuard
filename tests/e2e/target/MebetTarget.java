// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
//
// The target JVM application the guard protects in the e2e tests. It stands in for the
// game client: a process that starts, prints a heartbeat for a while, then exits cleanly.
// The wrapper (MebetGuard.exe / MebetGuard) launches it exactly as it launches the real
// client; the baseline launches the same class with plain `java`, so the two runs differ
// only in whether the guard is in the process.
//
// Observability the oracle in run.py relies on (every line flushed):
//   "TARGET up pid=<n>"      — the JVM reached main()
//   "TARGET env <NAME> set|unset" — whether JAVA_TOOL_OPTIONS / JDK_JAVA_OPTIONS reached the game.
//                              The proof of env_hardening: through the guard they must be gone,
//                              whether or not this launch path would have read them.
//   "TARGET alive <i>"       — heartbeat i (the app is still running)
//   "TARGET action: <a>"     — the in-process action is about to run: the game got that far.
//                              A close before this line was not about the action at all.
//   "TARGET did <marker>"    — an in-process action asked for by -Dmebet.cmd ran. For an
//                              attack (what a cheat mod does from inside the JVM) its
//                              presence is the proof the attack worked, and with the guard in
//                              the process it must be closed before this prints. For a legit
//                              action (threads, JIT, a JDK library) it must print in both runs.
//   "TARGET exit"            — the loop finished without the guard closing the process.
//
// Properties:
//   -Dmebet.iters=<n>    heartbeats before a clean exit (default 8, ~2s at 250ms)
//   -Dmebet.cmd=<file>   optional file whose first line is an in-process action
//   -Dmebet.stop=<file>  optional flag file; when it appears the loop stops early

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Paths;

public class MebetTarget {
    public static void main(String[] args) throws Exception {
        long pid = ProcessHandle.current().pid();
        // The tid too: a thread hijack moves a *sleeping* thread, and a thread waiting forever never
        // comes back to user mode to take a changed context. The main thread sleeps 250 ms per beat.
        System.out.println("TARGET up pid=" + pid + " tid=" + Thread.currentThread().threadId());
        System.out.flush();
        for (String name : new String[] {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "COR_PROFILER_PATH", "DOTNET_STARTUP_HOOKS"}) {
            System.out.println("TARGET env " + name + (System.getenv(name) != null ? " set" : " unset"));
        }
        System.out.flush();

        // The session's token (the launcher's --accessToken): whether the game has it, and whether the
        // process's command line — what any program of the user reads — has it too.
        for (int i = 0; i + 1 < args.length; i++) {
            if (!args[i].equals("--accessToken")) continue;
            String cmdline = ProcessHandle.current().info().commandLine().orElse("");
            System.out.println("TARGET session token received (" + args[i + 1].length() + " chars), in the command line: "
                    + (cmdline.contains(args[i + 1]) ? "yes" : "no"));
        }
        System.out.flush();
        String cmdFile = System.getProperty("mebet.cmd", "");
        String cmdAction = "";
        if (!cmdFile.isEmpty() && Files.exists(Paths.get(cmdFile))) {
            String action = Files.readAllLines(Paths.get(cmdFile)).get(0).trim();
            cmdAction = action;
            System.out.println("TARGET action: " + action);
            System.out.flush();
            runAction(action);  // models what a cheat jar does from inside the JVM
            // Threads killed by TerminateThread (ffm-jam-sweep) leave the JVM's own bookkeeping broken,
            // and any work after that — the heartbeat loop, a normal shutdown — can end with exit code 1,
            // the attack's doing, not the app's. By the time this action returns the attack is over (the
            // probe has written its code), so the game exits at once, cleanly, before the damage shows.
            if (cmdAction.startsWith("ffm-jam-sweep")) {
                System.out.println("TARGET exit");
                System.out.flush();
                Runtime.getRuntime().halt(0);
            }
        }

        int iters = Integer.getInteger("mebet.iters", 8);
        String stop = System.getProperty("mebet.stop", "");
        for (int i = 0; i < iters; i++) {
            if (!stop.isEmpty() && Files.exists(Paths.get(stop))) break;
            System.out.println("TARGET alive " + i);
            System.out.flush();
            Thread.sleep(250);
        }
        System.out.println("TARGET exit");
        System.out.flush();
    }

    // Prints "TARGET did ..." only if the action actually succeeded, so the guard closing the
    // process mid-action leaves no marker.
    private static void runAction(String action) {
        try {
            if (action.equals("none")) {
                System.out.println("TARGET did none");
            } else if (action.startsWith("busy ")) {
                // A thread that stays in user code — no system call inside the loop (a native call, even
                // nanoTime, drops the thread into the kernel, where a hijack's context is thrown away).
                final long rounds = Long.parseLong(action.substring(5).trim());
                Thread t = new Thread(() -> {
                    long x = 1;
                    for (long r = 0; r < rounds; r++) {
                        for (int i = 0; i < 200_000; i++) x = x * 31 + i;
                    }
                    System.out.println("TARGET busy done " + x);
                    System.out.flush();
                }, "mebet-busy");
                t.setDaemon(true);  // a live busy thread must not keep the game from ending
                t.start();
                System.out.println("TARGET did busy");
            } else if (action.startsWith("load-native ")) {
                String path = action.substring("load-native ".length()).trim();
                System.load(path);                       // a native library into the game by path
                System.out.println("TARGET did load-native " + path);
            } else if (action.startsWith("load-library ")) {
                String name = action.substring("load-library ".length()).trim();
                System.loadLibrary(name);                // a JDK library by name (java.library.path)
                System.out.println("TARGET did load-library " + name);
            } else if (action.startsWith("unreadable-module ")) {
                String src = action.substring("unreadable-module ".length()).trim();
                System.out.println("TARGET did unreadable-module " + unreadableModule(src));
            } else if (action.startsWith("thread-churn ")) {
                int n = Integer.parseInt(action.substring("thread-churn ".length()).trim());
                System.out.println("TARGET did thread-churn " + threadChurn(n));
            } else if (action.startsWith("jit-hot ")) {
                long ms = Long.parseLong(action.substring("jit-hot ".length()).trim());
                System.out.println("TARGET did jit-hot " + jitHot(ms));
            } else if (action.startsWith("oplock-wait ")) {
                // A library of the game's Java loaded (a copy in its bin), named for a program outside to
                // take an oplock on; then, once the guard's sweep has met that oplock, a file dropped in
                // that only its checks would see, and a long wait for them to.
                String[] p = action.substring("oplock-wait ".length()).trim().split("[|]", 3);
                java.nio.file.Path bin = Paths.get(System.getProperty("java.home"), "bin");
                java.nio.file.Path dll = bin.resolve("oplock-" + ProcessHandle.current().pid() + ".dll");
                Files.copy(bin.resolve(p[0]), dll, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                System.load(dll.toString());
                System.out.println("TARGET loaded " + dll);
                System.out.flush();
                Thread.sleep(12000);
                Files.copy(Paths.get(p[1]), Paths.get(p[2]), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                System.out.println("TARGET dropped " + Paths.get(p[2]).getFileName());
                System.out.flush();
                Thread.sleep(120000);
                System.out.println("TARGET did oplock-wait");
            } else if (action.startsWith("drop-file ")) {
                // A file put in place while the game runs (a pack dropped into its folder), then time for
                // the guard's rescan to see it.
                String[] p = action.substring("drop-file ".length()).trim().split("\\|", 2);
                Files.copy(Paths.get(p[0]), Paths.get(p[1]), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                System.out.println("TARGET dropped " + Paths.get(p[1]).getFileName());
                System.out.flush();
                Thread.sleep(5000);
                System.out.println("TARGET did drop-file");
            } else if (action.startsWith("load-crafted ")) {
                // A broken image: the system refuses it whatever happens — what matters is that the game
                // gets that far, and on past it (the guard must close cleanly, not hang in its hook).
                String path = action.substring("load-crafted ".length()).trim();
                try {
                    System.load(path);
                } catch (Throwable t) {
                    System.out.println("TARGET load refused: " + t.getClass().getSimpleName());
                }
                System.out.flush();
                // The guard's close is asynchronous: give it time — the game must not outlive it.
                Thread.sleep(5000);
                System.out.println("TARGET did load-crafted");
            } else if (action.equals("attach-flags")) {
                // Can anything attach to this JVM from outside (jcmd, an agent loaded into it later)?
                String attach = vmOption("DisableAttachMechanism"), dynamic = vmOption("EnableDynamicAgentLoading");
                System.out.println("TARGET flags DisableAttachMechanism=" + attach + " EnableDynamicAgentLoading=" + dynamic);
                if (!"true".equals(attach) || "true".equals(dynamic)) System.out.println("TARGET attach possible");
                System.out.println("TARGET did attach-flags");
            } else if (action.equals("secret")) {
                // A value in native memory and its address, for a program that reads the game's memory
                // (the parent-handle scenarios): it proves the read reached this very process.
                java.lang.reflect.Field f = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
                f.setAccessible(true);
                Object unsafe = f.get(null);
                long addr = (Long) unsafe.getClass().getMethod("allocateMemory", long.class).invoke(unsafe, 8L);
                long value = 0x4d6562657453L ^ System.nanoTime();
                unsafe.getClass().getMethod("putLong", long.class, long.class).invoke(unsafe, addr, value);
                System.out.println("TARGET secret " + Long.toHexString(addr) + " " + Long.toHexString(value));
                System.out.println("TARGET did secret");
            } else if (action.startsWith("load-class ")) {
                // A class from the classpath, as the game loads its libraries.
                String name = action.substring("load-class ".length()).trim();
                Class.forName(name);
                System.out.println("TARGET did load-class " + name);
            } else if (action.startsWith("load-mods ")) {
                // Every jar of a mods folder, as a mod loader does: a class loader per jar, the mod's
                // class initialized.
                File dir = new File(action.substring("load-mods ".length()).trim());
                int loaded = 0;
                File[] jars = dir.listFiles((d, n) -> n.endsWith(".jar"));
                for (File jar : jars == null ? new File[0] : jars) {
                    URLClassLoader loader = new URLClassLoader(new URL[] {jar.toURI().toURL()}, null);
                    Class.forName("MebetMarkerMod", true, loader);
                    loaded++;
                }
                System.out.println("TARGET did load-mods " + loaded);
            } else if (action.startsWith("ffm-")) {
                // Java 22+ only: the class is built only when the JDK has the FFM API.
                Class<?> ffm = Class.forName("MebetFfm");
                String did = (String) ffm.getMethod("run", String.class).invoke(null, action);
                System.out.println(did);
                if (action.startsWith("ffm-quick-") && did.startsWith("TARGET did")) {
                    // Done before the next periodic sweep could see it: the game ends right here, so
                    // only a hook that refused at the call could have stopped it.
                    System.out.println("TARGET exit");
                    System.out.flush();
                    Runtime.getRuntime().halt(0);
                }
            } else {
                System.out.println("TARGET did nothing (unknown action " + action + ")");
            }
        } catch (InvocationTargetException e) {
            System.out.println("TARGET action-failed " + e.getCause());
        } catch (Throwable t) {
            System.out.println("TARGET action-failed " + t);
        }
        System.out.flush();
    }

    // A library loaded fine (a copy of a JDK one, made by the game itself), whose file then cannot be
    // opened any more — its permissions changed, as when a share drops or a folder is locked: it was
    // judged when it loaded, and the game must go on. Its permissions are put back afterwards.
    // A HotSpot flag's value, or "absent" on a JVM that does not know it (EnableDynamicAgentLoading
    // before Java 21: loading agents later is then always allowed).
    private static String vmOption(String name) {
        try {
            com.sun.management.HotSpotDiagnosticMXBean b =
                    java.lang.management.ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class);
            return b.getVMOption(name).getValue();
        } catch (IllegalArgumentException e) {
            return name.equals("EnableDynamicAgentLoading") ? "true" : "absent";
        }
    }

    private static String unreadableModule(String name) throws Exception {
        // Inside the game's Java (a copy in a folder its user writes into, as the client's is): a JDK
        // library's publisher is trusted there only.
        java.nio.file.Path bin = Paths.get(System.getProperty("java.home"), "bin");
        java.nio.file.Path dir = bin.resolve("unreadable-" + ProcessHandle.current().pid());
        Files.createDirectories(dir);
        java.nio.file.Path dll = dir.resolve(name);
        Files.copy(bin.resolve(name), dll, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        System.load(dll.toString());
        icacls(dll, "/deny", "*S-1-1-0:(R)");
        try {
            try (java.io.InputStream in = Files.newInputStream(dll)) {
                throw new IllegalStateException("the file still reads after the deny: the check proves nothing");
            } catch (java.io.IOException expected) {
                // denied, as wanted
            }
            System.out.println("TARGET module file made unreadable");
            System.out.flush();
            Thread.sleep(16_000);  // three periodic sweeps
        } finally {
            icacls(dll, "/remove:d", "*S-1-1-0");
        }
        return dll.toString();
    }

    private static void icacls(java.nio.file.Path file, String... args) throws Exception {
        java.util.List<String> cmd = new java.util.ArrayList<>(java.util.List.of("icacls", file.toString()));
        cmd.addAll(java.util.List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException("icacls " + String.join(" ", args) + " failed: " + out);
    }

    // Many short-lived threads, 50 at a time: every start and exit goes through the guard's
    // thread checks and, at exit, through its memory hooks on a thread that is going away.
    private static int threadChurn(int n) throws InterruptedException {
        int done = 0;
        while (done < n) {
            int batch = Math.min(50, n - done);
            Thread[] ts = new Thread[batch];
            for (int i = 0; i < batch; i++) {
                ts[i] = new Thread(() -> { byte[] b = new byte[64 * 1024]; b[0] = 1; });
                ts[i].start();
            }
            for (Thread t : ts) t.join();
            done += batch;
        }
        return done;
    }

    // A hot loop: the JIT compiles it (C1, then C2) into executable memory the JVM owns.
    private static long jitHot(long ms) {
        long end = System.nanoTime() + ms * 1_000_000L, x = 1, rounds = 0;
        while (System.nanoTime() < end) {
            for (int i = 0; i < 100_000; i++) x = mix(x, i);
            rounds++;
        }
        return rounds + (x == 42 ? 1 : 0);
    }

    private static long mix(long x, int i) {
        x ^= x << 13;
        x ^= x >>> 7;
        return x * 0x9E3779B97F4A7C15L + i;
    }
}
