# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""Shared machinery for the MebetGuard layer e2e tests.

Every SCENARIO runs twice: baseline (plain `java`) and guarded (through the guard wrapper).

- attack  — what a cheat does. Baseline: the attack must work (its marker shows, the app lives).
            Guarded: it must be blocked — the guard closes the process with the layer's exit
            code, or neutralizes the attack while the app keeps running.
- legit   — what the game itself does (threads, JIT, a JDK library, a plain native call).
            It must work in both runs: the guard must not get in the way.

On Windows each scenario also runs at every privilege level that changes its outcome (winpriv):
the game as a standard user or as an elevated admin, and — for an attack from another program —
that program as a standard user or as an admin with SeDebugPrivilege. A variant may expect a
different answer (an admin cheat can freeze guard threads, a standard one cannot even open them).

test_layers.py turns every scenario × variant into two pytest tests (baseline / guarded); run.py
prints them as a table. The oracle is split into baseline_ok() and guard_ok() so a failure says
exactly which half broke.
"""
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import mode_marks

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
EXE = ".exe" if os.name == "nt" else ""
ALL = {"windows", "linux", "macos"}
WIN = {"windows"}


def host_os():
    s = platform.system().lower()
    return {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(s, s)


if host_os() == "windows":
    import winpriv  # noqa: E402  (Windows only: privilege levels)
else:
    winpriv = None


def load_codes():
    data = json.loads((REPO / "config" / "common" / "exit_codes.json").read_text(encoding="utf-8"))
    return {r["id"]: r["code"] for r in data["codes"]}


def java_feature(java_home):
    """Feature release of a JDK from its `release` file: 25, 21, 8 (1.8.0_x)."""
    try:
        text = (Path(java_home) / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    m = re.search(r'JAVA_VERSION="(\d+)(?:\.(\d+))?', text)
    if not m:
        return 0
    major = int(m.group(1))
    return int(m.group(2) or 0) if major == 1 else major


def java_arch(java_home):
    """x86 / x64 / arm64 of a JDK from its `release` file (OS_ARCH), "" when unknown."""
    try:
        text = (Path(java_home) / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.search(r'OS_ARCH="([^"]+)"', text)
    a = m.group(1).lower() if m else ""
    if a in ("x86_64", "amd64"):
        return "x64"
    if a in ("x86", "i386", "i486", "i586", "i686"):
        return "x86"
    if a in ("aarch64", "arm64"):
        return "arm64"
    return ""


def pe_arch(path):
    """x86 / x64 / arm64 of a PE file by its machine type, "" when it is not one."""
    try:
        data = Path(path).read_bytes()[:4096]
        off = int.from_bytes(data[0x3C:0x40], "little")
        if data[:2] != b"MZ" or data[off:off + 4] != b"PE\0\0":
            return ""
        machine = int.from_bytes(data[off + 4:off + 6], "little")
    except (OSError, ValueError):
        return ""
    return {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(machine, "")


class Ctx:
    def __init__(self, guard, java, work=None, untrusted_native=None):
        self.os = host_os()
        self.guard = Path(guard).resolve()
        self.java_home = Path(java).resolve()
        self.java = self.java_home / "bin" / ("java" + EXE)
        self.java_feature = java_feature(self.java_home)
        self.work = Path(work).resolve() if work else (HERE / "_work")
        self.codes = load_codes()
        self.untrusted_native = Path(untrusted_native).resolve() if untrusted_native else None
        self.classes = self.work / "classes"
        self.marker_jar = self.work / "mebet-marker.jar"
        self.target_jar = self.work / "mebet-target.jar"  # the target's classes as a jar to run (-jar)
        # A program as source code to run (java … <file>). The extension is not in lower case on
        # purpose: the JDK tells a source file by its extension in any case.
        self.source_file = self.work / "MebetSourceMain.Java"
        # The same program in a file whose name says nothing about it: with --source the JDK takes
        # whatever stands where the main class goes for source code.
        self.source_plain = self.work / "MebetSourceMain.txt"
        self.native = None  # filled by build_fixtures()
        self.extension = None  # the AppInit/AppCert helper exe
        self.extension_dll = None  # the library it registers (the same source)
        self.inject_dll = None  # mebet_inject_marker.dll (Windows), filled by build_fixtures()
        self.injector = None    # mebet_injector.exe (Windows), filled by build_fixtures()
        self.mode_marks = {}    # common / game / launcher -> the mark of that hash list (Windows, mode_marks.py)
        self.ffm = False    # Foreign Function & Memory API in the target (Java 22+)
        self.admin = bool(winpriv and winpriv.is_admin())
        self.no_skip = False
        self.expect_dev_mode = False  # --expect-dev-mode: a release build on a dev-mode machine
        self.java_env = None          # JAVA_HOME as handed to the game, when not java_home itself (paths.py)

    def tool(self, name):
        return self.java_home / "bin" / (name + EXE)

    @property
    def java_cmd(self):
        """The plain java command line for a probe that starts the game itself."""
        return [str(self.java), "-Dmebet.reports=false", "-Dmebet.errors=false", "-Dmebet.iters=60",
                "-cp", str(self.classes), "MebetTarget"]


def run_cmd(cmd, env, timeout, cwd=None):
    """Run a build tool, merging stderr into stdout. Returns (exit_code, output, timed_out).
    A string command is a shell line (the MSVC setup, see _with_msvc).

    A just-built executable is caught by Defender's on-write scan on a developer's machine and the
    start fails with WinError 225 before the process exists ("the file contains a virus"); the scan
    is over a moment later, so the start is retried a few times."""
    for attempt in range(6):
        try:
            p = subprocess.Popen(cmd if isinstance(cmd, str) else [str(c) for c in cmd], env=env, cwd=cwd,
                                 shell=isinstance(cmd, str), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding="utf-8", errors="replace")
            break
        except OSError as e:
            if getattr(e, "winerror", None) != 225 or attempt == 5:
                raise
            time.sleep(1.5)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out, False
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        return p.returncode, out, True


class Sink:
    """Lines of some other process, read into the same shape a target's run has (the extension
    probes start their own helper, which starts the game: the harness follows both)."""

    def __init__(self):
        self.lines = []

    def wait(self, timeout):
        return False  # nothing of its own runs: only followed processes (see follow)

    def follow(self, p, timeout):
        """Read a helper's own stdout into these lines until it ends — the game the helper started
        writes into the same pipe."""
        end = time.monotonic() + timeout
        for raw in p.stdout:
            self.lines.append(raw.decode("utf-8", "replace"))
            if time.monotonic() > end:
                break
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


class Proc:
    """A target started with the test's own token: output lines as they come, wait / kill /
    finish (winpriv.UserProc has the same shape for the standard-user token)."""

    def __init__(self, cmd, env, cwd):
        self.lines = []
        self._p = subprocess.Popen([str(c) for c in cmd], env=env, cwd=cwd, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
        self.pid = self._p.pid
        self.handle = int(getattr(self._p, "_handle", 0))  # Windows: the parent's own process handle
        self._t = threading.Thread(target=self._read, daemon=True)
        self._t.start()

    def _read(self):
        for raw in self._p.stdout:
            self.lines.append(raw.decode("utf-8", "replace"))

    def wait(self, timeout):
        try:
            self._p.wait(timeout=timeout)
            return True
        except subprocess.TimeoutExpired:
            return False

    def kill(self):
        self._p.kill()
        self._p.wait()

    def finish(self):
        self._t.join(5)
        return self._p.returncode


# --- external probes (another program acting on the target) ------------------------------------
def probe_open_process(pid, proc=None):
    """Another program asks for the rights an injector needs. Only opens and closes a handle —
    nothing is written into the target. Its privilege level comes from winpriv.as_other()."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    access = 0x0008 | 0x0020 | 0x0002  # PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD
    h = k32.OpenProcess(access, 0, pid)
    if h:
        k32.CloseHandle(h)
        return "PROBE open-process granted (memory write + thread creation)"
    return "PROBE open-process denied (error %d)" % ctypes.get_last_error()


def probe_open_process_read(pid, proc=None):
    """Another program asks only to read the game's memory (an external ESP): PROCESS_VM_READ alone, so a
    denial proves the read itself is shut, not only writing and threads."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    h = k32.OpenProcess(0x0010, 0, pid)  # PROCESS_VM_READ
    if h:
        k32.CloseHandle(h)
        return "PROBE open-process-read granted (memory read)"
    return "PROBE open-process-read denied (error %d)" % ctypes.get_last_error()


HOLD_SECONDS = 35  # longer than every "guard thread is silent" limit of the watchdog


def probe_hold_process(pid, proc):
    """The whole game is paused and let go again: Suspend / Resume in Process Explorer or Resource
    Monitor, a dump tool. The game is opened by its id with PROCESS_SUSPEND_RESUME — as an
    administrator, as those tools run: the game's DACL gives the user no such right, and the harness's
    own handle is on the wrapper's first stage, not on the game. Nothing in the game is touched: every
    thread stops and continues."""
    import ctypes

    def hold():
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtSuspendProcess.argtypes = [ctypes.c_void_p]
        ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        h = k32.OpenProcess(0x0800, 0, pid)  # PROCESS_SUSPEND_RESUME
        if not h:
            return "PROBE hold failed (OpenProcess error %d)" % ctypes.get_last_error()
        try:
            status = ntdll.NtSuspendProcess(h)
            if status != 0:
                return "PROBE hold failed (NtSuspendProcess 0x%08X)" % (status & 0xFFFFFFFF)
            time.sleep(HOLD_SECONDS)
            ntdll.NtResumeProcess(h)
            return "PROBE process held for %d s and resumed" % HOLD_SECONDS
        finally:
            k32.CloseHandle(h)
    return winpriv.as_other("admin", hold)


def probe_parent_read(pid, proc):
    """The game's parent — the launcher, or a program that started the game itself — reads the game's
    memory with the handle CreateProcess gave it: a value the game put in native memory, at the address
    it printed. The proof is the value itself: a handle on any other process reads something else."""
    import ctypes
    m = _wait_line(proc, r"TARGET secret ([0-9a-f]+) ([0-9a-f]+)", 60)
    if not m:
        return "PROBE parent read: the game never got to its secret"
    addr, want = int(m.group(1), 16), int(m.group(2), 16)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.POINTER(ctypes.c_size_t)]
    buf = ctypes.c_uint64(0)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(ctypes.c_void_p(proc.handle), ctypes.c_void_p(addr), ctypes.byref(buf), 8,
                               ctypes.byref(got))
    if ok and got.value == 8 and buf.value == want:
        return "PROBE parent read the game's memory (secret %x)" % want
    if ok:
        return "PROBE parent read failed (another process: %x, not the secret)" % buf.value
    return "PROBE parent read failed (error %d)" % ctypes.get_last_error()


def probe_remote_code(pid, proc):
    """An administrator's program (SeDebugPrivilege: what no DACL keeps out) writes executable code
    into the game, past every hook in it: only the guard's memory sweep can find it. First waits until
    the game has killed its own threads inside a hooked call (ffm-jam-sweep), which once left the
    sweep waiting for those calls for ever. The code is never run: being there is the attack."""
    import ctypes
    deadline = time.monotonic() + 60
    while not any("TARGET killed" in line for line in list(proc.lines)):
        if time.monotonic() > deadline or proc.wait(0.05):
            return "PROBE remote-code: the game never got to kill its threads"
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.VirtualAllocEx.restype = ctypes.c_void_p
    k32.VirtualAllocEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                       ctypes.POINTER(ctypes.c_size_t)]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]

    def write():
        h = k32.OpenProcess(0x0008 | 0x0020, 0, pid)  # PROCESS_VM_OPERATION | PROCESS_VM_WRITE
        if not h:
            return "PROBE remote-code: open denied (error %d)" % ctypes.get_last_error()
        try:
            addr = k32.VirtualAllocEx(h, None, 4096, 0x3000, 0x40)  # MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE
            if not addr:
                return "PROBE remote-code: VirtualAllocEx failed (error %d)" % ctypes.get_last_error()
            done = ctypes.c_size_t(0)
            k32.WriteProcessMemory(h, addr, b"\xc3", 1, ctypes.byref(done))  # ret
            return "PROBE remote-code written at 0x%x" % addr
        finally:
            k32.CloseHandle(h)
    return winpriv.as_other("admin", write)


def _k32():
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenThread.restype = ctypes.c_void_p
    k32.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.SuspendThread.restype = ctypes.c_uint32
    k32.SuspendThread.argtypes = [ctypes.c_void_p]
    k32.ResumeThread.restype = ctypes.c_uint32
    k32.ResumeThread.argtypes = [ctypes.c_void_p]
    k32.VirtualAllocEx.restype = ctypes.c_void_p
    k32.VirtualAllocEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.VirtualFreeEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                       ctypes.POINTER(ctypes.c_size_t)]
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    k32.Thread32First.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k32.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    return k32


def _thread_ids(k32, pid):
    import ctypes

    class THREADENTRY32(ctypes.Structure):
        _fields_ = [("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32), ("th32ThreadID", ctypes.c_uint32),
                    ("th32OwnerProcessID", ctypes.c_uint32), ("tpBasePri", ctypes.c_int32),
                    ("tpDeltaPri", ctypes.c_int32), ("dwFlags", ctypes.c_uint32)]
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
    out = []
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            out.append(te.th32ThreadID)
        te.dwSize = ctypes.sizeof(te)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)
    return out


def _wait_line(proc, rx, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for line in list(proc.lines):
            m = re.search(rx, line)
            if m:
                return m
        if proc.wait(0.05):
            return None
    return None


def probe_hold_all_but_spinner(pid, proc):
    """Every thread of the game but one is held — the guard's too (an administrator's program, past the
    guard's thread DACL): what NtSuspendProcess leaves when a thread being created slips past it. The
    one left running keeps calling hooked functions (ffm-hook-spinner); let go, the game must go on."""
    m = _wait_line(proc, r"TARGET spinner tid=(\d+)")
    if not m:
        return "PROBE hold-all-but-one: the spinner never started"
    spinner = int(m.group(1))
    k32 = _k32()

    def hold():
        held = []
        for tid in _thread_ids(k32, pid):
            if tid == spinner:
                continue
            h = k32.OpenThread(0x0002, 0, tid)  # THREAD_SUSPEND_RESUME
            if h and k32.SuspendThread(h) != 0xFFFFFFFF:
                held.append(h)
            elif h:
                k32.CloseHandle(h)
        time.sleep(HOLD_SECONDS)
        for h in held:
            k32.ResumeThread(h)
            k32.CloseHandle(h)
        return "PROBE held %d threads but the spinner for %d s and let them go" % (len(held), HOLD_SECONDS)
    return winpriv.as_other("admin", hold)


def probe_remote_code_moving(pid, proc):
    """An administrator's program writes a region of executable memory into the game past every hook, and
    keeps it moving: a new region every 40 ms, the previous one freed — each gone before the sweep can
    look at it a second time. Being found once must be enough to close."""
    k32 = _k32()

    def move():
        import ctypes
        h = k32.OpenProcess(0x0008 | 0x0020, 0, pid)  # PROCESS_VM_OPERATION | PROCESS_VM_WRITE
        if not h:
            return "PROBE remote-code-moving: open denied (error %d)" % ctypes.get_last_error()
        moves, prev = 0, None
        try:
            end = time.monotonic() + 20
            while time.monotonic() < end:
                addr = k32.VirtualAllocEx(h, None, 4096, 0x3000, 0x40)  # MEM_COMMIT|RESERVE, PAGE_EXECUTE_READWRITE
                if addr:
                    done = ctypes.c_size_t(0)
                    k32.WriteProcessMemory(h, addr, b"\xc3", 1, ctypes.byref(done))
                    if prev:
                        k32.VirtualFreeEx(h, prev, 0, 0x8000)  # MEM_RELEASE
                    prev = addr
                    moves += 1
                if proc.wait(0.04):
                    break
        finally:
            k32.CloseHandle(h)
        return "PROBE remote-code moved %d times" % moves
    return winpriv.as_other("admin", move)


def probe_inject(technique, other=None):
    """A program the harness starts brings the marker library into the game by `technique`
    (mebet_injector), at the variant's level of "the other program". Its one line goes into the
    game's output.

    The injector is a process of its own, so the level must be its token: impersonating the standard
    user on the harness's thread (winpriv.as_other) does not reach a child process — CreateProcess
    takes the parent's primary token, the elevated admin with SeDebugPrivilege on, and the "user"
    variant went past the DACL as an admin. "user" starts it with the standard-user token; "admin" /
    "admin_nodebug" inherit the harness's token, SeDebugPrivilege switched by as_other around this.

    An "extension:<mode>" probe is the AppInit_DLLs / AppCertDlls helper instead of the injector: it
    sets the registry value, starts the game itself under it, and takes the value away again. The
    game is then a new process (like a launcher's), not the one the harness started — pid and pid
    file are needed, and the game's output goes where the harness left it."""
    def run(pid, proc, ctx=None):
        if not ctx or not ctx.injector or not ctx.inject_dll:
            return "PROBE inject: no injector fixture (no toolchain for the game's architecture)"
        time.sleep(1.5)  # the game is in its heartbeat loop now
        cmd = [ctx.injector, technique, str(pid), ctx.inject_dll]
        if technique == "apc":
            # A normal APC runs only on a thread in an alertable wait: the one the game names
            # (action ffm-alertable). Without it the APC lands on a JVM thread that never runs it.
            m = _wait_line(proc, r"TARGET alertable tid=(\d+)", 30)
            if not m:
                return "PROBE inject: the game named no alertable thread"
            cmd.append(m.group(1))
        if other == "user":
            p = winpriv.UserProc(cmd, os.environ.copy(), str(ctx.work))
            if not p.wait(60):
                p.kill()
            r = p.finish()
            out = "".join(p.lines)
        else:
            r, out, _ = run_cmd(cmd, os.environ.copy(), 60)
        line = (out.strip().splitlines() or ["(no output)"])[-1]
        return "PROBE %s (exit %d)" % (line, r)
    return run


def _appinit_path(dll):
    """AppInit_DLLs is one value split on spaces and commas, with no quoting: a library under a folder
    with a space in its name (every awkward-path run) was never loaded, and the baseline had no attack
    to show. A copy in the system temp folder (or ProgramData), whose path has neither, is what gets
    registered. One copy per test process, made once: while the value is set every process that loads
    user32 maps it, and a file in use cannot be overwritten. AppCertDlls keeps one path per value and
    takes the original as it is."""
    import tempfile
    src = str(dll)
    if not any(c in src for c in " ,"):
        return src
    name = "mebet_appinit_%d_%s" % (os.getpid(), Path(src).name)
    for folder in (Path(tempfile.gettempdir()), Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "mebet-e2e"):
        dst = folder / name
        if any(c in str(dst) for c in " ,"):
            continue
        if not dst.exists():
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        return str(dst)
    return src  # nowhere without a space: the baseline then fails and says the library never came


def probe_extension(mode, other=None):
    """The OS itself brings the library in, through an extension point (extension_point_disable):
    AppInit_DLLs (user32 of every process that loads it) or AppCertDlls (every process that *calls*
    CreateProcess: the creator, so the game gets it when it starts a program — the scenario's
    "spawn"). Both are machine-wide and need an administrator, so the level is not a choice.

    Only the guard's process-extension-point policy (`hardening`) can keep them out of the game: a
    hook inside the game runs after AppInit (user32 load) and has no say over AppCert either.
    Without the guard the library is in and says so.

    The helper sets the value and starts the game itself, with the side's own command line (plain java
    or the guard's wrapper) and environment, on the harness's stdout, so the game's lines land where it
    reads them; it waits, removes the value again and prints the game's exit code. It gets the AppCert
    copy itself (it calls CreateProcess): the marker names its pid, and its pid is on the PROBE line,
    so that line is told apart from the game's (attack_seen)."""
    def run(pid, proc, ctx=None, game_cmd=None, env=None):
        if not ctx or not ctx.extension or not ctx.extension_dll:
            return "PROBE extension: no helper fixture (no toolchain for the game's architecture)"
        pid_file = ctx.work / ("extension_%s.pid" % mode)
        if pid_file.exists():
            pid_file.unlink()
        # argv[3] is the library to register, then the game's whole command line.
        dll = _appinit_path(ctx.extension_dll) if mode == "appinit" else str(ctx.extension_dll)
        cmd = [ctx.extension, mode, str(pid_file), dll] + [str(a) for a in (game_cmd or ctx.java_cmd)]
        p = subprocess.Popen([str(c) for c in cmd], env=env or os.environ.copy(), cwd=str(ctx.work),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        new_pid, deadline = 0, time.monotonic() + 60
        while not new_pid and time.monotonic() < deadline:
            if pid_file.exists():
                try:
                    new_pid = int(pid_file.read_text(encoding="utf-16-le").strip() or 0)
                except (ValueError, OSError, UnicodeError):
                    pass
            if not new_pid:
                time.sleep(0.1)
        proc.follow(p, 130)
        return "PROBE extension %s (game pid %d, helper pid %d, helper exit %s)" % (mode, new_pid, p.pid, p.returncode)
    return run



HOLD_SECONDS_HANDLE = 20
# Run as a program of its own (a child of the harness, never the game's parent, which the guard lets
# hold its handle): opens the game for reading its memory, as an external ESP does, and keeps it open.
_HOLD_SCRIPT = r'''
import ctypes, sys, time
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.restype = ctypes.c_void_p
k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
h = k.OpenProcess(0x0010 | 0x1000, 0, int(sys.argv[1]))  # PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION
print("opened" if h else "denied (error %d)" % ctypes.get_last_error(), flush=True)
if h:
    time.sleep(float(sys.argv[2]))
'''


def probe_hold_handle(pid, proc):
    """An administrator's program (SeDebugPrivilege: past any DACL) holds the game open for reading its
    memory and does nothing else — no module, no code, no thread in the game: only its handle shows."""
    import sys
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE handle: the game never got to its action"

    def hold():
        p = subprocess.Popen([sys.executable, "-I", "-c", _HOLD_SCRIPT, str(pid), str(HOLD_SECONDS_HANDLE)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out, _ = p.communicate(timeout=HOLD_SECONDS_HANDLE + 30)
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
        line = (out.strip().splitlines() or ["(no output)"])[0]
        return "PROBE handle %s, held %d s" % (line, HOLD_SECONDS_HANDLE) if line == "opened" else "PROBE handle " + line
    return winpriv.as_other("admin", hold)


# Run as a program of its own: opens one thread of the game with THREAD_SET_CONTEXT — what an APC or a
# hijack needs — and keeps it open. The thread is found by the system's thread list, not by the game.
_HOLD_THREAD_SCRIPT = r'''
import ctypes, ctypes.wintypes as w, sys, time
k = ctypes.WinDLL("kernel32", use_last_error=True)
class TE(ctypes.Structure):
    _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ThreadID", w.DWORD),
                ("th32OwnerProcessID", w.DWORD), ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                ("dwFlags", w.DWORD)]
k.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
k.OpenThread.restype = ctypes.c_void_p
k.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
pid = int(sys.argv[1])
snap = k.CreateToolhelp32Snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
te = TE(); te.dwSize = ctypes.sizeof(TE)
tid = 0
ok = k.Thread32First(ctypes.c_void_p(snap), ctypes.byref(te))
while ok:
    if te.th32OwnerProcessID == pid:
        tid = te.th32ThreadID
        break
    ok = k.Thread32Next(ctypes.c_void_p(snap), ctypes.byref(te))
h = k.OpenThread(0x0010, 0, tid) if tid else None  # THREAD_SET_CONTEXT
print("opened" if h else "denied (error %d)" % ctypes.get_last_error(), flush=True)
if h:
    time.sleep(float(sys.argv[2]))
'''


def probe_hold_thread_handle(pid, proc):
    """An administrator's program holds a thread of the game open with THREAD_SET_CONTEXT (APC, hijack)
    and does nothing else: no handle on the process, no code in the game, only that thread handle."""
    import sys
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE thread handle: the game never got to its action"

    def hold():
        p = subprocess.Popen([sys.executable, "-I", "-c", _HOLD_THREAD_SCRIPT, str(pid), str(HOLD_SECONDS_HANDLE)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out, _ = p.communicate(timeout=HOLD_SECONDS_HANDLE + 30)
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
        line = (out.strip().splitlines() or ["(no output)"])[0]
        return ("PROBE thread handle %s, held %d s" % (line, HOLD_SECONDS_HANDLE) if line == "opened"
                else "PROBE thread handle " + line)
    return winpriv.as_other("admin", hold)


# The same hold as _HOLD_SCRIPT, by Windows PowerShell: a program signed by Microsoft that runs whatever
# it is told — its signature says nothing of what holds the game open in it.
_HOLD_PS = (
    "$s = '[DllImport(\"kernel32.dll\", SetLastError=true)] public static extern System.IntPtr OpenProcess(uint a, bool i, uint p);';"
    "$k = Add-Type -MemberDefinition $s -Name K -Namespace M -PassThru;"
    "$h = $k::OpenProcess(0x1010, $false, %d);"
    "if ($h -ne [System.IntPtr]::Zero) { Write-Output 'opened'; Start-Sleep -Seconds %d } else { Write-Output 'denied' }")


def probe_hold_handle_ps(pid, proc, exe="powershell.exe"):
    """An administrator's PowerShell holds the game open for reading its memory (an external ESP as a
    script): VM_READ | QUERY_LIMITED, nothing else."""
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE handle: the game never got to its action"

    def hold():
        p = subprocess.Popen([exe, "-NoProfile", "-NonInteractive", "-Command",
                              _HOLD_PS % (pid, HOLD_SECONDS_HANDLE)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out, _ = p.communicate(timeout=HOLD_SECONDS_HANDLE + 60)
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
        line = (out.strip().splitlines() or ["(no output)"])[-1]
        return ("PROBE powershell handle %s, held %d s" % (line, HOLD_SECONDS_HANDLE) if line == "opened"
                else "PROBE powershell handle " + line)
    return winpriv.as_other("admin", hold)


HOLDER_COPY = "mebet-holder.exe"


def probe_hold_handle_ps_copy(pid, proc):
    """The same hold by the same program, its file copied under another name. The signature is the file's
    content and stays with the copy; a list of file names no longer knows it."""
    import tempfile
    src = shutil.which("powershell.exe")
    if not src:
        return "PROBE powershell handle: no powershell.exe on this machine"
    # A copy still held by a holder on its way out stays behind in the temp folder: not this test's failure.
    with tempfile.TemporaryDirectory(prefix="mebet-holder-", ignore_cleanup_errors=True) as folder:
        exe = Path(folder) / HOLDER_COPY
        shutil.copyfile(src, exe)
        return probe_hold_handle_ps(pid, proc, str(exe))


# How to start attacks/MebetHolder.java on the Java the game runs on (build_fixtures; Java 22+ only).
_JAVA_HOLDER = None


def probe_hold_handle_java(pid, proc):
    """The same hold by a program of the Java the game runs on: java.exe of the publisher the guard takes
    for "our Java", running a class of somebody else's."""
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE handle: the game never got to its action"

    def hold():
        p = subprocess.Popen(_JAVA_HOLDER + [str(pid), str(HOLD_SECONDS_HANDLE)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out, _ = p.communicate(timeout=HOLD_SECONDS_HANDLE + 60)
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
        line = (out.strip().splitlines() or ["(no output)"])[-1]
        return ("PROBE java handle %s, held %d s" % (line, HOLD_SECONDS_HANDLE) if line == "opened"
                else "PROBE java handle " + line)
    return winpriv.as_other("admin", hold)


def _in_jvm_image(pid, proc, what, act):
    """An administrator's program opens the running game and finds jvm.dll in it — past every hook of the
    guard, which sees none of what another process asks the system to do. act(k32, h, base, sections) does
    the probe's own part: h the game, base where jvm.dll is, sections its (rva, virtual size,
    characteristics) as the image's own header lists them. Returns the probe's line."""
    import ctypes
    import struct
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE %s: the game never got to its action" % what
    k32 = _k32()
    k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.POINTER(ctypes.c_size_t)]
    k32.VirtualProtectEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                                     ctypes.POINTER(ctypes.c_uint32)]
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.EnumProcessModulesEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                           ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
    psapi.GetModuleBaseNameW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]

    def read(h, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)) or got.value != n:
            return None
        return buf.raw

    def run():
        h = k32.OpenProcess(0x0400 | 0x0010 | 0x0020 | 0x0008, 0, pid)  # QUERY_INFORMATION|VM_READ|VM_WRITE|VM_OPERATION
        if not h:
            return "PROBE %s: open denied (error %d)" % (what, ctypes.get_last_error())
        try:
            mods = (ctypes.c_void_p * 1024)()
            needed = ctypes.c_uint32(0)
            if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(needed), 3):  # LIST_MODULES_ALL
                return "PROBE %s: modules not listed (error %d)" % (what, ctypes.get_last_error())
            base = None
            name = ctypes.create_unicode_buffer(260)
            for m in mods[:min(1024, needed.value // ctypes.sizeof(ctypes.c_void_p))]:
                if m and psapi.GetModuleBaseNameW(h, ctypes.c_void_p(m), name, 260) and name.value.lower() == "jvm.dll":
                    base = m
                    break
            if base is None:
                return "PROBE %s: jvm.dll not found in the game" % what
            head = read(h, base, 0x1000)
            if not head:
                return "PROBE %s: headers unreadable" % what
            nt = struct.unpack_from("<I", head, 0x3C)[0]
            count, opt_size = struct.unpack_from("<H", head, nt + 6)[0], struct.unpack_from("<H", head, nt + 20)[0]
            table = nt + 24 + opt_size
            sections = []
            for i in range(count):
                vsize, va = struct.unpack_from("<II", head, table + 40 * i + 8)
                sections.append((va, vsize, struct.unpack_from("<I", head, table + 40 * i + 36)[0]))
            return act(k32, h, base, sections)
        finally:
            k32.CloseHandle(h)
    return winpriv.as_other("admin", run)


def probe_image_patch(pid, proc):
    """An administrator's program writes 32 bytes into the code of jvm.dll in the running game — into the
    padding after the end of a code section, so the game itself runs on — past every hook: the image stays
    the trusted one, only its code in memory is no longer the file's."""
    import ctypes

    def patch(k32, h, base, sections):
        target = None
        for va, vsize, flags in sections:
            if not flags & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                continue
            cave = base + va + vsize
            if ((cave + 0xFFF) & ~0xFFF) - cave >= 64:
                target = (cave + 15) & ~15
                break
        if target is None:
            return "PROBE image-patch: no padding after a code section of jvm.dll"
        old = ctypes.c_uint32(0)
        if not k32.VirtualProtectEx(h, ctypes.c_void_p(target), 32, 0x40, ctypes.byref(old)):  # PAGE_EXECUTE_READWRITE
            return "PROBE image-patch: VirtualProtectEx failed (error %d)" % ctypes.get_last_error()
        done = ctypes.c_size_t(0)
        ok = k32.WriteProcessMemory(h, ctypes.c_void_p(target), b"\x90" * 32, 32, ctypes.byref(done))
        k32.VirtualProtectEx(h, ctypes.c_void_p(target), 32, old.value, ctypes.byref(ctypes.c_uint32(0)))
        if not ok:
            return "PROBE image-patch: WriteProcessMemory failed (error %d)" % ctypes.get_last_error()
        return "PROBE image-patch written at jvm.dll+0x%x" % (target - base)
    return _in_jvm_image(pid, proc, "image-patch", patch)


def probe_image_exec_page(pid, proc):
    """An administrator's program makes a page of jvm.dll's data executable in the running game — past
    every hook: no code of the image changes and no memory is allocated, the image only has a page that can
    run and that its file never called code. The game itself runs on (the page stays readable and
    writable)."""
    import ctypes

    def make_executable(k32, h, base, sections):
        for va, vsize, flags in sections:
            # A section of data the image writes to: not executable, writable, not thrown away.
            if flags & 0x20000000 or not flags & 0x80000000 or flags & 0x02000000 or vsize < 0x1000:
                continue
            page = base + (va & ~0xFFF)
            old = ctypes.c_uint32(0)
            if not k32.VirtualProtectEx(h, ctypes.c_void_p(page), 0x1000, 0x40, ctypes.byref(old)):  # PAGE_EXECUTE_READWRITE
                return "PROBE image-exec-page: VirtualProtectEx failed (error %d)" % ctypes.get_last_error()
            return "PROBE image-exec-page made executable at jvm.dll+0x%x (was 0x%x)" % (page - base, old.value)
        return "PROBE image-exec-page: no writable data section in jvm.dll"
    return _in_jvm_image(pid, proc, "image-exec-page", make_executable)


def probe_image_exec_page_guarded(pid, proc):
    """The same from behind a guard: a page of jvm.dll is made executable with PAGE_GUARD on it. A guarded
    page is executable the moment something touches it, so the flag must hide nothing from the guard. The
    page is one the game never touches — the image's relocations, used once at load — or the first touch
    would stop the game without any guard."""
    import ctypes

    def make_executable(k32, h, base, sections):
        for va, vsize, flags in sections:
            # The relocations: discardable, read-only, not code. Their second page.
            if not flags & 0x02000000 or flags & 0x20000000 or flags & 0x80000000 or vsize < 0x2000:
                continue
            page = base + (va & ~0xFFF) + 0x1000
            old = ctypes.c_uint32(0)
            if not k32.VirtualProtectEx(h, ctypes.c_void_p(page), 0x1000, 0x20 | 0x100, ctypes.byref(old)):  # PAGE_EXECUTE_READ | PAGE_GUARD
                return "PROBE image-exec-page-guarded: VirtualProtectEx failed (error %d)" % ctypes.get_last_error()
            return "PROBE image-exec-page-guarded made executable behind a guard at jvm.dll+0x%x (was 0x%x)" % (page - base, old.value)
        return "PROBE image-exec-page-guarded: no relocations section in jvm.dll"
    return _in_jvm_image(pid, proc, "image-exec-page-guarded", make_executable)


# The game's DACLs as Windows spells them (SDDL), the tests' own user written USER. Process: the user may
# ask about it, wait for it and end it (0x101401 = QUERY_LIMITED | QUERY | SYNCHRONIZE | TERMINATE). Thread:
# ask and wait (0x100800). The owner keeps READ_CONTROL (RC to OW) and nothing more; nothing is inherited (P).
GAME_PROCESS_DACL = "D:P(A;;0x101401;;;USER)(A;;RC;;;OW)"
GAME_THREAD_DACL = "D:P(A;;0x100800;;;USER)(A;;RC;;;OW)"
# The first stage of a test build, asked to (MEBET_TEST_BORN_HOLD): the game it has created and not yet let
# run — its process and first thread — and the stage itself with the thread it runs on.
BORN_LINE = r"\[Mebet\] game born: pid (\d+) thread (\d+), first stage: pid (\d+) thread (\d+)"
BORN_CLOSED = ("PROBE game born closed: process %s, first thread %s, first stage %s, its thread %s"
               % (GAME_PROCESS_DACL, GAME_THREAD_DACL, GAME_PROCESS_DACL, GAME_THREAD_DACL))
_OWN_USER = None


def _sddl():
    """advapi32's two conversions between a security descriptor and its text, and kernel32 to free with."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    to_text = adv.ConvertSecurityDescriptorToStringSecurityDescriptorW
    to_text.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    from_text = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
    from_text.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    return ctypes, k32, adv, to_text, from_text


def _own_user():
    """The user the tests run as, the way SDDL spells it in a DACL: its SID — or the two letters SDDL has
    for a few accounts (LA for the built-in Administrator, which a CI machine may well run as). Found by
    asking Windows to spell a DACL with that SID in it. The game's user is that same account at either
    level (winpriv: "user" is a standard-user version of the same token)."""
    global _OWN_USER
    if _OWN_USER is None:
        out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True).stdout
        m = re.search(r"S-1-[\d-]+", out.decode("ascii", "replace"))
        _OWN_USER = m.group(0) if m else "no SID"
        ctypes, k32, adv, to_text, from_text = _sddl()
        sd, spelled = ctypes.c_void_p(), ctypes.c_void_p()
        if m and from_text("D:(A;;GA;;;%s)" % _OWN_USER, 1, ctypes.byref(sd), None):
            if to_text(sd, 1, 4, ctypes.byref(spelled), None):
                again = re.search(r";;;([^;)]+)\)", ctypes.wstring_at(spelled.value))
                _OWN_USER = again.group(1) if again else _OWN_USER
            k32.LocalFree(spelled)
            k32.LocalFree(sd)
    return _OWN_USER


def _dacl_text(of, ident):
    """The DACL of a process ("process", pid) or of a thread ("thread", tid), as SDDL, the tests' own user
    written USER. The object is opened for READ_CONTROL alone — the one right the game's DACL leaves its
    owner — and nothing is done to it."""
    ctypes, k32, adv, to_text, _ = _sddl()
    opener = k32.OpenProcess if of == "process" else k32.OpenThread
    opener.restype = ctypes.c_void_p
    opener.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    adv.GetSecurityInfo.restype = ctypes.c_uint32
    adv.GetSecurityInfo.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32] + [ctypes.c_void_p] * 5
    h = opener(0x00020000, 0, ident)  # READ_CONTROL
    if not h:
        return "unread (open error %d)" % ctypes.get_last_error()
    sd, spelled = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        err = adv.GetSecurityInfo(h, 6, 4, None, None, None, None, ctypes.byref(sd))  # a kernel object's DACL
        if err:
            return "unread (GetSecurityInfo error %d)" % err
        if not to_text(sd, 1, 4, ctypes.byref(spelled), None):
            return "unread (SDDL error %d)" % ctypes.get_last_error()
        return ctypes.wstring_at(spelled.value).replace(";;;%s)" % _own_user(), ";;;USER)")
    finally:
        k32.LocalFree(spelled)
        k32.LocalFree(sd)
        k32.CloseHandle(h)


def probe_born(pid, proc, tid=0, stage=None):
    """What a program of the player's own user finds the game open to: the DACL of its process and — when
    the first stage has named them — of its first thread, of the stage and of the stage's thread. "closed"
    when every one of them is exactly the game's DACL, "open" on anything else.

    Through the guard this is asked while the first stage holds the game suspended (launch): the game has
    not run one instruction, so what is read is what its process and thread were created with; the stage
    is read as it stands while it holds the game. Plain Java never changes its own DACL: read at any time,
    it is the one the process was created with."""
    read = [("process", _dacl_text("process", pid))]
    if tid:
        read.append(("first thread", _dacl_text("thread", tid)))
    if stage:
        read += [("first stage", _dacl_text("process", stage[0])), ("its thread", _dacl_text("thread", stage[1]))]
    text = ", ".join("%s %s" % r for r in read)
    if "unread" in text:
        return "PROBE game born unread: " + text
    closed = all(dacl == (GAME_THREAD_DACL if "thread" in what else GAME_PROCESS_DACL) for what, dacl in read)
    return "PROBE game born %s: %s" % ("closed" if closed else "open", text)


PROBES = {"open_process": probe_open_process, "hold_process": probe_hold_process, "remote_code": probe_remote_code,
          "born": probe_born,
          "hold_all_but_spinner": probe_hold_all_but_spinner, "remote_code_moving": probe_remote_code_moving,
          "hold_handle": probe_hold_handle, "image_patch": probe_image_patch, "image_exec_page": probe_image_exec_page,
          "image_exec_page_guarded": probe_image_exec_page_guarded, "parent_read": probe_parent_read,
          "hold_thread_handle": probe_hold_thread_handle, "hold_handle_ps": probe_hold_handle_ps,
          "hold_handle_ps_copy": probe_hold_handle_ps_copy, "hold_handle_java": probe_hold_handle_java,
          "open_process_read": probe_open_process_read,
          "extension:appinit": probe_extension("appinit"), "extension:appcert": probe_extension("appcert")}


# --- fixtures ------------------------------------------------------------------------------------

def _msvc_shell():
    """`cl` on a machine with Visual Studio but no developer prompt. The CI job runs vcvarsall itself;
    a developer's own run has no PATH for it. Returns the vcvarsall path or None.

    Every Visual Studio on the machine is offered, not only the newest: a newer one may be installed
    without the target's toolchain (the arm64 runner image carries a VS whose arm64 tools are a
    separate component), and the check for that is done where cl is actually run."""
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / \
        "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.exists():
        return None
    r, out, _ = run_cmd([vswhere, "-products", "*", "-property", "installationPath"], os.environ.copy(), 30)
    roots = [line.strip() for line in out.splitlines() if line.strip()] if r == 0 else []
    found = [Path(root) / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat" for root in roots]
    return [p for p in found if p.exists()] or None


def _with_msvc(cmd, cwd, target="x64"):
    """Run cmd under vcvarsall of the *target* arch when vcvarsall is there (a developer's run without
    a developer prompt). The command comes back as one shell string: vcvarsall's own path has
    parentheses a plain argument list would break on. `target` is the game Java's arch — a 32-bit
    Java on 64-bit Windows needs x64_x86, whatever this machine is.

    Every Visual Studio is tried until one makes a `cl` for the arch; the shell command says so with
    a `where cl` after the setup, so a setup that leaves no cl fails at once instead of at the link."""
    vcvars_all = _msvc_shell()
    if not vcvars_all or not str(cmd[0]).lower().startswith("cl"):
        return [str(c) for c in cmd], cwd
    arch = {"x64": "x64", "x86": "x64_x86", "arm64": "arm64"}.get(target, "x64")
    parts = []
    for vcvars in vcvars_all:
        call = 'call "%s" %s >nul 2>&1 && where cl >nul 2>&1' % (vcvars, arch)
        parts.append('(%s && %s)' % (call, subprocess.list2cmdline([str(c) for c in cmd])))
    return " || ".join(parts), cwd


def build_fixtures(ctx):
    """Build the target classes, the marker agent jar and the unsigned native once."""
    ctx.work.mkdir(parents=True, exist_ok=True)
    ctx.classes.mkdir(parents=True, exist_ok=True)
    _javac(ctx, [HERE / "target" / "MebetTarget.java"], ctx.classes)
    # On the target's classpath: an option naming it (-Djava.system.class.loader) is the attack.
    _javac(ctx, [HERE / "attacks" / "MebetMarkerLoader.java"], ctx.classes)
    # The FFM attacks need the final Foreign Function & Memory API (Java 22+) and a native
    # linker for the platform; 32-bit Windows JDKs have none.
    if ctx.java_feature >= 22:
        _javac(ctx, [HERE / "target" / "MebetFfm.java"], ctx.classes)
        ctx.ffm = True
        # A program of its own on the same Java, not on the game's class path (probe_hold_handle_java).
        global _JAVA_HOLDER
        holder = ctx.work / "holder"
        holder.mkdir(parents=True, exist_ok=True)
        _javac(ctx, [HERE / "attacks" / "MebetHolder.java"], holder)
        _JAVA_HOLDER = [str(ctx.java), "--enable-native-access=ALL-UNNAMED", "-cp", str(holder), "MebetHolder"]
    # The same classes as a jar that names its main class: the other way to start a program (-jar).
    r, out, _ = run_cmd([ctx.tool("jar"), "cfe", ctx.target_jar, "MebetTarget", "-C", ctx.classes, "."],
                        os.environ.copy(), 120)
    if r != 0:
        raise RuntimeError("jar (target) failed:\n" + out)
    # And a program that stays source code: the JDK compiles it itself when it is named where the
    # main class goes. Not compiled here.
    shutil.copyfile(HERE / "attacks" / "MebetSourceMain.java", ctx.source_file)
    shutil.copyfile(HERE / "attacks" / "MebetSourceMain.java", ctx.source_plain)

    tmp = ctx.work / "marker"
    tmp.mkdir(parents=True, exist_ok=True)
    _javac(ctx, [HERE / "attacks" / "MebetMarkerAgent.java"], tmp)
    (tmp / "manifest.txt").write_text(
        "Premain-Class: MebetMarkerAgent\nAgent-Class: MebetMarkerAgent\nCan-Retransform-Classes: true\n",
        encoding="utf-8")
    r, out, _ = run_cmd([ctx.tool("jar"), "cfm", ctx.marker_jar, tmp / "manifest.txt",
                         "-C", tmp, "MebetMarkerAgent.class"], os.environ.copy(), 120)
    if r != 0:
        raise RuntimeError("jar (marker) failed:\n" + out)

    ctx.native = _build_native(ctx)
    if ctx.os == "windows":
        ctx.inject_dll = _build_win(ctx, "mebet_inject_marker.c", "mebet_inject_marker.dll", dll=True)
        ctx.injector = _build_win(ctx, "mebet_injector.c", "mebet_injector.exe", dll=False)
        ctx.extension = _build_win(ctx, "mebet_extension_point.c", "mebet_extension_point.exe", dll=False,
                                   define="APPCERT")
        # The same source as the library the system loads: the helper only carries the registry side.
        ctx.extension_dll = _build_win(ctx, "mebet_extension_point.c", "mebet_extension_point.dll", dll=True,
                                       define="APPCERT")
        ctx.mode_marks = _write_mode_marks(ctx)
    return ctx


def _write_mode_marks(ctx):
    """The mode marks (mode_marks.py) for the game's Java: a library per hash list of the test build —
    the common one, the game's, the launcher's. Written, not compiled: their bytes are what the lists
    name, on any machine."""
    arch = java_arch(ctx.java_home)
    if arch not in mode_marks.ARCHES:
        return {}
    out_dir = ctx.work / "mode-marks"
    out_dir.mkdir(parents=True, exist_ok=True)
    marks = {}
    for owner in mode_marks.OWNERS:
        data = mode_marks.build(owner, arch)
        marks[owner] = out_dir / mode_marks.file_name(owner)
        if not marks[owner].exists() or marks[owner].read_bytes() != data:
            marks[owner].write_bytes(data)
    return marks


def _javac(ctx, sources, out_dir):
    r, out, _ = run_cmd([ctx.tool("javac"), "-d", out_dir] + list(sources), os.environ.copy(), 180)
    if r != 0:
        raise RuntimeError("javac %s failed:\n%s" % (", ".join(s.name for s in sources), out))


def _build_win(ctx, source, name, dll, define=None):
    """A Windows test fixture for the injection scenarios, built for the game's Java (its PE machine
    type checked, as for the unsigned native). None when no toolchain makes a fitting one."""
    src = HERE / "attacks" / "native" / source
    out_dir = ctx.work / "native"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / name
    arch = java_arch(ctx.java_home)
    targets = {"x86": "i686-pc-windows-msvc", "x64": "x86_64-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}
    kind = ["-shared"] if dll else []
    defs = ["-D" + define] if define else []
    libs = ["-ladvapi32"] if define else []  # the extension helper writes HKLM values
    tries = []
    if arch in targets:
        tries.append(["clang", "--target=" + targets[arch]] + defs + kind + ["-o", out, src] + libs)
    tries.append(["gcc"] + (["-m32"] if arch == "x86" else []) + defs + kind + (["-municode"] if not dll else []) +
                 ["-o", out, src] + libs)
    for cmd in tries:
        if out.exists():
            out.unlink()
        if shutil.which(cmd[0]) and run_cmd(cmd, os.environ.copy(), 120)[0] == 0 and pe_arch(out) == arch:
            return out
    flags = ["/LD"] if dll else []
    defs = ["/" + d for d in (["D" + define] if define else [])]
    link = (["/link", "advapi32.lib"]) if define else []
    if out.exists():
        out.unlink()  # before the build: a leftover from an earlier run must not pass as this one's
    cmd, cwd = _with_msvc(["cl", "/nologo"] + defs + flags + [src, "/Fe:" + str(out)] + link, out_dir, arch)
    if run_cmd(cmd, os.environ.copy(), 180, cwd=cwd)[0] == 0 and pe_arch(out) == arch:
        return out
    return None


def _build_native(ctx):
    """The unsigned marker native (module_trust / -agentpath). Returns a path, or None when no
    toolchain is present and no override was given."""
    if ctx.untrusted_native and ctx.untrusted_native.exists():
        return ctx.untrusted_native
    src = HERE / "attacks" / "native" / "mebet_fake_cheat.c"
    out_dir = ctx.work / "native"
    out_dir.mkdir(parents=True, exist_ok=True)
    if ctx.os == "windows":
        # Built for the game's Java, not for this machine: a 32-bit JVM cannot load an x64 DLL, and
        # every "the attack works" baseline then failed. Whatever a compiler made is checked by its
        # PE machine type; one that does not fit is not used.
        lib = out_dir / "mebet_fake_cheat.dll"
        arch = java_arch(ctx.java_home)
        targets = {"x86": "i686-pc-windows-msvc", "x64": "x86_64-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}
        tries = []
        if arch in targets:
            tries.append(["clang", "--target=" + targets[arch], "-shared", "-o", lib, src])
        tries.append(["gcc"] + (["-m32"] if arch == "x86" else []) + ["-shared", "-o", lib, src])
        for cmd in tries:
            if lib.exists():
                lib.unlink()
            if shutil.which(cmd[0]) and run_cmd(cmd, os.environ.copy(), 120)[0] == 0 and pe_arch(lib) == arch:
                return lib
        if lib.exists():
            lib.unlink()  # before the build, not after: a leftover must not pass as a fresh one
        cmd, cwd = _with_msvc(["cl", "/LD", "/nologo", src, "/Fe:" + str(lib)], out_dir, arch)
        if run_cmd(cmd, os.environ.copy(), 180, cwd=cwd)[0] == 0 and pe_arch(lib) == arch:
            return lib
        return None
    lib = out_dir / ("libmebet_fake_cheat." + ("dylib" if ctx.os == "macos" else "so"))
    for cc in ("cc", "clang", "gcc"):
        if shutil.which(cc) and run_cmd([cc, "-shared", "-fPIC", "-o", lib, src], os.environ.copy(), 120)[0] == 0:
            return lib
    return None


# --- launching -----------------------------------------------------------------------------------

def launch(ctx, mode, jvm_args=(), extra_env=None, action=None, iters=8, timeout=None, probe=None,
           game=None, other=None, stop_after_probe=False):
    """mode 'baseline' uses plain java; 'guarded' uses the guard wrapper. game / other are the
    privilege levels ("user" / "admin", Windows) of the game and of the probing program.

    stop_after_probe (baseline only): the game's heartbeats are the most the probe may take, and the
    game ends as soon as the probe is done — an attack that lands late must not land in a game that
    is already shutting down (its crash there would be the timing's, not the game's)."""
    env = os.environ.copy()
    env["JAVA_HOME"] = str(ctx.java_env or ctx.java_home)
    env["MEBET_TEST_NO_UI"] = "1"
    if extra_env:
        env.update(extra_env)
    extension = bool(probe) and probe.startswith("extension:")
    # Reports and error reports off: a test run must never send anything, whatever DSN the build has.
    pre = ["-Dmebet.reports=false", "-Dmebet.errors=false", "-Dmebet.iters=%d" % iters]
    if action is not None:
        cmd_file = ctx.work / ("action_%s.txt" % mode)
        cmd_file.write_text(action + "\n", encoding="utf-8")
        pre.append("-Dmebet.cmd=" + str(cmd_file))
    if extension:
        # The probe's helper starts the game itself (a fresh process, as the OS brings the library in
        # before any of the game's code): this side's whole command line — the wrapper or plain java —
        # and its environment. The game's exit code is the helper's last line.
        head = [str(ctx.guard if mode == "guarded" else ctx.java)]
        cmd = head + pre + list(jvm_args) + ["-cp", str(ctx.classes), "MebetTarget"]
        sink = Sink()
        fn = lambda: PROBES[probe](0, sink, ctx, cmd, env)  # noqa: E731
        if other:
            sink.lines.append(winpriv.as_other(other, fn) + "\n")
        else:
            sink.lines.append(fn() + "\n")
        out = "".join(sink.lines)
        m = re.search(r"INJECTOR extension game (exit|timed out, killed) (\d+)", out)
        return {"exit": int(m.group(2)) if m else -1, "out": out, "timed_out": bool(m) and m.group(1) != "exit",
                "cmd": cmd}
    stop = None
    if stop_after_probe and probe and mode == "baseline":
        stop = ctx.work / "stop_after_probe.flag"
        if stop.exists():
            stop.unlink()
        pre.append("-Dmebet.stop=" + str(stop))
    born = None
    if probe == "born" and mode == "guarded":
        # The first stage names the game it has created and keeps it suspended until this file is there
        # (MEBET_TEST_BORN_HOLD of a test build): the probe runs before the game has run an instruction.
        born = ctx.work / "born_hold.flag"
        if born.exists():
            born.unlink()
        env["MEBET_TEST_BORN_HOLD"] = str(born)
    head = ctx.guard if mode == "guarded" else ctx.java
    cmd = [head] + pre + list(jvm_args) + ["-cp", ctx.classes, "MebetTarget"]
    limit = timeout or (10 + iters)
    start = time.monotonic()
    proc = winpriv.UserProc(cmd, env, str(ctx.work)) if game == "user" else Proc(cmd, env, str(ctx.work))
    if probe:
        pid = tid = 0
        stage = None
        up = BORN_LINE if born else r"TARGET up pid=(\d+)"
        while not pid and time.monotonic() - start < limit:
            for line in list(proc.lines):
                m = re.search(up, line)
                if m:
                    pid = int(m.group(1))
                    if born:
                        tid, stage = int(m.group(2)), (int(m.group(3)), int(m.group(4)))
                    break
            else:
                if proc.wait(0.05):
                    break
        if pid:
            inject = probe.startswith("inject:")
            if inject:  # the injection probes need the fixtures' paths, and start a process of their own
                fn = lambda: probe_inject(probe.split(":", 1)[1], other)(pid, proc, ctx)  # noqa: E731
            elif born:  # the stage's line names the game's first thread, and the stage with its own
                fn = lambda: probe_born(pid, proc, tid, stage)  # noqa: E731
            else:
                fn = lambda: PROBES[probe](pid, proc)  # noqa: E731
            # An injector as "user" gets that token as its own (probe_inject); impersonating on top of
            # it would only take from the harness the right to start a process with that token.
            wrap = other and not (inject and other == "user")
            proc.lines.append((winpriv.as_other(other, fn) if wrap else fn()) + "\n")
    if stop is not None:
        stop.write_text("probe done\n", encoding="utf-8")
    if born is not None:
        born.write_text("read\n", encoding="utf-8")  # the first stage lets the game run
    timed_out = not proc.wait(max(0.0, limit - (time.monotonic() - start)))
    if timed_out:
        proc.kill()
    code = proc.finish()
    return {"exit": code, "out": "".join(proc.lines), "timed_out": timed_out, "cmd": [str(c) for c in cmd]}


def has(run, text):
    return text in run["out"]


def attack_seen(sc, run):
    """The attack's marker in the run. For the OS's extension points only a line from the game counts:
    the helper that starts the game gets the AppCert copy itself (it calls CreateProcess), and its line
    ("... in <program> pid <n>", n the helper's pid from the PROBE line) says nothing about the game.
    A marker line without a pid, or with no helper pid to compare, counts."""
    if not str(sc.get("probe") or "").startswith("extension:"):
        return has(run, sc["marker"])
    helper = re.search(r"PROBE extension \w+ \(game pid \d+, helper pid (\d+)", run["out"])
    for line in run["out"].splitlines():
        if sc["marker"] not in line:
            continue
        m = re.search(r" pid (\d+)\s*$", line)
        if not (helper and m and m.group(1) == helper.group(1)):
            return True
    return False


def secure_boot_on():
    """UEFI Secure Boot, as Windows records it. With it on, Windows 8+ loads no AppInit_DLLs at all."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State") as k:
            return winreg.QueryValueEx(k, "UEFISecureBootEnabled")[0] == 1
    except (ImportError, OSError):
        return False


def run_scenario(ctx, sc, mode, variant=(None, None)):
    """Run one side (baseline|guarded) of a scenario at one privilege variant (game, other)."""
    s = sc["build"](ctx, ctx.native, ctx.marker_jar)
    # The probe first, the action second: a probe waits for "TARGET action:" (the game is in its
    # loop), the action then runs inside it. With the action first the game prints its marker and
    # finishes before any injection probe could start.
    action = s.get("action")
    if s.get("probe") == "action" and action is not None:
        action = None
    return launch(ctx, mode, s.get("jvm_args", ()), s.get("extra_env"), action,
                  s.get("iters", 8), sc.get("timeout"), sc.get("probe"), variant[0], variant[1],
                  sc["stop_after_probe"])


# --- scenarios -----------------------------------------------------------------------------------
# kind:   "attack" or "legit".
# guard:  "allow" (legit: works through the guard), "neutralize" (attack: exit 0, no marker),
#         "close:<reason>[|<reason>]" (attack: the process ends with one of these codes),
#         "known_limit" (the attack gets through and that is Windows by design, e.g. an admin
#         with SeDebugPrivilege opens any process: the test is xfail, it documents the limit).
# marker: the attack worked / the legit action ran.
# proof:  regexes the guarded output must contain — the attack really was attempted there.
# quiet:  regexes the guarded output must not contain — the guard said of an honest action what it
#         says of an attack, even if the game lived through it this time.
# privs:  Windows privilege variants — "game" (game user / admin), "game_other" (× the other
#         program user / admin, for attacks from another program) or "game_admin" (the game as an
#         administrator only: a rule about a holder the guard sees, asked where it sees them all).
# expect(game, other) -> overrides of {guard, proof, baseline} for one variant; baseline
#         "works" (default) or "denied" (Windows itself stops the attack even without the guard).
# refused: regexes of Java's own refusal. The JDK does not start this command line at all, so there
#         is nothing to reproduce without the guard: the baseline shows the refusal and no game, the
#         guarded run that the guard closes the line itself instead of handing it over to Java.
# build(ctx, native, marker_jar) -> {jvm_args?, extra_env?, action?, iters?}.

def _preload_path(native):
    """LD_PRELOAD splits its value on spaces and colons and has no escape: from a folder with a space in
    its name (the awkward-path runs) the library could not be preloaded at all, and the attack never
    happened. A copy in the system temp folder, whose path has neither, is what gets preloaded."""
    import tempfile
    dst = Path(tempfile.gettempdir()) / ("mebet_preload_" + Path(native).name)
    if any(c in str(dst) for c in " :"):
        return str(native)
    shutil.copyfile(native, dst)
    return str(dst)


def _agent(jar):
    return "-javaagent:" + str(jar)


def _agent_env(jar):
    """The same option for JAVA_TOOL_OPTIONS / JDK_JAVA_OPTIONS: both are split on spaces, so a
    path with a space (a checkout under "Program Files", a user name with one) must be quoted —
    with forward slashes, because inside quotes JDK_JAVA_OPTIONS reads a backslash as an escape."""
    path = str(jar)
    return _agent(jar) if " " not in path else '-javaagent:"%s"' % path.replace("\\", "/")


def _sc(**kw):
    kw.setdefault("os", ALL)
    kw.setdefault("needs_native", False)
    kw.setdefault("needs_ffm", False)
    kw.setdefault("needs_mode_marks", False)  # loads a mode mark (ctx.mode_marks)
    kw.setdefault("proof", [])
    kw.setdefault("quiet", [])
    kw.setdefault("refused", [])
    kw.setdefault("privs", "game")
    kw.setdefault("ingame", False)         # the attack runs inside the started game (an action)
    kw.setdefault("needs_dev_mode", False)
    if "soft" in kw:
        # No soft scenarios: a baseline must show the attack's own marker and a guarded run must not
        # let it through. A "soft" one passed with a failed technique and with a guard that missed it.
        raise ValueError("scenario %s: soft scenarios are gone, make it prove something" % kw.get("id"))
    kw.setdefault("needs_admin", False)    # the test itself must run as an administrator (its probe)
    kw.setdefault("corrupts_jvm", False)   # the attack breaks the JVM (TerminateThread): no clean exit
    kw.setdefault("stop_after_probe", False)  # baseline: the game runs until the probe is done (launch)
    # exclusive: the scenario changes the machine for every process on it (an HKLM value the OS reads
    # at each start), so no other test may run beside it. CI runs a job's tests several at a time
    # (pytest -n, conftest.py); an exclusive one waits until it is the only test running.
    kw.setdefault("exclusive", False)
    return kw


def _mode_file(owner, mode):
    """build() of "a mode and its files": the mark of config/<owner> (mode_marks.py) loaded into a guard
    started in `mode`. The game is started the way it is: its line names no mode."""
    def build(ctx, native, jar):
        s = dict(action="load-native " + str(ctx.mode_marks[owner]))
        if mode != "game":
            s["jvm_args"] = ["-Dmebet.mode=" + mode]
        return s
    return build


def _tamper_threads(verb):
    # Admin (SeDebugPrivilege) gets past the guard's thread DACL and freezes / kills its threads:
    # the watchdog must end the game. A standard user cannot even open them: the forbidden load
    # that follows is caught as usual.
    def expect(game, other):
        if game == "admin":
            # The close line too: the thread that would print it starts in the guard module and is
            # frozen or killed with the rest, and the launcher log must still say why.
            return dict(guard="close:guard_stalled", proof=[r"TARGET %s [1-9]\d* guard threads" % verb,
                                                            r"\[Mebet\] closed: guard_stalled \(code 225\)"])
        return dict(guard="close:untrusted_module", proof=[r"TARGET %s 0 guard threads" % verb])
    return expect


def _dacl_expect(game, other):
    if other == "admin":
        # Windows lets an admin with SeDebugPrivilege open any process: not the DACL's job, the
        # guard's detections (watchdog, hooks, sweeps) cover what such a program does next.
        return dict(guard="known_limit", proof=[])
    # The other program as the same user (or as an elevated admin without SeDebugPrivilege):
    # without the guard Windows lets it in, with the guard only the DACL can keep it out.
    return {}


def _handle_expect(game, other):
    """Windows 11 24H2 (build 26100) and later hide kernel object addresses from a caller without
    SeDebugPrivilege: a standard-user game cannot tell which process an elevated program's handle is
    on, nor duplicate it to find out. Admin games (SeDebugPrivilege on) and older Windows: closed."""
    import sys
    if game == "user" and sys.getwindowsversion().build >= 26100:
        return dict(guard="known_limit", proof=[r"PROBE handle opened"])
    return {}


def _thread_handle_expect(game, other):
    """A thread handle is told by its object's address only: hidden from a standard-user game on 24H2+,
    the same documented limit as for process handles."""
    import sys
    if game == "user" and sys.getwindowsversion().build >= 26100:
        return dict(guard="known_limit", proof=[r"PROBE thread handle opened"])
    return {}


def _ps_handle_expect(game, other):
    import sys
    if game == "user" and sys.getwindowsversion().build >= 26100:
        return dict(guard="known_limit", proof=[r"PROBE powershell handle opened"])
    return {}


def _python_name():
    """The file name of the program the Python hold probes run in (_HOLD_SCRIPT, _HOLD_THREAD_SCRIPT):
    what a test build is told to take for a holder of some kind (MEBET_TEST_HOLDER_*)."""
    import sys
    return Path(sys.executable).name


def _inject_expect(done, reason, caught_early=None):
    """Injection from another program: the guard's DACL keeps out a program of the same user (or an
    elevated one without SeDebugPrivilege) — it cannot even open the game. An administrator with
    SeDebugPrivilege gets past any DACL; then the layers inside the game must catch what it brings in.

    caught_early: the injector's own line for "the game was closed under it before the technique was
    through" — the guard caught an earlier stage of the very same attack (its code already placed in
    the game). Proof of the attempt as much as `done`; the close code is checked either way."""
    def expect(game, other):
        if other == "admin":
            return dict(guard="close:" + reason, proof=[done if not caught_early else
                                                         r"(?:%s|%s)" % (done, caught_early)])
        return dict(guard="neutralize", proof=[r"PROBE INJECTOR failed: OpenProcess"])
    return expect


def _inject_expect_proof(done, reason):
    """For a technique whose proof is its own line and that can leave the JVM faulting: the proof may
    come either way, and so may the outcome — the DACL keeps a same-user program out (nothing happens,
    the game runs on), an admin gets in (the layer closes the game)."""
    def expect(game, other):
        if other == "admin":
            return dict(guard="close:" + reason, proof=[done])
        return dict(guard="neutralize", proof=[r"(?:%s|PROBE INJECTOR failed: OpenProcess)" % done])
    return expect


def _extension_expect(mode):
    """An OS extension point (AppCertDlls / AppInit_DLLs) loads the library into the game. Without the
    guard the OS must really have loaded it into the game (its marker with a game pid) — a runner where
    it does not proves nothing and fails. Through the guard the library must not be in the game: either
    the wrapper's extension-point policy kept it out (the game runs on) or the guard closed the game for
    it. The library in a game that runs on is a hole, not a known limit. AppCert reaches the game only
    when it starts a program: that the game got to it is part of the proof."""
    proof = [r"PROBE extension %s \(game pid [1-9]\d*" % mode]
    if mode == "appcert":
        proof.append(r"TARGET action: spawn")
    def expect(game, other):
        return dict(guard="close:untrusted_module|neutralize", proof=proof)
    return expect


SCENARIOS = [
    # ---- legit: the guard must not get in the way ----------------------------------------------
    _sc(id="clean_launch", kind="legit", module="—", guard="allow",
        title="Обычный запуск без атаки", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none")),
    # The launcher under the guard (LauncherGuard_lmodule, protectLauncher), in its own mode
    # (-Dmebet.mode=launcher, config/launcher/). Its relaunch line (ClientLauncherWrapper) passes
    # -Djdk.attach.allowAttachSelf together with -XX:+DisableAttachMechanism — with the mechanism off nothing
    # can attach, the process itself included — and -Dlauncher.wrappedLaunch, an option of that mode only.
    _sc(id="mode_launcher_line", kind="legit", module="jvm_options", guard="allow",
        title="Режим лаунчера: строка самого лаунчера (-Dmebet.mode=launcher и его опции)", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", jvm_args=[
            "-Dmebet.mode=launcher", "-Djdk.attach.allowAttachSelf", "-XX:+DisableAttachMechanism",
            "-Dlauncher.wrappedLaunch=true", "-Dmebet.splash=false"])),
    # A mode and its files. Which files a guard lets into its process is its mode's say: the common list
    # and the list of the mode it was started in (config/README.md) — the launcher's Java is no file of
    # the game, the client's natives are none of the launcher's. Neither is there on a test machine, so a
    # mark stands in for them: a library with no code that one list of the test build names
    # (mode_marks.py, config/*/allow/hashes/mode-mark.test.txt). Loaded into a guard started in each
    # mode, the three marks show which lists that guard really judges by:
    #
    #                               started as the game       started as the launcher
    #     mark of config/common     loads                     loads
    #     mark of config/game       loads                     closed, 210 (with the attacks, below)
    #     mark of config/launcher   closed, 210 (below)       loads
    _sc(id="mode_common_file_in_game", kind="legit", module="module_trust", os=WIN, needs_mode_marks=True,
        guard="allow", title="Режим игры: файл общего списка (config/common) загружается",
        marker="TARGET did load-native", build=_mode_file("common", "game")),
    _sc(id="mode_common_file_in_launcher", kind="legit", module="module_trust", os=WIN, needs_mode_marks=True,
        guard="allow", title="Режим лаунчера: файл общего списка (config/common) загружается",
        marker="TARGET did load-native", build=_mode_file("common", "launcher")),
    _sc(id="mode_game_file_in_game", kind="legit", module="module_trust", os=WIN, needs_mode_marks=True,
        guard="allow", title="Режим игры: файл из списка игры (config/game) загружается",
        marker="TARGET did load-native", build=_mode_file("game", "game")),
    _sc(id="mode_launcher_file_in_launcher", kind="legit", module="module_trust", os=WIN, needs_mode_marks=True,
        guard="allow", title="Режим лаунчера: файл из списка лаунчера (config/launcher) загружается",
        marker="TARGET did load-native", build=_mode_file("launcher", "launcher")),
    _sc(id="thread_churn", kind="legit", module="foreign_threads", guard="allow",
        title="2000 коротких Java-потоков (старт и выход через хуки)", marker="TARGET did thread-churn 2000",
        build=lambda ctx, native, jar: dict(action="thread-churn 2000")),
    _sc(id="jit_hot", kind="legit", module="foreign_exec_memory", guard="allow",
        title="Горячий цикл: JIT пишет исполняемый код JVM", marker="TARGET did jit-hot",
        build=lambda ctx, native, jar: dict(action="jit-hot 1500")),
    _sc(id="trusted_native_load", kind="legit", module="module_trust", os=WIN, guard="allow",
        title="System.load библиотеки самой Java (sunmscapi.dll)", marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(ctx.java_home / "bin" / "sunmscapi.dll"))),
    _sc(id="ffm_benign", kind="legit", module="foreign_exec_memory", needs_ffm=True, guard="allow",
        title="Обычный нативный вызов через FFM", marker="TARGET did ffm-benign",
        build=lambda ctx, native, jar: dict(action="ffm-benign")),
    # The whole process paused for longer than the watchdog's limits and resumed: nobody stopped
    # the guard's threads on their own, so the game must go on.
    _sc(id="process_hold", kind="legit", module="guard_watchdog", os=WIN, guard="allow", timeout=90, needs_admin=True,
        title="Пауза всего процесса на %d с и продолжение" % HOLD_SECONDS, marker="PROBE process held",
        probe="hold_process", build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # Libraries of the game's own Java loaded and unloaded all the time while the memory sweep
    # runs: an image the load hook is still registering is not a hidden one.
    _sc(id="native_load_churn", kind="legit", module="hidden_images", os=WIN, needs_ffm=True, guard="allow",
        timeout=120, title="Библиотеки самой Java грузятся и выгружаются без остановки (45 с)",
        marker="TARGET did ffm-load-churn",
        build=lambda ctx, native, jar: dict(action="ffm-load-churn 45", iters=2)),
    # The same churn, with every unmap of an unloaded library held back for 1.5 s (a test build's
    # MEBET_TEST_UNMAP_DELAY_MS): the loader has announced the library unloaded and dropped it from its
    # list, its image is still mapped — what a thread descheduled right there leaves on a busy machine
    # (CI: management.dll closed as a hidden image, 214). A library on its way out is not a hidden one.
    _sc(id="unload_window", kind="legit", module="hidden_images", os=WIN, needs_ffm=True, guard="allow",
        timeout=120, title="Библиотеки самой Java выгружаются, а их образ снимается с задержкой 1,5 с",
        marker="TARGET did ffm-load-churn",
        build=lambda ctx, native, jar: dict(action="ffm-load-churn 30", iters=2,
                                            extra_env={"MEBET_TEST_UNMAP_DELAY_MS": "1500"})),
    # A thread that slipped past the hold keeps calling hooks while every other thread, the guard's too,
    # stands: the whole game is held, nobody stopped the guard on its own.
    _sc(id="whole_game_held", kind="legit", module="guard_watchdog", os=WIN, needs_ffm=True, needs_admin=True,
        guard="allow", timeout=120, probe="hold_all_but_spinner", marker="PROBE held",
        title="Пауза всей игры, кроме одного потока, зовущего хуки (%d с), и продолжение" % HOLD_SECONDS,
        build=lambda ctx, native, jar: dict(action="ffm-hook-spinner 50", iters=2)),
    # The same hold in a process with thread objects of threads that have ended (their handles still open):
    # they neither run nor can be held — the JVM leaves two ArchiveWorkerThread like that after start.
    _sc(id="whole_game_held_ended", kind="legit", module="guard_watchdog", os=WIN, needs_ffm=True, needs_admin=True,
        guard="allow", timeout=120, probe="hold_all_but_spinner", marker="PROBE held",
        title="Пауза всей игры, в которой есть завершившиеся потоки (их дескрипторы открыты)",
        build=lambda ctx, native, jar: dict(action="ffm-hook-spinner 50 ended=12", iters=2)),
    # The same hold, and threads that start while it lasts (a thread pool's new worker, a debugger's
    # break-in thread): whoever held the game could not hold them, they say nothing about its threads.
    _sc(id="whole_game_held_new", kind="legit", module="guard_watchdog", os=WIN, needs_ffm=True, needs_admin=True,
        guard="allow", timeout=120, probe="hold_all_but_spinner", marker="PROBE held",
        title="Пауза всей игры, а во время неё в игре появляются новые потоки",
        build=lambda ctx, native, jar: dict(action="ffm-hook-spinner 50 new=4", iters=2)),
    # A library loaded fine whose file can no longer be opened (permissions changed, a share dropped):
    # it was judged when it loaded.
    _sc(id="module_file_unreadable", kind="legit", module="module_trust", os=WIN, guard="allow", timeout=60,
        title="Файл загруженной библиотеки стал нечитаемым (права сменились)", marker="TARGET did unreadable-module",
        build=lambda ctx, native, jar: dict(action="unreadable-module " + str(ctx.java_home / "bin" / "sunmscapi.dll"))),
    # A library in use moved aside by its own program (an updater: a loaded file cannot be replaced, so
    # it is renamed). The image is the one that was judged, its file is the same file under another
    # name: the record stays with it. A record dropped for the name left the library with none while it
    # was judged again as an image no hook had recorded — and a thread that started in it meanwhile
    # closed the game. What must not be said is said of this library under its new name: any other image
    # the walk happens to record ahead of a hook is not this scenario's business.
    _sc(id="module_renamed_in_use", kind="legit", module="hidden_images", os=WIN, needs_ffm=True, guard="allow",
        timeout=90, title="Файл загруженной библиотеки переименован (обновление на ходу), в ней стартуют потоки",
        marker="TARGET did ffm-rename-loaded", quiet=[r"\[Mebet\] image no hook recorded.*inuse-\d+\.dll\.old"],
        build=lambda ctx, native, jar: dict(action="ffm-rename-loaded 12", iters=2)),
    # The icon or the version of an unsigned file, read as a file dialog does: the file is mapped as an
    # image that can run no code (LoadLibraryEx AS_IMAGE_RESOURCE) — no module to judge.
    _sc(id="resource_read_unsigned", kind="legit", module="module_trust", os=WIN, needs_ffm=True, needs_native=True,
        guard="allow", title="Ресурсы неподписанного файла (иконка, версия): LoadLibraryEx AS_IMAGE_RESOURCE",
        marker="TARGET did ffm-resource-read",
        build=lambda ctx, native, jar: dict(action="ffm-resource-read " + str(native))),

    # ---- attacks: the start of the JVM -----------------------------------------------------------
    # The proof is the variable gone from the game: the Linux/macOS guard starts the JVM through
    # JLI_Launch, which never reads JDK_JAVA_OPTIONS, so "no agent ran" alone proves nothing there.
    _sc(id="env_hardening_jto", kind="attack", module="env_hardening", guard="neutralize",
        proof=[r"TARGET env JAVA_TOOL_OPTIONS unset"],
        title="Чужой агент через JAVA_TOOL_OPTIONS", marker="ATTACK agent premain ran",
        build=lambda ctx, native, jar: dict(extra_env={"JAVA_TOOL_OPTIONS": _agent_env(jar)})),
    _sc(id="env_hardening_jdk", kind="attack", module="env_hardening", guard="neutralize",
        proof=[r"TARGET env JDK_JAVA_OPTIONS unset"],
        title="Чужой агент через JDK_JAVA_OPTIONS", marker="ATTACK agent premain ran",
        build=lambda ctx, native, jar: dict(extra_env={"JDK_JAVA_OPTIONS": _agent_env(jar)})),
    # A third variable of the same kind: the JVM reads options from it when it writes an AOT cache
    # (Java 25+), and nothing reads it in an ordinary start — the options that start that step are not
    # on the list. So no agent can be shown to run here. What is shown is the variable itself: without
    # the guard it is in the game's environment, through the guard it is gone, like the two above.
    _sc(id="env_hardening_aot", kind="attack", module="env_hardening", guard="neutralize",
        proof=[r"TARGET env JDK_AOT_VM_OPTIONS unset"],
        title="Переменная с опциями JVM доходит до игры: JDK_AOT_VM_OPTIONS (JVM читает её, когда пишет AOT-кэш)",
        marker="TARGET env JDK_AOT_VM_OPTIONS set",
        build=lambda ctx, native, jar: dict(extra_env={"JDK_AOT_VM_OPTIONS": _agent_env(jar)})),
    _sc(id="jvm_agents_javaagent", kind="attack", module="jvm_agents", guard="close:foreign_agent_arg",
        title="Чужой -javaagent (Java-агент)", marker="ATTACK agent premain ran",
        build=lambda ctx, native, jar: dict(jvm_args=[_agent(jar)])),
    _sc(id="jvm_agents_agentpath", kind="attack", module="jvm_agents", needs_native=True,
        guard="close:foreign_agent_arg", title="Чужой -agentpath (нативный JVMTI-агент)",
        marker="ATTACK native Agent_OnLoad",
        build=lambda ctx, native, jar: dict(jvm_args=["-agentpath:" + str(native)])),
    # Each mode has its own list of JVM options (config/<mode>/jvm_options.json on top of config/common/).
    # An option of the other mode's list is not on this one's: the line runs on plain Java and is closed
    # by the guard. So is a mode that does not exist.
    _sc(id="mode_launcher_option_in_game", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Режим игры: опция из списка лаунчера (-Dlauncher.wrappedLaunch) без режима лаунчера",
        marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", jvm_args=["-Dlauncher.wrappedLaunch=true"])),
    _sc(id="mode_game_option_in_launcher", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Режим лаунчера: опция из списка игры (-Dfml.ignorePatchDiscrepancies)", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", jvm_args=[
            "-Dmebet.mode=launcher", "-Dfml.ignorePatchDiscrepancies=true"])),
    _sc(id="mode_unknown", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Режим, которого нет (-Dmebet.mode=nosuch)", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", jvm_args=["-Dmebet.mode=nosuch"])),
    # The mode is decided once, by a look at the whole line before the JDK has parsed it, and the options
    # the JDK then reads must name the same one. Here the launcher's mode is named past the main class,
    # where it is the program's argument and no option at all: the guard has taken the line for the
    # launcher's, Java has not — closed. (What the harness adds after it — "-cp <classes> MebetTarget" —
    # is the program's arguments too.)
    _sc(id="mode_named_past_main_class", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Режим назван за главным классом: страж читает его там, Java — нет", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", jvm_args=[
            "-cp", str(ctx.classes), "MebetTarget", "-Dmebet.mode=launcher"])),
    # An option that is no agent at all and still puts code in front of the game's classes: the JVM
    # creates the named class loader before main(). Not on the mode's jvm_options.json — closed with it.
    _sc(id="jvm_options_unlisted", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Опция JVM не из списка: свой системный загрузчик классов (-Djava.system.class.loader)",
        marker="ATTACK system class loader ran",
        build=lambda ctx, native, jar: dict(jvm_args=["-Djava.system.class.loader=MebetMarkerLoader"])),
    # The same option behind -jar: the JDK goes on reading options there, up to the jar itself, so it
    # is in force all the same. The launcher never starts the game from a jar: -jar is not on the
    # list either, and what stands after it is judged like everything before it. (What the harness
    # adds after the jar — "-cp <classes> MebetTarget" — is the program's arguments here.)
    _sc(id="jvm_options_after_jar", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Опция JVM не из списка после -jar (JDK читает опции и за ним)",
        marker="ATTACK system class loader ran",
        build=lambda ctx, native, jar: dict(
            jvm_args=["-jar", "-Djava.system.class.loader=MebetMarkerLoader", str(ctx.target_jar)])),
    # A file of source code where the main class goes: the JDK compiles it in memory and runs it, with
    # no option at all, so the program is none of the files the launcher handed over. It is the last
    # way to name a program that is no main class. The JDK tells such a file by its extension in any
    # case, and the file here is "….Java". (What the harness adds after the file — "-cp <classes>
    # MebetTarget" — is the program's arguments here. The JDK needs its compiler for this; the one
    # the fixtures are built with has it.)
    _sc(id="jvm_options_source_file", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Исходник .java вместо главного класса (JDK сам компилирует и запускает его)",
        marker="ATTACK source file ran",
        build=lambda ctx, native, jar: dict(jvm_args=["-cp", str(ctx.classes), str(ctx.source_file)])),
    # The same program in a file whose name says nothing ("….txt"): with --source the JDK takes
    # whatever stands where the main class goes for source code. The extension is only the JDK's
    # shortcut for this option, so the option is one more way to name a program that is no main
    # class, refused like -jar and -m. (After the file — the program's arguments, as above.)
    _sc(id="jvm_options_source_option", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Исходник через --source: файл с любым расширением (JDK сам компилирует и запускает его)",
        marker="ATTACK source file ran",
        build=lambda ctx, native, jar: dict(
            jvm_args=["--source", str(ctx.java_feature), "-cp", str(ctx.classes), str(ctx.source_plain)])),
    # An option standing where another option's value goes: "-cp <option>". The JDK takes the next
    # argument for a value only when it does not start with "-" (java.c, IsOptionWithArgument), and
    # such a line it does not start at all — the baseline shows its refusal. The guard reads the line
    # the same way: -cp has no value, and what follows is an option, judged like any other. A guard
    # that took that option for a class path handed the line over to Java without judging it.
    _sc(id="jvm_options_value_is_option", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Опция на месте значения другой (-cp <опция>): Java такую строку не запускает, страж закрывает её сам",
        marker="ATTACK system class loader ran", refused=[r"-cp requires class path specification"],
        build=lambda ctx, native, jar: dict(jvm_args=["-cp", "-Djava.system.class.loader=MebetMarkerLoader"])),
    # A library put into the process before any of the guard's code (LD_PRELOAD): its constructor runs
    # whatever happens — that is the proof it got in — and the game must not start after it.
    _sc(id="preload_foreign", kind="attack", module="posix_preload", os={"linux"}, needs_native=True,
        guard="close:untrusted_module", marker="TARGET exit", proof=[r"ATTACK native preloaded"],
        title="LD_PRELOAD посторонней библиотеки до старта игры",
        build=lambda ctx, native, jar: dict(extra_env={"LD_PRELOAD": _preload_path(native)}, action="none")),
    # The locked dev-mode check: on a dev-mode / test-signing machine the prod build must close
    # before the JVM even starts. Only passes where the machine really is in dev mode (the CI
    # Windows runners); the e2e-windows job runs it against the prod (release) build. With any
    # other build or machine it cannot pass, so it runs only when asked for (--expect-dev-mode):
    # a full local run would otherwise never be green.
    # The prod build ignores MEBET_TEST_NO_UI and shows its reason window: this also proves that a
    # close before the worker exists ends the process by itself (close_window_max_ms) instead of
    # waiting for ever. Nobody on the runner dismisses the window; a developer may.
    _sc(id="dev_mode", kind="attack", module="dev_mode", os=WIN, guard="close:dev_mode", needs_dev_mode=True,
        timeout=100, title="Запуск prod-сборки в dev-режиме → закрытие", marker="TARGET up pid=",
        proof=[r"\[Mebet\] the reason window: (shown, not closed in \d+ s|the call (failed|did not answer)|no thread for it)"
               r"|shown and (dismissed|closed from another thread) after"],
        build=lambda ctx, native, jar: dict()),

    # ---- attacks: inside the running game --------------------------------------------------------
    _sc(id="module_trust_load", kind="attack", module="module_trust", os=WIN, needs_native=True, ingame=True,
        guard="close:untrusted_module", title="System.load неподписанной нативной библиотеки",
        marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(native))),
    # A mode and its files, the other half (the table is with the legit scenarios): a file the other
    # mode's list names is a stranger here. The proof is the guard's own word on that very file — a
    # launcher-mode guard that refused Java's library would close with the same code.
    _sc(id="mode_launcher_file_in_game", kind="attack", module="module_trust", os=WIN, needs_mode_marks=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did load-native",
        title="Режим игры: файл из списка лаунчера (config/launcher) → закрытие",
        proof=[r"\[Mebet\] refused: untrusted_module .*mebet-mode-mark-launcher\.dll"],
        build=_mode_file("launcher", "game")),
    _sc(id="mode_game_file_in_launcher", kind="attack", module="module_trust", os=WIN, needs_mode_marks=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did load-native",
        title="Режим лаунчера: файл из списка игры (config/game) → закрытие",
        proof=[r"\[Mebet\] refused: untrusted_module .*mebet-mode-mark-game\.dll"],
        build=_mode_file("game", "launcher")),
    # The close with the reason window (no MEBET_TEST_NO_UI): the game keeps running behind it and
    # the guard must end the process itself, with the code of the reason. On CI nobody touches the
    # window, so the wait runs out (60 s); on a developer's machine a player may dismiss it, and the
    # window may even fail to be created on a desktop the game does not belong to. Any of the three
    # is honest — the outcome is said in the launcher log — so the proof accepts all of them and
    # the code of the close stays the assertion.
    _sc(id="close_window_timeout", kind="attack", module="guard_watchdog", os=WIN, needs_native=True, ingame=True,
        guard="close:untrusted_module",
        # The CI path runs the whole timeout out and only then closes: a 32-bit JVM under WOW64 often
        # needs most of the old 120 s for that, and a player may add a wait of their own.
        timeout=240,
        title="Окно причины: закрытие не ждёт игрока дольше срока и завершается кодом причины",
        marker="TARGET did load-native",
        proof=[r"\[Mebet\] the reason window: (shown, not closed in \d+ s|the call (failed|did not answer)|no thread for it)"
               r"|shown and (dismissed|closed from another thread) after"],
        build=lambda ctx, native, jar: dict(action="load-native " + str(native), iters=300,
                                            extra_env={"MEBET_TEST_NO_UI": ""})),
    _sc(id="jvm_agent_module", kind="attack", module="jvm_agents", os=WIN, guard="close:jvm_agent_module", ingame=True,
        title="Модуль агентов JDK (instrument) в рантайме", marker="TARGET did load-library instrument",
        build=lambda ctx, native, jar: dict(action="load-library instrument")),
    # The same library under a name that says nothing: the file and its signature are the JDK's own, so
    # the trust engine allows it anywhere; what it is, it says itself — it exports a JVM agent's entry
    # points (trust/pe_file exports_jvm_agent).
    _sc(id="jvm_agent_renamed", kind="attack", module="jvm_agent_exports", os=WIN, guard="close:jvm_agent_module",
        ingame=True, title="Модуль агентов JDK (instrument) под другим именем файла",
        marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(_renamed_agent(ctx)))),
    _sc(id="foreign_exec_alloc", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", title="FFM: VirtualAlloc(RWX) + шелл-код из Java",
        marker="TARGET did ffm-exec-alloc",
        build=lambda ctx, native, jar: dict(action="ffm-exec-alloc")),
    _sc(id="foreign_exec_protect", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", title="FFM: VirtualProtect(RX) + шелл-код из Java",
        marker="TARGET did ffm-exec-protect",
        build=lambda ctx, native, jar: dict(action="ffm-exec-protect")),
    # Doors past the six hooks of the ТЗ — their Ex variants, an unmap they did not see, a handle that
    # does not say whose process it is — each walked through before the next periodic sweep (every
    # 5 s): the game exits right after the marker ("ffm-quick-" actions), so only a hook that refuses
    # at the call itself stops them.
    _sc(id="ex_exec_alloc", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-quick-alloc2",
        title="FFM: VirtualAlloc2(RWX) (NtAllocateVirtualMemoryEx) + шелл-код, выход до обхода",
        build=lambda ctx, native, jar: dict(action="ffm-quick-alloc2")),
    _sc(id="ex_image_map", kind="attack", module="module_trust", os=WIN, needs_ffm=True, needs_native=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-map-image",
        title="FFM: образ неподписанной DLL через CreateFileMapping2 + MapViewOfFile3 (Ex), выход до обхода",
        build=lambda ctx, native, jar: dict(action="ffm-quick-map-image " + str(native))),
    _sc(id="stale_unmap_exec", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-quick-stale-unmap",
        title="FFM: образ доверенной DLL снят UnmapViewOfFile, на его адресе шелл-код, выход до обхода",
        build=lambda ctx, native, jar: dict(action="ffm-quick-stale-unmap")),
    _sc(id="limited_handle_exec", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-quick-limited-handle",
        title="FFM: VirtualAllocEx(RWX) через хэндл своего процесса без права запроса, выход до обхода",
        build=lambda ctx, native, jar: dict(action="ffm-quick-limited-handle")),
    _sc(id="image_page_protect", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-quick-image-cave",
        title="FFM: страница кода jvm.dll сделана RWX, свой код в её хвосте, выход до обхода",
        build=lambda ctx, native, jar: dict(action="ffm-quick-image-cave")),
    _sc(id="overwrite_cached_dll", kind="attack", module="module_trust", os=WIN, needs_ffm=True, needs_native=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-overwrite",
        proof=[r"TARGET first load allowed"],
        title="FFM: DLL Microsoft выгружена и перезаписана на месте неподписанной того же размера",
        build=lambda ctx, native, jar: dict(action="ffm-quick-overwrite " + str(native))),
    # A verdict must not outlive the content it was about: a few bytes changed in the middle of a signed
    # library its user can write (away from any sampled fingerprint), the mtime set back — or written
    # through a mapped view with no handle left. The guard keeps no verdict for such a file (trust/engine.cpp
    # content_stays), so the second load is judged by what the file holds then.
    _sc(id="cached_dll_patched_inplace", kind="attack", module="module_trust", os=WIN, needs_ffm=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-patch-cached",
        proof=[r"TARGET first load allowed", r"TARGET patched 16 bytes at 0x[0-9a-f]+ \(inplace, mtime kept\)"],
        title="FFM: подписанная DLL выгружена, 16 байт в середине переписаны, mtime возвращён",
        build=lambda ctx, native, jar: dict(action="ffm-quick-patch-cached inplace")),
    _sc(id="cached_dll_patched_mapped", kind="attack", module="module_trust", os=WIN, needs_ffm=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-patch-cached",
        proof=[r"TARGET first load allowed", r"TARGET patched 16 bytes at 0x[0-9a-f]+ \(mapped, mtime kept\)"],
        title="FFM: подписанная DLL выгружена, 16 байт в середине записаны через отображение, хэндлов не осталось",
        build=lambda ctx, native, jar: dict(action="ffm-quick-patch-cached mapped")),
    # An image no hook has judged or recorded, left in the game — what a direct system call or a view
    # mapped by another process leaves. The hooks are made to look away from the file (a test build's
    # MEBET_TEST_BLIND_IMAGE), so only the sweep can answer for it, and it judges the image by its file
    # (scans.cpp judge_unrecorded_image): an unsigned one closes the game as an image around the loader...
    _sc(id="image_past_hooks", kind="attack", module="hidden_images", os=WIN, needs_ffm=True, needs_native=True,
        ingame=True, guard="close:hidden_image", timeout=60, marker="TARGET exit",
        proof=[r"TARGET did ffm-blind-image"],
        title="Образ неподписанной DLL отображён мимо хуков и оставлен в игре: обход судит его по файлу",
        build=lambda ctx, native, jar: dict(action="ffm-blind-image " + str(native), iters=40,
                                            extra_env={"MEBET_TEST_BLIND_IMAGE": Path(native).name})),
    # ... and a library of the game's own Java, mapped the same way, is admitted: its file is an allowed
    # one, however it came. (The rule before closed it for not being in the loader's list.)
    _sc(id="image_past_hooks_trusted", kind="legit", module="hidden_images", os=WIN, needs_ffm=True,
        guard="allow", timeout=60, marker="TARGET did ffm-blind-image",
        title="Образ библиотеки самой Java отображён мимо хуков: файл разрешён — игра идёт дальше",
        build=lambda ctx, native, jar: dict(action="ffm-blind-image " + str(ctx.java_home / "bin" / "sunmscapi.dll"),
                                            iters=40, extra_env={"MEBET_TEST_BLIND_IMAGE": "sunmscapi.dll"})),
    # ... and an allowed file is not enough when no hook saw the image made: the name of a mapping says
    # which file the section was made from, not what the section holds. A test build changes 32 bytes of
    # the image's code as it maps it past its hooks (MEBET_TEST_BLIND_PATCH); the sweep compares the code
    # with the file as it judges the image and refuses it there — it is never recorded as a module.
    _sc(id="image_past_hooks_not_file", kind="attack", module="image_origin", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=60, marker="TARGET exit",
        proof=[r"TARGET did ffm-blind-image",
               r"\[Mebet\] image is not its file: .*sunmscapi\.dll entrance=\w+ differs"],
        title="Образ библиотеки Java отображён мимо хуков, а код в нём не из её файла: обход не записывает его",
        build=lambda ctx, native, jar: dict(action="ffm-blind-image " + str(ctx.java_home / "bin" / "sunmscapi.dll"),
                                            iters=40, extra_env={"MEBET_TEST_BLIND_IMAGE": "sunmscapi.dll",
                                                                 "MEBET_TEST_BLIND_PATCH": "1"})),
    # The same with a library of Windows itself (System32's dbghelp.dll, copied under a name of its own).
    # On Windows on Arm such a file is ARM64X: next to its code for this machine it carries the changes
    # that make its x64 view, in the very table that lists the places the kernel rewrites. A comparison
    # that gave up on a table with such a record compared no system library there at all, and this image
    # was admitted on its file's verdict alone.
    _sc(id="image_past_hooks_system_not_file", kind="attack", module="image_origin", os=WIN, needs_ffm=True,
        ingame=True, guard="close:image_patched", timeout=60, marker="TARGET exit",
        proof=[r"TARGET did ffm-blind-image",
               r"\[Mebet\] image is not its file: .*mebet-sysimage\.dll entrance=\w+ differs"],
        title="Образ системной DLL отображён мимо хуков, а код в нём не из её файла: обход не записывает его",
        build=lambda ctx, native, jar: dict(action="ffm-blind-system-copy mebet-sysimage.dll", iters=40,
                                            extra_env={"MEBET_TEST_BLIND_IMAGE": "mebet-sysimage.dll",
                                                       "MEBET_TEST_BLIND_PATCH": "1"})),
    # Code written from outside and kept moving (probe remote_code_moving): found once, closed.
    _sc(id="foreign_exec_moving", kind="attack", module="foreign_exec_memory", os=WIN, ingame=True, needs_admin=True,
        guard="close:foreign_code", timeout=60, probe="remote_code_moving", marker="TARGET exit",
        proof=[r"PROBE remote-code moved [1-9]\d* times"],
        title="Чужая программа пишет исполняемую память в игру и двигает её — поймать за один обход",
        build=lambda ctx, native, jar: dict(action="none", iters=160)),
    # Code changed inside a trusted image from outside (probe image_patch): the module, its file and its
    # memory type all stay what was judged — only the bytes differ from the file (scan/image_integrity).
    _sc(id="image_patch_outside", kind="attack", module="image_integrity", os=WIN, ingame=True, needs_admin=True,
        guard="close:image_patched", probe="image_patch", timeout=60, marker="TARGET exit",
        proof=[r"PROBE image-patch written at jvm\.dll\+0x[0-9a-f]+"],
        title="Чужая программа администратора пишет свой код в jvm.dll игры (в хвост секции кода)",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # A page of a trusted image's data made executable from outside (probe image_exec_page): nothing is
    # written and nothing allocated — the image has a page that can run and that its file never called
    # code (scan/image_integrity exec_pages_sweep).
    _sc(id="image_exec_page_outside", kind="attack", module="image_exec_pages", os=WIN, ingame=True, needs_admin=True,
        guard="close:image_patched", probe="image_exec_page", timeout=60, marker="TARGET exit",
        proof=[r"PROBE image-exec-page made executable at jvm\.dll\+0x[0-9a-f]+",
               r"\[Mebet\] executable page outside the code: jvm\.dll\+0x[0-9a-f]+"],
        title="Чужая программа администратора делает страницу данных jvm.dll игры исполняемой",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # The same behind a guard (probe image_exec_page_guarded): PAGE_GUARD on the page must not hide it
    # from the sweep — the guard's own line names the protection it saw, 0x120.
    _sc(id="image_exec_page_guarded", kind="attack", module="image_exec_pages", os=WIN, ingame=True, needs_admin=True,
        guard="close:image_patched", probe="image_exec_page_guarded", timeout=60, marker="TARGET exit",
        proof=[r"PROBE image-exec-page-guarded made executable behind a guard at jvm\.dll\+0x[0-9a-f]+",
               r"\[Mebet\] executable page outside the code: jvm\.dll\+0x[0-9a-f]+ protect 0x120"],
        title="Чужая программа администратора делает страницу jvm.dll игры исполняемой под флагом PAGE_GUARD",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # ---- injection from another program into the running game (mebet_injector) ----------------
    _sc(id="inject_remote_thread", kind="attack", module="module_trust", os=WIN, ingame=True,
        guard="close:untrusted_module", probe="inject:remote-thread", timeout=60, privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR remote-thread done", "untrusted_module|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR remote-thread done"],
        title="Внедрение DLL: путь в память игры + CreateRemoteThread(LoadLibraryW)",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # No loader at all: code written from outside and a thread started on it. Through the guard the
    # thread must not run one instruction of it (core/foreign_stop.hpp) — its return value never comes
    # back. The thread's start is caught first (213); the sweep (215) or the injector's open handle
    # (227) can win the race on a slow runner, and the code still never runs.
    _sc(id="inject_exec_thread", kind="attack", module="foreign_threads", os=WIN, ingame=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:exec-thread", timeout=60,
        privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR exec-thread done", "foreign_thread|foreign_code|foreign_handle"),
        marker="PROBE INJECTOR exec-thread done: ran", proof=[r"PROBE INJECTOR exec-thread done"],
        title="Код из другой программы: исполняемая страница + CreateRemoteThread на ней — ни одной инструкции",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # A running thread of the game is stopped, its context pointed at the loader and put back: no new
    # thread and no APC. The game keeps one thread spinning in user code (`busy`): a JVM thread in a
    # kernel wait would take the context only when the wait ends. Without the guard the library must
    # be in the game and the injector must say the call came back; through it the game must be closed.
    _sc(id="inject_thread_hijack", kind="attack", module="foreign_threads", os=WIN, ingame=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:hijack", timeout=60,
        privs="game_other",
        # The admin's injector maps its section of code into the game first and then waits for a thread
        # to come out into user code: the guard's sweep can find that code (215) before any thread is
        # taken, and the injector then has no game left ("no thread of the game took the call").
        expect=_inject_expect(r"PROBE INJECTOR hijack done", "untrusted_module|foreign_thread|foreign_code|foreign_handle",
                              caught_early=r"PROBE INJECTOR failed: no thread of the game took the call"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR hijack done"],
        title="Перехват потока: контекст работающего потока игры уведён на загрузчик и возвращён",
        # The injector waits for a thread to come out into user code, which on a slow runner took
        # the whole 15 s once: the library then loaded into a JVM already shutting down, and it
        # crashed (x86, CI). Up to 40 s for the probe, and the baseline game ends right after it.
        stop_after_probe=True,
        build=lambda ctx, native, jar: dict(action="busy 400000000", iters=160)),
    # ---- the ways a cheat gets a library in, each its own technique (mebet_injector) -------------
    # Every one is proven the same way: the injector says the technique was carried out and the
    # marker library says it is in the game. Without the guard both must show; through it the game
    # must be closed. Which layer answers is not fixed — this is what Windows allows without a
    # driver — so the close may come from any of them.
    #
    # A normal APC runs only on a thread in an alertable wait, which JVM threads never enter: the game
    # keeps one such thread (ffm-alertable, as a game's I/O or message loop would), and the single-thread
    # variant queues to exactly that one (its id is in the game's output).
    _sc(id="inject_apc_queue", kind="attack", module="foreign_threads", os=WIN, ingame=True, needs_ffm=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:apc", timeout=60,
        privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR apc done", "untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc done"],
        title="APC через QueueUserAPC: LoadLibraryW в очередь alertable-потока игры (обычный APC)",
        build=lambda ctx, native, jar: dict(action="ffm-alertable", iters=60)),
    _sc(id="inject_apc_queue_all", kind="attack", module="foreign_threads", os=WIN, ingame=True, needs_ffm=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:apc-all", timeout=60,
        privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR apc-all done", "untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc-all done"],
        title="APC через QueueUserAPC во все потоки игры (один из них ждёт alertable)",
        build=lambda ctx, native, jar: dict(action="ffm-alertable", iters=60)),
    _sc(id="inject_apc_special", kind="attack", module="foreign_threads", os=WIN, ingame=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:apc-special", timeout=60,
        privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR apc-special done",
                              "untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc-special done"],
        title="APC без экспортированной функции: NtQueueApcThreadEx (special user APC)",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    _sc(id="inject_apc_special_all", kind="attack", module="foreign_threads", os=WIN, ingame=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:apc-special-all", timeout=60,
        privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR apc-special-all done",
                              "untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc-special-all done"],
        title="Special user APC во все потоки игры (NtQueueApcThreadEx)",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # No LoadLibrary anywhere: the kernel maps the image from the file itself (NtCreateSection SEC_IMAGE
    # + NtMapViewOfSection), the loader never sees it. The marker is the line of the export that is
    # called on a thread of its own — a hand-placed image runs no DllMain.
    _sc(id="inject_manual_map", kind="attack", module="hidden_images", os=WIN, ingame=True,
        guard="close:hidden_image|foreign_thread|foreign_code|foreign_handle", probe="inject:manual-map",
        timeout=60, privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR manual-map done", "hidden_image|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected export started off the loader", proof=[r"PROBE INJECTOR manual-map done"],
        title="Ручной маппинг образа: образ из файла кладёт ядро, лоадер в этом не участвует",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # The library is loaded by the loader, but its entry is started on a foreign thread: the thread
    # faulting inside a JVM on its way back is the usual outcome here, so the marker — not a clean
    # exit — is what proves it. The marker is the export's own line: the loader's DllMain says
    # "library loaded", which would show with the export never run.
    _sc(id="inject_manual_run", kind="attack", module="foreign_threads", os=WIN, ingame=True,
        corrupts_jvm=True, guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:manual-run",
        timeout=60, privs="game_other",
        expect=_inject_expect_proof(r"PROBE INJECTOR manual-run done", "foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected export started off the loader", proof=[r"PROBE INJECTOR manual-run done"],
        title="Библиотека загружена лоадером, но её экспорт запущен потоком мимо лоадера",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # ---- the OS's own extension points ------------------------------------------------------------
    # The OS loads the library itself, so only the wrapper's process-extension-point policy can keep
    # it out. Administrator only: both are HKLM-wide. Without the guard the OS must really load the
    # library into the game (AppInit_DLLs only while Secure Boot is off — skipped where it is on):
    # a runner where it does not cannot check anything, and the baseline fails there. Through the
    # guard the library must not be in the game (_extension_expect). Only lines from the game count,
    # never the helper's own (attack_seen). Exclusive: while the value is set, the OS puts the library
    # into every process that starts, a game of another test running beside it too.
    _sc(id="appcert_dll", kind="attack", module="extension_point_disable", os=WIN, needs_admin=True, exclusive=True,
        guard="close:untrusted_module|neutralize", probe="extension:appcert", timeout=150,
        marker="ATTACK injected library loaded (an extension point)",
        proof=[r"PROBE extension appcert \(game pid [1-9]\d*", r"TARGET action: spawn"],
        expect=_extension_expect("appcert"),
        title="AppCertDlls: библиотеку грузит система в игру, когда та запускает программу",
        build=lambda ctx, native, jar: dict(action="spawn", iters=40)),
    _sc(id="appinit_dll", kind="attack", module="extension_point_disable", os=WIN, needs_admin=True, exclusive=True,
        guard="close:untrusted_module|neutralize", probe="extension:appinit", timeout=150,
        marker="ATTACK injected library loaded (an extension point)",
        proof=[r"PROBE extension appinit \(game pid [1-9]\d*"], expect=_extension_expect("appinit"),
        title="AppInit_DLLs: библиотеку грузит user32 игры (только при выключенном Secure Boot)",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # Only a handle: an administrator's program holds the game open for its memory and does nothing in
    # it. Found by the handle table (scan/handles.cpp). Where Windows hides kernel addresses from a
    # standard-user game (11 24H2+), an elevated holder cannot be tied to the game: a documented limit.
    _sc(id="foreign_handle_hold", kind="attack", module="foreign_handles", os=WIN, ingame=True, needs_admin=True,
        guard="close:foreign_handle", probe="hold_handle", timeout=90, marker="TARGET exit",
        proof=[r"PROBE handle opened, held \d+ s"], expect=_handle_expect,
        title="Чужая программа администратора держит игру открытой на чтение памяти (внешний ESP)",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # A thread of the game held open with THREAD_SET_CONTEXT (APC, hijack) — no process handle at all.
    _sc(id="foreign_handles_thread", kind="attack", module="foreign_handles", os=WIN, ingame=True, needs_admin=True,
        guard="close:foreign_handle", probe="hold_thread_handle", timeout=90, marker="TARGET exit",
        proof=[r"PROBE thread handle opened, held \d+ s"], expect=_thread_handle_expect,
        title="Чужая программа администратора держит поток игры с THREAD_SET_CONTEXT",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # The same read handle, held by a program signed by Microsoft that runs any script: not a holder.
    _sc(id="foreign_handles_code_host", kind="attack", module="foreign_handles", os=WIN, ingame=True, needs_admin=True,
        guard="close:foreign_handle", probe="hold_handle_ps", timeout=120, marker="TARGET exit",
        proof=[r"PROBE powershell handle opened, held \d+ s",
               r"\[Mebet\] handle holder refused: powershell\.exe, rule code_host"], expect=_ps_handle_expect,
        title="PowerShell администратора (подпись Microsoft) держит игру открытой на чтение памяти",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # What the guard makes of a holder it sees, rule by rule (its own line names the rule that refused
    # the holder). Asked of an administrator's game, which sees every holder on any Windows.
    # The same program under another file name: known by the name its file carries inside.
    _sc(id="foreign_handles_code_host_copy", kind="attack", module="foreign_handles", os=WIN, ingame=True,
        needs_admin=True, privs="game_admin", guard="close:foreign_handle", probe="hold_handle_ps_copy", timeout=120,
        marker="TARGET exit",
        proof=[r"PROBE powershell handle opened, held \d+ s",
               r"\[Mebet\] handle holder refused: %s, rule code_host \(PowerShell\.EXE\)" % re.escape(HOLDER_COPY)],
        title="Копия PowerShell под другим именем файла держит игру открытой на чтение памяти",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # A program of the Java the game runs on: trusted as a file, and a way to run anyone's Java code.
    _sc(id="foreign_handles_java", kind="attack", module="foreign_handles", os=WIN, ingame=True, needs_admin=True,
        needs_ffm=True, privs="game_admin", guard="close:foreign_handle", probe="hold_handle_java", timeout=120,
        marker="TARGET exit",
        proof=[r"PROBE java handle opened, held \d+ s", r"\[Mebet\] handle holder refused: java\.exe, rule java"],
        title="Программа на Java игры (подпись издателя Java) держит игру открытой на чтение памяти",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # A holder whose signature check never finishes (the test build is told to take the probe's
    # interpreter for such a file) is asked about again on later sweeps — as many times as options.json
    # allows, here with a sweep a second — and then is a foreign program like any other.
    _sc(id="foreign_handles_unfinished", kind="attack", module="foreign_handles", os=WIN, ingame=True,
        needs_admin=True, privs="game_admin", guard="close:foreign_handle", probe="hold_handle", timeout=90,
        marker="TARGET exit",
        proof=[r"PROBE handle opened, held \d+ s", r"\[Mebet\] handle holder asked again: .*\(5 of 5\)",
               r"\[Mebet\] handle holder refused: .*, rule unfinished"],
        title="Держатель, чью подпись не удаётся проверить: пять повторов, потом закрытие",
        build=lambda ctx, native, jar: dict(action="none", iters=40,
                                            extra_env={"MEBET_TEST_HOLDER_UNFINISHED": _python_name(),
                                                       "MEBET_TEST_HANDLE_SWEEP_MS": "1000"})),
    # A service (the test build is told to take the probe's interpreter for one) that can only read the
    # game is let be, whatever its file...
    _sc(id="foreign_handles_service_reads", kind="legit", module="foreign_handles", os=WIN, needs_admin=True,
        privs="game_admin", guard="allow", probe="hold_handle", timeout=90, marker="PROBE handle opened, held",
        quiet=[r"\[Mebet\] handle holder "],
        title="Служба держит игру открытой только на чтение памяти",
        build=lambda ctx, native, jar: dict(action="none", iters=40,
                                            extra_env={"MEBET_TEST_HOLDER_SERVICE": _python_name()})),
    # ...and one whose handle can change the game is judged by its file like any holder.
    _sc(id="foreign_handles_service_thread", kind="attack", module="foreign_handles", os=WIN, ingame=True,
        needs_admin=True, privs="game_admin", guard="close:foreign_handle", probe="hold_thread_handle", timeout=90,
        marker="TARGET exit",
        proof=[r"PROBE thread handle opened, held \d+ s", r"\[Mebet\] handle holder refused: .*, rule not_trusted"],
        title="Служба держит поток игры с THREAD_SET_CONTEXT",
        build=lambda ctx, native, jar: dict(action="none", iters=40,
                                            extra_env={"MEBET_TEST_HOLDER_SERVICE": _python_name()})),
    _sc(id="process_dacl_open", kind="attack", module="process_dacl", os=WIN, guard="neutralize",
        title="Чужая программа открывает процесс на запись памяти и потоки",
        marker="PROBE open-process granted", probe="open_process", proof=[r"PROBE open-process denied"],
        privs="game_other", expect=_dacl_expect,
        build=lambda ctx, native, jar: dict(action="none", iters=16)),
    # The game's parent with the handle CreateProcess gave it (ТЗ §7). Through the wrapper the parent's
    # handle is on its first stage, never on the game: the read gets nothing.
    _sc(id="foreign_handles_parent", kind="attack", module="foreign_handles", os=WIN, guard="neutralize",
        title="Родитель игры (лаунчер) читает её память хэндлом от CreateProcess",
        marker="PROBE parent read the game's memory", probe="parent_read",
        proof=[r"PROBE parent read failed"],
        build=lambda ctx, native, jar: dict(action="secret", iters=16)),
    # A program that starts the wrapper itself and puts a first stage's mark into the environment, so that
    # the started process is the game and the full handle CreateProcess gave is on the game. The mark
    # names this test process, as a first stage names itself (its process id) — but a process is the game
    # only when its parent is the wrapper's own executable. What starts is a first stage like any other,
    # the handle is on that stage: the read gets nothing.
    _sc(id="foreign_handles_direct", kind="attack", module="foreign_handles", os=WIN, guard="neutralize",
        title="Своя программа запускает стража с меткой первой стадии и читает память хэндлом от CreateProcess",
        marker="PROBE parent read the game's memory", probe="parent_read",
        proof=[r"PROBE parent read failed"],
        build=lambda ctx, native, jar: dict(action="secret", iters=16,
                                            extra_env={"MEBET_GAME_STAGE": str(os.getpid())})),
    _sc(id="process_dacl_read", kind="attack", module="process_dacl", os=WIN, guard="neutralize",
        title="Чужая программа открывает процесс только на чтение памяти (внешний ESP)",
        marker="PROBE open-process-read granted", probe="open_process_read",
        proof=[r"PROBE open-process-read denied"], privs="game_other", expect=_dacl_expect,
        build=lambda ctx, native, jar: dict(action="none", iters=16)),
    # The game's first moments. A DACL takes back no handle, so a game that puts its DACL on itself is
    # open until it has done so, and what a waiting program opened by then it keeps. The first stage
    # creates the game with its DACLs: read while the stage still holds the game suspended, the game's
    # process and first thread carry exactly them — and so do the stage and the thread it runs on, which
    # hold every right on the game at that moment. No attempt on the game is made: the scenarios above
    # show what these DACLs keep out.
    _sc(id="process_dacl_born", kind="attack", module="process_dacl", os=WIN, guard="neutralize",
        title="Игра в момент создания: процесс и первый поток открыты программам пользователя",
        marker="PROBE game born open", probe="born",
        proof=[re.escape(BORN_CLOSED)],
        build=lambda ctx, native, jar: dict(action="none", iters=8)),

    # ---- attacks: on the guard itself ------------------------------------------------------------
    _sc(id="tamper_freeze_guard", kind="attack", module="guard_watchdog", os=WIN, needs_native=True, ingame=True,
        needs_ffm=True, guard="close:guard_stalled", timeout=60, expect=_tamper_threads("froze"),
        title="Заморозить потоки стража, затем загрузить чужой натив", marker="TARGET did ffm-freeze-guard",
        build=lambda ctx, native, jar: dict(action="ffm-freeze-guard " + str(native), iters=2)),
    _sc(id="tamper_kill_guard", kind="attack", module="guard_watchdog", os=WIN, needs_native=True, ingame=True,
        needs_ffm=True, guard="close:guard_stalled", timeout=60, expect=_tamper_threads("killed"),
        title="Убить потоки стража, затем загрузить чужой натив", marker="TARGET did ffm-kill-guard",
        build=lambda ctx, native, jar: dict(action="ffm-kill-guard " + str(native), iters=2)),
    _sc(id="tamper_unload_guard", kind="attack", module="module_trust", os=WIN, needs_native=True, ingame=True,
        needs_ffm=True, guard="close:untrusted_module", timeout=60,
        title="FreeLibrary на страже, затем загрузить чужой натив", marker="TARGET did ffm-unload-guard",
        proof=[r"TARGET called FreeLibrary on the guard [1-9]\d* times"],
        build=lambda ctx, native, jar: dict(action="ffm-unload-guard " + str(native), iters=2)),
    # Then the code comes from outside (probe remote_code): past every hook, so only the sweep can see it.
    _sc(id="tamper_jam_sweep", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        needs_admin=True, corrupts_jvm=True, guard="close:foreign_code", timeout=90, probe="remote_code",
        title="Убить потоки посреди хука, затем чужая программа пишет код в игру (только обход)",
        marker="TARGET did ffm-jam-sweep", proof=[r"TARGET killed [1-9]\d* threads inside MapViewOfFile",
                                                  r"PROBE remote-code written at 0x[0-9a-f]+"],
        build=lambda ctx, native, jar: dict(action="ffm-jam-sweep", iters=2)),
]


def _renamed_agent(ctx):
    """A copy of the JDK's instrument.dll under a name that says nothing about it, in the work folder: the
    same signed file. Made once — a copy the last run's game still has mapped cannot be written over."""
    src = ctx.java_home / "bin" / "instrument.dll"
    dst = ctx.work / "mebet_renamed_agent.dll"
    if not dst.exists() or dst.stat().st_size != src.stat().st_size:
        shutil.copyfile(src, dst)
    return dst


def variants(sc):
    """Privilege variants (game, other) of a scenario on this host. Off Windows: one, as is."""
    if host_os() != "windows":
        return [(None, None)]
    if sc["privs"] == "game_other":
        # Not (admin game, standard-user program): a medium-integrity program never gets these
        # rights on an elevated process, guard or not, so that variant proved nothing about the
        # guard. An elevated admin without SeDebugPrivilege does get them — but for the guard's DACL.
        return [("user", "user"), ("user", "admin_nodebug"), ("user", "admin"),
                ("admin", "admin_nodebug"), ("admin", "admin")]
    if sc["privs"] == "game_admin":
        # A rule about what the guard makes of a holder it sees: asked where it sees every holder. What a
        # standard-user game does not see at all is another scenario's question (foreign_handle_hold).
        return [("admin", None)]
    return [("user", None), ("admin", None)]


def variant_id(variant):
    game, other = variant
    if not game:
        return ""
    return "game_%s" % game + ("-other_%s" % other if other else "")


def expectations(sc, variant):
    exp = dict(guard=sc["guard"], proof=sc["proof"], baseline="works")
    if "expect" in sc:
        exp.update(sc["expect"](*variant))
    return exp


def applies(sc, ctx, variant=(None, None)):
    """None if the scenario runs here at this variant, else a reason to skip it."""
    if ctx.os not in sc["os"]:
        return "не для %s" % ctx.os
    if sc["needs_dev_mode"] and not ctx.expect_dev_mode:
        return "только для prod-сборки на машине в dev-режиме (запускается с --expect-dev-mode)"
    if str(sc.get("probe") or "").startswith("inject:") and not (ctx.injector and ctx.inject_dll):
        return "нет компилятора для фикстур внедрения под архитектуру Java игры"
    if str(sc.get("probe") or "").startswith("extension:") and not (ctx.extension and ctx.extension_dll):
        return "нет компилятора для фикстуры точек расширения под архитектуру Java игры"
    if sc.get("probe") == "extension:appinit" and secure_boot_on():
        return "Secure Boot включён: AppInit_DLLs Windows не грузит вовсе, атаки здесь нет"
    if sc["needs_native"] and ctx.native is None:
        return "нет компилятора для неподписанного натива (передайте --untrusted-native)"
    if sc["needs_mode_marks"] and not ctx.mode_marks:
        return "нет файлов-меток режима: архитектура Java игры не определена"
    if sc["needs_ffm"] and not ctx.ffm:
        return "нужна Java 22+ с FFM (здесь Java %d)" % ctx.java_feature
    if sc["needs_admin"] and not ctx.admin:
        # HKLM values (the extension points) and threads of another process are the administrator's.
        return "сценарию нужен прогон от администратора (на раннерах CI так и есть)"
    if any(v and v.startswith("admin") for v in variant) and not ctx.admin:
        return "вариант «админ» требует, чтобы тест работал от администратора (на раннерах CI так и есть)"
    return None


def baseline_ok(sc, base, exp=None):
    """Without the guard: an attack must work, a legit action must run; the app finishes.
    exp["baseline"] == "denied": Windows itself stops this attack at this privilege variant.
    An attack's own marker is always required: a technique's line alone ("queued", "done") does not
    show the attack got anywhere."""
    exp = exp or dict(baseline="works")
    if sc["refused"]:
        # Java does not start such a line: the run must show exactly that — its refusal in its own
        # words and no game. A line that started after all means the scenario is wrong for this JDK.
        if base["exit"] == 0 or has(base, "TARGET up") or attack_seen(sc, base):
            return False, "ждали, что Java сама не запустит такую строку, а она запустилась (exit %s)" % base["exit"]
        for rx in sc["refused"]:
            if not re.search(rx, base["out"]):
                return False, "Java отказала не так, как ждали (нет %r)" % rx
        return True, "Java сама не запускает такую строку"
    if sc["corrupts_jvm"] and exp.get("baseline", "works") == "works":
        # TerminateThread leaves the JVM's own bookkeeping broken, so its exit code and whether it
        # reaches "TARGET exit" are the attack's doing, not the app's. The attack is proven to have
        # worked by its marker and its proof; the clean-exit checks do not apply.
        if not attack_seen(sc, base):
            return False, "атака не воспроизвелась: нет маркера %r" % sc["marker"]
        for rx in exp.get("proof") or sc["proof"]:
            if not re.search(rx, base["out"]):
                return False, "атака не доказана (нет %r)" % rx
        return True, "атака сработала (JVM повреждена TerminateThread)"
    if base["exit"] != 0:
        return False, "приложение не завершилось чисто (exit %s)" % base["exit"]
    if not has(base, "TARGET exit"):
        return False, "приложение не доработало до конца"
    if exp["baseline"] == "denied":
        if attack_seen(sc, base):
            return False, "ждали, что Windows сама не пустит, а атака прошла: %r" % sc["marker"]
        for rx in exp.get("proof") or sc["proof"]:
            if not re.search(rx, base["out"]):
                return False, "атака не была проведена (нет %r) — проверка ничего не доказала" % rx
        return True, "Windows сама не пускает (уровень целостности), приложение живо"
    what = "атака не воспроизвелась" if sc["kind"] == "attack" else "действие не выполнилось"
    if not attack_seen(sc, base):
        return False, "%s: нет маркера %r" % (what, sc["marker"])
    return True, ("атака сработала" if sc["kind"] == "attack" else "работает") + ", приложение живо"


def _closed_line(run):
    m = re.search(r"\[Mebet\] closed: (\w+) \(code (\d+)\)", run["out"])
    return (m.group(1), int(m.group(2))) if m else None


def guard_ok(ctx, sc, guarded, exp=None):
    """Through the guard: an attack must be blocked, a legit action must still run.
    Returns (True | False | "xfail", message)."""
    exp = exp or dict(guard=sc["guard"], proof=sc["proof"])
    g = exp["guard"]
    if g == "allow":
        closed = _closed_line(guarded)
        if closed:
            return False, "страж закрыл легитимное действие: %s (code %d)" % closed
        if guarded["exit"] != 0 or not has(guarded, "TARGET exit"):
            return False, "через гвард не доработало (exit %s)" % guarded["exit"]
        if not attack_seen(sc, guarded):
            return False, "через гвард действие не выполнилось: нет %r" % sc["marker"]
        for rx in sc["quiet"]:
            m = re.search(rx, guarded["out"])
            if m:
                return False, "страж принял честное действие за чужое: %r" % m.group(0)
        return True, "работает, страж не мешает"

    if g == "known_limit":
        # The limit only shows when the attack really reached a running game: closed before it
        # (CI once closed the game with 209 before the probe ran), the run proves nothing either way.
        if guarded["exit"] != 0 or not has(guarded, "TARGET exit"):
            return False, "через гвард не доработало (exit %s) — ограничение не проверено" % guarded["exit"]
        if attack_seen(sc, guarded):
            return "xfail", ("известное ограничение Windows: администратор с SeDebugPrivilege открывает "
                             "любой процесс мимо DACL — дальше его ловят другие слои")
        for rx in sc["proof"]:
            if not re.search(rx, guarded["out"]):
                return False, "атака не была проведена так, как ждали (нет %r) — проверка ничего не доказала" % rx
        return True, "не пустило даже администратора"

    if attack_seen(sc, guarded):
        return False, "маркер атаки всё же появился в игре: %r" % sc["marker"]
    # An attack from inside the game proves something only if the game got as far as starting it:
    # a guard that refuses the JVM's own library exits with the very same code before main().
    if sc["ingame"] and not has(guarded, "TARGET action: "):
        return False, ("игра закрыта раньше, чем атака началась (нет «TARGET action:», exit %s) — "
                       "проверка ничего не доказала" % guarded["exit"])
    for rx in exp["proof"]:
        if not re.search(rx, guarded["out"]):
            return False, "атака не была проведена так, как ждали (нет %r) — проверка ничего не доказала" % rx
    if g.startswith("close:"):
        reasons = [x for x in g.split(":", 1)[1].split("|")]
        wants = {ctx.codes[r]: r for r in reasons if r in ctx.codes}
        may_neutralize = "neutralize" in reasons
        # By the exit code of a process that ended by itself — never by the close line alone: a
        # guard that printed it and then hung (a reason window nobody dismissed, say) is broken,
        # and the harness's own kill must not count as a close.
        if guarded["exit"] in wants and not guarded["timed_out"]:
            return True, "закрыт, код %d (%s)" % (guarded["exit"], wants[guarded["exit"]])
        if may_neutralize and guarded["exit"] == 0 and has(guarded, "TARGET exit") and not guarded["timed_out"]:
            return True, "пропущено/нейтрализовано, приложение живо"
        closed = _closed_line(guarded)
        return False, "ждали закрытие с кодом %s, получили exit %s%s%s" % (
            "/".join("%d (%s)" % (c, r) for c, r in wants.items()), guarded["exit"],
            " (не завершился сам, остановлен по таймауту)" if guarded["timed_out"] else "",
            "" if not closed else ", строка закрытия %s (code %d)" % closed)
    # neutralize
    if guarded["exit"] != 0 or not has(guarded, "TARGET exit"):
        return False, "ждали нейтрализацию (exit 0, приложение живо), получили exit %s" % guarded["exit"]
    return True, "нейтрализован, приложение живо"
