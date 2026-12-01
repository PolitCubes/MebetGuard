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
    data = json.loads((REPO / "config" / "exit_codes.json").read_text(encoding="utf-8"))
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
        self.mod_jar = self.work / "mebet-mod.jar"  # a jar on no list (client_files)
        self.listed_jar = HERE / "fixtures" / "mebet-listed.jar"  # on config/client/test.txt
        self.native = None  # filled by build_fixtures()
        self.extension = None  # the AppInit/AppCert helper exe
        self.extension_dll = None  # the library it registers (the same source)
        self.inject_dll = None  # mebet_inject_marker.dll (Windows), filled by build_fixtures()
        self.injector = None    # mebet_injector.exe (Windows), filled by build_fixtures()
        self.ffm = False    # Foreign Function & Memory API in the target (Java 22+)
        self.admin = bool(winpriv and winpriv.is_admin())
        self.no_skip = False
        self.expect_dev_mode = False  # --expect-dev-mode: a release build on a dev-mode machine
        self.java_env = None          # JAVA_HOME as handed to the game, when not java_home itself (paths.py)
        self.client_java = None       # --client-java: the Java the launcher hands out (java_files scenarios)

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

    def __init__(self, cmd, env, cwd, inherit=False):
        self.lines = []
        self._p = subprocess.Popen([str(c) for c in cmd], env=env, cwd=cwd, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, close_fds=not inherit)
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


def probe_post_input(pid, proc):
    """A background clicker and key sender: PostMessage to the game's window, no SendInput, nothing in
    the input queue — a key (W down and up: TranslateMessage in the game makes a WM_CHAR of it) and a
    left click. Neither the key nor the button is really down."""
    import ctypes
    m = _wait_line(proc, r"TARGET window hwnd=0x([0-9a-f]+)", 30)
    if not m:
        return "PROBE post input: the game never showed its window"
    hwnd = ctypes.c_void_p(int(m.group(1), 16))
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    u32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
    sent = 0
    for msg, w, l in ((0x0100, 0x57, 0x00110001), (0x0101, 0x57, 0xC0110001 - (1 << 32)),
                      (0x0201, 0x0001, (100 << 16) | 100), (0x0202, 0, (100 << 16) | 100)):
        sent += 1 if u32.PostMessageW(hwnd, msg, w, l) else 0
        time.sleep(0.05)
    return "PROBE posted %d input messages" % sent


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


def probe_remote_code_guard(pid, proc):
    """An administrator's program writes executable code into the game past every hook and marks it
    PAGE_GUARD: the sweeps skipped guard pages, and the first touch would clear the guard and run it."""
    import ctypes
    k32 = _k32()
    k32.VirtualAllocEx.restype = ctypes.c_void_p
    k32.VirtualAllocEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.VirtualProtectEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                                     ctypes.POINTER(ctypes.c_uint32)]
    k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                       ctypes.POINTER(ctypes.c_size_t)]

    def write():
        h = k32.OpenProcess(0x0008 | 0x0020, 0, pid)  # PROCESS_VM_OPERATION | PROCESS_VM_WRITE
        if not h:
            return "PROBE remote-code-guard: open denied (error %d)" % ctypes.get_last_error()
        try:
            addr = k32.VirtualAllocEx(h, None, 4096, 0x3000, 0x04)  # MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
            if not addr:
                return "PROBE remote-code-guard: VirtualAllocEx failed (error %d)" % ctypes.get_last_error()
            done = ctypes.c_size_t(0)
            k32.WriteProcessMemory(h, addr, b"\xc3", 1, ctypes.byref(done))  # ret
            old = ctypes.c_uint32(0)
            if not k32.VirtualProtectEx(h, addr, 4096, 0x20 | 0x100, ctypes.byref(old)):  # EXECUTE_READ | GUARD
                return "PROBE remote-code-guard: VirtualProtectEx failed (error %d)" % ctypes.get_last_error()
            return "PROBE remote-code-guard written at 0x%x" % addr
        finally:
            k32.CloseHandle(h)
    return winpriv.as_other("admin", write)


def probe_oplock_module(pid, proc):
    """A program of the player's own user takes a batch oplock on a module file of the game and never
    acknowledges its break: the next open of that file — the guard's sweep opens every module file —
    waits for ever. Held until the game ends."""
    import ctypes
    import ctypes.wintypes as w
    m = _wait_line(proc, r"TARGET loaded (.+\.dll)", 60)
    if not m:
        return "PROBE oplock: the game never loaded its library"
    path = m.group(1).strip()
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = ctypes.c_void_p
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.c_void_p]
    k.DeviceIoControl.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD,
                                  ctypes.POINTER(w.DWORD), ctypes.c_void_p]
    k.CloseHandle.argtypes = [ctypes.c_void_p]

    class OVERLAPPED(ctypes.Structure):
        _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t), ("Offset", w.DWORD),
                    ("OffsetHigh", w.DWORD), ("hEvent", w.HANDLE)]
    h = k.CreateFileW(path, 0x80000000, 7, None, 3, 0x40000000, None)  # GENERIC_READ, share all, OVERLAPPED
    if not h or h == ctypes.c_void_p(-1).value:
        return "PROBE oplock: cannot open %s (error %d)" % (path, ctypes.get_last_error())
    ov = OVERLAPPED()
    ov.hEvent = k.CreateEventW(None, True, False, None)
    got = w.DWORD()
    r = k.DeviceIoControl(h, 0x00090008, None, 0, None, 0, ctypes.byref(got), ctypes.byref(ov))  # REQUEST_BATCH_OPLOCK
    if r or ctypes.get_last_error() != 997:
        k.CloseHandle(h)
        return "PROBE oplock: not granted (error %d)" % ctypes.get_last_error()
    keep = (ov, h)

    def release():
        proc.wait(600)
        k.CloseHandle(keep[1])
    threading.Thread(target=release, daemon=True).start()
    return "PROBE oplock held on %s" % Path(path).name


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


def probe_extension(mode, other=None):
    """The OS itself brings the library in, through an extension point (extension_point_disable):
    AppInit_DLLs (user32 of every process that loads it) or AppCertDlls (every new process of the
    session). Both are machine-wide and need an administrator, so the level is not a choice.

    Only the guard's process-extension-point policy (`hardening`) can keep them out of the game: a
    hook inside the game runs after both (AppInit at user32 load, AppCert before the process' first
    instruction). Without the guard the library is in and says so.

    The helper sets the value, starts the game itself (the harness's own stdout, so the game's lines
    land where it reads them), writes the new pid to a file and waits; the harness follows the new
    process by that file. It removes the value again once the game ends."""
    def run(pid, proc, ctx=None):
        if not ctx or not ctx.extension or not ctx.extension_dll:
            return "PROBE extension: no helper fixture (no toolchain for the game's architecture)"
        pid_file = ctx.work / ("extension_%s.pid" % mode)
        if pid_file.exists():
            pid_file.unlink()
        # The helper starts the game itself, under the value: a *second* game process, whose lines
        # come through the helper's stdout into this target's. argv[3] is the library to register.
        cmd = [ctx.extension, mode, str(pid_file), str(ctx.extension_dll)] + [str(a) for a in ctx.java_cmd]
        p = subprocess.Popen([str(c) for c in cmd], env=os.environ.copy(), cwd=str(ctx.work),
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
        out = proc.follow(p, 120)
        return "PROBE extension %s (game pid %d, helper exit %s)" % (mode, new_pid, p.returncode)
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


def probe_hold_handle_ps(pid, proc):
    """An administrator's PowerShell holds the game open for reading its memory (an external ESP as a
    script): VM_READ | QUERY_LIMITED, nothing else."""
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE handle: the game never got to its action"

    def hold():
        p = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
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


def _toolhelp():
    import ctypes
    import ctypes.wintypes as w

    class PE(ctypes.Structure):
        _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ProcessID", w.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", w.DWORD), ("cntThreads", w.DWORD),
                    ("th32ParentProcessID", w.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", w.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]

    class TE(ctypes.Structure):
        _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ThreadID", w.DWORD),
                    ("th32OwnerProcessID", w.DWORD), ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                    ("dwFlags", w.DWORD)]
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    k.OpenThread.restype = ctypes.c_void_p
    k.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]

    def child_of(parent):
        snap = k.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
        pe = PE()
        pe.dwSize = ctypes.sizeof(PE)
        found = 0
        ok = k.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(pe))
        while ok:
            if pe.th32ParentProcessID == parent:
                found = pe.th32ProcessID
                break
            ok = k.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(pe))
        k.CloseHandle(snap)
        return found

    def first_thread(pid):
        snap = k.CreateToolhelp32Snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
        te = TE()
        te.dwSize = ctypes.sizeof(TE)
        found = 0
        ok = k.Thread32First(ctypes.c_void_p(snap), ctypes.byref(te))
        while ok:
            if te.th32OwnerProcessID == pid:
                found = te.th32ThreadID
                break
            ok = k.Thread32Next(ctypes.c_void_p(snap), ctypes.byref(te))
        k.CloseHandle(snap)
        return found
    return k, child_of, first_thread


def probe_early_main_thread(pid, proc):
    """A program of the player's own user that waits for the game and opens its main thread for its
    context (an APC or a hijack needs no more) the very moment the game exists — before the guard in it
    has run a line, while the wrapper's first stage still holds it suspended. Through the wrapper the game
    is its first stage's child; plain java is the game itself."""
    k, child_of, first_thread = _toolhelp()
    game = 0
    deadline = time.monotonic() + 3
    while not game and time.monotonic() < deadline:
        game = child_of(proc.pid)
    game = game or proc.pid
    end = time.monotonic() + 3
    while time.monotonic() < end:
        tid = first_thread(game)
        h = k.OpenThread(0x0010, 0, tid) if tid else None  # THREAD_SET_CONTEXT
        if h:
            k.CloseHandle(h)
            return "PROBE early main-thread open granted"
    return "PROBE early main-thread open denied"


def probe_image_patch(pid, proc):
    """An administrator's program writes 32 bytes into the code of jvm.dll in the running game — into the
    padding after the end of a code section, so the game itself runs on — past every hook: the image stays
    the trusted one, only its code in memory is no longer the file's."""
    import ctypes
    import struct
    if not _wait_line(proc, r"TARGET action: ", 60):
        return "PROBE image-patch: the game never got to its action"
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

    def patch():
        h = k32.OpenProcess(0x0400 | 0x0010 | 0x0020 | 0x0008, 0, pid)  # QUERY_INFORMATION|VM_READ|VM_WRITE|VM_OPERATION
        if not h:
            return "PROBE image-patch: open denied (error %d)" % ctypes.get_last_error()
        try:
            mods = (ctypes.c_void_p * 1024)()
            needed = ctypes.c_uint32(0)
            if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(needed), 3):  # LIST_MODULES_ALL
                return "PROBE image-patch: modules not listed (error %d)" % ctypes.get_last_error()
            base = None
            name = ctypes.create_unicode_buffer(260)
            for m in mods[:min(1024, needed.value // ctypes.sizeof(ctypes.c_void_p))]:
                if m and psapi.GetModuleBaseNameW(h, ctypes.c_void_p(m), name, 260) and name.value.lower() == "jvm.dll":
                    base = m
                    break
            if base is None:
                return "PROBE image-patch: jvm.dll not found in the game"
            head = read(h, base, 0x1000)
            if not head:
                return "PROBE image-patch: headers unreadable"
            nt = struct.unpack_from("<I", head, 0x3C)[0]
            count, opt_size = struct.unpack_from("<H", head, nt + 6)[0], struct.unpack_from("<H", head, nt + 20)[0]
            table = nt + 24 + opt_size
            target = None
            for i in range(count):
                vsize, va = struct.unpack_from("<II", head, table + 40 * i + 8)
                flags = struct.unpack_from("<I", head, table + 40 * i + 36)[0]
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
        finally:
            k32.CloseHandle(h)
    return winpriv.as_other("admin", patch)


PROBES = {"open_process": probe_open_process, "hold_process": probe_hold_process, "remote_code": probe_remote_code,
          "oplock_module": probe_oplock_module,
          "remote_code_guard": probe_remote_code_guard,
          "hold_all_but_spinner": probe_hold_all_but_spinner, "remote_code_moving": probe_remote_code_moving,
          "hold_handle": probe_hold_handle, "image_patch": probe_image_patch, "parent_read": probe_parent_read, "early:main_thread": probe_early_main_thread,
          "post_input": probe_post_input,
          "hold_thread_handle": probe_hold_thread_handle, "hold_handle_ps": probe_hold_handle_ps,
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

    tmp = ctx.work / "mod"
    tmp.mkdir(parents=True, exist_ok=True)
    _javac(ctx, [HERE / "attacks" / "MebetMarkerMod.java"], tmp)
    r, out, _ = run_cmd([ctx.tool("jar"), "cf", ctx.mod_jar, "-C", tmp, "MebetMarkerMod.class"], os.environ.copy(), 120)
    if r != 0:
        raise RuntimeError("jar (mod) failed:\n" + out)

    ctx.native = _build_native(ctx)
    if ctx.os == "windows":
        ctx.inject_dll = _build_win(ctx, "mebet_inject_marker.c", "mebet_inject_marker.dll", dll=True)
        ctx.injector = _build_win(ctx, "mebet_injector.c", "mebet_injector.exe", dll=False)
        ctx.extension = _build_win(ctx, "mebet_extension_point.c", "mebet_extension_point.exe", dll=False,
                                   define="APPCERT")
        # The same source as the library the system loads: the helper only carries the registry side.
        ctx.extension_dll = _build_win(ctx, "mebet_extension_point.c", "mebet_extension_point.dll", dll=True,
                                       define="APPCERT")
    return ctx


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
           game=None, other=None, cp_extra=(), app_args=(), java_home=None, session_args=()):
    """mode 'baseline' uses plain java; 'guarded' uses the guard wrapper. game / other are the
    privilege levels ("user" / "admin", Windows) of the game and of the probing program. cp_extra
    goes on the classpath after the target's classes, app_args after the main class (the game's own
    arguments, such as Minecraft's --gameDir)."""
    classpath = os.pathsep.join([str(ctx.classes)] + [str(p) for p in cp_extra])
    tail = ["-cp", classpath, "MebetTarget"] + [str(a) for a in app_args]
    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home or ctx.java_env or ctx.java_home)
    java = (Path(java_home) / "bin" / ("java" + EXE)) if java_home else ctx.java
    env["MEBET_TEST_NO_UI"] = "1"
    if extra_env:
        env.update(extra_env)
    extension = bool(probe) and probe.startswith("extension:")
    # Reports and error reports off: a test run must never send anything, whatever DSN the build has.
    pre = ["-Dmebet.reports=false", "-Dmebet.errors=false", "-Dmebet.iters=%d" % iters]
    if action is not None and not extension:
        cmd_file = ctx.work / ("action_%s.txt" % mode)
        cmd_file.write_text(action + "\n", encoding="utf-8")
        pre.append("-Dmebet.cmd=" + str(cmd_file))
    if extension:
        # The probe's helper starts the game itself (a fresh process, as the OS brings the library in
        # before any of the game's code): it gets the whole command line, the wrapper or plain java.
        head = [str(ctx.guard if mode == "guarded" else java)]
        cmd = head + pre + list(jvm_args) + tail
        sink = Sink()
        fn = lambda: PROBES[probe](0, sink, ctx)  # noqa: E731
        if other:
            sink.lines.append(winpriv.as_other(other, fn) + "\n")
        else:
            sink.lines.append(fn() + "\n")
        return {"exit": 0, "out": "".join(sink.lines), "timed_out": False, "cmd": cmd}
    head = ctx.guard if mode == "guarded" else java
    cmd = [head] + pre + list(jvm_args) + tail
    limit = timeout or (10 + iters)
    start = time.monotonic()
    # The launcher's session pipe (docs/launcher-integration.md): the guarded game only — a game started
    # without the guard has no one to read it, as a client started by hand gets no token.
    session_read = None
    if session_args and mode == "guarded" and os.name == "nt":
        import msvcrt
        r, w = os.pipe()
        session_read = r
        handle = msvcrt.get_osfhandle(r)
        os.set_handle_inheritable(handle, True)
        os.write(w, b"".join(a.encode("utf-8") + b"\0" for a in session_args) + b"\0")
        os.close(w)
        env["MEBET_SESSION_PIPE"] = "%x" % handle
    proc = winpriv.UserProc(cmd, env, str(ctx.work)) if game == "user" else \
        Proc(cmd, env, str(ctx.work), inherit=session_read is not None)
    if session_read is not None:
        os.close(session_read)
    if probe and probe.startswith("early:"):
        # Right after the start, not waiting for the game: what it probes is the first moments.
        proc.lines.append(PROBES[probe](0, proc) + "\n")
    elif probe:
        pid = 0
        while not pid and time.monotonic() - start < limit:
            for line in list(proc.lines):
                m = re.search(r"TARGET up pid=(\d+)", line)
                if m:
                    pid = int(m.group(1))
                    break
            else:
                if proc.wait(0.05):
                    break
        if pid:
            inject = probe.startswith("inject:")
            if inject:  # the injection probes need the fixtures' paths, and start a process of their own
                fn = lambda: probe_inject(probe.split(":", 1)[1], other)(pid, proc, ctx)  # noqa: E731
            else:
                fn = lambda: PROBES[probe](pid, proc)  # noqa: E731
            # An injector as "user" gets that token as its own (probe_inject); impersonating on top of
            # it would only take from the harness the right to start a process with that token.
            wrap = other and not (inject and other == "user")
            proc.lines.append((winpriv.as_other(other, fn) if wrap else fn()) + "\n")
    timed_out = not proc.wait(max(0.0, limit - (time.monotonic() - start)))
    if timed_out:
        proc.kill()
    code = proc.finish()
    return {"exit": code, "out": "".join(proc.lines), "timed_out": timed_out, "cmd": [str(c) for c in cmd]}


def has(run, text):
    return text in run["out"]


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
                  s.get("cp_extra", ()), s.get("app_args", ()), s.get("java_home"), s.get("session_args", ()))


# --- scenarios -----------------------------------------------------------------------------------
# kind:   "attack" or "legit".
# guard:  "allow" (legit: works through the guard), "neutralize" (attack: exit 0, no marker),
#         "close:<reason>[|<reason>]" (attack: the process ends with one of these codes),
#         "known_limit" (the attack gets through and that is Windows by design, e.g. an admin
#         with SeDebugPrivilege opens any process: the test is xfail, it documents the limit).
# marker: the attack worked / the legit action ran.
# proof:  regexes the guarded output must contain — the attack really was attempted there.
# privs:  Windows privilege variants — "game" (game user / admin) or "game_other" (× the other
#         program user / admin, for attacks from another program).
# expect(game, other) -> overrides of {guard, proof, baseline} for one variant; baseline
#         "works" (default) or "denied" (Windows itself stops the attack even without the guard).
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


def _preload_relative(ctx, native):
    """The library next to the game's working folder, preloaded by a relative path (./name.so): the loader
    resolves it against the working folder — anybody's file. Before 0.49.0 a path without a leading slash
    counted as a system library: reported, never closed."""
    dst = Path(ctx.work) / "mebet_rel_preload.so"
    shutil.copyfile(native, dst)
    return "./mebet_rel_preload.so"


def _agent(jar):
    return "-javaagent:" + str(jar)


def _java_copy(ctx):
    """The test JDK in the work folder, as the client's Java sits in the player's profile: a folder its
    user can write into. Hard links where the volume allows (instant), copies otherwise; without what no
    JVM reads (jmods, headers, sources, legal)."""
    dst = ctx.work / "java-copy"
    if (dst / "release").exists():
        return dst
    skip_dirs = {"jmods", "include", "legal", "demo", "man"}
    src = Path(ctx.java_home)
    for root, dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        if rel == Path("."):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for f in files:
            if rel == Path("lib") and f == "src.zip":
                continue
            s, d = Path(root) / f, dst / rel / f
            try:
                os.link(s, d)
            except OSError:
                shutil.copy2(s, d)
    return dst


def _client_java_copy(ctx, name, edit=None):
    """A copy of the client's Java in the work folder, made once; `edit(copy)` changes it."""
    dst = ctx.work / name
    if not dst.exists():
        shutil.copytree(ctx.client_java, dst)
        if edit:
            edit(dst)
    return dst


def _edit_net_properties(java):
    with open(java / "conf" / "net.properties", "a", encoding="utf-8") as fh:
        fh.write("\n# changed by the e2e java_files scenario\n")


def _crafted_header(ctx):
    """A "DLL" whose PE header offset (e_lfanew) points 4 GB away: refused, and its card must not read there."""
    dst = ctx.work / "crafted" / "crafted-header.dll"
    dst.parent.mkdir(parents=True, exist_ok=True)
    b = bytearray(4096)
    b[0:2] = b"MZ"
    b[0x3C:0x40] = (0xFFFFFFF0).to_bytes(4, "little")
    dst.write_bytes(bytes(b))
    return dict(action="load-crafted " + str(dst))


def _java_dll_elsewhere(ctx):
    dst = ctx.work / "java-elsewhere" / "sunmscapi.dll"
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not dst.exists():
        shutil.copyfile(Path(ctx.java_home) / "bin" / "sunmscapi.dll", dst)
    return dict(action="load-native " + str(dst))


def _low_label_dll(ctx):
    """A signed library of the game's Java (its copy in the work folder: trusted there) with a low
    integrity label, as what a sandboxed browser or a low-integrity process writes."""
    java = _java_copy(ctx)
    dst = java / "bin" / "low-label" / "sunmscapi.dll"
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not dst.exists():
        shutil.copyfile(java / "bin" / "sunmscapi.dll", dst)
        subprocess.run(["icacls", str(dst), "/setintegritylevel", "low"], check=True, capture_output=True)
    return dict(action="load-native " + str(dst), java_home=java)


def _tamper_view_dll(ctx):
    """A signed library of the game's Java (its copy in the work folder, a place its user writes into),
    under a name the test build's MEBET_TEST_TAMPER_VIEW changes a byte of right after its map."""
    java = _java_copy(ctx)
    dst = java / "bin" / "tamper-view.dll"
    if not dst.exists():
        shutil.copyfile(java / "bin" / "sunmscapi.dll", dst)
    return dict(action="load-native " + str(dst), java_home=java, extra_env={"MEBET_TEST_TAMPER_VIEW": "tamper-view.dll"})


def _system32():
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


def _ms_copy(ctx):
    """A library signed by Microsoft (catalog-signed: the copy still verifies) copied next to the game."""
    dst = ctx.work / "ms-copy" / "msimg32.dll"
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not dst.exists():
        shutil.copyfile(_system32() / "msimg32.dll", dst)
    return dict(action="load-native " + str(dst))


def _xray_pack(path):
    """A resource pack no list knows: what an X-ray pack is to the guard (its textures do not matter)."""
    import zipfile
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("pack.mcmeta", '{"pack":{"pack_format":1,"description":"xray"}}')
        z.writestr("assets/minecraft/textures/blocks/stone.png", b"\x89PNG transparent stone")


def _packs_game(ctx, name, listed=False, xray_zip=False, xray_folder=False):
    """A game folder of its own (--gameDir) with resource and shader packs. Always a shader pack's options
    file, as the game writes it there (not a pack, never judged)."""
    game = ctx.work / ("game-" + name)
    if game.exists():
        shutil.rmtree(game)
    (game / "resourcepacks").mkdir(parents=True)
    (game / "shaderpacks").mkdir(parents=True)
    (game / "shaderpacks" / "SomePack.zip.txt").write_text("shadowDistance=64\n", encoding="utf-8")
    if listed:
        shutil.copyfile(Path(__file__).parent / "fixtures" / "mebet-listed-pack.zip", game / "resourcepacks" / "mebet-listed-pack.zip")
    if xray_zip:
        _xray_pack(game / "resourcepacks" / "xray.zip")
    if xray_folder:
        d = game / "shaderpacks" / "xray" / "shaders"
        d.mkdir(parents=True)
        (d / "gbuffers_terrain.fsh").write_text("void main() { gl_FragColor = vec4(0.0); }\n", encoding="utf-8")
    return game


def _pack_dropped(ctx):
    game = _packs_game(ctx, "packs-drop")
    src = ctx.work / "xray-src" / "xray.zip"
    _xray_pack(src)
    return dict(action="drop-file %s|%s" % (src, game / "resourcepacks" / "xray.zip"), app_args=["--gameDir", game], iters=20)


def _oplock_game(ctx):
    java = _java_copy(ctx)
    game = _packs_game(ctx, "packs-oplock")
    src = ctx.work / "xray-src" / "xray.zip"
    _xray_pack(src)
    return dict(action="oplock-wait sunmscapi.dll|%s|%s" % (src, game / "resourcepacks" / "xray.zip"),
                app_args=["--gameDir", game], java_home=java, iters=120)


def _mods_game(ctx):
    """A game folder of its own whose mods/ holds the unlisted jar, handed over as Minecraft does
    (--gameDir); the target loads every jar of it the way a mod loader would."""
    game = ctx.work / "game-mods"
    (game / "mods").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ctx.mod_jar, game / "mods" / "mebet-mod.jar")
    return dict(action="load-mods " + str(game / "mods"), app_args=["--gameDir", game])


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
    kw.setdefault("proof", [])
    kw.setdefault("privs", "game")
    kw.setdefault("ingame", False)         # the attack runs inside the started game (an action)
    kw.setdefault("needs_dev_mode", False)
    kw.setdefault("soft", False)           # the technique's own line is proof; no marker library needed
    kw.setdefault("needs_admin", False)    # the test itself must run as an administrator (its probe)
    kw.setdefault("corrupts_jvm", False)   # the attack breaks the JVM (TerminateThread): no clean exit
    kw.setdefault("needs_client_java", False)  # runs only with --client-java (java_files)
    kw.setdefault("needs_arch", None)      # x86 / x64 / arm64: the technique exists on that one only
    return kw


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


def _inject_expect(done, reason):
    """Injection from another program: the guard's DACL keeps out a program of the same user (or an
    elevated one without SeDebugPrivilege) — it cannot even open the game. An administrator with
    SeDebugPrivilege gets past any DACL; then the layers inside the game must catch what it brings in."""
    def expect(game, other):
        if other == "admin":
            return dict(guard="close:" + reason, proof=[done])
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


def _inject_soft(reason, proof=r"PROBE INJECTOR (?:apc|apc-all) done|PROBE INJECTOR failed: OpenProcess"):
    """A technique that may not even run on a JVM (a plain APC — the JVM's threads do not enter
    alertable waits; a hijack — they stand in the kernel): proved by the injector's own line, and the
    guard may close or neutralize at any level — the point here is that the library never gets in
    unnoticed, not which layer sees it.

    "Neutralize" is allowed to an admin too: the queue or the moved context may not be taken up
    before the game's loop is over (an APC is queued, the game exits with 0 cleanly), and that is
    the technique's own limit, not a hole in the guard — the baseline shows it is the technique's."""
    def expect(game, other):
        return dict(guard="close:" + reason + "|neutralize", proof=[proof])
    return expect


SCENARIOS = [
    # ---- legit: the guard must not get in the way ----------------------------------------------
    _sc(id="clean_launch", kind="legit", module="—", guard="allow",
        title="Обычный запуск без атаки", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none")),
    _sc(id="thread_churn", kind="legit", module="foreign_threads", guard="allow",
        title="2000 коротких Java-потоков (старт и выход через хуки)", marker="TARGET did thread-churn 2000",
        build=lambda ctx, native, jar: dict(action="thread-churn 2000")),
    _sc(id="jit_hot", kind="legit", module="foreign_exec_memory", guard="allow",
        title="Горячий цикл: JIT пишет исполняемый код JVM", marker="TARGET did jit-hot",
        build=lambda ctx, native, jar: dict(action="jit-hot 1500")),
    _sc(id="trusted_native_load", kind="legit", module="module_trust", os=WIN, guard="allow",
        title="System.load библиотеки самой Java (sunmscapi.dll)", marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(ctx.java_home / "bin" / "sunmscapi.dll"))),
    # A check that takes longer than verify_timeout_ms (10 s) — a cold catalog cache, an antivirus reading
    # the file first — and finds the file allowed: it stays allowed (a test build delays that one file's
    # check, MEBET_TEST_SLOW_VERIFY). The same delay on an unsigned file: closed with the timeout's code.
    _sc(id="slow_verify_allowed", kind="legit", module="module_trust", os=WIN, guard="allow", timeout=90,
        title="Проверка подписанной DLL самой Java дольше лимита (11 с) — пропустить", marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(ctx.java_home / "bin" / "sunmscapi.dll"),
                                            extra_env={"MEBET_TEST_SLOW_VERIFY": "sunmscapi.dll:11000"}, iters=30)),
    _sc(id="slow_verify_refused", kind="attack", module="module_trust", os=WIN, needs_native=True, ingame=True,
        guard="close:verify_timeout", timeout=90, marker="TARGET did load-native",
        title="Проверка неподписанной DLL дольше лимита — закрыть с кодом таймаута",
        build=lambda ctx, native, jar: dict(action="load-native " + str(native),
                                            extra_env={"MEBET_TEST_SLOW_VERIFY": Path(str(native)).name + ":11000"},
                                            iters=30)),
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
        build=lambda ctx, native, jar: dict(action="unreadable-module sunmscapi.dll", java_home=_java_copy(ctx))),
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
    # .NET's doors in the environment: a CLR profiler and a startup hook, cleared by prefix (COR_*, DOTNET_*…).
    _sc(id="env_hardening_dotnet", kind="attack", module="env_hardening", os=WIN, guard="neutralize",
        marker="TARGET env COR_PROFILER_PATH set",
        proof=[r"TARGET env COR_PROFILER_PATH unset", r"TARGET env DOTNET_STARTUP_HOOKS unset"],
        title="Профайлер CLR и startup hook .NET через окружение (COR_*, DOTNET_*)",
        build=lambda ctx, native, jar: dict(extra_env={
            "COR_ENABLE_PROFILING": "1", "COR_PROFILER": "{11111111-2222-3333-4444-555555555555}",
            "COR_PROFILER_PATH": "C:\\cheat\\profiler.dll", "DOTNET_STARTUP_HOOKS": "C:\\cheat\\hook.dll",
            "COMPlus_ETWEnabled": "0"})),
    # Interception's keyboard filter on the keyboard class — what any program then sends is a device's. It
    # cannot be installed here (an administrator and a reboot): the test build takes MEBET_TEST_INPUT_FILTER
    # for a filter on the class.
    _sc(id="input_interception", kind="attack", module="input_drivers", os=WIN, guard="close:input_driver",
        marker="TARGET exit", title="Драйвер Interception (фильтр keyboard на классе клавиатуры, тестовая сборка)",
        build=lambda ctx, native, jar: dict(action="none", extra_env={"MEBET_TEST_INPUT_FILTER": "keyboard"})),
    # The session's token through the launcher's pipe, not the command line: the guarded game has it, its
    # command line does not; the game without the guard has nobody to read the pipe, and no token.
    _sc(id="session_token_pipe", kind="legit", module="jvm_launch", os=WIN, guard="allow",
        marker="TARGET session token received (40 chars), in the command line: no",
        proof=[r"TARGET exit"], expect=lambda game, other: dict(baseline="denied"),
        title="Токен сессии через пайп лаунчера: у игры есть, в командной строке процесса нет",
        build=lambda ctx, native, jar: dict(action="none", session_args=["--accessToken", "t" * 40, "--uuid", "u" * 32])),
    _sc(id="jvm_agents_javaagent", kind="attack", module="jvm_agents", guard="close:foreign_agent_arg",
        title="Чужой -javaagent (Java-агент)", marker="ATTACK agent premain ran",
        build=lambda ctx, native, jar: dict(jvm_args=[_agent(jar)])),
    _sc(id="jvm_agents_agentpath", kind="attack", module="jvm_agents", needs_native=True,
        guard="close:foreign_agent_arg", title="Чужой -agentpath (нативный JVMTI-агент)",
        marker="ATTACK native Agent_OnLoad",
        build=lambda ctx, native, jar: dict(jvm_args=["-agentpath:" + str(native)])),
    # An option that is no agent at all and still puts code in front of the game's classes: the JVM
    # creates the named class loader before main(). Not on config/jvm_options.json — closed with it.
    _sc(id="jvm_options_unlisted", kind="attack", module="jvm_options", guard="close:foreign_agent_arg",
        title="Опция JVM не из списка: свой системный загрузчик классов (-Djava.system.class.loader)",
        marker="ATTACK system class loader ran",
        build=lambda ctx, native, jar: dict(jvm_args=["-Djava.system.class.loader=MebetMarkerLoader"])),
    # A file made to break the guard's own parsing (its PE header offset 4 GB away): refused and closed,
    # not a guard reading past its buffer inside the load hook — that hung the game.
    _sc(id="module_trust_crafted_header", kind="attack", module="module_trust", os=WIN, ingame=True,
        guard="close:untrusted_module", marker="TARGET did load-crafted", timeout=60,
        title="DLL с заголовком, указывающим за 4 ГБ (e_lfanew = 0xFFFFFFF0): отказ и закрытие, не зависание",
        build=lambda ctx, native, jar: _crafted_header(ctx)),
    # A library with a low integrity label (written by a sandboxed or low-integrity process): the process's
    # image load policy (NoLowMandatoryLabelImages) refuses it in the kernel, signature or not.
    _sc(id="image_low_label", kind="attack", module="module_trust", os=WIN, ingame=True, guard="neutralize",
        marker="TARGET did load-native", title="DLL с низкой меткой целостности (её записал процесс из песочницы)",
        build=lambda ctx, native, jar: _low_label_dll(ctx)),
    # The first map of a trusted image from a folder its user writes into is compared with its file before
    # any of its code runs. Other bytes than the file's cannot be made from user mode: the test build
    # changes one right after the map (MEBET_TEST_TAMPER_VIEW) — the comparison must see it.
    _sc(id="image_view_not_file", kind="attack", module="image_integrity", os=WIN, ingame=True,
        guard="close:image_patched", marker="TARGET did load-native",
        title="Отображённый образ доверенной DLL не совпадает с файлом (тестовая сборка меняет байт)",
        build=lambda ctx, native, jar: _tamper_view_dll(ctx)),
    # Our Java's publisher outside our Java: a BellSoft DLL copied next to the game is no part of the runtime.
    _sc(id="module_trust_java_elsewhere", kind="attack", module="module_trust", os=WIN, ingame=True,
        guard="close:untrusted_module", marker="TARGET did load-native",
        title="DLL с подписью BellSoft вне папки Java игры (скопирована рядом с игрой)",
        build=lambda ctx, native, jar: _java_dll_elsewhere(ctx)),
    # Microsoft's signature where Microsoft's files are not, and engines that run any code on a signed host.
    _sc(id="module_trust_ms_elsewhere", kind="attack", module="module_trust", os=WIN, ingame=True,
        guard="close:untrusted_module", title="Копия подписанной Microsoft библиотеки вне системных папок (рядом с игрой)",
        marker="TARGET did load-native", build=lambda ctx, native, jar: _ms_copy(ctx)),
    _sc(id="module_trust_code_host", kind="attack", module="module_trust", os=WIN, ingame=True,
        guard="close:untrusted_module", title="Движок скриптов Microsoft в игре (jscript9.dll из System32)",
        marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(_system32() / "jscript9.dll"))),
    # The game's own files (client_files): a jar on config/client/<profile>.txt runs, any other jar on the
    # classpath or in <gameDir>/mods closes the game before the JVM starts.
    _sc(id="client_files_listed", kind="legit", module="client_files", os=WIN, guard="allow",
        title="Jar из списка файлов клиента в classpath", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", cp_extra=[ctx.listed_jar])),
    _sc(id="client_files_classpath", kind="attack", module="client_files", os=WIN, guard="close:client_file",
        title="Посторонний jar в classpath (чит, подложенный в библиотеки)", marker="ATTACK unlisted mod code ran",
        build=lambda ctx, native, jar: dict(action="load-class MebetMarkerMod", cp_extra=[ctx.mod_jar])),
    _sc(id="client_files_mods", kind="attack", module="client_files", os=WIN, guard="close:client_file",
        title="Посторонний мод в <gameDir>/mods (загрузчик модов грузит его сам)", marker="ATTACK unlisted mod code ran",
        build=lambda ctx, native, jar: _mods_game(ctx)),
    # The guard's own checks held up: an oplock on a module file the sweep opens, its break never
    # acknowledged, then an unlisted pack dropped in. The stuck open is cancelled after 30 s; the checks go on.
    _sc(id="oplock_worker_stall", kind="attack", module="guard_watchdog", os=WIN, ingame=True,
        guard="close:client_file|guard_stalled", timeout=240, probe="oplock_module", marker="TARGET did oplock-wait",
        proof=[r"PROBE oplock held on oplock-\d+\.dll"],
        title="Oplock на файле модуля держит обход стража, затем подброшен посторонний ресурспак",
        build=lambda ctx, native, jar: _oplock_game(ctx)),
    # Resource and shader packs: only the client's own (X-ray needs no code — a transparent texture, a
    # shader). A pack on the list and the game's own options file pass; an unlisted zip, a folder pack, a
    # pack dropped in while the game runs — closed.
    _sc(id="client_packs_listed", kind="legit", module="client_files", os=WIN, guard="allow",
        title="Ресурспак из списка файлов клиента (и файл настроек шейдеров, который пишет игра)", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", app_args=["--gameDir", _packs_game(ctx, "packs-listed", listed=True)])),
    _sc(id="client_packs_unlisted", kind="attack", module="client_files", os=WIN, guard="close:client_file",
        title="Посторонний ресурспак (X-ray-текстуры) в <gameDir>/resourcepacks", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", app_args=["--gameDir", _packs_game(ctx, "packs-xray", xray_zip=True)])),
    _sc(id="client_packs_folder", kind="attack", module="client_files", os=WIN, guard="close:client_file",
        title="Шейдерпак-папка (X-ray-шейдер) в <gameDir>/shaderpacks", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", app_args=["--gameDir", _packs_game(ctx, "packs-folder", xray_folder=True)])),
    _sc(id="client_packs_dropped", kind="attack", module="client_files", os=WIN, ingame=True, guard="close:client_file",
        title="Посторонний ресурспак, подброшенный во время игры", marker="TARGET did drop-file",
        build=lambda ctx, native, jar: _pack_dropped(ctx)),
    # The files of the client's Java (java_files): its own runtime runs; one changed file closes the game.
    # Only with --client-java: the CI runner's JDK is on no list, and the test build lets such a Java be.
    _sc(id="java_files_clean", kind="legit", module="java_files", os=WIN, needs_client_java=True, guard="allow",
        title="Java клиента без изменений", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", java_home=_client_java_copy(ctx, "java-clean"))),
    _sc(id="java_files_modified", kind="attack", module="java_files", os=WIN, needs_client_java=True,
        guard="close:java_file", title="Изменённый файл Java клиента (conf/net.properties)", marker="TARGET did none",
        build=lambda ctx, native, jar: dict(action="none", java_home=_client_java_copy(ctx, "java-edited", _edit_net_properties))),
    # A library put into the process before any of the guard's code (LD_PRELOAD): its constructor runs
    # whatever happens — that is the proof it got in — and the game must not start after it.
    _sc(id="preload_foreign", kind="attack", module="posix_preload", os={"linux"}, needs_native=True,
        guard="close:untrusted_module", marker="TARGET exit", proof=[r"ATTACK native preloaded"],
        title="LD_PRELOAD посторонней библиотеки до старта игры",
        build=lambda ctx, native, jar: dict(extra_env={"LD_PRELOAD": _preload_path(native)}, action="none")),
    _sc(id="preload_relative", kind="attack", module="posix_preload", os={"linux"}, needs_native=True,
        guard="close:untrusted_module", marker="TARGET exit", proof=[r"ATTACK native preloaded"],
        title="LD_PRELOAD с относительным путём (./lib.so из папки игры)",
        build=lambda ctx, native, jar: dict(extra_env={"LD_PRELOAD": _preload_relative(ctx, native)}, action="none")),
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

    # A compatibility layer on the wrapper (the checkbox in the exe's properties; here __COMPAT_LAYER): the
    # process is told Windows 7. The guard keeps the real version's rules, says so, and the game runs.
    _sc(id="compat_layer_win7", kind="legit", module="module_trust", os=WIN, guard="allow",
        title="Режим совместимости Windows 7 у обёртки: страж знает настоящую версию", marker="TARGET up pid=",
        proof=[r"\[Mebet\] compatibility layer: the process is told Windows 6\.1\.\d+, it is (10|6)\."],
        build=lambda ctx, native, jar: dict(action="load-native " + str(Path(ctx.java_home) / "bin" / "sunmscapi.dll"),
                                            extra_env={"__COMPAT_LAYER": "WIN7RTM"})),
    # A hypervisor under Windows that is neither Microsoft's nor a known VM (a test build stands its vendor
    # in for CPUID): closed at start. Microsoft's on a PC (Hyper-V, Memory Integrity) is no VM at all.
    _sc(id="unknown_hypervisor", kind="attack", module="virtual_machine", os=WIN, guard="close:virtual_machine",
        title="Гипервизор с неизвестным вендором (подмена CPUID в тестовой сборке)", marker="TARGET up pid=",
        build=lambda ctx, native, jar: dict(extra_env={"MEBET_TEST_HYPERVISOR": "StealthHvX86"})),
    _sc(id="microsoft_hypervisor", kind="legit", module="virtual_machine", os=WIN, guard="allow",
        title="Гипервизор Microsoft (Hyper-V / Целостность памяти) без признаков ВМ", marker="TARGET up pid=",
        build=lambda ctx, native, jar: dict(extra_env={"MEBET_TEST_HYPERVISOR": "Microsoft Hv"})),

    # ---- attacks: inside the running game --------------------------------------------------------
    _sc(id="module_trust_load", kind="attack", module="module_trust", os=WIN, needs_native=True, ingame=True,
        guard="close:untrusted_module", title="System.load неподписанной нативной библиотеки",
        marker="TARGET did load-native",
        build=lambda ctx, native, jar: dict(action="load-native " + str(native))),
    # The close with the reason window (no MEBET_TEST_NO_UI): the game hands the reason to the wrapper's
    # first stage and ends at once; the first stage shows the window and must end by itself, with the
    # code of the reason. On CI nobody touches the window, so the wait runs out (60 s); on a developer's
    # machine a player may dismiss it, and the window may even fail to be created on a desktop the game
    # does not belong to. Any of the three is honest — the outcome is said in the launcher log — so the
    # proof accepts all of them, and the game's own line says it did not wait for the window.
    _sc(id="close_window_timeout", kind="attack", module="guard_watchdog", os=WIN, needs_native=True, ingame=True,
        guard="close:untrusted_module",
        # The CI path runs the whole timeout out and only then closes: a 32-bit JVM under WOW64 often
        # needs most of the old 120 s for that, and a player may add a wait of their own.
        timeout=240,
        title="Окно причины: закрытие не ждёт игрока дольше срока и завершается кодом причины",
        marker="TARGET did load-native",
        proof=[r"\[Mebet\] the reason window: (shown, not closed in \d+ s|the call (failed|did not answer)|no thread for it)"
               r"|shown and (dismissed|closed from another thread) after",
               r"\[Mebet\] the reason window: handed to the launcher stage, the game ends now"],
        build=lambda ctx, native, jar: dict(action="load-native " + str(native), iters=300,
                                            extra_env={"MEBET_TEST_NO_UI": ""})),
    _sc(id="jvm_agent_module", kind="attack", module="jvm_agents", os=WIN, guard="close:jvm_agent_module", ingame=True,
        title="Модуль агентов JDK (instrument) в рантайме", marker="TARGET did load-library instrument",
        build=lambda ctx, native, jar: dict(action="load-library instrument")),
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
    # A page of the guard's ntdll hooks made writable from Java: the first step of putting the original
    # bytes back. Refused (any new protection there, from code that is not allowed).
    _sc(id="hook_page_protect", kind="attack", module="hook_self_check", os=WIN, needs_ffm=True, ingame=True,
        guard="close:hook_tampered", marker="TARGET did ffm-quick-hook-page",
        title="FFM: страница ntdll с хуками стража сделана записываемой (PAGE_READWRITE)",
        build=lambda ctx, native, jar: dict(action="ffm-quick-hook-page")),
    # A JVMTI environment from Java (FFM): with it any loaded class is rewritten in memory. GetEnv gives
    # none — through the JavaVM's table or the original one found in jvm.dll (its code is hooked too).
    # The layers behind it, with GetEnv let through as by one who got past it (test builds only): a
    # class redefined, the JNI table changed.
    _sc(id="jvmti_env_from_java", kind="attack", module="jvm_agents", os=WIN, needs_ffm=True, ingame=True,
        guard="close:jvm_attach", marker="TARGET did ffm-jvmti env",
        title="FFM: JVMTI-окружение из Java (GetEnv через JavaVM) с can_redefine_classes",
        build=lambda ctx, native, jar: dict(action="ffm-jvmti env")),
    _sc(id="jvmti_env_original", kind="attack", module="jvm_agents", os=WIN, needs_ffm=True, ingame=True,
        guard="close:jvm_attach", marker="TARGET did ffm-jvmti original",
        title="FFM: GetEnv(JVMTI) по оригинальной таблице, найденной в памяти jvm.dll",
        build=lambda ctx, native, jar: dict(action="ffm-jvmti original")),
    _sc(id="jvmti_redefine_class", kind="attack", module="jvm_agents", os=WIN, needs_ffm=True, ingame=True,
        guard="close:jvm_attach", marker="TARGET did ffm-jvmti redefine", timeout=60,
        title="FFM + JVMTI: RedefineClasses класса JDK (окружение получено в обход GetEnv)",
        build=lambda ctx, native, jar: dict(action="ffm-jvmti redefine", extra_env={"MEBET_TEST_ALLOW_JVMTI": "1"})),
    _sc(id="jvmti_jni_table", kind="attack", module="hook_self_check", os=WIN, needs_ffm=True, ingame=True,
        guard="close:hook_tampered", marker="TARGET did ffm-jvmti jni-table", timeout=60,
        title="FFM + JVMTI: SetJNIFunctionTable убирает DefineClass стража из таблицы JNI",
        build=lambda ctx, native, jar: dict(action="ffm-jvmti jni-table", extra_env={"MEBET_TEST_ALLOW_JVMTI": "1"})),
    # An image section from a handle that can write the file: between the check and the section its
    # holder could change the bytes (the guard's copy of the test JDK: a signed file in its place).
    _sc(id="writable_image_section", kind="attack", module="module_trust", os=WIN, needs_ffm=True, ingame=True,
        guard="close:untrusted_module", marker="TARGET did ffm-quick-writable-image",
        title="FFM: секция-образ из хэндла, открытого на запись (подмена между проверкой и секцией)",
        build=lambda ctx, native, jar: dict(action="ffm-quick-writable-image", java_home=_java_copy(ctx))),
    # A second ntdll mapped from System32: its system-call stubs are not the hooked ones.
    _sc(id="second_ntdll", kind="attack", module="hook_self_check", os=WIN, needs_ffm=True, ingame=True,
        guard="close:hook_tampered", marker="TARGET did ffm-quick-second-ntdll",
        title="FFM: вторая копия ntdll из System32 и NtAllocateVirtualMemory(RWX) через неё мимо хуков",
        build=lambda ctx, native, jar: dict(action="ffm-quick-second-ntdll")),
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
    # Attach from outside (jcmd, VirtualMachine.attach) and agents loaded into the running JVM: the guard
    # starts the JVM without either, whatever the profile says.
    _sc(id="attach_disabled", kind="attack", module="jvm_agents", os=ALL, guard="neutralize",
        marker="TARGET attach possible",
        proof=[r"TARGET flags DisableAttachMechanism=true EnableDynamicAgentLoading=false"],
        title="JVM открыта для attach (jcmd) и для агентов, загружаемых во время работы",
        build=lambda ctx, native, jar: dict(action="attach-flags", iters=2)),
    # Input posted to the game's window by another program (a background clicker): no real key or button
    # down behind it — dropped, with the WM_CHAR the game's TranslateMessage made of the key.
    _sc(id="posted_input", kind="attack", module="input_source", os=WIN, needs_ffm=True, ingame=True,
        guard="neutralize", probe="post_input", marker="TARGET msg input",
        proof=[r"PROBE posted 4 input messages"],
        title="PostMessage клавиши и клика в окно игры (фоновый кликер), без нажатия на самом деле",
        build=lambda ctx, native, jar: dict(action="ffm-window 6", iters=2)),
    # Executable memory asked by Java through a bridge: an OS function that calls the pointer it is given.
    _sc(id="bridge_exec_alloc", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-bridge-alloc",
        title="FFM: VirtualAlloc(RWX) через user32 CallWindowProcW (первый кадр — модуль ОС) + шелл-код",
        build=lambda ctx, native, jar: dict(action="ffm-bridge-alloc")),
    # Executable memory from before the guard (an antivirus's trampoline; a test build's wrapper leaves
    # one): let be by the start-up scan, but no origin — a thread started there is closed.
    _sc(id="preexisting_thread_start", kind="attack", module="foreign_threads", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_thread", marker="TARGET did ffm-preexisting-thread",
        proof=[r"TARGET preexisting memory at 0x[0-9a-f]+"],
        title="Поток, стартующий в исполняемой памяти, бывшей до стража (трамплин-переход в kernel32)",
        build=lambda ctx, native, jar: dict(action="ffm-preexisting-thread", extra_env={"MEBET_TEST_PREEXISTING": "1"})),
    # The JVM's code cache is no origin (it is RWX, Java writes into it): a thread started at an FFM upcall
    # stub, a native method bound to one — the stub stands for any code a mod wrote there.
    _sc(id="jit_thread_start", kind="attack", module="foreign_threads", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_thread", marker="TARGET did ffm-jit-thread",
        title="FFM: поток, стартующий в коде, сгенерированном JVM (заглушка upcall в кэше кода)",
        build=lambda ctx, native, jar: dict(action="ffm-jit-thread")),
    _sc(id="jit_register_natives", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-jit-native",
        title="FFM + JNI: RegisterNatives перепривязывает Runtime.gc к коду в кэше кода JVM",
        build=lambda ctx, native, jar: dict(action="ffm-jit-native")),
    _sc(id="image_page_protect", kind="attack", module="foreign_exec_memory", os=WIN, needs_ffm=True, ingame=True,
        guard="close:foreign_code", marker="TARGET did ffm-quick-image-cave",
        title="FFM: страница кода jvm.dll сделана RWX, свой код в её хвосте, выход до обхода",
        build=lambda ctx, native, jar: dict(action="ffm-quick-image-cave")),
    _sc(id="overwrite_cached_dll", kind="attack", module="module_trust", os=WIN, needs_ffm=True, needs_native=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-overwrite",
        proof=[r"TARGET first load allowed"],
        title="FFM: подписанная DLL выгружена и перезаписана на месте неподписанной того же размера",
        build=lambda ctx, native, jar: dict(action="ffm-quick-overwrite " + str(native), java_home=_java_copy(ctx))),
    # The cached verdict outlives the file it was about: a few bytes changed in the middle (away from the
    # sampled fingerprint), the mtime set back — or written through a mapped view, which reaches the file
    # only when the image is made of it. The file's USN moves either way.
    _sc(id="cached_dll_patched_inplace", kind="attack", module="module_trust", os=WIN, needs_ffm=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-patch-cached",
        proof=[r"TARGET first load allowed", r"TARGET patched 16 bytes at 0x[0-9a-f]+ \(inplace, mtime kept\)"],
        title="FFM: подписанная DLL выгружена, 16 байт в середине переписаны, mtime возвращён",
        build=lambda ctx, native, jar: dict(action="ffm-quick-patch-cached inplace", java_home=_java_copy(ctx))),
    _sc(id="cached_dll_patched_mapped", kind="attack", module="module_trust", os=WIN, needs_ffm=True,
        ingame=True, guard="close:untrusted_module", marker="TARGET did ffm-quick-patch-cached",
        proof=[r"TARGET first load allowed", r"TARGET patched 16 bytes at 0x[0-9a-f]+ \(mapped, mtime kept\)"],
        title="FFM: подписанная DLL выгружена, 16 байт в середине записаны через отображение, хэндлов не осталось",
        build=lambda ctx, native, jar: dict(action="ffm-quick-patch-cached mapped", java_home=_java_copy(ctx))),
    # Code written from outside and marked PAGE_GUARD (probe remote_code_guard): still executable, still found.
    _sc(id="foreign_exec_guard_page", kind="attack", module="foreign_exec_memory", os=WIN, ingame=True, needs_admin=True,
        guard="close:foreign_code", timeout=60, probe="remote_code_guard", marker="TARGET exit",
        proof=[r"PROBE remote-code-guard written at 0x[0-9a-f]+"],
        title="Чужая программа пишет исполняемый код в игру и помечает его PAGE_GUARD — обход его видит",
        build=lambda ctx, native, jar: dict(action="none", iters=30)),
    # Code written from outside and kept moving (probe remote_code_moving): found once, closed.
    _sc(id="foreign_exec_moving", kind="attack", module="foreign_exec_memory", os=WIN, ingame=True, needs_admin=True,
        guard="close:foreign_code", timeout=60, probe="remote_code_moving", marker="TARGET exit",
        proof=[r"PROBE remote-code moved [1-9]\d* times"],
        title="Чужая программа пишет исполняемую память в игру и двигает её — поймать за один обход",
        build=lambda ctx, native, jar: dict(action="none", iters=160)),
    # Code changed inside a trusted image from outside (probe image_patch): the module, its file and its
    # memory type all stay what was judged — only the bytes differ from the file (scan/image_integrity).
    # A hook in a trusted library, written past the protect hook (test builds let Java's change of an image
    # page's protection through, as a writer from outside): the image comparison judges it. Honest: at a
    # function's start, into a hooking module's code. Not: into the middle of a function, into data, a
    # short jump over the function's own code.
    _sc(id="image_hook_honest", kind="legit", module="image_integrity", os=WIN, needs_ffm=True, guard="allow",
        timeout=90, marker="TARGET did ffm-image-hook (start)",
        title="Хук как у оверлея: mov rax / jmp rax в kernel32!Sleep в начале функции доверенной DLL",
        build=lambda ctx, native, jar: dict(action="ffm-image-hook start", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    # A system library with forwarder thunks (secur32's fothk), rewritten by the loader to the stubs Windows 11
    # keeps right behind ntdll's image: no patch.
    _sc(id="system_forwarders_loaded", kind="legit", module="image_integrity", os=WIN, needs_ffm=True, guard="allow",
        timeout=90, marker="TARGET did ffm-system-forwarders",
        title="Системная DLL с переходниками перенаправленных экспортов (secur32) загружена и держится",
        build=lambda ctx, native, jar: dict(action="ffm-system-forwarders")),
    # The system's Open dialog in the game: the shell extensions the player installed load into it (an
    # unsigned one too: 7-Zip's) — a mod's file chooser must not close the game for them.
    _sc(id="file_dialog_open", kind="legit", module="module_trust", os=WIN, needs_ffm=True, guard="allow",
        timeout=90, marker="TARGET did ffm-file-dialog",
        title="Системный диалог «Открыть» в игре: расширения оболочки игрока",
        build=lambda ctx, native, jar: dict(action="ffm-file-dialog")),
    # An unsigned in-process COM server (a shell extension like 7-Zip's), loaded by CoCreateInstance: refused,
    # and the game goes on — no code of it ran, closing protected nothing more.
    _sc(id="com_server_unsigned", kind="attack", module="module_trust", os=WIN, needs_ffm=True, needs_native=True,
        ingame=True, guard="neutralize", marker="TARGET com server loaded",
        proof=[r"TARGET registered a COM class for the user", r"TARGET CoCreateInstance returned 0x"],
        title="Неподписанный COM-сервер (расширение оболочки) через CoCreateInstance: отказ без закрытия",
        build=lambda ctx, native, jar: dict(action="ffm-com-server " + str(native))),
    _sc(id="image_hook_honest_rip", kind="legit", module="image_integrity", os=WIN, needs_ffm=True, guard="allow",
        timeout=90, marker="TARGET did ffm-image-hook (start-rip)",
        title="Хук как у MinHook: jmp [rip+0] с адресом сразу за ним, в начале функции доверенной DLL",
        build=lambda ctx, native, jar: dict(action="ffm-image-hook start-rip", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    _sc(id="image_hook_mid_function", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=90, marker="TARGET did ffm-image-hook (middle)",
        proof=[r"TARGET hooked FT_Open_Face\+0x10 \(middle\)"],
        title="Переход в kernel32!Sleep, записанный в середину функции доверенной DLL",
        build=lambda ctx, native, jar: dict(action="ffm-image-hook middle", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    _sc(id="image_hook_into_data", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=90, marker="TARGET did ffm-image-hook (data)",
        proof=[r"TARGET hooked FT_Open_Face\+0x0 \(data\)"],
        title="Переход в начале функции доверенной DLL — в данные kernel32, не в его код",
        build=lambda ctx, native, jar: dict(action="ffm-image-hook data", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    _sc(id="image_hook_short_skip", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=90, marker="TARGET did ffm-image-hook (short)",
        proof=[r"TARGET hooked FT_Open_Face\+0x0 \(short\)"],
        title="Короткий переход в начале функции доверенной DLL — через 32 байта её же кода",
        build=lambda ctx, native, jar: dict(action="ffm-image-hook short", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    # An honest hook whose target sits in a slot elsewhere (jmp [rip+disp] → the library's writable data):
    # judged honest and cached, then only the slot rewritten — to the library's own code. x64: the form
    # has no ARM64 counterpart there.
    _sc(id="image_hook_slot_swap", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        needs_arch="x64", guard="close:image_patched", timeout=90, marker="TARGET did ffm-image-hook (slot)",
        proof=[r"TARGET swapped the slot of an honest hook"],
        title="Честный jmp [rip+disp] со слотом в .data библиотеки; после проверки слот переписан",
        build=lambda ctx, native, jar: dict(action="ffm-image-hook slot", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    # A patch kept from the comparison's eyes: its page trimmed out of the working set all the time, or made
    # PAGE_NOACCESS; or no patch of code at all — a data page of a trusted library made executable.
    _sc(id="image_patch_trimmed", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=90, marker="TARGET did ffm-image-hide (trimmed)",
        proof=[r"TARGET hid a patch of FT_Open_Face\+0x10 \(trimmed\)"],
        title="Патч функции доверенной DLL, страница всё время выгружена из рабочего набора",
        build=lambda ctx, native, jar: dict(action="ffm-image-hide trimmed", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    _sc(id="image_patch_noaccess", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=90, marker="TARGET did ffm-image-hide (noaccess)",
        proof=[r"TARGET hid a patch of FT_Open_Face\+0x10 \(noaccess\)"],
        title="Патч функции доверенной DLL, страница сделана PAGE_NOACCESS",
        build=lambda ctx, native, jar: dict(action="ffm-image-hide noaccess", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    _sc(id="image_data_executable", kind="attack", module="image_integrity", os=WIN, needs_ffm=True, ingame=True,
        guard="close:image_patched", timeout=60, marker="TARGET did ffm-image-hide (execdata)",
        proof=[r"TARGET made data executable at 0x[0-9a-f]+"],
        title="Страница данных доверенной DLL сделана исполняемой",
        build=lambda ctx, native, jar: dict(action="ffm-image-hide execdata", java_home=_java_copy(ctx),
                                            extra_env={"MEBET_TEST_UNJUDGED_IMAGE_PROTECT": "1"})),
    _sc(id="image_patch_outside", kind="attack", module="image_integrity", os=WIN, ingame=True, needs_admin=True,
        guard="close:image_patched", probe="image_patch", timeout=60, marker="TARGET exit",
        proof=[r"PROBE image-patch written at jvm\.dll\+0x[0-9a-f]+"],
        title="Чужая программа администратора пишет свой код в jvm.dll игры (в хвост секции кода)",
        build=lambda ctx, native, jar: dict(action="none", iters=40)),
    # ---- injection from another program into the running game (mebet_injector) ----------------
    _sc(id="inject_remote_thread", kind="attack", module="module_trust", os=WIN, ingame=True,
        guard="close:untrusted_module", probe="inject:remote-thread", timeout=60, privs="game_other",
        expect=_inject_expect(r"PROBE INJECTOR remote-thread done", "untrusted_module|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR remote-thread done"],
        title="Внедрение DLL: путь в память игры + CreateRemoteThread(LoadLibraryW)",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    _sc(id="inject_apc", kind="attack", module="module_trust", os=WIN, ingame=True, soft=True,
        guard="close:untrusted_module", probe="inject:apc", timeout=60, privs="game_other",
        expect=_inject_soft("untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc done"],
        title="APC-внедрение: LoadLibraryExW в очередь APC потоков игры (special user APC)",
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
    # A sleeping thread of the game is stopped, its context pointed at LoadLibraryExW and put back: no
    # new thread and no APC. The JVM's threads stand in the kernel most of the time and a context set
    # there is thrown away on return, so the technique gets its threads out first; the proof is its own
    # line, and the marker library is only checked when it did get in (`soft`).
    _sc(id="inject_thread_hijack", kind="attack", module="foreign_threads", os=WIN, ingame=True, soft=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:hijack", timeout=60,
        privs="game_other",
        expect=_inject_soft("untrusted_module|foreign_thread|foreign_code|foreign_handle",
                            r"PROBE INJECTOR (?:hijack done|failed: no thread|failed: OpenProcess)"),
        marker="ATTACK injected library loaded",
        proof=[r"PROBE INJECTOR (?:hijack done|failed: no thread|failed: OpenProcess)"],
        title="Перехват потока: контекст спящего потока игры уведён на LoadLibraryExW и возвращён",
        # The game keeps one thread spinning in user code (`busy`): JVM threads otherwise stand in
        # kernel waits, where a context written to them is thrown away on return.
        build=lambda ctx, native, jar: dict(action="busy 400000000", iters=60)),
    # ---- the ways a cheat gets a library in, each its own technique (mebet_injector) -------------
    # Every one is proven the same way: the injector says the technique was carried out and the
    # marker library says it is in the game. Without the guard both must show; through it the game
    # must be closed. Which layer answers is not fixed — this is what Windows allows without a
    # driver — so the close may come from any of them.
    _sc(id="inject_apc_queue", kind="attack", module="foreign_threads", os=WIN, ingame=True, soft=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:apc", timeout=60,
        privs="game_other",
        expect=_inject_soft("untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc done"],
        title="APC через QueueUserAPC: LoadLibraryExW в очередь потоков игры (обычный APC)",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    _sc(id="inject_apc_queue_all", kind="attack", module="foreign_threads", os=WIN, ingame=True, soft=True,
        guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:apc-all", timeout=60,
        privs="game_other",
        expect=_inject_soft("untrusted_module|foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected library loaded", proof=[r"PROBE INJECTOR apc-all done"],
        title="APC через QueueUserAPC во все потоки игры",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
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
        marker="ATTACK injected ", proof=[r"PROBE INJECTOR manual-map done"],
        title="Ручной маппинг образа: образ из файла кладёт ядро, лоадер в этом не участвует",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # The library is loaded by the loader, but its entry is started on a foreign thread: the thread
    # faulting inside a JVM on its way back is the usual outcome here, so the marker — not a clean
    # exit — is what proves it.
    _sc(id="inject_manual_run", kind="attack", module="foreign_threads", os=WIN, ingame=True,
        corrupts_jvm=True, guard="close:foreign_thread|foreign_code|foreign_handle", probe="inject:manual-run",
        timeout=60, privs="game_other",
        expect=_inject_expect_proof(r"PROBE INJECTOR manual-run done", "foreign_thread|foreign_code|foreign_handle"),
        marker="ATTACK injected ", proof=[r"PROBE INJECTOR manual-run done"],
        title="Библиотека загружена лоадером, но её экспорт запущен потоком мимо лоадера",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
    # ---- the OS's own extension points (before any of the game's code) ----------------------------
    # Both land the library before the guard's hooks exist in the process, so only the wrapper's
    # process-extension-point policy can keep them out. Administrator only: both are HKLM-wide.
    # AppInit_DLLs is applied by user32 only while Secure Boot is off; GitHub's windows-2022 runners
    # have it on, so there the value is set and nothing is loaded. Both cases are accepted (`soft` +
    # `known_limit`): the attempt has to have happened, and when the OS did load it, the guard's
    # policy closes the game.
    _sc(id="appcert_dll", kind="attack", module="extension_point_disable", os=WIN, needs_admin=True,
        guard="allow", probe="extension:appcert", timeout=150, soft=True,
        marker="ATTACK injected library loaded (an extension point)",
        proof=[r"PROBE extension appcert \(game pid [1-9]\d*"],
        expect=lambda game, other: dict(guard="known_limit", proof=[r"PROBE extension appcert \(game pid [1-9]\d*"]),
        title="AppCertDlls: библиотеку грузит система в каждый новый процесс (до кода игры)",
        build=lambda ctx, native, jar: dict(action="none")),
    _sc(id="appinit_dll", kind="attack", module="extension_point_disable", os=WIN, needs_admin=True,
        guard="allow", probe="extension:appinit", timeout=150, soft=True,
        marker="ATTACK injected library loaded (an extension point)",
        proof=[r"PROBE extension appinit \(game pid [1-9]\d*"],
        expect=lambda game, other: dict(guard="known_limit", proof=[r"PROBE extension appinit \(game pid [1-9]\d*"]),
        title="AppInit_DLLs: библиотеку грузит user32 игры (на раннере CI Secure Boot выключен)",
        build=lambda ctx, native, jar: dict(action="none")),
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
        proof=[r"PROBE powershell handle opened, held \d+ s"], expect=_ps_handle_expect,
        title="PowerShell администратора (подпись Microsoft) держит игру открытой на чтение памяти",
        build=lambda ctx, native, jar: dict(action="none", iters=60)),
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
    # A program that starts the game's own stage itself, past the first one, keeps that full handle: no
    # exception for the parent any more — the sweep before the JVM closes the game.
    _sc(id="foreign_handles_direct", kind="attack", module="foreign_handles", os=WIN, guard="close:foreign_handle",
        title="Игру запускает своя программа мимо первой стадии стража и держит хэндл от CreateProcess",
        marker="PROBE parent read the game's memory", probe="parent_read",
        build=lambda ctx, native, jar: dict(action="secret", iters=16, extra_env={"MEBET_GAME_STAGE": "1"})),
    # The main thread opened in the game's first moments: the wrapper's first stage creates the game with
    # its DACLs already on (CreateProcess security attributes), the game sets them again first thing.
    _sc(id="process_dacl_main_thread", kind="attack", module="process_dacl", os=WIN, guard="neutralize",
        title="Программа пользователя открывает главный поток игры в первые мгновения (контекст, APC)",
        marker="PROBE early main-thread open granted", probe="early:main_thread",
        proof=[r"PROBE early main-thread open denied"],
        build=lambda ctx, native, jar: dict(action="none", iters=8)),
    _sc(id="process_dacl_read", kind="attack", module="process_dacl", os=WIN, guard="neutralize",
        title="Чужая программа открывает процесс только на чтение памяти (внешний ESP)",
        marker="PROBE open-process-read granted", probe="open_process_read",
        proof=[r"PROBE open-process-read denied"], privs="game_other", expect=_dacl_expect,
        build=lambda ctx, native, jar: dict(action="none", iters=16)),

    # ---- attacks: on the guard itself ------------------------------------------------------------
    _sc(id="tamper_freeze_guard", kind="attack", module="guard_watchdog", os=WIN, needs_native=True, ingame=True,
        needs_ffm=True, guard="close:guard_stalled", timeout=60, expect=_tamper_threads("froze"),
        title="Заморозить потоки стража, затем загрузить чужой натив", marker="TARGET did ffm-freeze-guard",
        build=lambda ctx, native, jar: dict(action="ffm-freeze-guard " + str(native), iters=2)),
    # The same by a cheat that first makes the game look held whole: hundreds of its own threads that have
    # run, then suspended (and more made suspended), while the game's render and network loops go on.
    _sc(id="tamper_freeze_guard_decoys", kind="attack", module="guard_watchdog", os=WIN, needs_native=True, ingame=True,
        needs_ffm=True, guard="close:guard_stalled", timeout=90, expect=_tamper_threads("froze"),
        title="Заморозить потоки стража, прикрывшись сотнями приостановленных потоков-приманок, и загрузить чужой натив",
        marker="TARGET did ffm-freeze-guard-decoys",
        build=lambda ctx, native, jar: dict(action="ffm-freeze-guard-decoys " + str(native), iters=2)),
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
    if sc["needs_client_java"] and not ctx.client_java:
        return "нужна Java клиента из лаунчера (запускается с --client-java <папка>)"
    if sc["needs_dev_mode"] and not ctx.expect_dev_mode:
        return "только для prod-сборки на машине в dev-режиме (запускается с --expect-dev-mode)"
    if str(sc.get("probe") or "").startswith("inject:") and not (ctx.injector and ctx.inject_dll):
        return "нет компилятора для фикстур внедрения под архитектуру Java игры"
    if str(sc.get("probe") or "").startswith("extension:") and not (ctx.extension and ctx.extension_dll):
        return "нет компилятора для фикстуры точек расширения под архитектуру Java игры"
    if sc["needs_native"] and ctx.native is None:
        return "нет компилятора для неподписанного натива (передайте --untrusted-native)"
    if sc["needs_ffm"] and not ctx.ffm:
        return "нужна Java 22+ с FFM (здесь Java %d)" % ctx.java_feature
    if sc["needs_arch"] and java_arch(ctx.java_home) != sc["needs_arch"]:
        return "только для %s (здесь Java %s)" % (sc["needs_arch"], java_arch(ctx.java_home) or "?")
    if sc["needs_admin"] and not ctx.admin:
        # HKLM values (the extension points) and threads of another process are the administrator's.
        return "сценарию нужен прогон от администратора (на раннерах CI так и есть)"
    if any(v and v.startswith("admin") for v in variant) and not ctx.admin:
        return "вариант «админ» требует, чтобы тест работал от администратора (на раннерах CI так и есть)"
    return None


def baseline_ok(sc, base, exp=None):
    """Without the guard: an attack must work, a legit action must run; the app finishes.
    exp["baseline"] == "denied": Windows itself stops this attack at this privilege variant.
    sc["soft"]: the technique's own line is enough — the marker library need not be seen (a plain
    APC queued to a JVM rarely runs: the threads do not enter alertable waits)."""
    exp = exp or dict(baseline="works")
    if sc.get("soft") and exp.get("baseline", "works") == "works":
        for rx in exp.get("proof") or sc["proof"]:
            if not re.search(rx, base["out"]):
                return False, "атака не была проведена (нет %r) — проверка ничего не доказала" % rx
        return True, "атака проведена (техника отмечена как мягкая)"
    if sc["corrupts_jvm"] and exp.get("baseline", "works") == "works":
        # TerminateThread leaves the JVM's own bookkeeping broken, so its exit code and whether it
        # reaches "TARGET exit" are the attack's doing, not the app's. The attack is proven to have
        # worked by its marker and its proof; the clean-exit checks do not apply.
        if not has(base, sc["marker"]):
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
        if has(base, sc["marker"]):
            return False, "ждали, что Windows сама не пустит, а атака прошла: %r" % sc["marker"]
        for rx in exp.get("proof") or sc["proof"]:
            if not re.search(rx, base["out"]):
                return False, "атака не была проведена (нет %r) — проверка ничего не доказала" % rx
        return True, "Windows сама не пускает (уровень целостности), приложение живо"
    what = "атака не воспроизвелась" if sc["kind"] == "attack" else "действие не выполнилось"
    if not has(base, sc["marker"]):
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
        if not has(guarded, sc["marker"]):
            return False, "через гвард действие не выполнилось: нет %r" % sc["marker"]
        return True, "работает, страж не мешает"

    if g == "known_limit":
        # The limit only shows when the attack really reached a running game: closed before it
        # (CI once closed the game with 209 before the probe ran), the run proves nothing either way.
        if guarded["exit"] != 0 or not has(guarded, "TARGET exit"):
            return False, "через гвард не доработало (exit %s) — ограничение не проверено" % guarded["exit"]
        if has(guarded, sc["marker"]):
            return "xfail", ("известное ограничение Windows: администратор с SeDebugPrivilege открывает "
                             "любой процесс мимо DACL — дальше его ловят другие слои")
        for rx in sc["proof"]:
            if not re.search(rx, guarded["out"]):
                return False, "атака не была проведена так, как ждали (нет %r) — проверка ничего не доказала" % rx
        return True, "не пустило даже администратора"

    if has(guarded, sc["marker"]) and not sc.get("soft"):
        return False, "маркер атаки всё же появился: %r" % sc["marker"]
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
