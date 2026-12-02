# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
import contextlib
import ctypes
import json
import os
from pathlib import Path

import pytest

import harness
import paths


def pytest_addoption(parser):
    g = parser.getgroup("mebet e2e")
    g.addoption("--guard", default=None, help="MebetGuard wrapper executable")
    g.addoption("--java", default=None, help="JAVA_HOME of the game Java")
    g.addoption("--work", default=None, help="work directory for built fixtures")
    g.addoption("--untrusted-native", default=None, help="prebuilt unsigned native (no compiler)")
    g.addoption("--no-skip", action="store_true",
                help="fail instead of skipping a scenario that cannot run here (CI)")
    g.addoption("--expect-dev-mode", action="store_true",
                help="the guard is a release build and this machine is in dev mode: run the dev_mode scenario")
    g.addoption("--paths", default=None, choices=paths.VARIANTS,
                help="run from awkward folders — copies of the guard and the JDK, the work dir (paths.py)")


def _not_here(item, config):
    """A test that cannot apply to this configuration at all — another OS, the dev_mode check
    without --expect-dev-mode, a code-page test where the variant's folders fit the code page.
    Deselected rather than skipped: with --no-skip a skip fails the run, and these are not tests
    that could not run here by accident, but tests that are not about here."""
    host = harness.host_os()
    params = getattr(item, "callspec", None)
    sc = params.params.get("sc") if params else None
    if sc is not None:
        if config.getoption("--paths") and sc["id"] not in paths.SCENARIOS:
            return True  # a folder's name changes nothing in it (paths.py)
        return host not in sc["os"] or (sc["needs_dev_mode"] and not config.getoption("--expect-dev-mode"))
    if item.path.name == "test_paths.py":
        variant = config.getoption("--paths")
        return host != "windows" or not variant or paths.beyond_name(variant) is None
    return False


def pytest_collection_modifyitems(config, items):
    drop = [i for i in items if _not_here(i, config)]
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = [i for i in items if i not in drop]
    for item in items:
        item.user_properties.append(("mebet_case", _case(item, config)))


# ---- verdicts for the run's report (tools/ci/e2e_report.py) ---------------------------------------
# With MEBET_RESULTS (a folder) set, every test leaves one JSON line in <MEBET_RESULTS>/results.jsonl:
# which case it is and where it ran (attached at collection, so a test whose fixture failed still says
# what it was), its outcome, its verdict in words and the game's exit code. One process writes the
# file — the pytest -n controller, which gets every worker's report with its properties, or the plain
# run itself — so the lines of four workers never interleave.

LEVEL = {"user": "пользователь", "admin": "админ", "admin_nodebug": "админ без SeDebugPrivilege"}


def _case(item, config):
    java = config.getoption("--java")
    case = dict(os=harness.host_os(), arch=harness.java_arch(java) if java else "",
                paths=config.getoption("--paths") or "", build=os.environ.get("MEBET_BUILD", "dev"),
                group=os.environ.get("MEBET_GROUP", ""))
    params = getattr(item, "callspec", None)
    sc = params.params.get("sc") if params else None
    if sc is None:  # test_paths.py: a check of its own, not a scenario
        doc = (getattr(item, "function", None).__doc__ or "").strip().splitlines()
        case.update(check=item.name, title=doc[0] if doc else item.name, kind="check")
        return case
    game, other = params.params["variant"]
    case.update(scenario=sc["id"], title=sc["title"], kind=sc["kind"], side=params.params["side"],
                privileges=", ".join(p for p in ("игра: " + LEVEL[game] if game else "",
                                                 "другая программа: " + LEVEL[other] if other else "") if p))
    return case


def pytest_runtest_logreport(report):
    out = os.environ.get("MEBET_RESULTS")
    if not out or _worker():
        return
    # The call phase decides; a test stopped before it (a failed fixture) reports its setup instead.
    if report.when != "call" and not (report.when == "setup" and report.outcome != "passed"):
        return
    props = {p[0]: p[1] for p in report.user_properties}
    row = dict(props.get("mebet_case") or {"check": report.nodeid, "title": report.nodeid, "kind": "check"})
    row["outcome"] = "xfail" if hasattr(report, "wasxfail") else report.outcome
    verdict = props.get("mebet_verdict")
    if not verdict and report.outcome != "passed":
        # A failure the test did not put in words (a fixture, a crash): the last line of its error.
        lines = [x.strip() for x in str(report.longrepr).splitlines() if x.strip()]
        verdict = lines[-1] if lines else report.outcome
    row["verdict"] = verdict or ""
    row["exit"] = props.get("mebet_exit")
    row["seconds"] = round(report.duration, 1)
    row["job"] = os.environ.get("MEBET_JOB", "")
    Path(out).mkdir(parents=True, exist_ok=True)
    with open(Path(out) / "results.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _base_work(config):
    """--work, or tests/e2e/_work: the run's own folder, shared by all of its test processes."""
    work = config.getoption("--work")
    return Path(work).resolve() if work else harness.HERE / "_work"


def _worker():
    """The pytest-xdist worker this process is (gw0, gw1, ...), or None in a plain run."""
    return os.environ.get("PYTEST_XDIST_WORKER")


@pytest.fixture(scope="session")
def ctx(request):
    guard = request.config.getoption("--guard")
    java = request.config.getoption("--java")
    if not guard or not java:
        pytest.fail("нужны --guard <MebetGuard> и --java <JAVA_HOME>")
    native = request.config.getoption("--untrusted-native")
    # Under pytest -n every worker has a work folder of its own (<work>/gw0, ...): its own fixtures,
    # its own action files and, with --paths, its own copies of the guard and the JDK — the tests
    # beside it never touch what it runs with. A plain run works in <work> itself, as before.
    work = _base_work(request.config)
    if _worker():
        work = work / _worker()
    # Made before anything resolves it: Windows resolves a folder that is not there yet to a \\?\ path
    # when its parent appears meanwhile (another worker making _work), and plain java takes such a -cp
    # or -javaagent for nothing (ClassNotFoundException: MebetTarget, "appending to system class path
    # failed").
    work.mkdir(parents=True, exist_ok=True)
    work = work.resolve()
    layout = None
    variant = request.config.getoption("--paths")
    if variant:
        if not Path(guard).exists() or not Path(java).exists():
            pytest.fail("нет стража или java: %s, %s" % (guard, java))
        layout = paths.relocate(variant, harness.host_os(), guard, java, work / "paths", native)
        print("\n--paths %s:\n%s" % (variant, layout.describe()))
        guard, java, work, native = layout.guard, layout.java, layout.work, layout.native
    c = harness.Ctx(guard, java, work, native)
    c.layout = layout
    c.java_env = layout.java_env if layout else None
    if not c.guard.exists():
        pytest.fail("нет стража: %s" % c.guard)
    if not c.java.exists():
        pytest.fail("нет java: %s" % c.java)
    c.no_skip = request.config.getoption("--no-skip")
    c.expect_dev_mode = request.config.getoption("--expect-dev-mode")
    harness.build_fixtures(c)
    return c


# ---- exclusive scenarios under pytest -n ----------------------------------------------------------
# A scenario marked exclusive (harness: exclusive=True) changes the machine for every process on it,
# so under pytest -n its test runs alone: it waits until the tests running beside it are done, and
# no new one starts until it is over. Two byte locks on one file in the run's work folder, shared by
# the workers (Windows LockFileEx; only Windows has exclusive scenarios, elsewhere this is a no-op):
#   GATE   held only for a moment by an ordinary test on its way in; held by an exclusive test from
#          the moment it waits, so tests that come later queue behind it instead of starving it;
#   ROOM   shared by every ordinary test while it runs, exclusive for an exclusive one.

_GATE, _ROOM = 0, 1


class _Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", ctypes.c_ulong), ("OffsetHigh", ctypes.c_ulong), ("hEvent", ctypes.c_void_p)]


@contextlib.contextmanager
def _byte_lock(fd, offset, exclusive):
    import msvcrt
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(fd))
    where = _Overlapped(Offset=offset)
    if not k32.LockFileEx(handle, 2 if exclusive else 0, 0, 1, 0, ctypes.byref(where)):  # 2: EXCLUSIVE
        raise OSError("LockFileEx: Windows error %d" % ctypes.get_last_error())
    try:
        yield
    finally:
        k32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(_Overlapped(Offset=offset)))


@pytest.fixture(autouse=True)
def _exclusive_alone(request):
    params = getattr(request.node, "callspec", None)
    sc = params.params.get("sc") if params else None
    if not _worker() or os.name != "nt":
        yield
        return
    base = _base_work(request.config)
    base.mkdir(parents=True, exist_ok=True)
    with open(base / "exclusive.lock", "a+b") as f:
        if sc is not None and sc.get("exclusive"):
            with _byte_lock(f.fileno(), _GATE, True), _byte_lock(f.fileno(), _ROOM, True):
                yield
        else:
            with _byte_lock(f.fileno(), _GATE, True):
                pass
            with _byte_lock(f.fileno(), _ROOM, False):
                yield


@pytest.fixture(autouse=True)
def _hang_dump(request):
    """A test still running 20 s before its time limit (--timeout, pytest-timeout) writes the stacks of
    every thread to a file of its own in MEBET_E2E_HANG_DIR (CI: uploaded with e2e.log when the job fails).
    pytest-timeout's own dump goes to the test's captured stderr and is lost with the worker it ends; this
    one is written by faulthandler's own thread, straight to the file — also when the test's thread is
    stuck in a system call. A test that ends in time leaves no file."""
    hang_dir = os.environ.get("MEBET_E2E_HANG_DIR")
    limit = request.config.getoption("timeout", default=None)
    if not hang_dir or not limit:
        yield
        return
    import faulthandler
    import re

    os.makedirs(hang_dir, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", request.node.nodeid)[-150:]
    path = os.path.join(hang_dir, "hang-%s-%s.txt" % (_worker() or "main", name))
    f = open(path, "w", encoding="utf-8")
    head = "%s\nstill running after %d s (time limit %d s); the stacks of every thread:\n\n" % (
        request.node.nodeid, max(1, int(limit) - 20), int(limit))
    f.write(head)
    f.flush()
    start = os.fstat(f.fileno()).st_size  # by size: faulthandler writes to the file itself, not through f
    faulthandler.dump_traceback_later(max(1.0, float(limit) - 20), file=f)
    try:
        yield
    finally:
        faulthandler.cancel_dump_traceback_later()
        dumped = os.fstat(f.fileno()).st_size > start
        f.close()
        if not dumped:
            os.remove(path)
