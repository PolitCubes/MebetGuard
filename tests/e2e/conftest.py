# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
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
    g.addoption("--client-java", default=None,
                help="the Java the launcher hands out (updates/java25-…): runs the java_files scenarios")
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
        return (host not in sc["os"] or (sc["needs_dev_mode"] and not config.getoption("--expect-dev-mode"))
                or (sc["needs_client_java"] and not config.getoption("--client-java")))
    if item.path.name == "test_paths.py":
        variant = config.getoption("--paths")
        return host != "windows" or not variant or paths.beyond_name(variant) is None
    return False


def pytest_collection_modifyitems(config, items):
    drop = [i for i in items if _not_here(i, config)]
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = [i for i in items if i not in drop]


@pytest.fixture(scope="session")
def ctx(request):
    guard = request.config.getoption("--guard")
    java = request.config.getoption("--java")
    if not guard or not java:
        pytest.fail("нужны --guard <MebetGuard> и --java <JAVA_HOME>")
    work, native = request.config.getoption("--work"), request.config.getoption("--untrusted-native")
    layout = None
    variant = request.config.getoption("--paths")
    if variant:
        if not Path(guard).exists() or not Path(java).exists():
            pytest.fail("нет стража или java: %s, %s" % (guard, java))
        root = Path(work).resolve() / "paths" if work else harness.HERE / "_work" / "paths"
        layout = paths.relocate(variant, harness.host_os(), guard, java, root, native)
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
    cj = request.config.getoption("--client-java")
    c.client_java = Path(cj).resolve() if cj else None
    harness.build_fixtures(c)
    return c


# ---- Verdicts for the CI run summary ------------------------------------------------------------
# With MEBET_RESULTS set, every scenario test appends one JSON line there: the case, its outcome and
# its verdict in words. The job runs the two sides as two steps (without the guard, then with it);
# tools/ci/e2e_summary.py turns the file into one table row per case — "without → with" side by side.

def pytest_runtest_logreport(report):
    out = os.environ.get("MEBET_RESULTS")
    if not out:
        return
    props = dict(report.user_properties)
    case = props.get("mebet_case")
    if not case:
        return
    # The call phase decides; a test stopped in setup (a failed fixture) never reaches it.
    if report.when != "call" and not (report.when == "setup" and report.outcome != "passed"):
        return
    outcome = "xfail" if hasattr(report, "wasxfail") else report.outcome
    verdict = props.get("mebet_verdict") or (str(report.longrepr).strip().splitlines() or [""])[-1]
    row = dict(case, outcome=outcome, verdict=verdict)
    with open(out, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
