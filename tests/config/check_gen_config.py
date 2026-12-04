#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""What tools/gen_config.py makes of config/ (config/README.md): the rules it enforces, the tables it writes.

A config that is wrong must be refused, never read in part: a file in the wrong folder would be left out
of the build without a word, and a mode that could turn a protection down would be a way round it. Each
refusal case spoils a copy of config/ in one way and expects the generator to fail with a message that
names the place; the control after them is a valid change, which must build.

Whoever starts the guard picks the mode, so nothing that guards the process may depend on it. The tables
of the two modes, as generated from config/ for every kind of build, are compared row by row: every level
and every setting is the same in both, but for the splash and its timings (MAY_DIFFER below — the same
list the generator holds; a protection added there must be added here as well, by hand).

A config that is right must reach the mode it was written for and no other: the tables of a mode are the
common lists and its own. Each reach case puts an entry into one mode's file and looks for it in the
tables of both modes.

The mode marks (tests/e2e/mode_marks.py) are the files the e2e tests load into a running guard to see the
same on a live process. Here: config/ names exactly the files that script writes, a test build lists each
in its own mode, and the release build lists none.

    python3 tests/config/check_gen_config.py        exit code 0 = every case went as expected
"""
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "e2e"))
import mode_marks  # noqa: E402  (standard library only)

MODES = ("game", "launcher")

# What a mode may have of its own besides its lists: the level of the splash and its timings.
MAY_DIFFER = {"splash", "splash_min_ms", "splash_fade_ms"}


def edit(root, rel, fn):
    p = root / rel
    d = json.loads(p.read_text(encoding="utf-8"))
    fn(d)
    p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")


def generate(cfg, out, kind="release", arch="x64"):
    return subprocess.run(
        [sys.executable, str(REPO / "tools" / "gen_config.py"), "--config", str(cfg), "--out", str(out),
         "--kind", kind, "--os", "windows", "--arch", arch, "--version", "0.0.0"],
        capture_output=True, text=True, encoding="utf-8", errors="replace")


def tables(out):
    """name -> the rows, as text, of every table of the generated headers."""
    found = {}
    for header in ("mebet_config.hpp", "mebet_trust_data.hpp"):
        text = (out / header).read_text(encoding="utf-8")
        for m in re.finditer(r"^inline constexpr \w+ (\w+)\[\d*\] = \{(.*?)\};$", text, re.S | re.M):
            found[m.group(1)] = m.group(2)
    return found


# ---- a wrong config is refused ---------------------------------------------------------------------

def stray_file(c):
    (c / "launcher" / "settings.json").write_text("{}", encoding="utf-8")


def stray_root_file(c):
    (c / "jvm_options.json").write_text("{}", encoding="utf-8")


def stray_folder(c):
    (c / "server").mkdir()


def missing_file(c):
    (c / "game" / "deny" / "denylist.json").unlink()


def override_protection(c):
    edit(c, "launcher/modules.json", lambda d: d["modules"].append(
        {"id": "virtual_machine", "release": "report", "test": "off", "why": "the launcher in a VM"}))


def override_input_filter(c):
    edit(c, "launcher/modules.json", lambda d: d["modules"].append(
        {"id": "input_source", "release": "off", "test": "off", "why": "the launcher has no game window"}))


def override_in_default_mode(c):
    edit(c, "game/modules.json", lambda d: d["modules"].append(
        {"id": "foreign_threads", "release": "report", "test": "report", "why": "x"}))


def override_core(c):
    edit(c, "launcher/modules.json", lambda d: d["modules"].append(
        {"id": "module_trust", "release": "report", "test": "report", "why": "x"}))


def common_module(c, mid, fn):
    def f(d):
        for m in d["modules"]:
            if m["id"] == mid:
                fn(m)
    edit(c, "common/modules.json", f)


def core_not_locked(c):
    common_module(c, "jvm_options", lambda m: m.pop("locked"))


def core_reports(c):
    common_module(c, "module_trust", lambda m: m.update(release="report"))


def mark_in_common(c):
    common_module(c, "foreign_handles", lambda m: m.update(per_mode=True))


def override_without_why(c):
    def f(d):
        d["modules"][0]["why"] = " "
    edit(c, "launcher/modules.json", f)


def option_type(c):
    edit(c, "launcher/options.json", lambda d: d["options"].update(
        {"splash_min_ms": {"value": True, "why": "x"}}))


def option_of_protection(c):
    edit(c, "launcher/options.json", lambda d: d["options"].update(
        {"sweep_interval_ms": {"value": 30000, "why": "the launcher sits in the background"}}))


def option_of_protection_in_default_mode(c):
    edit(c, "game/options.json", lambda d: d["options"].update(
        {"close_window_max_ms": {"value": 600000, "why": "x"}}))


def option_unknown(c):
    edit(c, "launcher/options.json", lambda d: d["options"].update({"no_such": {"value": 1, "why": "x"}}))


def jvm_twice(c):
    edit(c, "launcher/jvm_options.json", lambda d: d["options"].append({"prefix": "-Xmx", "value": "size", "why": "x"}))


def jvm_never(c):
    edit(c, "launcher/jvm_options.json", lambda d: d["options"].append({"arg": "-javaagent:x.jar", "why": "x"}))


def publisher_twice(c):
    def f(d):
        common = json.loads((c / "common/allow/publishers.json").read_text(encoding="utf-8"))
        d["publishers"].append(common["publishers"][0])
    edit(c, "game/allow/publishers.json", f)


def deny_twice(c):
    def f(d):
        common = json.loads((c / "common/deny/denylist.json").read_text(encoding="utf-8"))
        d["entries"].append(common["entries"][0])
    edit(c, "launcher/deny/denylist.json", f)


def test_list_misnamed(c):
    p = c / "launcher" / "allow" / "hashes" / mode_marks.LIST_NAME
    p.rename(p.with_name("mode-mark.tests.txt"))


def key_twice(c):
    (c / "launcher" / "options.json").write_text(
        '{"options": {"splash_min_ms": {"value": 1, "why": "x"}}, "options": {}}', encoding="utf-8")


def valid_mode_option(c):
    edit(c, "launcher/options.json", lambda d: d["options"].update(
        {"splash_min_ms": {"value": 500, "why": "a shorter splash, were the launcher to show one"}}))


# (what is wrong, how to make it so, a part of the message expected; None = must build)
CASES = [
    ("a file the generator does not read, in a mode's folder", stray_file, "unexpected file"),
    ("a file of the old layout in config/ itself", stray_root_file, "unexpected file"),
    ("a folder that is not a mode", stray_folder, "not a folder of the config"),
    ("a mode's file is missing", missing_file, "the file is missing"),
    ("a mode turns a protection down", override_protection, "the same in every mode"),
    ("a mode switches the input filter off", override_input_filter, "the same in every mode"),
    ("the default mode turns a protection down", override_in_default_mode, "the same in every mode"),
    ("a mode's own level for module_trust", override_core, "the same in every mode"),
    ("jvm_options is not locked", core_not_locked, "must be locked"),
    ("module_trust only reports in release", core_reports, "a locked module closes in every build"),
    ("a mark in the common file that would open a module to the modes", mark_in_common, "unknown field"),
    ("a level of its own without a reason", override_without_why, "say why"),
    ("a mode's own value of a protection's setting", option_of_protection, "the same in every mode"),
    ("the default mode's own value of such a setting", option_of_protection_in_default_mode, "the same in every mode"),
    ("an option of another type in a mode", option_type, "must be unsigned"),
    ("an option that does not exist", option_unknown, "no such option"),
    ("a key written twice in a JSON file", key_twice, "written twice"),
    ("a test list under a name that only looks like one", test_list_misnamed, "a list of the tests' files is named"),
    ("a JVM option listed in common and in a mode", jvm_twice, "listed twice"),
    ("an agent option in a mode's list", jvm_never, "no build may allow"),
    ("a publisher in common and in a mode", publisher_twice, "duplicate id"),
    ("a denylist entry in common and in a mode", deny_twice, "duplicate id"),
    ("control: a splash timing of its own for one mode", valid_mode_option, None),
]


def refusals():
    wrong = 0
    for title, spoil, expect in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = pathlib.Path(tmp) / "config"
            shutil.copytree(REPO / "config", cfg)
            spoil(cfg)
            out = pathlib.Path(tmp) / "out"
            r = generate(cfg, out)
            errors = [line for line in r.stderr.splitlines() if line.startswith("gen_config: error: ")]
            if expect is None:
                header = (out / "mebet_config.hpp").read_text(encoding="utf-8") if r.returncode == 0 else ""
                ok = "500u,  // splash_min_ms" in header and "2000u,  // splash_min_ms" in header
                verdict = "builds: 500 in the launcher, 2000 in the game" if ok else "WRONG: " + r.stderr[-300:]
            else:
                ok = r.returncode != 0 and any(expect in line for line in errors)
                verdict = ("refused: " + errors[0][len("gen_config: error: "):]) if ok \
                    else "WRONG (exit %d): %s" % (r.returncode, r.stderr[-300:])
            print("%-52s %s" % (title, verdict))
            wrong += not ok
    return wrong


# ---- the protections are the same in every mode ----------------------------------------------------

def mode_rows(out):
    """mode -> {name: value}: the level of every module and the value of every setting in the generated
    table of the modes."""
    parts = re.split(r'\{ "(\w+)",\n', tables(out)["kModes"])
    return {mode: dict((name, value) for value, name in re.findall(r"^ +(\S+),  // (\w+)$", body, re.M))
            for mode, body in zip(parts[1::2], parts[2::2])}


def same_protections():
    wrong = 0
    for kind in ("release", "test", "devtest"):
        errors = []
        seen = set()
        for arch in mode_marks.ARCHES:
            with tempfile.TemporaryDirectory() as tmp:
                out = pathlib.Path(tmp) / "out"
                r = generate(REPO / "config", out, kind, arch)
                if r.returncode != 0:
                    errors.append("%s: %s" % (arch, r.stderr[-200:]))
                    continue
                rows = mode_rows(out)
                if sorted(rows) != sorted(MODES) or len(rows[MODES[0]]) < 20 \
                        or any(set(rows[m]) != set(rows[MODES[0]]) for m in MODES):
                    errors.append("%s: the table of the modes was not read" % arch)
                    continue
                for name in rows[MODES[0]]:
                    values = [rows[m][name] for m in MODES]
                    if len(set(values)) == 1:
                        continue
                    if name in MAY_DIFFER:
                        seen.add(name)
                    else:
                        errors.append("%s: %s is %s" % (arch, name, " / ".join(
                            "%s in %s" % (v, m) for v, m in zip(values, MODES))))
                same = len(rows[MODES[0]]) - len(seen)
        verdict = "WRONG: " + "; ".join(errors) if errors else \
            "%d levels and settings; of its own: %s" % (same, ", ".join(sorted(seen)) or "nothing")
        print("%-52s %s" % ("both modes the same in a %s build, every arch" % kind, verdict))
        wrong += bool(errors)
    return wrong


# ---- an entry of a mode's own reaches that mode only ------------------------------------------------

def own_publisher(c, mode):
    def f(d):
        common = json.loads((c / "common/allow/publishers.json").read_text(encoding="utf-8"))
        d["publishers"].append(dict(common["publishers"][0], id="check_own_entry"))
    edit(c, mode + "/allow/publishers.json", f)


def own_deny(c, mode):
    edit(c, mode + "/deny/denylist.json", lambda d: d["entries"].append(
        {"id": "check-own-entry", "kind": "file_sha256", "sha256": "5a" * 32, "reason": "check"}))


def own_jvm_option(c, mode):
    edit(c, mode + "/jvm_options.json", lambda d: d["options"].append(
        {"arg": "-Dcheck.own.entry=true", "why": "check"}))


def own_file(c, mode):
    (c / mode / "allow" / "hashes" / "check.txt").write_text(
        "%s  4096  any/any  own-entry.dll\n" % ("a5" * 32), encoding="utf-8")


# (the list, how to add an entry to a mode's file, the tables it must show up in, how a row names it)
REACH = [
    ("a publisher", own_publisher, "kPublishers_", '"check_own_entry"'),
    ("a denylist entry", own_deny, "kDenylist_", '"check-own-entry"'),
    ("a JVM option", own_jvm_option, "kJvmOptions_", '"-Dcheck.own.entry=true"'),
    ("a file by SHA-256", own_file, "kNativeHashes_", '"check:own-entry.dll"'),
]


def reach():
    wrong = 0
    for what, add, prefix, needle in REACH:
        for mode in MODES:
            with tempfile.TemporaryDirectory() as tmp:
                cfg = pathlib.Path(tmp) / "config"
                shutil.copytree(REPO / "config", cfg)
                add(cfg, mode)
                out = pathlib.Path(tmp) / "out"
                r = generate(cfg, out)
                t = tables(out) if r.returncode == 0 else {}
                has = [m for m in MODES if needle in t.get(prefix + m, "")]
                ok = has == [mode]
                verdict = ("in the tables of: " + mode) if ok \
                    else "WRONG: in the tables of %s. %s" % (has or "none", r.stderr[-300:])
                print("%-52s %s" % ("%s of the %s's own" % (what, mode), verdict))
                wrong += not ok
    return wrong


# ---- the mode marks -----------------------------------------------------------------------------

def mark_row(owner, arch):
    """A mark as a row of the hash tables: the size and the digest of the very file the e2e tests write."""
    data = mode_marks.build(owner, arch)
    digest = ", ".join("0x%02x" % b for b in hashlib.sha256(data).digest())
    return "{ %du, { %s }, " % (len(data), digest)


def marks():
    wrong = 0
    bad = mode_marks.stale()
    print("%-52s %s" % ("the mode marks: config/ names the files written",
                        "yes" if not bad else "WRONG: run tests/e2e/mode_marks.py --write (%s)"
                        % ", ".join(p.relative_to(REPO).as_posix() for p in bad)))
    wrong += bool(bad)
    for kind in ("release", "test", "devtest"):
        errors = []
        for arch in mode_marks.ARCHES:
            with tempfile.TemporaryDirectory() as tmp:
                out = pathlib.Path(tmp) / "out"
                r = generate(REPO / "config", out, kind, arch)
                if r.returncode != 0:
                    errors.append("%s: %s" % (arch, r.stderr[-200:]))
                    continue
                t = tables(out)
                for mode in MODES:
                    rows = t["kNativeHashes_" + mode]
                    listed = sorted(o for o in mode_marks.OWNERS if mark_row(o, arch) in rows)
                    if listed != ([] if kind == "release" else sorted(("common", mode))):
                        errors.append("%s, mode %s: lists the marks of %s" % (arch, mode, listed or "none"))
        verdict = "WRONG: " + "; ".join(errors) if errors else \
            ("in no table" if kind == "release" else "each mode: the common one and its own")
        print("%-52s %s" % ("the mode marks in a %s build, every arch" % kind, verdict))
        wrong += bool(errors)
    return wrong


def main():
    return 1 if refusals() + same_protections() + reach() + marks() else 0


if __name__ == "__main__":
    sys.exit(main())
