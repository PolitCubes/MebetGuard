#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""What tools/gen_config.py makes of config/ (config/README.md): the rules it enforces, the tables it writes.

A config that is wrong must be refused, never read in part: a file in the wrong folder would be left out
of the build without a word, and a mode that could turn a protection down would be a way round it. Each
refusal case spoils a copy of config/ in one way and expects the generator to fail with a message that
names the place; the control after them is a valid change, which must build.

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


def per_mode_core(c):
    def f(d):
        for m in d["modules"]:
            if m["id"] == "module_trust":
                m["per_mode"] = True
    edit(c, "common/modules.json", f)


def per_mode_locked(c):
    def f(d):
        for m in d["modules"]:
            if m["id"] == "dev_mode":
                m["per_mode"] = True
    edit(c, "common/modules.json", f)


def override_without_why(c):
    def f(d):
        d["modules"][0]["why"] = " "
    edit(c, "launcher/modules.json", f)


def option_type(c):
    edit(c, "launcher/options.json", lambda d: d["options"].update(
        {"sweep_interval_ms": {"value": True, "why": "x"}}))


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


def valid_mode_option(c):
    edit(c, "launcher/options.json", lambda d: d["options"].update(
        {"sweep_interval_ms": {"value": 30000, "why": "the launcher sits in the background"}}))


# (what is wrong, how to make it so, a part of the message expected; None = must build)
CASES = [
    ("a file the generator does not read, in a mode's folder", stray_file, "unexpected file"),
    ("a file of the old layout in config/ itself", stray_root_file, "unexpected file"),
    ("a folder that is not a mode", stray_folder, "not a folder of the config"),
    ("a mode's file is missing", missing_file, "the file is missing"),
    ("a mode turns a protection down", override_protection, "the same in every mode"),
    ("per_mode on module_trust", per_mode_core, "cannot be per_mode"),
    ("per_mode on a locked module", per_mode_locked, "cannot be per_mode"),
    ("a level of its own without a reason", override_without_why, "say why"),
    ("an option of another type in a mode", option_type, "must be unsigned"),
    ("an option that does not exist", option_unknown, "no such option"),
    ("a JVM option listed in common and in a mode", jvm_twice, "listed twice"),
    ("an agent option in a mode's list", jvm_never, "no build may allow"),
    ("a publisher in common and in a mode", publisher_twice, "duplicate id"),
    ("a denylist entry in common and in a mode", deny_twice, "duplicate id"),
    ("control: an option of its own for one mode", valid_mode_option, None),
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
                ok = "30000u,  // sweep_interval_ms" in header and "5000u,  // sweep_interval_ms" in header
                verdict = "builds: 30000 in the launcher, 5000 in the game" if ok else "WRONG: " + r.stderr[-300:]
            else:
                ok = r.returncode != 0 and any(expect in line for line in errors)
                verdict = ("refused: " + errors[0][len("gen_config: error: "):]) if ok \
                    else "WRONG (exit %d): %s" % (r.returncode, r.stderr[-300:])
            print("%-52s %s" % (title, verdict))
            wrong += not ok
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
    return 1 if refusals() + reach() + marks() else 0


if __name__ == "__main__":
    sys.exit(main())
