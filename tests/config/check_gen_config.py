#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""The rules of config/ that tools/gen_config.py enforces (config/README.md).

A config that is wrong must be refused, never read in part: a file in the wrong folder would be left out
of the build without a word, and a mode that could turn a protection down would be a way round it. Each
case below spoils a copy of config/ in one way and expects the generator to fail with a message that names
the place; the last one is a valid change, which must build and reach the mode it was made for.

    python3 tests/config/check_gen_config.py        exit code 0 = every case went as expected
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[2]


def edit(root, rel, fn):
    p = root / rel
    d = json.loads(p.read_text(encoding="utf-8"))
    fn(d)
    p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")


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


def main():
    wrong = 0
    for title, spoil, expect in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = pathlib.Path(tmp) / "config"
            shutil.copytree(REPO / "config", cfg)
            spoil(cfg)
            out = pathlib.Path(tmp) / "out"
            r = subprocess.run(
                [sys.executable, str(REPO / "tools" / "gen_config.py"), "--config", str(cfg), "--out", str(out),
                 "--kind", "release", "--os", "windows", "--arch", "x64", "--version", "0.0.0"],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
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
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
