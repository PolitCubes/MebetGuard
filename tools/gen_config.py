#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""Turn config/ into C++ tables that are compiled into the guard.

ТЗ §3: module levels and all lists are baked into the build; nothing is read from
disk at runtime. Unknown files, fields or values are a build error, so config and code are
always built together.

Layout (config/README.md is the map for people):

    config/common/   what holds in every mode
    config/<mode>/   what one mode adds or changes: game (the default) and launcher
                     (-Dmebet.mode=launcher on the command line)

A file in a mode's folder goes with the file of the same name in common/:

    modules.json, options.json                  the mode's rows replace the common ones — for the splash
                                                and its timings only (MODE_MODULES, MODE_OPTIONS): every
                                                protection and its settings are the same in every mode
    jvm_options.json, allow/publishers.json,
    allow/hashes/*.txt, deny/denylist.json      the mode's rows are added to the common ones

exit_codes.json, reporting.json and allow/roots.json (with allow/roots/*.pem) are common only.

Usage:
    gen_config.py --config <dir> --out <dir> --kind release|test --os windows|linux|macos
                  --arch x64|x86|arm64|universal --version <x.y.z> [--commit <sha>]
                  [--dsn-file <file>]

--dsn-file: "errors_dsn=<dsn>" / "reports_dsn=<dsn>" lines that override the empty DSNs of
config/common/reporting.json. CMake writes it from the MEBET_ERRORS_DSN / MEBET_REPORTS_DSN environment
variables (CI: the GLITCHTIP_*_DSN repository secrets), so a DSN never lives in git. An empty or
missing value keeps the channel silent.

Writes:
    <out>/mebet_config.hpp      — modules, exit reasons, modes (levels, options, JVM options),
                                  reporting, build info
    <out>/mebet_trust_data.hpp  — roots (DER); per mode: publishers, signers, denylist, native hashes
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys

LEVELS = ("off", "report", "close", "on")
ROOT_CLASSES = ("public", "ms_ivr")
DENY_KINDS = ("leaf_sha256", "issuer_serial", "publisher_file", "file_sha256")

# The modes, each a folder of config/. The first is the one a process runs in when its command line
# names none.
MODES = ("game", "launcher")

# A hash list of the tests' own files: allow/hashes/<name>.test.txt, read for the test builds only.
TEST_LIST = ".test.txt"

# What a mode may have of its own besides its lists: how the program looks while it starts. Never a
# protection and never a setting of one — whoever starts the guard picks the mode with the command line,
# so nothing that guards the process may depend on it. A new name here is a decision about the
# protection, not an edit of the config (tests/config/check_gen_config.py states the same list).
MODE_MODULES = ("splash",)
MODE_OPTIONS = ("splash_min_ms", "splash_fade_ms")

# The lists of a mode are in force only through these two, so each is locked — it closes in every build.
# One that only reported would let the other mode's program run under this mode's lists.
CORE_MODULES = ("module_trust", "jvm_options")

COMMON_FILES = {"modules.json", "options.json", "jvm_options.json", "exit_codes.json", "reporting.json",
                "allow/publishers.json", "allow/roots.json", "deny/denylist.json"}
MODE_FILES = {"modules.json", "options.json", "jvm_options.json", "allow/publishers.json", "deny/denylist.json"}


class ConfigError(Exception):
    pass


def fail(msg):
    raise ConfigError(msg)


def no_repeats(pairs):
    """A JSON object as a dict. A key written twice is an error: json would keep the last one in silence,
    and the file would say one thing to its reader and another to the build."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("the key '%s' is written twice in one object" % key)
        obj[key] = value
    return obj


def load(path, where):
    with open(path, encoding="utf-8") as fh:
        try:
            return json.load(fh, object_pairs_hook=no_repeats)
        except ValueError as e:
            fail("%s: %s" % (where, e))


def check_keys(obj, where, required, optional=()):
    if not isinstance(obj, dict):
        fail("%s: expected an object" % where)
    allowed = set(required) | set(optional) | {"$comment"}
    for k in obj:
        if k not in allowed:
            fail("%s: unknown field '%s'" % (where, k))
    for k in required:
        if k not in obj:
            fail("%s: missing field '%s'" % (where, k))


def ident(s, where):
    if not re.fullmatch(r"[a-z][a-z0-9_]*", s):
        fail("%s: '%s' is not a lower_snake_case identifier" % (where, s))
    return s


def norm_name(s):
    """Same rule as mebet::strings::normalize_name: ASCII letters lowered, ASCII digits
    kept, other ASCII (space, punctuation) dropped, non-ASCII kept as is."""
    out = []
    for ch in s:
        o = ord(ch)
        if o < 128:
            if ch.isalpha():
                out.append(ch.lower())
            elif ch.isdigit():
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def c_str(s):
    """Narrow C++ string literal; non-ASCII is escaped as \\u and becomes UTF-8 because the
    execution character set is UTF-8 (MSVC /utf-8, GCC and Clang by default)."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif 32 <= o < 127:
            out.append(ch)
        elif o < 32:
            out.append("\\%03o" % o)
        elif o <= 0xFFFF:
            out.append("\\u%04x" % o)
        else:
            out.append("\\U%08x" % o)
    out.append('"')
    return "".join(out)


def w_str(s):
    return "L" + c_str(s)


def bytes_init(b):
    return ", ".join("0x%02x" % x for x in b)


def hex32(s, where):
    s = s.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", s):
        fail("%s: '%s' is not a SHA-256 hex string" % (where, s))
    return bytes.fromhex(s)


def read_pem(path):
    lines = []
    inside = False
    with open(path, encoding="ascii") as fh:
        for line in fh:
            line = line.strip()
            if line == "-----BEGIN CERTIFICATE-----":
                inside = True
                continue
            if line == "-----END CERTIFICATE-----":
                break
            if inside:
                lines.append(line)
    if not lines:
        fail("%s: no certificate" % path)
    return base64.b64decode("".join(lines))


def check_tree(cfg_dir):
    """Every file of config/ is one this generator reads: a file in the wrong folder or under a
    mistyped name would otherwise be left out of the build without a word."""
    for name in sorted(os.listdir(cfg_dir)):
        if os.path.isdir(os.path.join(cfg_dir, name)):
            if name != "common" and name not in MODES:
                fail("config/%s: not a folder of the config (common, %s)" % (name, ", ".join(MODES)))
        elif name != "README.md":
            fail("config/%s: unexpected file — the config lives in common/ and in the modes' folders" % name)
    for folder, files in [("common", COMMON_FILES)] + [(m, MODE_FILES) for m in MODES]:
        base = os.path.join(cfg_dir, folder)
        if not os.path.isdir(base):
            fail("config/%s: the folder is missing" % folder)
        found = set()
        for dirpath, _, filenames in os.walk(base):
            for f in filenames:
                found.add(os.path.relpath(os.path.join(dirpath, f), base).replace("\\", "/"))
        for rel in sorted(found):
            if rel in files:
                continue
            if re.fullmatch(r"allow/hashes/[^/]+\.txt", rel):
                # A list of the tests' files under a name that only looks like one (x.tests.txt, x-test.txt,
                # x.TEST.txt) would be an ordinary list: the release build would allow its files.
                name = rel.rsplit("/", 1)[1]
                words = re.split(r"[^a-z0-9]+", name.lower())
                if ("test" in words or "tests" in words) and not name.endswith(TEST_LIST):
                    fail("config/%s/%s: a list of the tests' files is named <name>%s — under this name the "
                         "release build would read it as well" % (folder, rel, TEST_LIST))
                continue
            if folder == "common" and re.fullmatch(r"allow/roots/[^/]+\.pem", rel):
                continue
            fail("config/%s/%s: unexpected file (config/README.md says what goes where)" % (folder, rel))
        for rel in sorted(files - found):
            fail("config/%s/%s: the file is missing (an empty list is still a file)" % (folder, rel))


def gen_modules(common, per_mode, kind):
    """(id, title, locked) of every module; per mode, the level of each in this build; and the levels
    of the common file alone — what a mode has where it says nothing of its own."""
    check_keys(common, "common/modules.json", ["modules"])
    # `devtest` is the test build with the dev_mode module turned off, so the other layers can
    # be tested on a dev-mode CI runner (GitHub Windows has test signing). Unsigned, never
    # shipped. Its levels come from the test column; only dev_mode is forced off.
    base = "test" if kind == "devtest" else kind
    rows = []
    index = {}
    for i, m in enumerate(common["modules"]):
        where = "common/modules.json modules[%d]" % i
        check_keys(m, where, ["id", "title", "section", "release", "test"], ["locked"])
        mid = ident(m["id"], where)
        if mid in index:
            fail("%s: duplicate id %s" % (where, mid))
        for k in ("release", "test"):
            if m[k] not in LEVELS:
                fail("%s: level '%s' must be one of %s" % (where, m[k], LEVELS))
        if m["release"] == "off":
            fail("%s: the release build enables every module (ТЗ §3); 'off' is only for test" % where)
        if m.get("locked") and (m["release"] != "close" or m["test"] != "close"):
            fail("%s: a locked module closes in every build" % where)
        if mid == "dev_mode" and (not m.get("locked") or m["release"] != "close" or m["test"] != "close"):
            fail("%s: dev_mode must be locked to close in release and test (ТЗ §8)" % where)
        if mid in CORE_MODULES and not m.get("locked"):
            fail("%s: %s must be locked (close in every build) — the lists of a mode are in force only "
                 "through it" % (where, mid))
        if mid in MODE_MODULES and m.get("locked"):
            fail("%s: %s may have a level of its own in a mode, so it cannot be locked" % (where, mid))
        index[mid] = len(rows)
        rows.append(m)
    for required in ("dev_mode",) + CORE_MODULES:
        if required not in index:
            fail("common/modules.json: %s is mandatory" % required)

    def level_of(m, src):
        # devtest drops only dev_mode (its layers are tested on a dev-mode CI runner).
        return "off" if (kind == "devtest" and m["id"] == "dev_mode") else src[base]

    levels = {}
    for mode in MODES:
        file = "%s/modules.json" % mode
        cfg = per_mode[mode]
        check_keys(cfg, file, ["modules"])
        own = {}
        for i, m in enumerate(cfg["modules"]):
            where = "%s modules[%d]" % (file, i)
            check_keys(m, where, ["id", "release", "test", "why"])
            mid = m["id"]
            if mid not in index:
                fail("%s: no module '%s' in common/modules.json" % (where, mid))
            if mid not in MODE_MODULES:
                fail("%s: %s is the same in every mode — a mode may have a level of its own only for %s: "
                     "how the program looks at start, never a protection" % (where, mid, ", ".join(MODE_MODULES)))
            if mid in own:
                fail("%s: %s is listed twice" % (where, mid))
            for k in ("release", "test"):
                if m[k] not in LEVELS:
                    fail("%s: level '%s' must be one of %s" % (where, m[k], LEVELS))
            if not isinstance(m["why"], str) or not m["why"].strip():
                fail("%s: say why this mode differs" % where)
            own[mid] = m
        levels[mode] = [level_of(m, own.get(m["id"], m)) for m in rows]
    return [(m["id"], m["title"], bool(m.get("locked"))) for m in rows], levels, [level_of(m, m) for m in rows]


def option_type(v, where):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        if v < 0:
            fail("%s: negative" % where)
        return "unsigned"
    fail("%s: value must be bool or non-negative int" % where)


def gen_options(common, per_mode):
    """(name, C++ type) of every option and, per mode, its value."""
    check_keys(common, "common/options.json", ["options"])
    fields = []
    base = {}
    for name, o in common["options"].items():
        if name == "$comment":
            continue
        where = "common/options.json options.%s" % name
        ident(name, where)
        check_keys(o, where, ["value", "why"])
        fields.append((name, option_type(o["value"], where)))
        base[name] = o["value"]
    types = dict(fields)
    values = {}
    for mode in MODES:
        file = "%s/options.json" % mode
        cfg = per_mode[mode]
        check_keys(cfg, file, ["options"])
        own = dict(base)
        for name, o in cfg["options"].items():
            if name == "$comment":
                continue
            where = "%s options.%s" % (file, name)
            if name not in types:
                fail("%s: no such option in common/options.json" % where)
            if name not in MODE_OPTIONS:
                fail("%s: %s is the same in every mode — a mode may have a value of its own only for %s: "
                     "how the program looks at start, never a setting of a protection"
                     % (where, name, ", ".join(MODE_OPTIONS)))
            check_keys(o, where, ["value", "why"])
            if option_type(o["value"], where) != types[name]:
                fail("%s: the value must be %s, as in common/options.json" % (where, types[name]))
            if not isinstance(o["why"], str) or not o["why"].strip():
                fail("%s: say why this mode differs" % where)
            own[name] = o["value"]
        values[mode] = [own[name] for name, _ in fields]
    return fields, values


def gen_reasons(cfg):
    check_keys(cfg, "common/exit_codes.json", ["codes"])
    out = []
    ids, codes = set(), set()
    for i, c in enumerate(cfg["codes"]):
        where = "common/exit_codes.json codes[%d]" % i
        check_keys(c, where, ["id", "code", "title_ru", "title_en", "ru", "en"])
        rid = ident(c["id"], where)
        code = c["code"]
        if not isinstance(code, int) or not (200 <= code <= 239):
            fail("%s: code must be in 200..239" % where)
        if rid in ids or code in codes:
            fail("%s: duplicate id or code" % where)
        ids.add(rid)
        codes.add(code)
        out.append(c)
    for required in ("internal_error", "agent_integrity", "untrusted_module", "dev_mode"):
        if required not in ids:
            fail("common/exit_codes.json: missing required reason %s" % required)
    return out


def gen_roots(cfg, roots_dir):
    check_keys(cfg, "common/allow/roots.json", ["roots"])
    roots = []
    seen = set()
    for i, r in enumerate(cfg["roots"]):
        where = "common/allow/roots.json roots[%d]" % i
        check_keys(r, where, ["id", "class", "file", "sha256", "name"])
        rid = ident(r["id"], where)
        if rid in seen:
            fail("%s: duplicate id" % where)
        seen.add(rid)
        if r["class"] not in ROOT_CLASSES:
            fail("%s: class must be one of %s" % (where, ROOT_CLASSES))
        der = read_pem(os.path.join(roots_dir, r["file"]))
        digest = hashlib.sha256(der).digest()
        if digest != hex32(r["sha256"], where):
            fail("%s: SHA-256 of %s does not match the declared value" % (where, r["file"]))
        roots.append({"id": rid, "class": r["class"], "der": der, "sha256": digest, "name": r["name"]})
    if len(roots) > 32:
        fail("common/allow/roots.json: at most 32 roots (root_mask is 32 bits)")
    return roots


def gen_publishers(sources, roots):
    """Publishers of one mode: every (file, config) of `sources`, the common list first."""
    root_index = {r["id"]: i for i, r in enumerate(roots)}
    pubs, signers = [], []
    seen = {}
    for file, cfg in sources:
        check_keys(cfg, file, ["publishers"])
        for i, p in enumerate(cfg["publishers"]):
            where = "%s publishers[%d]" % (file, i)
            check_keys(p, where, ["id", "name", "group", "signers", "roots", "added", "review_by"],
                       ["covers", "cert_observations", "min_product_version"])
            pid = ident(p["id"], where)
            if pid in seen:
                fail("%s: duplicate id (also in %s)" % (where, seen[pid]))
            seen[pid] = file
            mask = 0
            for rid in p["roots"]:
                if rid not in root_index:
                    fail("%s: unknown root '%s'" % (where, rid))
                mask |= 1 << root_index[rid]
            mpv = p.get("min_product_version")
            if mpv is not None and not re.fullmatch(r"\d+(\.\d+){0,3}", mpv):
                fail("%s: min_product_version must look like 1.2.3" % where)
            if not p["signers"]:
                fail("%s: at least one signer" % where)
            for j, s in enumerate(p["signers"]):
                sw = "%s signers[%d]" % (where, j)
                check_keys(s, sw, ["cn", "o"], ["issuer_cn"])
                if norm_name(s["o"]) == norm_name("Open Source Developer") and "issuer_cn" not in s:
                    fail("%s: Certum Open Source signers need issuer_cn (ТЗ §6)" % sw)
                signers.append((len(pubs), norm_name(s["cn"]), norm_name(s["o"]),
                                norm_name(s["issuer_cn"]) if "issuer_cn" in s else None))
            obs = []
            for o in p.get("cert_observations", []):
                o = o.strip().upper()
                if not re.fullmatch(r"[0-9A-F]{4,64}", o):
                    fail("%s: cert_observations entries are hex serial prefixes" % where)
                obs.append(o.lstrip("0") or "0")
            pubs.append({"id": pid, "name": p["name"], "group": p["group"], "mask": mask, "mpv": mpv, "obs": obs})
    return pubs, signers


def gen_denylist(sources):
    """Denylist of one mode: every (file, config) of `sources`, the common list first."""
    out = []
    seen = {}
    for file, cfg in sources:
        check_keys(cfg, file, ["entries"])
        for i, e in enumerate(cfg["entries"]):
            where = "%s entries[%d]" % (file, i)
            kind = e.get("kind")
            if kind not in DENY_KINDS:
                fail("%s: kind must be one of %s" % (where, DENY_KINDS))
            if kind == "leaf_sha256" or kind == "file_sha256":
                check_keys(e, where, ["id", "kind", "sha256", "reason"])
                row = (e["id"], kind, None, None, None, hex32(e["sha256"], where))
            elif kind == "issuer_serial":
                check_keys(e, where, ["id", "kind", "issuer_cn", "serial", "reason"])
                serial = e["serial"].strip().upper()
                if not re.fullmatch(r"[0-9A-F]+", serial):
                    fail("%s: serial must be hex" % where)
                row = (e["id"], kind, norm_name(e["issuer_cn"]), serial.lstrip("0") or "0", None, None)
            else:
                check_keys(e, where, ["id", "kind", "cn", "o", "file", "reason"])
                row = (e["id"], kind, norm_name(e["cn"]), norm_name(e["o"]), e["file"].lower(), None)
            if e["id"] in seen:
                fail("%s: duplicate id '%s' (also in %s)" % (where, e["id"], seen[e["id"]]))
            seen[e["id"]] = file
            out.append(row)
    return out


def gen_hashes(folders, target_os, arch, kind):
    """Native hashes of one mode: the *.txt lists of every (label, folder) of `folders`. Returns the
    rows sorted by size and the names of the lists read.

    A list named *.test.txt holds files of the tests, not of the game or the launcher (the mode marks,
    tests/e2e/mode_marks.py). Only the test builds read it: the release build never learns of them."""
    os_dir = {"windows": "mustdie", "linux": "linux", "macos": "macosx"}[target_os]
    arches = {"x64": ["x86-64"], "x86": ["x86"], "arm64": ["arm64"],
              "universal": ["x86-64", "arm64"]}[arch]
    rows = {}
    lists = []
    for label, hdir in folders:
        if not os.path.isdir(hdir):
            continue
        for name in sorted(os.listdir(hdir)):
            if not name.endswith(".txt"):
                continue
            if name.endswith(TEST_LIST) and kind == "release":
                continue
            file = "%s/allow/hashes/%s" % (label, name)
            if name[:-4] not in lists:
                lists.append(name[:-4])
            with open(os.path.join(hdir, name), encoding="utf-8") as fh:
                for ln, line in enumerate(fh, 1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 3)
                    if len(parts) != 4:
                        fail("%s:%d: expected 'sha256 size os/arch path'" % (file, ln))
                    sha, size, plat, path = parts
                    p_os, _, p_arch = plat.partition("/")
                    if p_os not in (os_dir, "any"):
                        continue
                    if p_arch not in arches and p_arch != "any":
                        continue
                    digest = hex32(sha, "%s:%d" % (file, ln))
                    rows[(int(size), digest)] = name[:-4] + ":" + path
    ordered = sorted(rows.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    return ordered, lists


# Options no jvm_options.json may allow, common or a mode's, even by a prefix that covers them:
# agents, attach, other JVM libraries, classes put before the program's, options read from files,
# commands the JVM runs, diagnostics that open the VM, and the ways to start a program other than by
# its main class (the guard closes those before it looks at the list: src/common/jvm_args.cpp). The
# allowlist cannot be widened into them by mistake.
NEVER_JVM = (
    "-jar", "-m", "--module", "--source",
    "-javaagent", "-agentpath", "-agentlib", "-Xrun", "-Xdebug", "-Xbootclasspath", "-Xshare",
    "--patch-module", "--upgrade-module-path", "--module-path", "-p", "--limit-modules",
    "-XX:+EnableDynamicAgentLoading", "-XX:-DisableAttachMechanism", "-XX:+StartAttachListener",
    "-Djdk.attach", "-XX:VMOptionsFile", "-XX:Flags", "-XXaltjvm", "-J-XXaltjvm", "-Dsun.boot.library.path",
    "-Djava.system.class.loader", "-Djava.security.manager", "-XX:+UnlockDiagnosticVMOptions",
    "-XX:+EnableJVMCI", "-XX:+UseJVMCICompiler", "-XX:OnError", "-XX:OnOutOfMemoryError", "-XX:CompileCommand",
    "-XX:SharedArchiveFile", "-XX:AOTCache", "-XX:+StartFlightRecording", "-XX:StartFlightRecording",
    "-Dcom.sun.management", "-Djava.rmi.server", "-Djdk.internal",
)
JVM_VALUES = ("any", "size", "int")


def gen_jvm_options(sources, kind):
    """Rows (option, match, value, next value) of the JVM option allowlist of one mode (ТЗ §4):
    every (file, config) of `sources`, the common list first."""
    rows = []
    seen = {}
    for file, cfg in sources:
        check_keys(cfg, file, ["options", "test"])
        sections = [("options", cfg["options"])]
        if kind in ("test", "devtest"):
            sections.append(("test", cfg["test"]))
        for name, entries in sections:
            for i, e in enumerate(entries):
                where = "%s %s[%d]" % (file, name, i)
                check_keys(e, where, ["why"], ["arg", "prefix", "value", "next"])
                if ("arg" in e) == ("prefix" in e):
                    fail("%s: exactly one of 'arg' and 'prefix'" % where)
                text = e.get("arg") or e.get("prefix")
                if not isinstance(text, str) or not text.startswith("-"):
                    fail("%s: an option starts with '-'" % where)
                for never in NEVER_JVM:
                    # An exact option that is one of them, or a prefix that would let one through.
                    if text.startswith(never) or ("prefix" in e and never.startswith(text)):
                        fail("%s: '%s' covers '%s', which no build may allow" % (where, text, never))
                if "prefix" in e:
                    if "next" in e:
                        fail("%s: a prefix takes 'value', not 'next'" % where)
                    if e.get("value") not in JVM_VALUES:
                        fail("%s: value must be one of %s" % (where, JVM_VALUES))
                    match = "prefix"
                    new = [(text, match, e["value"], None)]
                elif "next" in e:
                    if "value" in e:
                        fail("%s: an option with 'next' takes no 'value'" % where)
                    match = "next"
                    nxt = e["next"]
                    if nxt == "any":
                        new = [(text, match, "any", None)]
                    elif isinstance(nxt, list) and nxt and all(isinstance(v, str) and v for v in nxt):
                        new = [(text, match, "none", v) for v in nxt]
                    else:
                        fail("%s: next must be \"any\" or a list of exact values" % where)
                else:
                    if "value" in e:
                        fail("%s: an exact option takes no 'value'" % where)
                    match = "exact"
                    new = [(text, match, "none", None)]
                if (text, match) in seen:
                    fail("%s: '%s' is listed twice (also in %s)" % (where, text, seen[(text, match)]))
                seen[(text, match)] = file
                rows.extend(new)
    return rows


def read_dsn_file(path):
    """Non-empty DSNs from the file CMake writes out of the build environment."""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, sep, value = line.strip().partition("=")
            if not sep or key not in ("errors_dsn", "reports_dsn"):
                continue
            value = value.strip()
            if value:
                out[key] = value
    return out


def write(path, text):
    old = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            old = fh.read()
    if old != text:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def table(t, ctype, name, rows):
    """A constexpr array and its count; C++ has no empty array, so an empty table is one zeroed row
    that the count keeps out of every loop."""
    if rows:
        t.append("inline constexpr %s %s[] = {" % (ctype, name))
        t.extend("    %s," % r for r in rows)
        t.append("};")
    else:
        t.append("inline constexpr %s %s[1] = {};" % (ctype, name))
    return len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--kind", required=True, choices=("release", "test", "devtest"))
    ap.add_argument("--os", required=True, choices=("windows", "linux", "macos"))
    ap.add_argument("--arch", required=True, choices=("x64", "x86", "arm64", "universal"))
    ap.add_argument("--version", required=True)
    ap.add_argument("--commit", default="")
    ap.add_argument("--dsn-file", default="")
    a = ap.parse_args()

    cfg_dir = a.config
    check_tree(cfg_dir)
    common = os.path.join(cfg_dir, "common")

    def common_file(rel):
        return load(os.path.join(common, rel), "common/" + rel)

    def mode_files(rel):
        return {m: load(os.path.join(cfg_dir, m, rel), "%s/%s" % (m, rel)) for m in MODES}

    def layered(rel):
        """Per mode: the common file, then the mode's own."""
        shared = common_file(rel)
        own = mode_files(rel)
        return {m: [("common/" + rel, shared), ("%s/%s" % (m, rel), own[m])] for m in MODES}

    modules, levels, common_levels = gen_modules(common_file("modules.json"), mode_files("modules.json"), a.kind)
    option_fields, option_values = gen_options(common_file("options.json"), mode_files("options.json"))
    reasons = gen_reasons(common_file("exit_codes.json"))
    jvm_options = {m: gen_jvm_options(src, a.kind) for m, src in layered("jvm_options.json").items()}
    rep = common_file("reporting.json")
    check_keys(rep, "common/reporting.json", ["errors_dsn", "reports_dsn", "limits"])
    limits = rep["limits"]
    check_keys(limits, "common/reporting.json limits",
               ["events_per_session", "inventory_per_session", "event_bytes", "string_chars",
                "list_items", "memory_bytes", "input_report_interval_s"])
    dsn_from = {k: "common/reporting.json" for k in ("errors_dsn", "reports_dsn")}
    if a.dsn_file:
        for k, v in read_dsn_file(a.dsn_file).items():
            rep[k] = v
            dsn_from[k] = "the build environment"
    for dsn_key in ("errors_dsn", "reports_dsn"):
        dsn = rep[dsn_key]
        # The DSN itself is never printed: it comes from a CI secret.
        if dsn and not re.fullmatch(r"https://[0-9a-f]+@[A-Za-z0-9.\-]+(:\d+)?/\d+", dsn):
            fail("%s %s: expected https://<key>@<host>/<project id>" % (dsn_from[dsn_key], dsn_key))
    roots = gen_roots(common_file("allow/roots.json"), os.path.join(common, "allow"))
    trust = {}
    for m in MODES:
        pubs, signers = gen_publishers(layered("allow/publishers.json")[m], roots)
        deny = gen_denylist(layered("deny/denylist.json")[m])
        hashes, lists = gen_hashes([("common", os.path.join(common, "allow", "hashes")),
                                    (m, os.path.join(cfg_dir, m, "allow", "hashes"))], a.os, a.arch, a.kind)
        trust[m] = {"pubs": pubs, "signers": signers, "deny": deny, "hashes": hashes, "lists": lists}

    os.makedirs(a.out, exist_ok=True)

    h = []
    h.append("// Generated by tools/gen_config.py from config/. Do not edit.")
    h.append("#pragma once")
    h.append('#include "config_types.hpp"')
    h.append("namespace mebet::config {")
    h.append("enum class Module : unsigned char {")
    for mid, _, _ in modules:
        h.append("    %s," % mid)
    h.append("    count_")
    h.append("};")
    h.append("inline constexpr ModuleDef kModules[] = {")
    for mid, title, locked in modules:
        h.append("    { %s, %s, %s }," % (c_str(mid), c_str(title), "true" if locked else "false"))
    h.append("};")
    h.append("enum class Reason : unsigned char {")
    for r in reasons:
        h.append("    %s," % r["id"])
    h.append("    count_")
    h.append("};")
    h.append("inline constexpr ReasonDef kReasons[] = {")
    for r in reasons:
        h.append("    { %s, %d, %s, %s, %s, %s }," % (c_str(r["id"]), r["code"], w_str(r["title_ru"]),
                                                     w_str(r["title_en"]), w_str(r["ru"]), w_str(r["en"])))
    h.append("};")
    h.append("// Numeric settings and sub-rules (config/common/options.json). The same in every mode but for the")
    h.append("// splash timings, which a mode's options.json may replace.")
    h.append("struct Options {")
    for name, ctype in option_fields:
        h.append("    %s %s;" % (ctype, name))
    h.append("};")
    h.append("// The modes (config/<mode>/): which program this process guards. The first is the default.")
    h.append("enum class Mode : unsigned char {")
    for m in MODES:
        h.append("    %s," % m)
    h.append("    count_")
    h.append("};")
    h.append("inline constexpr Mode kDefaultMode = Mode::%s;  // of a command line that names none" % MODES[0])
    h.append("struct ModeDef {")
    h.append("    const char* id;  // the folder of config/ and the value of -Dmebet.mode=")
    h.append("    Level levels[static_cast<int>(Module::count_)];  // by Module")
    h.append("    Options opt;")
    h.append("    const JvmOptionDef* jvm_options;  // allowed JVM options: the common list and the mode's own;")
    h.append("    unsigned jvm_option_count;        // one row per option, per allowed value of an option that takes one")
    h.append("};")
    counts = {}
    for m in MODES:
        counts[m] = table(h, "JvmOptionDef", "kJvmOptions_" + m, [
            "{ %s, OptMatch::%s, OptValue::%s, %s }" % (
                c_str(text), match, "integer" if value == "int" else value, c_str(nxt) if nxt is not None else "nullptr")
            for text, match, value, nxt in jvm_options[m]])
    h.append("inline constexpr ModeDef kModes[] = {")
    for m in MODES:
        h.append("    { %s," % c_str(m))
        h.append("      {")
        for (mid, _, _), level in zip(modules, levels[m]):
            h.append("          Level::%s,  // %s" % (level, mid))
        h.append("      },")
        h.append("      {")
        for (name, ctype), v in zip(option_fields, option_values[m]):
            h.append("          %s,  // %s" % (("true" if v else "false") if ctype == "bool" else "%du" % v, name))
        h.append("      },")
        h.append("      kJvmOptions_%s, %d }," % (m, counts[m]))
    h.append("};")
    h.append("inline constexpr const char* kBuildKind = %s;" % c_str(a.kind))
    h.append("inline constexpr bool kTestBuild = %s;" % ("true" if a.kind in ("test", "devtest") else "false"))
    h.append("inline constexpr const char* kVersion = %s;" % c_str(a.version))
    # No commit here: this header is in most sources, and a value that changes with every commit made
    # each of them new to the compiler cache (CI). The commit is in the version resource (mebet_version.h).
    h.append("inline constexpr const char* kErrorsDsn = %s;" % c_str(rep["errors_dsn"]))
    h.append("inline constexpr const char* kReportsDsn = %s;" % c_str(rep["reports_dsn"]))
    for k, v in limits.items():
        if not isinstance(v, int) or v <= 0:
            fail("common/reporting.json limits.%s must be a positive int" % k)
        h.append("inline constexpr unsigned kLimit_%s = %du;" % (k, v))
    h.append("}  // namespace mebet::config")
    write(os.path.join(a.out, "mebet_config.hpp"), "\n".join(h) + "\n")

    t = []
    t.append("// Generated by tools/gen_config.py from config/. Do not edit.")
    t.append("#pragma once")
    t.append('#include "config.hpp"')
    t.append("namespace mebet::config {")
    for r in roots:
        t.append("inline constexpr unsigned char kRootDer_%s[] = { %s };" % (r["id"], bytes_init(r["der"])))
    t.append("inline constexpr RootDef kRoots[] = {")
    for r in roots:
        cls = "public_ca" if r["class"] == "public" else r["class"]
        t.append("    { %s, RootClass::%s, kRootDer_%s, sizeof(kRootDer_%s), { %s }, %s }," % (
            c_str(r["id"]), cls, r["id"], r["id"], bytes_init(r["sha256"]), c_str(r["name"])))
    t.append("};")
    trust_rows = []
    for m in MODES:
        d = trust[m]
        t.append("// ---- mode %s: the common lists and the mode's own (config/common, config/%s) ----" % (m, m))
        n_pubs = table(t, "PublisherDef", "kPublishers_" + m, [
            "{ %s, %s, %s, 0x%08xu, %s }" % (c_str(p["id"]), c_str(p["name"]), c_str(p["group"]), p["mask"],
                                            c_str(p["mpv"]) if p["mpv"] else "nullptr")
            for p in d["pubs"]])
        # Serial prefixes already seen per publisher (ТЗ §6 cert_observations): history only; a serial
        # outside this list is reported as a new certificate, never blocked.
        n_obs = table(t, "ObservationDef", "kObservations_" + m, [
            "{ %d, %s }" % (i, c_str(o)) for i, p in enumerate(d["pubs"]) for o in p["obs"]])
        n_signers = table(t, "SignerDef", "kSigners_" + m, [
            "{ %d, %s, %s, %s }" % (pi, c_str(cn), c_str(o), c_str(issuer) if issuer else "nullptr")
            for pi, cn, o, issuer in d["signers"]])
        n_deny = table(t, "DenyDef", "kDenylist_" + m, [
            "{ %s, DenyKind::%s, %s, %s, %s, { %s } }" % (
                c_str(did), kind, c_str(x) if x else "nullptr", c_str(y) if y else "nullptr",
                c_str(z) if z else "nullptr", bytes_init(sha) if sha else "0")
            for did, kind, x, y, z, sha in d["deny"]])
        # Native libraries trusted by SHA-256 for this target, sorted by size (lookup by size first).
        t.append("// Hash lists: %s" % ", ".join(d["lists"]))
        n_hashes = table(t, "HashDef", "kNativeHashes_" + m, [
            "{ %du, { %s }, %s }" % (size, bytes_init(digest), c_str(label))
            for (size, digest), label in d["hashes"]])
        trust_rows.append("{ kPublishers_%s, %d, kSigners_%s, %d, kObservations_%s, %d, kDenylist_%s, %d, "
                          "kNativeHashes_%s, %d }" % (m, n_pubs, m, n_signers, m, n_obs, m, n_deny, m, n_hashes))
    table(t, "TrustDef", "kTrust", trust_rows)
    t.append("// What may and what may not be loaded into this process: the lists of its mode.")
    t.append("inline const TrustDef& trust() { return kTrust[static_cast<int>(mode())]; }")
    t.append("}  // namespace mebet::config")
    write(os.path.join(a.out, "mebet_trust_data.hpp"), "\n".join(t) + "\n")

    game_lists = trust["game"]["lists"]
    missing = [p for p in ("classic", "modern") if p not in game_lists]
    if missing:
        print("gen_config: warning: no native hash list for profile(s) %s — their natives will be "
              "treated as unknown (ТЗ §6, run tools/snap_hashes.py)" % ", ".join(missing), file=sys.stderr)
    print("gen_config: errors channel %s, reports channel %s"
          % tuple(("on (DSN from %s)" % dsn_from[k]) if rep[k] else "off (no DSN)"
                  for k in ("errors_dsn", "reports_dsn")), file=sys.stderr)
    print("gen_config: %d modules, %d reasons, %d roots" % (len(modules), len(reasons), len(roots)), file=sys.stderr)
    for m in MODES:
        d = trust[m]
        differs = [mid for (mid, _, _), lv, base in zip(modules, levels[m], common_levels) if lv != base]
        print("gen_config: mode %s: %d JVM option rows, %d publishers (%d signers), %d denylist, %d hashes%s"
              % (m, len(jvm_options[m]), len(d["pubs"]), len(d["signers"]), len(d["deny"]), len(d["hashes"]),
                 (", levels of its own: " + ", ".join(differs)) if differs else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ConfigError as e:
        print("gen_config: error: %s" % e, file=sys.stderr)
        sys.exit(1)
