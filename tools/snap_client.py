#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""Snapshot the SHA-256 of every jar of a client profile: what the JVM runs as the game.

ТЗ §6 «Собранный список разрешённого»: the guard lets the JVM start only when every jar on the
classpath and every mod in <gameDir>/mods is one of the client's own (module client_files). This
tool walks a client folder as the launcher lays it out and writes one line per file:

    <sha256>  <size>  <path>

What it takes: the classpath of the profile (`libraries/` recursively and `minecraft.jar`), the
mods (`mods/` recursively: .jar, .zip, .litemod — what Forge and Fabric load from there) and the
resource and shader packs (each file of `resourcepacks/` and `shaderpacks/`; a folder pack is not
listed: zip it).

Usage:
    python3 tools/snap_client.py <client dir> <profile name> > config/client/<profile>.txt

Run it against the LaunchServer `updates/<profile>` folder — it has every optional mod, the copy on a
player's PC only the ones they turned on — after each client update, then rebuild and re-sign the
guard (a jar that is not listed closes the client with code 230).
"""
import datetime
import hashlib
import os
import sys

MOD_EXT = (".jar", ".zip", ".litemod")


def files(root, rel, exts):
    base = os.path.join(root, rel)
    if os.path.isfile(base):
        yield rel.replace(os.sep, "/")
        return
    for dirpath, _, names in os.walk(base):
        for n in names:
            if n.lower().endswith(exts):
                full = os.path.join(dirpath, n)
                yield os.path.relpath(full, root).replace(os.sep, "/")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, profile = sys.argv[1], sys.argv[2]
    if not os.path.isdir(root):
        sys.exit("no such folder: %s" % root)
    rows = set()
    paths = []
    for rel, exts in (("libraries", (".jar",)), ("minecraft.jar", (".jar",)), ("mods", MOD_EXT)):
        paths += list(files(root, rel, exts))
    # Resource and shader packs: each file of the two folders (the guard reads them as packs). A folder
    # there is an unpacked pack: nothing to list as one — zip it on the LaunchServer.
    for rel in ("resourcepacks", "shaderpacks"):
        base = os.path.join(root, rel)
        for n in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            if os.path.isdir(os.path.join(base, n)):
                print("warning: %s/%s is a folder pack: zip it, a folder is not listed" % (rel, n), file=sys.stderr)
            elif not (n.lower().endswith(".txt") or n.lower() in ("desktop.ini", "thumbs.db")):
                paths.append(rel + "/" + n)
    for path in paths:
            full = os.path.join(root, path)
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            rows.add((path, os.path.getsize(full), h.hexdigest()))
    # LF on every OS: the list is a build input and .gitattributes keeps text files LF.
    out = open(sys.stdout.fileno(), "w", encoding="utf-8", newline="\n", closefd=False)
    out.write("# profile: %s\n" % profile)
    out.write("# snapped: %s by tools/snap_client.py\n" % datetime.date.today().isoformat())
    out.write("# columns: sha256  size  path\n")
    for path, size, digest in sorted(rows):
        out.write("%s  %d  %s\n" % (digest, size, path))
    out.flush()


if __name__ == "__main__":
    main()
