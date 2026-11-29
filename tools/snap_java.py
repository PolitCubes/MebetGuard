#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""Snapshot the SHA-256 of every file of a client Java runtime that is not a code image.

The java_files module (ТЗ §6): lib/modules holds every class of the JDK, java.base included; a patched
one, a class archive (classes.jsa) put next to jvm.dll, an edited jvm.cfg or conf/security/java.security
change the JDK's own code past every check inside the JVM. The DLLs and EXEs are the load gate's (the
Java vendor's signature), license texts run nothing. One line per file:

    <sha256>  <size>  <os>/<arch>  <path>

Usage:
    python3 tools/snap_java.py <java dir> <os>/<arch> > config/java/<os>-<arch>.txt

<os>/<arch> as in config/hashes: mustdie/x86-64, mustdie/x86, mustdie/arm64, linux/x86-64, …
Run it against every Java the LaunchServer hands out (updates/java25-windows-amd64 …) after each Java
update, then rebuild and re-sign the guard: a file of an unlisted Java closes the client with 231.
"""
import datetime
import hashlib
import os
import sys

SKIP_EXT = (".dll", ".exe")


def main():
    if len(sys.argv) != 3 or "/" not in sys.argv[2]:
        sys.exit(__doc__)
    root, plat = sys.argv[1], sys.argv[2]
    if not os.path.isfile(os.path.join(root, "lib", "modules")):
        sys.exit("not a Java runtime (no lib/modules): %s" % root)
    rows = []
    for dirpath, dirs, names in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == "legal" or rel_dir.startswith("legal" + os.sep):
            dirs[:] = []
            continue
        for n in names:
            if n.lower().endswith(SKIP_EXT):
                continue
            full = os.path.join(dirpath, n)
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            rows.append((os.path.relpath(full, root).replace(os.sep, "/"), os.path.getsize(full), h.hexdigest()))
    # LF on every OS: the list is a build input and .gitattributes keeps text files LF.
    out = open(sys.stdout.fileno(), "w", encoding="utf-8", newline="\n", closefd=False)
    out.write("# java: %s\n" % os.path.basename(os.path.abspath(root)))
    out.write("# snapped: %s by tools/snap_java.py\n" % datetime.date.today().isoformat())
    out.write("# columns: sha256  size  os/arch  path\n")
    for path, size, digest in sorted(rows):
        out.write("%s  %d  %s  %s\n" % (digest, size, plat, path))
    out.flush()


if __name__ == "__main__":
    main()
