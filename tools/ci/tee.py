#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""Run a command; its output (stdout and stderr together) is shown as it comes and also written to a file.

    tee.py <log file> <command> [args...]

The e2e tests' own log, kept even when the job's is not: a job killed for its time lost its whole log
once. Bytes as they come, untouched (the verdict lines are UTF-8), on every OS the same — no shell's
pipe and its encodings in between. The exit code is the command's.
"""
import subprocess
import sys


def main():
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    log, cmd = sys.argv[1], sys.argv[2:]
    out = sys.stdout.buffer
    with open(log, "ab") as f:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        while True:
            chunk = p.stdout.read1(65536)  # what is there now: the log follows the tests as they end
            if not chunk:
                break
            out.write(chunk)
            out.flush()
            f.write(chunk)
            f.flush()
        return p.wait()


if __name__ == "__main__":
    sys.exit(main())
