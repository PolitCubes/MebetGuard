#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
# One side of a Linux/macOS e2e job (ci.yml): SIDE=baseline runs the selected scenarios without the
# guard, SIDE=guarded the same scenarios through it — two steps, the second only after the first.
# Env: PYTEST (the pytest command), SELECT, SIDE, GUARD, EXTRA, JAVA_HOME; MEBET_RESULTS for the summary.
set -u
if [ "$SIDE" = baseline ]; then side=baseline; else side="not baseline"; fi
# shellcheck disable=SC2086  # PYTEST and EXTRA are word lists on purpose
$PYTEST tests/e2e -v -rP --no-header --no-skip -k "($SELECT) and $side" \
  --guard "$GUARD" --java "$JAVA_HOME" $EXTRA
code=$?
if [ "$code" -eq 5 ]; then  # nothing selected on this side: nothing to prove here, not a failure
  echo "::notice::no $SIDE tests selected for $SELECT"
  exit 0
fi
exit "$code"
