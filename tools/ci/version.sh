#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
#
# The version of this CI run (CHANGELOG.md, «Версии»). Writes version=X.Y.Z and label=<label> to $GITHUB_OUTPUT
# (or stdout); the build jobs pass them to CMake as MEBET_VERSION / MEBET_VERSION_LABEL.
#
#   - The commit already carries a vX.Y.Z tag (a tag push, a rerun of a merge): that version.
#   - A push to master (a merged PR): the next version is tagged on this commit and pushed. Minor + 1 by default;
#     a PR labelled "patch" bumps the patch, "major" the major (and zeroes what follows). Two merges at once both
#     reach for the same number: the one whose tag push is refused fetches the tags and takes the next.
#   - Anything else (a pull request, a manual run): the latest tag, labelled X.Y.Z-dev.<commit>. Nothing is tagged.
#
# Needs: git with the full history and tags, gh (GH_TOKEN) for the merged PR's labels, contents: write to push a tag.
set -eu

out=${GITHUB_OUTPUT:-/dev/stdout}
emit() { printf 'version=%s\nlabel=%s\n' "$1" "$2" >> "$out"; echo "version $1, label $2"; }

git fetch -q --tags --force origin
latest() { git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1; }
own=$(git tag --points-at HEAD --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)
if [ -n "$own" ]; then
    emit "${own#v}" "${own#v}"
    exit 0
fi

sha=$(git rev-parse --short=8 HEAD)
if [ "${GITHUB_EVENT_NAME:-}" != push ] || [ "${GITHUB_REF:-}" != refs/heads/master ]; then
    base=$(latest)
    base=${base#v}
    [ -n "$base" ] || base=0.0.0
    emit "$base" "$base-dev.$sha"
    exit 0
fi

# A merge into master: which part to bump, from the labels of the PR this commit came from.
bump=minor
labels=$(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/pulls" --jq '.[0].labels[].name' 2>/dev/null || true)
pr=$(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/pulls" --jq '.[0] | "#\(.number) \(.title)"' 2>/dev/null || true)
case " $(echo $labels) " in
    *" major "*) bump=major ;;
    *" patch "*) bump=patch ;;
esac

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
for attempt in 1 2 3 4 5; do
    base=$(latest)
    [ -n "$base" ] || { echo "::error::no vX.Y.Z tag in the repository: tag the first version by hand (CHANGELOG.md, «Версии»)"; exit 1; }
    IFS=. read -r major minor patch <<EOF
${base#v}
EOF
    case $bump in
        major) next="$((major + 1)).0.0" ;;
        minor) next="$major.$((minor + 1)).0" ;;
        patch) next="$major.$minor.$((patch + 1))" ;;
    esac
    git tag -a "v$next" -m "v$next: ${pr:-$sha} ($bump)" HEAD
    if git push -q origin "refs/tags/v$next"; then
        echo "tagged v$next ($bump, after $base) on $sha"
        emit "$next" "$next"
        exit 0
    fi
    echo "v$next is taken (another merge at the same time?), attempt $attempt: fetching the tags again"
    git tag -d "v$next" > /dev/null
    git fetch -q --tags --force origin
    sleep 2
done
echo "::error::could not tag the next version after 5 attempts"
exit 1
