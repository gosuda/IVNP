#!/usr/bin/env bash
# Extracts release notes for TAG into OUTPUT.
# Prefers curated docs/releases/<TAG>.md and falls back to the matching
# "## [<TAG>]" (or "## [<ver>]") section in CHANGELOG.md. On dry runs
# (TAG="dryrun"), reads the first version section in CHANGELOG.md.
# Rewrites relative Markdown links to point at COMMIT_SHA on GitHub.
set -euo pipefail

readonly tag=${1:?usage: extract-release-notes.sh TAG REPO_FULL COMMIT_SHA OUTPUT}
readonly repo_full=${2:?usage: extract-release-notes.sh TAG REPO_FULL COMMIT_SHA OUTPUT}
readonly commit_sha=${3:?usage: extract-release-notes.sh TAG REPO_FULL COMMIT_SHA OUTPUT}
readonly output=${4:?usage: extract-release-notes.sh TAG REPO_FULL COMMIT_SHA OUTPUT}

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
curated="${repo_root}/docs/releases/${tag}.md"
changelog="${repo_root}/CHANGELOG.md"

mkdir -p -- "$(dirname -- "$output")"
tmp_notes=$(mktemp "${TMPDIR:-/tmp}/ivnp-notes.XXXXXX")
cleanup() {
	rm -f -- "$tmp_notes"
}
trap cleanup EXIT

if [[ "$tag" != "dryrun" && -f "$curated" ]]; then
	cp -- "$curated" "$tmp_notes"
else
	if [[ ! -f "$changelog" ]]; then
		printf 'missing %s\n' "$changelog" >&2
		exit 1
	fi
	if [[ "$tag" == "dryrun" ]]; then
		awk '
			/^## \[/ && $0 !~ /^## \[Unreleased\]/ { found = 1; next }
			found && /^## / { exit }
			found { print }
			END { if (!found) exit 1 }
		' "$changelog" >"$tmp_notes"
	else
		ver="${tag#v}"
		awk -v h1="## [${tag}]" -v h2="## [${ver}]" '
			index($0, h1) == 1 || index($0, h2) == 1 { found = 1; next }
			found && /^## / { exit }
			found { print }
			END { if (!found) exit 1 }
		' "$changelog" >"$tmp_notes"
	fi
fi

# Rewrite relative Markdown links so they resolve against the built commit on GitHub.
sed -E "s#\]\(([^#):][^):]*)\)#](https://github.com/${repo_full}/blob/${commit_sha}/\1)#g" \
	"$tmp_notes" >"$output"

if [[ ! -s "$output" ]]; then
	printf 'extracted release notes for %s are empty\n' "$tag" >&2
	exit 1
fi
