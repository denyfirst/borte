#!/bin/sh
# Checks that a release tag is one the maintainer made, before anything is
# built from it or signed for it (ADR 0013):
#
#   - its name is a release, vX.Y.Z, or a candidate for one, vX.Y.Z-rcN;
#   - it is an annotated tag, and the tag object carries that same name, so a
#     signed tag made for one release cannot be pushed again under another;
#   - its signature verifies against .github/commit-signers as the default
#     branch has it, the keys every commit on that branch is checked against;
#   - its commit is in the default branch's history, so a release is cut
#     from what was reviewed and merged, never from a side branch;
#   - a release, not a candidate, is the one its own install and verify lines
#     name, so what a person pastes from its pages is this release.
#
#   sh scripts/check-release-tag.sh TAG MAIN
#
# TAG is the tag's name; refs/tags/TAG has to be here. MAIN is a ref to the
# default branch that the caller has fetched with its history. The release
# workflows run the default branch's copy, in a job that holds no token;
# release.ps1 runs the tag's own, so nothing of the default branch runs on
# the machine that holds the key.
set -eu
# Git for Windows' bash rewrites an argument such as rev:path as a Windows
# path list before git sees it. release.ps1 runs this there.
MSYS_NO_PATHCONV=1
export MSYS_NO_PATHCONV

refuse() {
	printf 'release tag refused: %s\n' "$1" >&2
	exit 1
}
[ "$#" = 2 ] || {
	echo "usage: $0 TAG MAIN" >&2
	exit 2
}
tag=$1 main=$2

# Only these characters, so no newline, space or shell character reaches the
# pattern below or any command after it.
case "${tag}" in
'' | *[!A-Za-z0-9.-]*) refuse 'give the tag as vX.Y.Z or vX.Y.Z-rcN' ;;
esac
printf '%s\n' "${tag}" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?' ||
	refuse "${tag} is neither vX.Y.Z nor vX.Y.Z-rcN"

ref="refs/tags/${tag}"
git rev-parse --verify --quiet "${ref}" >/dev/null ||
	refuse "there is no tag ${tag} here"
[ "$(git cat-file -t "${ref}")" = tag ] ||
	refuse "${tag} is not an annotated tag here, and only an annotated tag carries a signature"
named=$(git cat-file tag "${ref}" | sed -n '/^$/q;s/^tag //p')
[ "${named}" = "${tag}" ] ||
	refuse "${ref} holds the tag object made for ${named:-no name}, not for ${tag}"

git rev-parse --verify --quiet "${main}^{commit}" >/dev/null ||
	refuse "${main} is not a commit here: fetch the default branch first"
work="$(git rev-parse --absolute-git-dir)/release-tag-check.$$"
mkdir "${work}"
trap 'rm -rf "${work}"' EXIT
git show "${main}:.github/commit-signers" >"${work}/signers" 2>/dev/null ||
	refuse "${main} has no .github/commit-signers"
[ -s "${work}/signers" ] || refuse "${main}'s .github/commit-signers is empty"
if ! git -c gpg.ssh.allowedSignersFile="${work}/signers" verify-tag "${ref}" >"${work}/out" 2>&1; then
	sed 's/^/  /' "${work}/out" >&2
	refuse "${tag} is not signed by a key in ${main}'s .github/commit-signers"
fi
good=$(grep '^Good "git" signature for ' "${work}/out" || true)
[ -n "${good}" ] || refuse "${tag} verified without the signature line expected of an SSH signature"

commit=$(git rev-parse "${ref}^{commit}")
git merge-base --is-ancestor "${commit}" "${main}" ||
	refuse "${tag} is on ${commit}, which is not in ${main}'s history: a release is cut from the default branch"

# Pasted as they stand: a page that still names another release, or none,
# would hand a person an older one or nothing.
case "${tag}" in
*-rc*) ;;
*)
	for page in docs/INSTALL.md docs/VERIFY.md; do
		lines=$(git show "${commit}:${page}" 2>/dev/null | tr -d '\r' | sed -n 's/^V=//p' | LC_ALL=C sort -u)
		[ "${lines}" = "${tag}" ] ||
			refuse "${tag}'s own ${page} does not set V=${tag} in its lines, and nothing else"
	done
	;;
esac

printf 'release tag %s: annotated, named %s, on %s, which %s holds\n  %s\n' \
	"${tag}" "${tag}" "${commit}" "${main}" "${good}"
