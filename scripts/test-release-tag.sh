#!/bin/sh
# Runs scripts/check-release-tag.sh against tags in a throwaway repository,
# signed with throwaway keys: a release tag and a candidate the maintainer
# signed on the default branch pass, and each other kind of tag is refused
# with its own reason, so a check that stopped working cannot hide behind
# another.
#
#   sh scripts/test-release-tag.sh
#
# Git runs with no global or system configuration, and gpg with a keyring of
# its own, so no key or setting of the machine's own is used.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
check="${here}/check-release-tag.sh"
tmp=$(mktemp -d)
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "${tmp}"' EXIT
# Git for Windows takes C:/ paths and rewrites rev:path arguments otherwise.
if command -v cygpath >/dev/null 2>&1; then tmp=$(cygpath -m "${tmp}"); fi
MSYS_NO_PATHCONV=1
export MSYS_NO_PATHCONV
: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
# Git Bash's gpg reads only its own form of a path, and some shells hand
# git.exe, and so gpg, the Windows form instead. The wrapper, which the test
# repository names as its gpg, says the home in gpg's own form either way.
GNUPGHOME="${tmp}/gnupg"
if command -v cygpath >/dev/null 2>&1; then GNUPGHOME=$(cygpath -u "${GNUPGHOME}"); fi
export GNUPGHOME
mkdir "${GNUPGHOME}"
chmod 700 "${GNUPGHOME}" 2>/dev/null || true
printf '#!/bin/sh\nGNUPGHOME='"'"'%s'"'"' exec gpg "$@"\n' "${GNUPGHOME}" >"${tmp}/gpg"
chmod +x "${tmp}/gpg"

for k in maintainer stranger filekey; do ssh-keygen -q -t ed25519 -N '' -C "${k}" -f "${tmp}/${k}"; done
# A PGP key the machine's own gpg trusts fully, as its owner's key would be.
gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
	--quick-gen-key 'Maintainer <maintainer@example.invalid>' ed25519 sign never 2>/dev/null
pgp=$(gpg --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '/^fpr/ { print $10; exit }')
repo="${tmp}/repo"
git init -q "${repo}"
cd "${repo}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config tag.gpgsign false
git config gpg.format ssh
git config gpg.program "${tmp}/gpg"
git checkout -q -b main

commit() { # $1 message; commits whatever is staged, or nothing
	git commit -q --allow-empty -m "$1"
}
signers() { # the keys .github/commit-signers trusts, by name
	mkdir -p .github
	: >.github/commit-signers
	for k in "$@"; do
		case "${k}" in
		filekey) printf 'maintainer@example.invalid namespaces="file" %s\n' "$(cut -d' ' -f1,2 "${tmp}/${k}.pub")" ;;
		*) printf 'maintainer@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/${k}.pub")" ;;
		esac >>.github/commit-signers
	done
	git add .github/commit-signers
}
signed() { # $1 key, $2 tag, [$3 commit]
	git -c user.signingkey="${tmp}/$1" tag -s -m "$2" "$2" "${3:-HEAD}"
}

pages() { # $1 the release INSTALL.md's two blocks name, $2 the one VERIFY.md names
	mkdir -p docs
	printf 'Paste:\nV=%s\nand:\nV=%s\n' "$1" "${3-$1}" >docs/INSTALL.md
	printf 'V=%s\n' "$2" >docs/VERIFY.md
	git add docs
}

commit 'before any signers'
before=$(git rev-parse HEAD)
signers maintainer
pages v1.0.0 v1.0.0
commit 'the maintainer signs'
signed maintainer v1.0.0
signed maintainer v1.0.1-rc1
# Releases whose pages name another one, in one place or in none.
pages v1.1.0 v1.0.0
commit 'VERIFY.md still names the release before'
signed maintainer v1.1.0
pages v1.1.1 v1.1.1 v1.1.0
commit "INSTALL.md's second block still names the release before"
signed maintainer v1.1.1
pages vX.Y.Z v1.1.2
commit 'INSTALL.md names no release yet'
signed maintainer v1.1.2
git rm -q docs/INSTALL.md
commit 'no INSTALL.md'
signed maintainer v1.1.3
pages v1.1.4 v1.1.4
commit 'the pages name the next release'
signed maintainer v1.1.4
git tag v1.0.2
git tag -a -m 'not signed' v1.0.3
signed stranger v1.0.4
signed filekey v1.0.5
git update-ref refs/tags/v1.0.6 "$(git rev-parse refs/tags/v1.0.0)"
# Signed with PGP: git verify-tag asks gpg, which says it is good, and never
# reads the allowed signers at all.
git -c gpg.format=openpgp -c user.signingkey="${pgp}" tag -s -m v1.0.9 v1.0.9
# A key the tag's own commit trusts, which the default branch no longer does.
signers maintainer stranger
commit 'a stranger is trusted for a while'
signed stranger v1.0.7
signers maintainer
commit 'and no longer'
# A side branch, never merged.
git checkout -q -b side
commit 'on a side branch'
signed maintainer v1.0.8
# A default branch whose .github/commit-signers is there, but empty.
git checkout -q main
git checkout -q -b emptied
signers
commit 'nobody signs'
emptied=$(git rev-parse HEAD)
git checkout -q main
main=$(git rev-parse HEAD)

failed=0
passes() {
	if out=$(sh "${check}" "$1" "${2:-${main}}" 2>&1) && printf '%s\n' "${out}" | grep -q '^  Good "git" signature for maintainer@example.invalid'; then
		echo "ok    passes: $1"
	else
		echo "WRONG: refused $1"
		printf '%s\n' "${out}" | sed 's/^/      /'
		failed=1
	fi
}
refused() { # $1 tag, $2 what, $3 the reason it has to give, [$4 main]
	if out=$(sh "${check}" "$1" "${4:-${main}}" 2>&1); then
		echo "WRONG: passed $2"
		failed=1
	elif ! printf '%s\n' "${out}" | grep -qF -- "$3"; then
		echo "WRONG: refused $2, but not because: $3"
		printf '%s\n' "${out}" | sed 's/^/      /'
		failed=1
	else
		echo "ok    refused: $2"
	fi
}

passes v1.0.0
passes v1.0.1-rc1
passes v1.1.4
refused v1.1.0 'a release its verify page does not name' "v1.1.0's own docs/VERIFY.md does not set V=v1.1.0"
refused v1.1.1 'a release one of its install blocks does not name' "v1.1.1's own docs/INSTALL.md does not set V=v1.1.1"
refused v1.1.2 'a release whose install page names none' "v1.1.2's own docs/INSTALL.md does not set V=v1.1.2"
refused v1.1.3 'a release without an install page' "v1.1.3's own docs/INSTALL.md does not set V=v1.1.3"
refused v1.0.2 'a lightweight tag' 'not an annotated tag'
refused v1.0.3 'an annotated tag nobody signed' 'not signed by a key in'
refused v1.0.4 'a tag signed by a key nobody trusts' 'not signed by a key in'
refused v1.0.5 'a tag signed by a key trusted only for files' 'not signed by a key in'
refused v1.0.6 "a signed tag pushed again under another name" 'made for v1.0.0, not for v1.0.6'
refused v1.0.9 "a tag signed with PGP by a key the machine's gpg trusts" 'expected of an SSH signature'
refused v1.0.7 "a tag signed by a key the default branch no longer trusts" 'not signed by a key in'
refused v1.0.8 'a signed tag on a side branch' "not in ${main}'s history"
refused v9.9.9 'a tag that is not there' 'there is no tag v9.9.9'
refused v1.0.0 "a default branch without .github/commit-signers" 'has no .github/commit-signers' "${before}"
refused v1.0.0 "a default branch whose .github/commit-signers is empty" 'commit-signers is empty' "${emptied}"
refused v1.0.0 'a default branch that is not a commit here' 'is not a commit here' 'refs/heads/nothing'
for bad in v1.0 v1.0.0-beta1 'v1.0.0;id' 'v1.0.0 ' "$(printf 'v1.0.0\nv1.0.0')" ''; do
	refused "${bad}" "the name '${bad}'" 'vX.Y.Z'
done

[ "${failed}" -eq 0 ] || {
	echo 'check-release-tag.sh did something wrong' >&2
	exit 1
}
echo 'check-release-tag.sh passed the maintainer'"'"'s release tags and refused every other.'
