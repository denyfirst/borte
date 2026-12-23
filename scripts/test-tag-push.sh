#!/bin/sh
# Runs the two statements of docs/RELEASING.md that push a release tag, the dry
# run's and the release's, as they are written there (ADR 0013). A pushed tag
# stays for ever, so each pushes only from a checkout of this repository, by
# every address a push goes to, and only a tag on the commit GitHub's main is
# on at that moment, whatever the local main holds. Anywhere else, and where
# GitHub does not answer, it says STOP and pushes nothing.
#
#   sh scripts/test-tag-push.sh
#
# It needs Windows, where a release is tagged. Windows PowerShell gets each
# statement on its input, a line at a time, as its window does. Folders of this
# test stand in for GitHub, behind an ssh of its own, and what goes by https
# meets a proxy that is not there: nothing reaches a network.
set -eu
command -v cygpath >/dev/null 2>&1 || {
	echo 'tag push: skipped, it needs Windows PowerShell'
	exit 0
}
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
at=$(cygpath -m "${tmp}")

# No setting of the person who runs this, their signing key least of all.
: >"${tmp}/gitconfig"
export GIT_CONFIG_GLOBAL="${at}/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global user.name test
git config --global user.email test@example.invalid
git config --global init.defaultBranch main
git config --global http.proxy http://127.0.0.1:9
export GIT_TERMINAL_PROMPT=0

# What git runs in place of ssh: the program GitHub would run there, on the
# folder of that name.
cat >"${tmp}/ssh.sh" <<'EOF'
[ "$1" = git@github.com ] || exit 1
program=${2%% *} path=${2#*\'}
path=${path%\'}
exec git "${program#git-}" "${HUB}/${path#/}"
EOF
export HUB="${at}/hub" GIT_SSH_VARIANT=simple GIT_SSH_COMMAND="sh '${at}/ssh.sh'"

# Each statement, whole, from its first line to its last.
tr -d '\r' <"${here}/docs/RELEASING.md" |
	awk -v out="${tmp}/push" '/^if \("\$\(git remote get-url/ { on = 1; n++ } on { print >(out n) } /^} else { git push/ { on = 0 }'
dry=$(sed -n 's/^} else { git push origin \(v[0-9.]*-rc[0-9]*\) }$/\1/p' "${tmp}/push1" 2>/dev/null || true)
release=$(sed -n 's/^} else { git push origin \(v[0-9.]*\) }$/\1/p' "${tmp}/push2" 2>/dev/null || true)
# The two are the same but for the tag, so what is tried on one holds for both.
[ -n "${dry}" ] && [ -n "${release}" ] && [ ! -e "${tmp}/push3" ] &&
	[ "$(sed "s/${dry}/${release}/g" "${tmp}/push1")" = "$(cat "${tmp}/push2")" ] &&
	[ "$(grep -c 'git push' "${here}/docs/RELEASING.md")" = 2 ] || {
	echo 'tag push: docs/RELEASING.md does not push a tag by two like statements, the dry run'"'"'s and the release'"'"'s' >&2
	exit 1
}

for name in denyfirst/borte denyfirst/porch-action denyfirst/borte-site someone/borte; do
	git init -q --bare "${tmp}/hub/${name}.git"
done
hub="${tmp}/hub"
ours=git@github.com:denyfirst/borte.git
work="${tmp}/work"
git init -q "${work}"
cd "${work}"
git commit -q --allow-empty -m 'the release'
git tag -a -m earlier earlier
git remote add origin "${ours}"
git push -q origin main

failed=0
try() { # $1 the statement, $2 its tag, $3 what, [$4 what it says when it stops]
	(cat "${tmp}/$1" && echo) | powershell.exe -NoProfile -NonInteractive -Command - >"${tmp}/out" 2>&1 || true
	there=$(for r in "${hub}"/*/*.git; do git -C "${r}" tag; done)
	if [ -z "${4-}" ]; then
		[ "$(git -C "${hub}/denyfirst/borte.git" tag)" = "${there}" ] && [ "${there}" = "$2" ] && ! grep -q STOP "${tmp}/out"
	else
		[ -z "${there}" ] && grep -qF -- "STOP: $4" "${tmp}/out"
	fi && echo "ok    $3" || {
		echo "WRONG: $3"
		sed 's/^/      /' "${tmp}/out"
		failed=1
	}
	for r in "${hub}"/*/*.git; do git -C "${r}" tag -d "$2" >/dev/null 2>&1 || true; done
}
elsewhere="this is not borte's repository"
another="is not on the commit GitHub's main is on"

git tag -a -m dry "${dry}"
git tag -a -m release "${release}"
try push1 "${dry}" 'the dry run pushes its tag from this repository'
try push2 "${release}" 'the release pushes its tag from this repository'
git remote set-url origin ssh://git@github.com/denyfirst/borte
try push2 "${release}" 'and by the other way to write its address'
git remote set-url origin https://github.com/denyfirst/borte.git
try push2 "${release}" 'an https address is taken for its own, and stops where nobody answers' "${release} ${another}"
for other in git@github.com:denyfirst/porch-action.git git@github.com:denyfirst/borte-site.git \
	git@github.com:someone/borte.git https://github.com/someone/denyfirst/borte \
	https://github.com.example.net/denyfirst/borte.git "${at}/hub/denyfirst/borte.git"; do
	git remote set-url origin "${other}"
	try push2 "${release}" "no release tag goes to ${other#"${at}/"}" "${elsewhere}"
done
try push1 "${dry}" 'nor does a dry run'"'"'s' "${elsewhere}"
git remote set-url origin "${ours}"
git remote set-url --push origin git@github.com:denyfirst/porch-action.git
try push2 "${release}" 'nor to another address that only a push takes' "${elsewhere}"
git remote set-url --push origin "${ours}"
git remote set-url --add --push origin git@github.com:denyfirst/porch-action.git
try push2 "${release}" 'nor to two at once' "${elsewhere}"
git remote remove origin
try push2 "${release}" 'nor from a folder with no address' "${elsewhere}"
git remote add origin "${ours}"

mv "${hub}/denyfirst/borte.git" "${tmp}/away.git"
try push2 "${release}" 'nor where the repository does not answer' "${release} ${another}"
mv "${tmp}/away.git" "${hub}/denyfirst/borte.git"

# GitHub's main moves on, and the main here does not know.
git commit -q --allow-empty -m 'somebody else merges'
git push -q origin main
git reset -q --hard HEAD~1
git update-ref refs/remotes/origin/main HEAD
try push2 "${release}" 'a tag stays here when main has moved on over there' "${release} ${another}"
try push1 "${dry}" 'and so does a dry run'"'"'s' "${dry} ${another}"

git merge -q --ff-only "$(git -C "${hub}/denyfirst/borte.git" rev-parse main)"
try push2 "${release}" 'and one that was there already, on an older commit' "${release} ${another}"
git tag -d "${release}" "${dry}" >/dev/null
try push2 "${release}" 'and nothing is pushed where the tag was not made' "${release} ${another}"

# Made on main by mistake, and never pushed: the main here holds it.
git commit -q --allow-empty -m 'meant for a branch'
git tag -a -m release "${release}"
git tag -a -m dry "${dry}"
try push2 "${release}" 'nor is one on a commit only the main here holds' "${release} ${another}"
try push1 "${dry}" 'nor is a dry run'"'"'s' "${dry} ${another}"

[ "${failed}" -eq 0 ] || {
	echo 'tag push: it did something wrong' >&2
	exit 1
}
echo "A release tag goes only to its own repository, on the commit GitHub's main is on."
