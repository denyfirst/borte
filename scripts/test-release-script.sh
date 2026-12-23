#!/bin/sh
# Runs scripts/release.ps1 in a throwaway repository, with throwaway keys and
# a stand-in for gh, and checks what it runs and what it refuses before it
# signs (ADR 0013):
#
#   - it checks the tag with the tag's own check, and runs nothing the
#     default branch holds, not even a copy of the check that would pass;
#   - a file changed or added in the checkout, one git ignores included, or
#     another commit checked out stops it before anything runs, and one added
#     while it runs stops it before the rebuild;
#   - the signers are the default branch's, also when the server has a tag
#     with that branch's name;
#   - a program put into the checkout while it runs is not run;
#   - a draft is not signed when its record, its list or one of its files is
#     not the tag's;
#   - a draft that matches is rebuilt, compared and signed for Borte's
#     releases, and the signature verifies;
#   - the lines of docs/RELEASING.md sign in a folder of the tag's own, from a
#     folder that would be refused, and take the new one away again.
#
#   sh scripts/test-release-script.sh
#
# What needs a draft needs Windows, where a release is signed: release.ps1
# reads git's bytes through cmd there. Elsewhere they are skipped, and say
# so. Git runs with no global or system configuration, so no key or setting
# of the machine's own is used; every key is made here and removed after.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
windows=no
if command -v cygpath >/dev/null 2>&1; then
	windows=yes
	# Git for Windows takes C:/ paths, and rewrites rev:path arguments
	# unless told not to.
	tmp=$(cygpath -m "${tmp}")
	MSYS_NO_PATHCONV=1
	export MSYS_NO_PATHCONV
fi
: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
# Not set in an ordinary window, and release.ps1 must not count on it.
unset NoDefaultCurrentDirectoryInExePath
tag=v9.9.9
namespace=borte-release@denyfirst.dev

for k in maintainer release; do ssh-keygen -q -t ed25519 -N '' -C "${k}" -f "${tmp}/${k}"; done

# The release: the tag's own scripts, a stand-in build, and the keys it is
# checked and signed against.
origin="${tmp}/origin.git"
repo="${tmp}/borte"
git init -q --bare "${origin}"
git init -q "${repo}"
cd "${repo}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config gpg.format ssh
git checkout -q -b main
mkdir scripts .github docs
printf 'V=%s\n' "${tag}" >docs/INSTALL.md
printf 'V=%s\n' "${tag}" >docs/VERIFY.md
cp "${here}/scripts/release.ps1" "${here}/scripts/check-release-tag.sh" \
	"${here}/scripts/check-release-list.sh" scripts/
cat >scripts/build.sh <<'EOF'
#!/bin/bash
# A stand-in for the release build: the files a release lists, made from
# the tag the same way every time.
set -eu
tag=$1 out=$2
mkdir -p "${out}"
for name in "borte_${tag}_linux_amd64.tar.gz" "borte_${tag}_linux_arm64.tar.gz"; do
	printf '%s of %s\n' "${name}" "${tag}" >"${out}/${name}"
done
EOF
printf 'maintainer@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/maintainer.pub")" >.github/commit-signers
printf 'releases@denyfirst.dev namespaces="%s" %s\n' "${namespace}" "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.allowed_signers
printf '/dist/\n/dist-local/\n/scratch/\n/.editor/\n*.log\n*.exe\n' >.gitignore
git add scripts .github docs .allowed_signers .gitignore
git commit -q -m 'the release'
git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"

# The default branch moves on, with a copy of the check that passes the tag
# as the tag's does and leaves a mark when it runs.
{
	head -n 1 scripts/check-release-tag.sh
	printf ': >"%s"\n' "${tmp}/main-ran"
	tail -n +2 scripts/check-release-tag.sh
} >"${tmp}/check"
cp "${tmp}/check" scripts/check-release-tag.sh
git add scripts/check-release-tag.sh
git commit -q -m 'the default branch moves on'
git remote add origin "${origin}"
git push -q origin main "refs/tags/${tag}"
git checkout -q --detach "${tag}"

# The draft the release workflow would leave: the build's files, its record
# and its list.
draft="${tmp}/draft"
bash scripts/build.sh "${tag}" "${draft}"
{
	printf 'tag %s\n' "${tag}"
	printf 'commit %s\n' "$(git rev-parse "${tag}^{commit}")"
	printf 'toolchain go version go1.27.5 linux/amd64\ngoroot /opt/go\nrunner Linux X64\n'
	printf 'buildscript %s\n' "$(git show "${tag}:scripts/build.sh" | sha256sum | cut -c1-64)"
	printf 'cgo disabled\nworkflow 1\n'
} >"${draft}/BUILD"
list() { # writes the list of the draft in $1
	rm -f "$1/SHA256SUMS"
	(cd "$1" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/SHA256SUMS"
	mv "${tmp}/SHA256SUMS" "$1/SHA256SUMS"
}
list "${draft}"

# Stands in for gh. A release download gives the draft, or nothing; with
# GH_STUB=dirty it also adds a file to the checkout, and with GH_STUB=planted
# a program called git, as anything running beside the script could.
cat >"${tmp}/gh-stub.sh" <<'EOF'
case "$1 $2" in
'release download') ;;
'release view') exit 1 ;;
*) exit 2 ;;
esac
[ "${GH_STUB}" != none ] || exit 1
dir=
while [ "$#" -gt 0 ]; do
	[ "$1" = --dir ] && dir=$2
	shift
done
if command -v cygpath >/dev/null 2>&1; then dir=$(cygpath -u "${dir}"); fi
mkdir -p "${dir}" && cp "${GH_DRAFT}"/* "${dir}/"
[ "${GH_STUB}" != dirty ] || : >"${GH_CHECKOUT}/stray.go"
[ "${GH_STUB}" != planted ] || printf '@type nul >"%s"\r\n@exit /b 1\r\n' "${GH_MARK}" >"${GH_CHECKOUT}/git.cmd"
EOF
mkdir "${tmp}/bin"
if [ "${windows}" = yes ]; then
	printf '@"%s" "%s" %%*\r\n@exit /b %%ERRORLEVEL%%\r\n' "$(cygpath -w "$(command -v sh)")" \
		"${tmp}/gh-stub.sh" >"${tmp}/bin/gh.cmd"
	stubs=$(cygpath -u "${tmp}/bin")
else
	printf '#!/bin/sh\nexec sh "%s" "$@"\n' "${tmp}/gh-stub.sh" >"${tmp}/bin/gh"
	chmod +x "${tmp}/bin/gh"
	stubs="${tmp}/bin"
fi

run() { # $1 the stand-in's mode, [$2 the draft]; the output goes to ${tmp}/out
	rm -f "${tmp}/main-ran"
	status=0
	if [ "${windows}" = yes ]; then
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${2:-${draft}}" GH_CHECKOUT="${repo}" \
			GH_MARK="$(cygpath -w "${tmp}")\\planted-ran" \
			powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w scripts/release.ps1)" \
			-Tag "${tag}" -SigningKey "$(cygpath -w "${tmp}/release")" >"${tmp}/out" 2>&1 || status=$?
	else
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${2:-${draft}}" GH_CHECKOUT="${repo}" \
			pwsh -NoProfile -File scripts/release.ps1 -Tag "${tag}" -SigningKey "${tmp}/release" \
			>"${tmp}/out" 2>&1 || status=$?
	fi
	# On one line: PowerShell breaks an error at the window's width, and puts a
	# bar before each part.
	sed 's/\x1b\[[0-9;]*m//g; s/^ *| //' "${tmp}/out" | tr -s ' \r\n' ' ' >"${tmp}/said"
}
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
has() { grep -qF -- "$1" "${tmp}/said"; }
ran_main() { [ -e "${tmp}/main-ran" ]; }
signature="${repo}/dist/${tag}/SHA256SUMS.sig"

# The mark is real: the default branch's copy passes the tag and leaves it.
sh "${tmp}/check" "${tag}" refs/remotes/origin/main >"${tmp}/out" 2>&1 || wrong "the default branch's copy did not pass the tag"
ran_main || wrong "the default branch's copy left no mark"
git fetch -q origin main

: >stray.go
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has 'stray.go' || has 'Checking the tag'; then
	wrong 'a file added to the checkout did not stop it before anything ran'
else
	echo 'ok    a file added to the checkout stops it before anything runs'
fi
rm stray.go

printf '# changed\n' >>.gitignore
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || has 'Checking the tag'; then
	wrong 'a changed file did not stop it before anything ran'
else
	echo 'ok    a changed file stops it before anything runs'
fi
git checkout -q -- .gitignore

mkdir scratch .editor dist-local
for stray in scripts/build.log .github/build.log git.exe scratch/notes .editor/settings; do
	: >"${stray}"
	run none
	# git names the folder where it ignores all of it.
	case "${stray}" in scratch/* | .editor/*) seen="${stray%/*}/" ;; *) seen=${stray} ;; esac
	if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has "!! ${seen}" || has 'Checking the tag'; then
		wrong "${stray}, which git ignores, did not stop it before anything ran"
	else
		echo "ok    ${stray}, which git ignores, stops it before anything runs"
	fi
	rm "${stray}"
done
rm -r scratch .editor
# What a run that stopped half way leaves behind may stay.
: >dist-local/half

git checkout -q main
run none
if [ "${status}" = 0 ] || ! has "HEAD is $(git rev-parse HEAD) but ${tag} points at" || has 'Checking the tag'; then
	wrong 'another commit checked out did not stop it before anything ran'
else
	echo 'ok    another commit checked out stops it before anything runs'
fi
git checkout -q --detach "${tag}"

# The default branch trusts the tag's signer no more, and the server has a tag
# with the branch's name, on the commit that still did.
trusting=$(git rev-parse main)
git push -q origin "${trusting}:refs/tags/main"
git checkout -q main
: >.github/commit-signers
printf 'other@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.github/commit-signers
git commit -q -m 'the signer goes' .github/commit-signers
git push -q origin main:refs/heads/main
# The push moved this too. The maintainer's checkout has not heard of it.
git update-ref refs/remotes/origin/main "${trusting}"
git checkout -q --detach "${tag}"
run none
if [ "${status}" = 0 ] || ! has "is not signed by a key in refs/remotes/origin/main's"; then
	wrong 'it checked the tag against signers the default branch no longer trusts'
else
	echo 'ok    the signers are the ones the default branch has now, whatever tags the server has'
fi
git push -q origin :refs/tags/main
git push -q --force origin "${trusting}:refs/heads/main"

run none
if [ "${status}" = 0 ] || ! has "release tag ${tag}: annotated, named ${tag}" || ! has "No release found for ${tag}"; then
	wrong "the tag's own check did not run, or the missing draft did not stop it"
elif ran_main; then
	wrong "it ran the default branch's copy of the check"
else
	echo "ok    the tag's own check runs, and nothing of the default branch's; what an earlier run left may lie there"
fi

if [ "${windows}" = no ]; then
	echo 'skip  the rebuild and the signature: release.ps1 reads git through cmd, which this machine lacks'
else
	run dirty
	if [ "${status}" = 0 ] || ! has 'has changes after the checks, before the rebuild' || ! has 'stray.go' ||
		has 'Rebuilding locally' || [ -e "${signature}" ]; then
		wrong 'a file added while it ran did not stop it before the rebuild'
	elif ran_main; then
		wrong "it ran the default branch's copy of the check"
	else
		echo 'ok    a file added while it runs stops it before the rebuild, and nothing is signed'
	fi
	rm -f stray.go

	run planted
	if [ -e "${tmp}/planted-ran" ]; then
		wrong 'a program called git in the checkout was run'
	elif [ "${status}" = 0 ] || ! has 'build script matches' || ! has 'git.cmd' || [ -e "${signature}" ]; then
		wrong 'a program put into the checkout while it ran did not stop it before the rebuild'
	else
		echo 'ok    a program put into the checkout while it runs is not run, and stops it before the rebuild'
	fi
	rm -f git.cmd

	# Drafts that are not the tag's, each with a list that agrees with it
	# unless the list is what is wrong.
	unsigned() { # $1 what, $2 what it has to say, [$3 what it must not have said yet]
		run draft "${tmp}/other"
		if [ "${status}" = 0 ] || ! has "$2" || ! has 'Nothing was signed' || [ -e "${signature}" ] ||
			{ [ -n "${3-}" ] && has "$3"; }; then
			wrong "$1 did not stop it"
		else
			echo "ok    $1 is not signed"
		fi
		rm -rf "${tmp}/other"
		cp -R "${draft}" "${tmp}/other"
	}
	cp -R "${draft}" "${tmp}/other"
	printf 'something else\n' >"${tmp}/other/borte_${tag}_linux_arm64.tar.gz"
	list "${tmp}/other"
	unsigned 'a draft with a file that is not what the tag builds' "differs: borte_${tag}_linux_arm64.tar.gz"
	printf 'one more\n' >"${tmp}/other/borte_${tag}_linux_riscv64.tar.gz"
	list "${tmp}/other"
	unsigned 'a draft with a file no release holds' "which is not a file of ${tag}" 'Build record'
	printf 'one more\n' >"${tmp}/other/extra"
	unsigned 'a draft with a file its list does not name' 'does not say exactly what the draft holds' 'Build record'
	sed '6p' "${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	unsigned 'a draft whose record names two build scripts' 'not the eight lines' 'Build record'
	sed 's/^commit ......../commit 00000000/' "${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	unsigned 'a draft built from another commit' 'The build records commit 00000000' 'Rebuilding locally'
	sed 's/^buildscript ......../buildscript 00000000/' "${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	unsigned 'a draft built by another script' "was not built by ${tag}'s own scripts/build.sh" 'Rebuilding locally'

	# A tag whose own script leaves out a file its release holds: nothing here
	# could say what is in that file.
	release=${tag} tag="${tag}-rc1"
	git checkout -q --detach "${trusting}"
	sed 's/ "[^"]*arm64[^"]*"//' scripts/build.sh >"${tmp}/less" && cat "${tmp}/less" >scripts/build.sh
	git commit -q -m 'builds less' scripts/build.sh
	git push -q origin HEAD:refs/heads/main
	git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"
	rm -rf "${tmp}/other" && mkdir "${tmp}/other"
	for arch in amd64 arm64; do
		printf 'borte_%s_linux_%s.tar.gz of %s\n' "${tag}" "${arch}" "${tag}" >"${tmp}/other/borte_${tag}_linux_${arch}.tar.gz"
	done
	sed "s/^tag .*/tag ${tag}/; s/^commit .*/commit $(git rev-parse HEAD)/; s/^buildscript .*/buildscript $(sha256sum <scripts/build.sh | cut -c1-64)/" \
		"${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	signature="${repo}/dist/${tag}/SHA256SUMS.sig"
	unsigned 'a draft with a file the tag does not build' "1 identical, 1 different differs: borte_${tag}_linux_arm64.tar.gz (not rebuilt here)"
	tag=${release} signature="${repo}/dist/${release}/SHA256SUMS.sig"
	git checkout -q --detach "${tag}"

	run draft
	if [ "${status}" != 0 ] || ! has '2 identical, 0 different' || ! has 'Signed.' || [ ! -f "${signature}" ]; then
		wrong 'a draft that matches was not rebuilt, compared and signed'
	elif ! ssh-keygen -Y verify -f .allowed_signers -I releases@denyfirst.dev -n "${namespace}" \
		-s "${signature}" <"${repo}/dist/${tag}/SHA256SUMS" >"${tmp}/out" 2>&1; then
		wrong 'the signature does not verify for releases of Borte'
	elif ran_main; then
		wrong "it ran the default branch's copy of the check"
	else
		echo 'ok    a draft that matches is rebuilt, compared and signed, and the signature verifies'
	fi

	# The dry run's lines and the release's, as they are pasted, in the folder
	# somebody works in: main, with a file git ignores where the build looks.
	git checkout -q main
	: >scripts/build.log
	tr -d '\r' <"${here}/docs/RELEASING.md" | sed "s/v0\.1\.0\(-rc1\)\{0,1\}/${tag}/g" | awk -v out="${tmp}/lines" '
		/^```/ { on = 0 }
		/^git worktree add / { on = 1; n++ }
		/^Set-Location \.\.\\borte$/ { on = 2; m++ }
		on == 1 { print >(out "-sign" n) }
		on == 2 { print >(out "-away" m) }
		/^powershell\.exe / || /^git worktree remove / { on = 0 }'
	own="${tmp}/borte-release"
	paste() { # $1 the lines, in a window opened in the folder somebody works in
		PATH="${stubs}:${PATH}" GH_STUB=draft GH_DRAFT="${draft}" \
			powershell.exe -NoProfile -NonInteractive -Command - <"$1" >"${tmp}/out" 2>&1 || true
	}
	for n in 1 2; do
		if ! grep -q '^powershell\.exe ' "${tmp}/lines-sign${n}" 2>/dev/null ||
			! grep -q '^git worktree remove ' "${tmp}/lines-away${n}" 2>/dev/null; then
			echo 'docs/RELEASING.md no longer signs in a folder of its own twice, and takes it away each time' >"${tmp}/out"
			wrong "the documented lines are not the ones this runs (${n})"
			continue
		fi
		sed "s|^\(powershell\.exe .*\)\$|\1 -SigningKey \"${tmp}/release\"|" "${tmp}/lines-sign${n}" >"${tmp}/sign"
		paste "${tmp}/sign"
		if [ ! -f "${own}/dist/${tag}/SHA256SUMS.sig" ]; then
			wrong "the documented lines signed nothing in a folder of the tag's own (${n})"
			continue
		fi
		{ echo 'Set-Location ..\borte-release' && cat "${tmp}/lines-away${n}"; } >"${tmp}/away"
		paste "${tmp}/away"
		if [ -e "${own}" ] || [ "$(git worktree list | wc -l)" -ne 1 ]; then
			wrong "the documented lines left the folder they signed in (${n})"
			rm -rf "${own}"
			git worktree prune
		else
			echo "ok    the documented lines sign in a folder of the tag's own, and take it away again (${n})"
		fi
	done
	[ ! -e "${tmp}/lines-sign3" ] || wrong 'docs/RELEASING.md signs in a third place this does not run'
fi

[ "${failed}" -eq 0 ] || {
	echo 'release.ps1 did something wrong' >&2
	exit 1
}
echo "release.ps1 ran only the tag's own files and refused what it must."
