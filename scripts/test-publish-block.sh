#!/bin/sh
# Runs the block docs/RELEASING.md has the maintainer paste to publish a
# release, as it is written there, against a stand-in for gh and a draft in
# every state it can be in (ADR 0013). It publishes only what release.ps1
# checked and signed, under the notes that were written, and otherwise leaves
# the draft a draft:
#
#   - a file changed, added or missing on the draft after signing stops it,
#     and so does a signature that is not the one release.ps1 made, or a draft
#     that cannot be read back;
#   - no notes, notes that never reached the release and no signature stop it,
#     the first and the last before anything is uploaded.
#
#   sh scripts/test-publish-block.sh
#
# It needs Windows, where a release is published. Windows PowerShell gets the
# block on its input, a line at a time, as its window does: an else on a line of
# its own would be a command that does not exist.
set -eu
command -v cygpath >/dev/null 2>&1 || {
	echo 'publish block: skipped, it needs Windows PowerShell'
	exit 0
}
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

# The block, whole, from its first line to the end of its fence.
awk '/^\$dir = / { on = 1 } on && /^```/ { exit } on' "${here}/docs/RELEASING.md" | tr -d '\r' >"${tmp}/block"
tag=$(sed -n '1s/^\$dir = .dist\\\(v[0-9.]*\).;.*/\1/p' "${tmp}/block")
[ -n "${tag}" ] && tail -n 1 "${tmp}/block" | grep -q '^} else {.*}$' || {
	echo 'publish block: docs/RELEASING.md no longer has the block this runs' >&2
	exit 1
}

# Stands in for gh, with the release in ${GH_RELEASE}: its files, its notes in
# body, and published once it is. GH_LOSES names a call that fails.
cat >"${tmp}/gh-stub.sh" <<'EOF'
set -eu
[ "$1" = release ] && [ "$3" = "${GH_TAG}" ] || exit 2
[ "$2 ${4-}" != "${GH_LOSES}" ] || exit 1
case "$2 ${4-}" in
'upload '*) cp "$(cygpath -u "$4")" "${GH_RELEASE}/files/" ;;
'edit --notes-file') cp "$5" "${GH_RELEASE}/body" ;;
'edit --draft=false') : >"${GH_RELEASE}/published" ;;
'view --json') cat "${GH_RELEASE}/body" ;;
'download --dir') mkdir -p "$(cygpath -u "$5")" && cp "${GH_RELEASE}/files/"* "$(cygpath -u "$5")/" ;;
*) exit 2 ;;
esac
EOF
mkdir "${tmp}/bin"
printf '@"%s" "%s" %%*\r\n@exit /b %%ERRORLEVEL%%\r\n' "$(cygpath -w "$(command -v sh)")" \
	"$(cygpath -m "${tmp}/gh-stub.sh")" >"${tmp}/bin/gh.cmd"

failed=0
state() { # a checkout release.ps1 has just signed in, and the draft it read
	rm -rf "${tmp}/work" "${tmp}/release"
	mkdir -p "${tmp}/work/dist/${tag}" "${tmp}/release/files"
	for f in SHA256SUMS BUILD "borte_${tag}_linux_amd64.tar.gz" "borte_${tag}_linux_arm64.tar.gz"; do
		printf '%s\n' "${f}" >"${tmp}/work/dist/${tag}/${f}"
		cp "${tmp}/work/dist/${tag}/${f}" "${tmp}/release/files/"
	done
	printf 'the signature\n' >"${tmp}/work/dist/${tag}/SHA256SUMS.sig"
	printf 'What changed\n' >"${tmp}/work/NOTES.md"
	printf 'This draft has no signature yet.\n' >"${tmp}/release/body"
	loses=
}
paste() {
	# The empty line is the Enter that ends a paste.
	(cat "${tmp}/block" && echo) |
		(cd "${tmp}/work" && PATH="${tmp}/bin:${PATH}" TEMP="$(cygpath -w "${tmp}")" GH_TAG="${tag}" GH_RELEASE="${tmp}/release" GH_LOSES="${loses}" \
			powershell.exe -NoProfile -NonInteractive -Command -) >"${tmp}/out" 2>&1 || true
}
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
stops() { # $1 what, $2 what it says, [$3 untouched: nothing may be uploaded]
	paste
	if [ -e "${tmp}/release/published" ]; then
		wrong "published $1"
	elif ! grep -qF -- "STOP: $2" "${tmp}/out"; then
		wrong "stopped at $1, but did not say: STOP: $2"
	elif [ "${3-}" = untouched ] && [ -e "${tmp}/release/files/SHA256SUMS.sig" ]; then
		wrong "uploaded a signature before it stopped at $1"
	else
		echo "ok    stays a draft: $1"
	fi
}
holds='the draft does not hold exactly the files release.ps1 checked and signed'

state
paste
if [ ! -e "${tmp}/release/published" ] || [ "$(cat "${tmp}/release/body")" != 'What changed' ] ||
	[ -e "${tmp}/work/NOTES.md" ] || grep -q 'STOP\|not recognized' "${tmp}/out"; then
	wrong 'a release that is as it was signed was not published under its notes'
else
	echo 'ok    published: a release that is as it was signed, under its notes'
fi

state
printf 'changed\n' >>"${tmp}/release/files/borte_${tag}_linux_amd64.tar.gz"
stops 'a file changed after signing' "${holds}"
state
printf 'added\n' >"${tmp}/release/files/borte_${tag}_linux_riscv64.tar.gz"
stops 'a file added after signing' "${holds}"
state
rm "${tmp}/release/files/borte_${tag}_linux_arm64.tar.gz"
stops 'a file missing from the draft' "${holds}"
state
printf 'another list\n' >"${tmp}/release/files/SHA256SUMS"
stops 'a list changed after signing' "${holds}"
state
printf "another run's signature\n" >"${tmp}/release/files/SHA256SUMS.sig"
loses="upload dist\\${tag}\\SHA256SUMS.sig"
stops 'a signature that is not the one release.ps1 made' "${holds}"
state
loses="upload dist\\${tag}\\SHA256SUMS.sig"
stops 'a signature that never reached the draft' "${holds}"
state
loses='download --dir'
stops 'a draft that could not be read back' "${holds}"
state
loses='edit --notes-file'
stops 'notes that never reached the release' 'the notes are not on the release'
state
: >"${tmp}/work/NOTES.md"
stops 'empty notes' 'the notes are not on the release'
state
rm "${tmp}/work/NOTES.md"
stops 'no notes' 'NOTES.md does not exist' untouched
state
rm "${tmp}/work/dist/${tag}/SHA256SUMS.sig"
stops 'nothing signed' "dist\\${tag}\\SHA256SUMS.sig does not exist" untouched

[ "${failed}" -eq 0 ] || {
	echo 'publish block: it did something wrong' >&2
	exit 1
}
echo 'The publish block published what was signed and nothing else.'
