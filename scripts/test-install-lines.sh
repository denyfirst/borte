#!/bin/sh
# Runs the lines of docs/INSTALL.md and docs/VERIFY.md that check a release, as
# somebody pastes them: each line runs whether or not the one before it worked.
# The release is one scripts/build.sh made, served from this machine in place
# of GitHub and signed with a throwaway key in place of denyfirst's
# (ADR 0013).
#
#   sh scripts/test-install-lines.sh BUILD_DIR
#
# A good release reaches root as the one checked archive, also when a download
# drops twice. Everything else makes the lines print STOP, and root is handed
# nothing. A stand-in for sudo keeps what it is handed and runs nothing.
set -eu

[ "$#" = 1 ] || {
	echo "usage: $0 BUILD_DIR" >&2
	exit 2
}
build=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
fail() {
	printf 'install lines: %s\n' "$1" >&2
	exit 1
}
namespace=borte-release@denyfirst.dev

version=$(cd "${build}" && ls borte_v*_linux_amd64.tar.gz)
version=${version#borte_}
version=${version%_linux_amd64.tar.gz}
archive="borte_${version}_linux_amd64.tar.gz"
arm="borte_${version}_linux_arm64.tar.gz"
[ -f "${build}/${arm}" ] || fail "${build} holds no ${arm}"
# The list as the release workflow writes it, BUILD included.
mkdir "${tmp}/good"
cp "${build}/${archive}" "${build}/${arm}" "${tmp}/good/"
printf 'how it was built\n' >"${tmp}/good/BUILD"
(cd "${tmp}/good" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/SHA256SUMS"

ssh-keygen -q -t ed25519 -N '' -C test -f "${tmp}/key"
ssh-keygen -q -t ed25519 -N '' -C other -f "${tmp}/other"
key=$(sed -n 's/^releases@denyfirst\.dev .*\(ssh-ed25519 [^ ]*\).*/\1/p' "${root}/.allowed_signers")
[ -n "${key}" ] || fail '.allowed_signers holds no release key'

# The lines after the marker, with this build's version, the release served
# from here and the throwaway key. Nothing else in them changes.
mkdir "${tmp}/served"
here=$(cd "${tmp}/served" && { pwd -W 2>/dev/null || pwd; })
case "${here}" in /*) ;; *) here="/${here}" ;; esac
for page in INSTALL VERIFY; do
	awk '/^<!-- scripts\/test-install-lines\.sh runs these lines/ { m = 1; next }
		m == 1 && /^```sh$/ { m = 2; next }
		m == 2 && /^```$/ { exit }
		m == 2 { print }' "${root}/docs/${page}.md" | tr -d '\r' >"${tmp}/${page}.as-written"
	sed -e "s|^V=v.*\$|V=${version}|" \
		-e "s|https://github\.com/denyfirst/borte/releases/download/|file://${here}/|" \
		-e "s|${key}|$(cut -d' ' -f1,2 "${tmp}/key.pub")|" "${tmp}/${page}.as-written" >"${tmp}/${page}"
	for changed in "V=${version}" "file://${here}/" "$(cut -d' ' -f1,2 "${tmp}/key.pub")"; do
		[ "$(grep -cF -- "${changed}" "${tmp}/${page}")" = 1 ] ||
			fail "docs/${page}.md no longer names its release, where it is and the key once each"
	done
	! grep -q 'github\.com' "${tmp}/${page}" || fail "docs/${page}.md's lines would still reach GitHub"
done

rel="${tmp}/served/${version}"
release() {
	rm -rf "${rel}"
	mkdir "${rel}"
	cp "${tmp}/good/"* "${tmp}/SHA256SUMS" "${rel}/"
}
sign() { # [$1 key, [$2 namespace]]
	rm -f "${rel}/SHA256SUMS.sig"
	ssh-keygen -q -Y sign -f "${1:-${tmp}/key}" -n "${2:-${namespace}}" "${rel}/SHA256SUMS" 2>/dev/null
}

# Stand-ins: sudo keeps the command and the files it would act on, dpkg names
# the processor, and sleep does not wait.
mkdir "${tmp}/bin"
cat >"${tmp}/bin/sudo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >"${STUB}/command"
mkdir "${STUB}/files" && cp -R . "${STUB}/files/"
EOF
cat >"${tmp}/bin/dpkg" <<'EOF'
#!/bin/sh
[ "$*" = --print-architecture ] && printf '%s\n' "${PROCESSOR}"
EOF
printf '#!/bin/sh\n' >"${tmp}/bin/sleep"
# And a connection that drops: each file fails twice, leaving a part of it, and
# then comes. Nothing is asked for once more after that.
mkdir "${tmp}/flaky"
cat >"${tmp}/flaky/curl" <<EOF
#!/bin/sh
for a in "\$@"; do last=\$a; done
name=\$(basename "\${last}")
printf x >>"\${FLAKY}/\${name}"
case "\$(cat "\${FLAKY}/\${name}")" in
x | xx) printf 'a part' >"\${name}" ;;
*) exec '$(command -v curl)' "\$@" ;;
esac
echo 'curl: (35) Recv failure: Connection reset by peer' >&2
exit 35
EOF
chmod 755 "${tmp}/bin/"* "${tmp}/flaky/curl"

front='' processor=amd64
paste() { # $1 the page, [$2 the shell, with its options]
	rm -rf "${tmp:?}/home" "${tmp:?}/stub"
	mkdir "${tmp}/home" "${tmp}/stub"
	# shellcheck disable=SC2086 # the shell's name and its options, split
	(cd "${tmp}/home" && PATH="${front}${tmp}/bin:${PATH}" STUB="${tmp}/stub" PROCESSOR="${processor}" \
		${2:-sh} "${tmp}/$1") >"${tmp}/out" 2>&1 || true
}
# Kept in a file: a list comes through a pipe below, and what is wrong there is
# found in a shell of its own, whose variables end with it.
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	: >"${tmp}/failed"
}
verified() { # $1 the archive
	grep -q "^Good \"${namespace}\" signature for releases@denyfirst.dev" "${tmp}/out" &&
		grep -qx "$1: OK" "${tmp}/out" && ! grep -q '^STOP' "${tmp}/out"
}
reaches() { # $1 what, $2 the archive, [$3 the shell]
	paste INSTALL "${3:-sh}"
	if ! verified "$2"; then
		wrong "$1: it did not verify"
	elif [ "$(cat "${tmp}/stub/command" 2>/dev/null)" != "tar -xzf $2 -C /usr/local" ] ||
		[ "$(ls -A "${tmp}/stub/files")" != "$2" ] || ! cmp -s "${tmp}/stub/files/$2" "${tmp}/good/$2"; then
		wrong "$1: root was not handed the one checked archive: $(ls -A "${tmp}/stub/files" 2>/dev/null | tr '\n' ' ')"
	else
		echo "ok    installs: $1"
	fi
}
stops() { # $1 what, [$2 the shell]
	paste INSTALL "${2:-sh}"
	if ! grep -qx 'STOP: the download did not verify and was removed' "${tmp}/out"; then
		wrong "$1: the install lines did not stop"
	elif [ -n "$(ls -A "${tmp}/stub/files" 2>/dev/null)" ]; then
		wrong "$1: root was handed $(ls -A "${tmp}/stub/files" | tr '\n' ' ')"
	else
		echo "ok    stops: $1"
	fi
	# The person who only checks has to see the same.
	[ "${processor}" = amd64 ] || return 0
	paste VERIFY "${2:-sh}"
	if ! grep -qx 'STOP: it did not verify' "${tmp}/out" || grep -qx 'It is the release.' "${tmp}/out"; then
		wrong "$1: the lines that only check did not stop"
	fi
}

release
sign
reaches 'a good release' "${archive}"
paste VERIFY
if verified "${archive}" && grep -qx 'It is the release.' "${tmp}/out"; then
	echo 'ok    checks: a good release'
else
	wrong 'the lines that only check did not pass a good release'
fi
processor=arm64
reaches 'a good release on the other processor' "${arm}"
processor=riscv64
stops 'a processor Borte is not built for'
processor=amd64

mkdir "${tmp}/tries"
export FLAKY="${tmp}/tries"
front="${tmp}/flaky:"
reaches 'a release whose every download drops twice' "${archive}"
front=''
for f in "${archive}" SHA256SUMS SHA256SUMS.sig; do
	[ "$(cat "${tmp}/tries/${f}" 2>/dev/null)" = xxx ] || wrong "${f} was not asked for until it came, and no more"
done

release
sign
printf 'x' >>"${rel}/${archive}"
stops 'the archive changed after signing'
release
stops 'no signature'
release
sign "${tmp}/other"
stops 'a list signed by another key'
for other in file mohur-release@denyfirst.dev git; do
	release
	sign "${tmp}/key" "${other}"
	stops "a list the right key signed for ${other}"
done
release
sign
printf 'x\n' >>"${rel}/SHA256SUMS"
stops 'a list changed after signing'
release
sign
rm "${rel}/${archive}"
stops 'the archive missing from the release'

# Lists signed as Borte's, and wrong. Each comes with an archive of somebody
# else's, which no line of the list may vouch for.
#
# sha256sum passes over a line it cannot read and, with --ignore-missing, a
# file that is not there, and is content once one file matched. So each list
# also gives it one that does: the key file the lines write themselves, whose
# bytes anybody knows.
printf 'releases@denyfirst.dev %s\n' "$(cut -d' ' -f1,2 "${tmp}/key.pub")" >"${tmp}/allowed_signers"
matches=$(cd "${tmp}" && sha256sum --text allowed_signers)
listed() { # $1 what; the list on the input
	release
	printf 'not Borte\n' >"${rel}/${archive}"
	{
		cat
		printf '%s\n' "${matches}"
	} >"${rel}/SHA256SUMS"
	[ -z "${gone:-}" ] || rm "${rel}/${archive}"
	sign
	stops "$1"
}
theirs=$(printf 'not Borte\n' | sha256sum | cut -c1-64)
listed 'a list that names only the key file the lines write' </dev/null
gone=yes
printf '%s  %s\n' "${theirs}" "${archive}" | listed 'a list with that file on it, and the archive missing from the release'
gone=''
printf '%s  porch_%s_linux_amd64\n' "${theirs}" "${version}" | listed "another product's list"
sed "s/_${version}_/_v9.9.9_/" "${tmp}/SHA256SUMS" | listed "another release's list"
grep -vF "${archive}" "${tmp}/SHA256SUMS" | listed 'a list that does not name the archive'
{
	cat "${tmp}/SHA256SUMS"
	printf '%s  %s\n' "${theirs}" "${archive}"
} | listed 'a list that names the archive twice'
printf '%s  %s\n' "${theirs}" "${archive}" "${theirs}" "${archive}" |
	listed 'a list that names the archive twice, both times with its hash'
sed "s/  ${archive}\$/  ${archive}.old/" "${tmp}/SHA256SUMS" | listed 'a list that names it only inside a longer name'
printf '%s  %s\n' "${theirs}" "$(printf '%s' "${archive}" | tr . x)" | listed 'a name whose dots are other characters'
# Git for Windows' awk drops a carriage return before the lines can see it.
# They are for Linux, and check-release-list.sh refuses such a list anywhere
# before it is signed.
if [ "$(printf 'x\r\n' | awk '{ print length($0) }')" = 2 ]; then
	printf '%s  %s\r\n' "${theirs}" "${archive}" | listed 'a list with carriage returns'
else
	echo "skip  this machine's awk hides carriage returns"
fi
printf '%s  %s \n' "${theirs}" "${archive}" | listed 'a name with a space after it'
printf '%s %s\n' "${theirs}" "${archive}" | listed 'a line with one space'
printf '%s  %s\n' "${theirs#?}" "${archive}" | listed 'a hash one digit short'
printf 'g%s  %s\n' "${theirs#?}" "${archive}" | listed 'a hash that is not hexadecimal'
printf '%s  %s\n' "$(printf '%s' "${theirs}" | tr a-f A-F)" "${archive}" | listed 'a hash in capitals'
release
: >"${rel}/SHA256SUMS"
sign
stops 'an empty list'

# Shells where a pattern that matches nothing stops the command before it
# removes anything. The lines hold no pattern.
for shell in 'bash -O failglob' zsh; do
	if ! command -v "${shell%% *}" >/dev/null 2>&1; then
		echo "skip  ${shell%% *} is not on this machine"
		continue
	fi
	release
	sign
	reaches "a good release, in ${shell}" "${archive}" "${shell}"
	printf 'x' >>"${rel}/${archive}"
	stops "the archive changed after signing, in ${shell}" "${shell}"
done

[ ! -e "${tmp}/failed" ] || fail 'the lines did something wrong'
echo 'The install lines did the right thing in every case.'
