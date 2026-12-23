#!/bin/sh
# Checks a release's files against its list, SHA256SUMS, before anything
# vouches for them (ADR 0013). A signature over the list is
# a statement about every file it names and about nothing else, so the list
# has to say exactly what the release holds:
#
#   - every line is sha256sum's own form: 64 lowercase hex digits, two
#     spaces, and a plain name, with nothing trimmed or skipped;
#   - no name is listed twice;
#   - it names BUILD and this release's archive for each processor, and nothing
#     else;
#   - every file in the folder is on it, except the list and its signature;
#   - every file on it is there, with the hash it claims;
#   - BUILD holds the eight lines the release workflow writes, once each, and
#     nothing else.
#
#   sh scripts/check-release-list.sh DIR TAG
#
# Used by release.ps1 on the draft before it rebuilds and signs, and by
# reproduce.yml on the published release.
set -eu

refuse() {
	printf 'release list refused: %s\n' "$1" >&2
	exit 1
}
[ "$#" = 2 ] || {
	echo "usage: $0 DIR TAG" >&2
	exit 2
}
dir=$1 tag=$2
case "${tag}" in
'' | *[!A-Za-z0-9.-]*) refuse 'give the tag as vX.Y.Z or vX.Y.Z-rcN' ;;
esac
printf '%s\n' "${tag}" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?' ||
	refuse "${tag} is neither vX.Y.Z nor vX.Y.Z-rcN"
[ -d "${dir}" ] || refuse "${dir} is not a folder"
list="${dir}/SHA256SUMS"
[ -f "${list}" ] && [ ! -L "${list}" ] || refuse "${dir} holds no SHA256SUMS"
[ -s "${list}" ] || refuse 'SHA256SUMS is empty'

# The form, line by line. A carriage return is refused by name, because a
# line that ends in one still looks right when printed. Counted with tr:
# Git for Windows' grep drops one at the end of a line before matching.
if [ "$(LC_ALL=C tr -cd '\r' <"${list}" | wc -c | tr -d ' ')" != 0 ]; then
	refuse 'SHA256SUMS has carriage returns: it is not the file the workflow wrote'
fi
odd=$(LC_ALL=C grep -cvxE '[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._-]*' "${list}" || true)
[ "${odd}" = 0 ] ||
	refuse "SHA256SUMS has ${odd} line(s) that are not a hash, two spaces and a plain name"

names=$(cut -c67- "${list}")
twice=$(printf '%s\n' "${names}" | LC_ALL=C sort | uniq -d)
[ -z "${twice}" ] || refuse "SHA256SUMS lists $(printf '%s' "${twice}" | tr '\n' ' ')more than once"

for required in BUILD "borte_${tag}_linux_amd64.tar.gz" "borte_${tag}_linux_arm64.tar.gz"; do
	printf '%s\n' "${names}" | grep -qxF -- "${required}" ||
		refuse "SHA256SUMS does not list ${required}"
done
# Names hold only the characters checked above: splitting them is safe.
set -f
for name in ${names}; do
	case "${name}" in
	BUILD | "borte_${tag}_linux_amd64.tar.gz" | "borte_${tag}_linux_arm64.tar.gz") ;;
	*) refuse "SHA256SUMS lists ${name}, which is not a file of ${tag}" ;;
	esac
done
set +f

# Nothing in the folder that the list does not name.
for path in "${dir}"/* "${dir}"/.[!.]* "${dir}"/..?*; do
	[ -e "${path}" ] || [ -L "${path}" ] || continue
	name=${path##*/}
	case "${name}" in
	SHA256SUMS | SHA256SUMS.sig) continue ;;
	esac
	[ -f "${path}" ] && [ ! -L "${path}" ] || refuse "${name} is not a plain file"
	printf '%s\n' "${names}" | grep -qxF -- "${name}" ||
		refuse "${name} is in the release but not on the list, so no signature would cover it"
done

# And every file on it, present and with its hash. --strict refuses a line
# sha256sum would otherwise pass over.
if ! (cd "${dir}" && sha256sum --strict --quiet -c SHA256SUMS) >&2; then
	refuse 'a file on the list is missing or does not match its hash'
fi

# BUILD says how the release was built. release.ps1 prints it on the machine
# that signs and reads it field by field, and nothing rebuilds it to compare,
# so it holds what the workflow writes, in its order, and nothing else: no
# second value for a field, and nothing a terminal would act on.
record="${dir}/BUILD"
[ "$(LC_ALL=C tr -d '\n -~' <"${record}" | wc -c | tr -d ' ')" = 0 ] ||
	refuse 'BUILD holds characters that do not print'
# Counted both ways: wc misses a last line that does not end.
[ "$(wc -l <"${record}" | tr -d ' ') $(awk 'END { print NR }' "${record}")" = '8 8' ] ||
	refuse 'BUILD is not the eight lines the workflow writes'
n=0
while read -r form; do
	n=$((n + 1))
	sed -n "${n}p" "${record}" | LC_ALL=C grep -qxE -- "${form}" ||
		refuse "line ${n} of BUILD is not as the workflow writes it"
done <<EOF
tag $(printf '%s' "${tag}" | sed 's/\./\\./g')
commit [0-9a-f]{40}
toolchain go version go[0-9.]+ linux/(amd64|arm64)
goroot /[A-Za-z0-9/@._-]+
runner Linux [A-Z0-9]+
buildscript [0-9a-f]{64}
cgo disabled
workflow [0-9]+
EOF

printf 'release list for %s: %s files, each listed once, each matching, nothing unlisted\n' \
	"${tag}" "$(printf '%s\n' "${names}" | wc -l | tr -d ' ')"
