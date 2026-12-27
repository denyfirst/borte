#!/bin/sh
# Says how the checks that run on main by themselves stand: CI and CodeQL after
# the last merge, and every workflow with a schedule. Nobody waits for any of
# them (ADR 0013).
#
#   sh scripts/main-checks.sh            how main stands now
#   sh scripts/main-checks.sh <commit>   on that commit alone, before a release
#
# It prints "green" and nothing else, or a line for each check that is not:
# its name, how it ended and where to read it, with tabs between them. The same
# goes to the error output for a person. A check it could not ask about is an
# error, and never green.
#
# What counts is the newest answer of each job, not of each run: a workflow
# with two schedules skips a job on one of them, and a skipped job has said
# nothing. A job that said nothing in nine days, which is a week and a late
# start, has stopped running, and that is not green either.
#
# Runs still going are waited for, up to forty minutes. For a release, so is a
# workflow that has not run on that commit at all: it has to be started.
#
# CodeQL is set up in the repository's settings and has no file here. GitHub
# starts it on each push to main, and this asks for it by its path there. It
# says that the analysis ran and did not fail. What it found is among the
# repository's code scanning alerts, which main's rules ask about.
set -eu
cd "$(dirname "$0")/.."
repo=${GITHUB_REPOSITORY:-denyfirst/borte}
pause=${MAIN_CHECKS_PAUSE:-30} tries=${MAIN_CHECKS_TRIES:-80}

# What does not hold a release up: a job, by its workflow's name and its own,
# and workflows, by their files. When the newest release has a known
# vulnerability, the next one is the cure. A version that is only behind is no
# fault of what is released.
cured='Security watch: Known vulnerabilities in the newest release'
outside='freshness.yml'

commit=
if [ $# -gt 0 ]; then commit=$(git rev-parse --verify --quiet "$1^{commit}"); fi
since=
if [ -z "${commit}" ]; then since=$(date -u -d '9 days ago' +%Y-%m-%d); fi
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

# Asked again when no answer comes, and only then.
ask() {
	n=1
	until gh api "$@" >"${tmp}/answer"; do
		if [ "${n}" -ge 3 ]; then
			echo 'GitHub gave no answer, so nothing is known.' >&2
			return 1
		fi
		n=$((n + 1))
		sleep "${pause}"
	done
	cat "${tmp}/answer"
}

files=
for path in .github/workflows/*.yml; do
	file=${path##*/}
	case " ${outside} " in *" ${file} "*) if [ -n "${commit}" ]; then continue; fi ;; esac
	if [ "${file}" = ci.yml ] || grep -q '^  schedule:' "${path}"; then files="${files} ${file}"; fi
done
files="${files} codeql"
name_of() { if [ "$1" = codeql ]; then echo CodeQL; else sed -n 's/^name: //p' ".github/workflows/$1" | tr -d '\r'; fi; }
page_of() {
	case "$1" in codeql) set -- github-code-scanning/codeql ;; esac
	printf 'https://github.com/%s/actions/workflows/%s' "${repo}" "$1"
}
# These two follow a push to main and ask everything every time, so their
# newest run is their answer, however long ago that push was.
pushed() { case "$1" in ci.yml | codeql) ;; *) return 1 ;; esac; }

# The runs of each workflow, newest first, and what is still to come.
read_runs() {
	: >"${tmp}/wait"
	for file in ${files}; do
		of="actions/workflows/${file}/runs" query='per_page=100&branch=main'
		case "${file}" in
		ci.yml) events='.event == "push"' ;;
		codeql)
			events='.path == "dynamic/github-code-scanning/codeql"'
			of=actions/runs query="${query}&event=dynamic"
			;;
		*) events='(.event == "schedule" or .event == "workflow_dispatch")' ;;
		esac
		if [ -n "${commit}" ]; then
			query="${query}&head_sha=${commit}"
		elif ! pushed "${file}"; then
			query="${query}&created=%3E%3D${since}"
		fi
		ask "repos/${repo}/${of}?${query}" \
			--jq ".workflow_runs[] | select(${events}) | [.id, .status, (.conclusion // \"none\"), .html_url] | @tsv" >"${tmp}/runs-${file}"
		if grep -qv "^[0-9]*	completed	" "${tmp}/runs-${file}"; then
			printf '%s\tstill running\t%s\n' "$(name_of "${file}")" "$(page_of "${file}")" >>"${tmp}/wait"
		elif [ -n "${commit}" ] && [ ! -s "${tmp}/runs-${file}" ]; then
			start=
			if ! pushed "${file}"; then start=", so start it: gh workflow run ${file}"; fi
			printf '%s\thas not run on this commit%s\t%s\n' "$(name_of "${file}")" "${start}" "$(page_of "${file}")" >>"${tmp}/wait"
		fi
	done
}

: >"${tmp}/said"
i=1
read_runs
while [ -s "${tmp}/wait" ] && [ "${i}" -lt "${tries}" ]; do
	if ! cmp -s "${tmp}/wait" "${tmp}/said"; then
		cp "${tmp}/wait" "${tmp}/said"
		cut -f1,2 <"${tmp}/wait" | sed 's/	/: /; s/^/waiting for /' >&2
	fi
	i=$((i + 1))
	sleep "${pause}"
	read_runs
done

cp "${tmp}/wait" "${tmp}/red"
for file in ${files}; do
	name=$(name_of "${file}")
	page=$(page_of "${file}")
	grep '	completed	' "${tmp}/runs-${file}" >"${tmp}/done" || true
	if pushed "${file}"; then sed -n 1p "${tmp}/done" >"${tmp}/one" && mv "${tmp}/one" "${tmp}/done"; fi
	if [ ! -s "${tmp}/done" ]; then
		if ! grep -q "^${name}	" "${tmp}/wait"; then printf '%s\thas not run\t%s\n' "${name}" "${page}" >>"${tmp}/red"; fi
		continue
	fi
	: >"${tmp}/jobs"
	while IFS='	' read -r id _ conclusion url; do
		ask --paginate "repos/${repo}/actions/runs/${id}/jobs?per_page=100" \
			--jq '.jobs[] | [.name, (.conclusion // "none"), .html_url] | @tsv' </dev/null >"${tmp}/of-run"
		cat "${tmp}/of-run" >>"${tmp}/jobs"
		# A run whose file GitHub could not read has no jobs to be red, and nor
		# has one cancelled before any began. On a schedule that one has said
		# nothing, and the run before it still counts. After a push it is all
		# there is of that merge, so it is not green.
		if [ -s "${tmp}/of-run" ]; then
			conclusion=success
		elif [ "${conclusion}" = cancelled ] && ! pushed "${file}"; then
			conclusion=skipped
		fi
		printf 'the run itself\t%s\t%s\n' "${conclusion}" "${url}" >>"${tmp}/jobs"
	done <"${tmp}/done"
	whole=no
	if pushed "${file}"; then whole=yes; fi
	awk -F '\t' -v name="${name}" -v page="${page}" -v whole="${whole}" '
		$2 == "skipped" { if (!($1 in said)) idle[$1] = 1; next }
		!($1 in said) { said[$1] = 1; delete idle[$1]; if ($2 != "success") print name ": " $1 "\t" $2 "\t" $3 }
		END { if (whole != "yes") for (job in idle) if (job != "the run itself") print name ": " job "\thas not run\t" page }
	' "${tmp}/jobs" >>"${tmp}/red"
done

if [ -n "${commit}" ]; then
	awk -F '\t' -v cured="${cured}" '$1 == cured' "${tmp}/red" >"${tmp}/cured"
	awk -F '\t' -v cured="${cured}" '$1 != cured' "${tmp}/red" >"${tmp}/left"
	mv "${tmp}/left" "${tmp}/red"
	awk -F '\t' '{ print $1 ": " $2 ". A new release is the cure, so it does not stop one.\n  " $3 }' "${tmp}/cured" >&2
fi
if [ -s "${tmp}/red" ]; then
	sort "${tmp}/red"
	sort "${tmp}/red" | awk -F '\t' '{ print "NOT GREEN: " $1 ": " $2 "\n  " $3 }' >&2
else
	echo green
fi
