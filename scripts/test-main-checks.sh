#!/bin/sh
# Runs scripts/main-checks.sh, scripts/main-checks-issue.sh and the statement of
# docs/RELEASING.md that makes a release's tag, against a stand-in for GitHub
# (ADR 0013). The workflows are this repository's own, and the questions the
# scripts ask go through jq, as gh would put them, so a wrong question gets a
# wrong answer:
#
#   - green is said only when the newest answer of every check is: not when one
#     failed, was cut off, never ran, is still running, or GitHub is silent,
#     and not when CodeQL's is red, which has no workflow file;
#   - a red one is forgotten once the same job passes, and not because another
#     job of its workflow did, or because it was skipped;
#   - one issue opens, is not repeated, says what changed, and closes; it says
#     nothing of what was found, and a stranger's issue is not taken for it;
#   - a tag is made only on a commit whose own checks are green, whatever main
#     said yesterday, and a fault the new release cures does not hold it up.
#
#   sh scripts/test-main-checks.sh
#
# PowerShell gets the statement on its input, a line at a time, as its window
# does: Windows PowerShell on Windows, where a release is tagged, and pwsh, or
# what PWSH names, elsewhere.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
shell=${PWSH:-pwsh}
bin="${tmp}/bin"
if command -v cygpath >/dev/null 2>&1; then
	tmp=$(cygpath -m "${tmp}")
	shell=powershell.exe
fi
command -v jq >/dev/null || {
	echo 'This test needs jq.' >&2
	exit 1
}

: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
unset GITHUB_REPOSITORY
# The order of the lines it prints.
export LC_ALL=C
MAIN_CHECKS_PAUSE=0 MAIN_CHECKS_TRIES=3
HUB="${tmp}/hub"
export MAIN_CHECKS_PAUSE MAIN_CHECKS_TRIES HUB
repository=$(sed -n 's/^repo=${GITHUB_REPOSITORY:-\(.*\)}$/\1/p' "${here}/scripts/main-checks.sh")

# Stands in for gh. Runs and jobs are JSON, a line each, newest first.
mkdir "${bin}"
cat >"${bin}/gh" <<'EOF'
#!/bin/sh
set -eu
[ "$1" = api ] || exit 2
shift
method=GET url='' filter=. title='' body='' state=''
while [ $# -gt 0 ]; do
	case "$1" in
	--paginate | --silent) shift && continue ;;
	-X) method=$2 ;;
	--jq) filter=$2 ;;
	-f | -F)
		value=${2#*=}
		case "$1${value}" in -F@*) value=$(cat "${value#@}") ;; esac
		case "$2" in title=*) title=${value} ;; body=*) body=${value} ;; state=*) state=${value} ;; *) exit 2 ;; esac
		;;
	-*) exit 2 ;;
	*) url=$1 && shift && continue ;;
	esac
	shift 2
done
if [ -s "${HUB}/silent" ]; then
	sed 1d "${HUB}/silent" >"${HUB}/silent.next" && mv "${HUB}/silent.next" "${HUB}/silent"
	echo 'gh: no answer' >&2
	exit 1
fi
path=${url%%\?*} query="&${url#*\?}&"
of() { case "${query}" in *"&$1="*) v=${query#*"&$1="} && printf '%s' "${v%%&*}" ;; esac; }
case "${method} ${path#"repos/${REPOSITORY}/"}" in
'GET actions/runs')
	# What GitHub starts by itself: CodeQL, and its own look at the modules.
	jq -s --arg b "$(of branch)" --arg c "$(of head_sha)" --arg e "$(of event)" --arg s "$(of created | sed 's/^%3E%3D//')" '{workflow_runs: [.[] |
		select(($b == "" or .head_branch == $b) and ($c == "" or .head_sha == $c) and ($e == "" or .event == $e) and .created_at >= $s)]}' \
		"${HUB}/runs-graph" "${HUB}/runs-codeql" | jq -r "${filter}"
	;;
'GET actions/workflows/'*/runs)
	file=${path%/runs} file=${file##*/}
	if [ "${file}" = ci.yml ] && [ -e "${HUB}/later" ]; then
		if [ -e "${HUB}/asked" ]; then cp "${HUB}/later/"* "${HUB}/" && rm -r "${HUB}/later"; else : >"${HUB}/asked"; fi
	fi
	since=$(of created | sed 's/^%3E%3D//')
	touch "${HUB}/runs-${file}"
	jq -s --arg b "$(of branch)" --arg c "$(of head_sha)" --arg s "${since}" '{workflow_runs: [.[] |
		select(($b == "" or .head_branch == $b) and ($c == "" or .head_sha == $c) and .created_at >= $s)]}' "${HUB}/runs-${file}" | jq -r "${filter}"
	;;
'GET actions/runs/'*/jobs)
	id=${path%/jobs} id=${id##*/}
	touch "${HUB}/jobs-${id}"
	jq -s '{jobs: .}' "${HUB}/jobs-${id}" | jq -r "${filter}"
	;;
'GET issues')
	jq -s --arg s "$(of state)" --arg by "$(of creator | sed 's/%5B/[/; s/%5D/]/')" '[.[] |
		select(.state == $s and ($by == "" or .user.login == $by))]' "${HUB}/issues" | jq -r "${filter}"
	;;
'GET issues/'*) jq --argjson n "${path##*/}" 'select(.number == $n)' "${HUB}/issues" | jq -r "${filter}" ;;
'POST issues')
	n=$(($(wc -l <"${HUB}/issues") + 1))
	jq -cn --argjson n "${n}" --arg t "${title}" --arg b "${body}" \
		'{number: $n, title: $t, body: $b, state: "open", user: {login: "github-actions[bot]"}}' >>"${HUB}/issues"
	echo "opened ${n}" >>"${HUB}/did"
	jq -n "{number: ${n}}" | jq -r "${filter}"
	;;
'POST issues/'*/comments)
	id=${path%/comments} id=${id##*/}
	echo "commented ${id}" >>"${HUB}/did"
	printf '%s\n' "${body}" >"${HUB}/comment"
	;;
'PATCH issues/'*)
	jq -c --argjson n "${path##*/}" --arg b "${body}" --arg s "${state}" 'if .number == $n then
		(if $b != "" then .body = $b else . end) | (if $s != "" then .state = $s else . end) else . end' "${HUB}/issues" >"${HUB}/issues.next"
	mv "${HUB}/issues.next" "${HUB}/issues"
	if [ -n "${state}" ]; then echo "${state} ${path##*/}" >>"${HUB}/did"; else echo "wrote ${path##*/}" >>"${HUB}/did"; fi
	;;
*) exit 2 ;;
esac
EOF
chmod +x "${bin}/gh"
REPOSITORY=${repository}
PATH="${bin}:${PATH}"
export REPOSITORY PATH

# A checkout with this repository's workflows and scripts, and a signing key.
work="${tmp}/work"
mkdir -p "${work}/.github" "${work}/scripts"
cp -R "${here}/.github/workflows" "${work}/.github/"
cp "${here}/scripts/main-checks.sh" "${here}/scripts/main-checks-issue.sh" "${work}/scripts/"
ssh-keygen -q -t ed25519 -N '' -C maintainer -f "${tmp}/key"
cd "${work}"
git init -q
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config gpg.format ssh
git config user.signingkey "${tmp}/key.pub"
git config core.autocrlf false
git commit -q --allow-empty -m 'the last release'
old=$(git rev-parse HEAD)
git add -A
git commit -q -m 'the commit to release'
new=$(git rev-parse HEAD)
today=$(date -u +%Y-%m-%dT%H:%M:%SZ)

scheduled=$(grep -l '^  schedule:' .github/workflows/*.yml | sed 's#.*/##')
outside=$(sed -n "s/^outside='\(.*\)'\$/\1/p" scripts/main-checks.sh)
id=0
run() { # $1 file, $2 event, $3 status, $4 conclusion or null, [$5 commit, $6 branch, $7 when, $8 folder]; newest is last said
	id=$((id + 1))
	into=${8-${HUB}}
	touch "${into}/runs-$1"
	{
		case "$1" in codeql) at=dynamic/github-code-scanning/codeql ;; graph) at=dynamic/dependabot/update-graph ;; *) at=.github/workflows/$1 ;; esac
		jq -cn --argjson id "${id}" --arg e "$2" --arg s "$3" --arg c "$4" --arg h "${5-${new}}" --arg b "${6-main}" --arg w "${7-${today}}" --arg p "${at}" \
			'{id: $id, event: $e, status: $s, conclusion: (if $c == "null" then null else $c end), html_url: "https://run/\($id)", head_sha: $h, head_branch: $b, created_at: $w, path: $p}'
		cat "${into}/runs-$1"
	} >"${tmp}/runs.next"
	mv "${tmp}/runs.next" "${into}/runs-$1"
}
job() { # $1 name, $2 conclusion, of the run last said
	jq -cn --arg n "$1" --arg c "$2" --arg u "https://job/${id}" '{name: $n, conclusion: $c, html_url: $u}' >>"${HUB}/jobs-${id}"
}
passed() { # every check, on the commit $1
	run ci.yml push completed success "$1"
	job 'Build and test' success
	job 'Commit signatures' skipped
	run codeql dynamic completed success "$1"
	job 'Analyze (go)' success
	job 'Analyze (actions)' success
	for file in ${scheduled}; do
		run "${file}" workflow_dispatch completed success "$1"
		case "${file}" in
		security-watch.yml)
			job 'Known vulnerabilities' success
			job 'Known vulnerabilities in the newest release' success
			;;
		*) job 'The work' success ;;
		esac
	done
}
fresh() {
	rm -rf "${HUB}"
	mkdir "${HUB}"
	: >"${HUB}/issues"
	: >"${HUB}/did"
	: >"${HUB}/runs-codeql"
	: >"${HUB}/runs-graph"
	id=0
}

failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out" "${tmp}/err"
	failed=1
}
says() { # $1 what, $2 the names and endings expected, a line each, [$3 the commit]
	status=0
	if [ -n "${3-}" ]; then
		sh scripts/main-checks.sh "$3" >"${tmp}/out" 2>"${tmp}/err" || status=$?
	else
		sh scripts/main-checks.sh >"${tmp}/out" 2>"${tmp}/err" || status=$?
	fi
	if [ "$2" = silent ]; then
		if [ "${status}" -ne 0 ] && [ ! -s "${tmp}/out" ]; then echo "ok    $1"; else wrong "$1"; fi
	elif [ "${status}" -eq 0 ] && [ "$(cut -f1,2 <"${tmp}/out" | tr '\t' '|')" = "$2" ]; then
		echo "ok    $1"
	else
		wrong "$1"
	fi
}

if [ "${shell}" != powershell.exe ]; then
	fresh
	passed "${old}"
	says 'all passed: green' green
	run ci.yml push completed failure
	job 'Build and test' failure
	job 'Known vulnerabilities' success
	says "a merge whose own run is red" 'CI: Build and test|failure'
	run ci.yml push completed success
	job 'Build and test' success
	run ci.yml pull_request completed failure
	job 'Build and test' failure
	says "the next merge's green one ends it, and a pull request's red one is not main's" green

	run ci.yml push completed cancelled
	says 'a merge whose run was cut off before any job began' 'CI: the run itself|cancelled'
	run codeql dynamic completed cancelled
	says 'and so for CodeQL' "$(printf 'CI: the run itself|cancelled\nCodeQL: the run itself|cancelled')"
	run ci.yml push completed success
	job 'Build and test' success
	run codeql dynamic completed success
	job 'Analyze (go)' success
	says 'until they run again' green

	run codeql dynamic completed failure
	job 'Analyze (go)' failure
	job 'Analyze (actions)' success
	says 'CodeQL, which has no file here' 'CodeQL: Analyze (go)|failure'
	if cut -f3 "${tmp}/out" | grep -qx "https://job/${id}"; then echo 'ok    with a link to its job'; else wrong 'it does not link to the job'; fi
	run codeql dynamic completed success "${new}" work
	job 'Analyze (go)' success
	run graph dynamic completed success
	job 'Update the graph' success
	says 'which its green on another branch does not end, nor anything else GitHub starts' 'CodeQL: Analyze (go)|failure'
	run codeql dynamic in_progress null
	says 'and which is waited for' "$(printf 'CodeQL|still running\nCodeQL: Analyze (go)|failure')"
	: >"${HUB}/runs-codeql"
	says 'nor is it green where it never ran' 'CodeQL|has not run'
	if [ "$(cut -f3 "${tmp}/out")" = "https://github.com/${repository}/actions/workflows/github-code-scanning/codeql" ]; then
		echo "ok    with a link to GitHub's page of its runs"
	else
		wrong "it does not link to GitHub's page of its runs"
	fi
	run codeql dynamic completed success "${old}" main 2020-01-06T04:11:00Z
	job 'Analyze (go)' success
	run graph dynamic completed failure
	job 'Update the graph' failure
	says 'an old push to main keeps its answer, and nothing else GitHub starts is asked' green

	first=$(printf '%s\n' "${scheduled}" | sed -n 1p)
	name=$(sed -n 's/^name: //p' ".github/workflows/${first}")
	run "${first}" schedule completed failure
	job 'The work' success
	job 'Another part' failure
	says 'a part of a scheduled run failed in the night' "${name}: Another part|failure"
	run "${first}" workflow_dispatch completed success "${new}" work
	job 'Another part' success
	says 'the same part, green on another branch, ends nothing' "${name}: Another part|failure"
	run "${first}" schedule completed success
	job 'The work' success
	job 'Another part' skipped
	says 'and neither does a run that skipped it' "${name}: Another part|failure"
	run "${first}" schedule completed cancelled
	job 'The work' cancelled
	job 'Another part' success
	says 'one that was cut off has not passed' "${name}: The work|cancelled"
	run "${first}" workflow_dispatch completed success
	job 'The work' success
	says 'started by hand on main, it counts' green
	run "${first}" schedule completed startup_failure
	says 'a workflow GitHub could not read has no jobs, and says so' "${name}: the run itself|startup_failure"
	run "${first}" workflow_dispatch completed success
	job 'The work' success
	job 'Another part' success
	says 'and is forgotten once it runs' green
	run "${first}" schedule completed cancelled
	says 'one cut off before any job began leaves the answer it had' green

	run "${first}" workflow_dispatch in_progress null
	says 'one that never ends is not green' "${name}|still running"
	mkdir "${HUB}/later"
	cp "${HUB}/runs-${first}" "${HUB}/later/"
	jq -c '.status = "completed" | .conclusion = "success"' "${HUB}/runs-${first}" >"${HUB}/later/runs-${first}"
	says 'and one that ends while it waits is read' green

	fresh
	passed "${new}"
	rm "${HUB}/runs-security-watch.yml"
	run security-watch.yml schedule completed success "${old}" main 2020-01-06T04:11:00Z
	job 'Known vulnerabilities' success
	says 'a workflow that has stopped running' 'Security watch|has not run'
	run security-watch.yml schedule completed success
	job 'Known vulnerabilities' success
	job 'Another part' skipped
	says 'and a job of one that has' 'Security watch: Another part|has not run'

	fresh
	passed "${new}"
	printf '1\n2\n' >"${HUB}/silent"
	says 'GitHub that answers at the third time' green
	printf '1\n2\n3\n' >"${HUB}/silent"
	says 'GitHub that does not answer' silent

	# The issue.
	GITHUB_REPOSITORY=${repository}
	export GITHUB_REPOSITORY
	tell() { # $1 what, $2 what is done, $3 the report's lines
		: >"${HUB}/did"
		printf '%b' "$3" >"${tmp}/report"
		status=0
		sh scripts/main-checks-issue.sh "${tmp}/report" >"${tmp}/out" 2>"${tmp}/err" || status=$?
		if [ "${status}/$(tr '\n' ',' <"${HUB}/did")" = "$2" ]; then echo "ok    $1"; else
			cat "${HUB}/did" >>"${tmp}/err"
			wrong "$1"
		fi
	}
	fresh
	{
		jq -cn '{number: 1, title: "A check on main is not green", body: "mine", state: "open", user: {login: "stranger"}}'
		jq -cn '{number: 2, title: "Pinned versions behind upstream", body: "pins", state: "open", user: {login: "github-actions[bot]"}}'
	} >"${HUB}/issues"
	red='Security watch: Known vulnerabilities\tfailure\thttps://job'
	tell 'green, and nothing was open: nothing is done' 0/ 'green\n'
	tell "red: an issue opens, whatever a stranger's or another of the bot's says" 0/opened\ 3, "${red}/1\n"
	body=$(jq -r 'select(.number == 3).body' "${HUB}/issues")
	case "${body}" in
	*'- [Security watch: Known vulnerabilities](https://job/1): failure'*) echo 'ok    it names the check and links to it' ;;
	*) wrong 'the issue does not name the check with its link' ;;
	esac
	tell 'red the next night too: the link moves, and no mail is sent' 0/wrote\ 3, "${red}/2\n"
	if [ "$(jq -r 'select(.number == 3).body' "${HUB}/issues" | grep -c 'https://job/2')" = 1 ]; then echo 'ok    it links to the newest run'; else wrong 'the link stayed on the old run'; fi
	tell 'another is red as well: it is said' '0/commented 3,wrote 3,' "CI: Build and test\tfailure\thttps://job/3\n${red}/3\n"
	tell 'another ending is news too' '0/commented 3,wrote 3,' "CI: Build and test\tcancelled\thttps://job/3\n${red}/3\n"
	tell 'an empty report closes nothing' 1/ ''
	tell 'and neither does one it cannot read' 1/ 'something else\n'
	tell 'green again: it closes' '0/commented 3,closed 3,' 'green\n'
	tell 'red again: a new one opens' 0/opened\ 4, "${red}/4\n"
	unset GITHUB_REPOSITORY
fi

# The statement that makes the tag, whole, from its first line to its last.
tr -d '\r' <"${here}/docs/RELEASING.md" |
	awk '/^if \("\$\(git -c .alias\.checks=/ { on = 1; n++ } on { print } on && /^} else / { on = 0 } END { exit n != 1 }' >"${tmp}/statement" || {
	echo 'docs/RELEASING.md does not make a tag by one statement that looks at the checks' >&2
	exit 1
}
tag=$(sed -n 's/^git tag -s \(v[0-9.]*\) .*/\1/p' "${tmp}/statement")
cd "${work}/scripts"
makes() { # $1 yes or no, $2 what
	: >"${tmp}/err"
	{ cat "${tmp}/statement" && echo; } | "${shell}" -NoProfile -NonInteractive -Command - >"${tmp}/out" 2>&1 || true
	there=no
	if [ -n "$(git tag -l "${tag}")" ]; then there=yes; fi
	said=yes
	if grep -q 'STOP: a check on main is not green' "${tmp}/out"; then said=no; fi
	if [ "${there}${said}" = "$1$1" ]; then echo "ok    $2"; else wrong "$2"; fi
	git tag -d "${tag}" >/dev/null 2>&1 || true
}
fresh
passed "${old}"
makes no 'no tag where the checks passed on an older commit only'
passed "${new}"
makes yes 'a tag where every check passed on this one'
run security-watch.yml workflow_dispatch completed failure
job 'Known vulnerabilities' success
job 'Known vulnerabilities in the newest release' failure
makes yes 'a fault in the release before this one does not hold it up'
for file in ${outside}; do
	run "${file}" schedule completed failure
	job 'The work' failure
	makes yes "nor does ${file}, which the release is not to blame for"
done
run security-watch.yml workflow_dispatch completed failure
job 'Known vulnerabilities' failure
makes no 'no tag where this one has a known vulnerability'
run security-watch.yml workflow_dispatch completed success
job 'Known vulnerabilities' success
run ci.yml push completed failure
job 'Build and test' failure
makes no "no tag where the merge's own run is red"
run ci.yml push completed success
job 'Build and test' success
run codeql dynamic completed failure
job 'Analyze (go)' failure
makes no 'no tag where CodeQL is red'
fresh
passed "${new}"
: >"${HUB}/runs-codeql"
run codeql dynamic completed success "${old}"
job 'Analyze (go)' success
makes no 'no tag where CodeQL read an older commit only'
fresh
passed "${new}"
printf '1\n2\n3\n' >"${HUB}/silent"
makes no 'no tag where GitHub does not answer'
exit "${failed}"
