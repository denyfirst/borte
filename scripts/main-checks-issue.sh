#!/bin/sh
# Keeps one issue open while a check on main is not green, from what
# scripts/main-checks.sh printed, and closes it when all of them are.
#
#   sh scripts/main-checks-issue.sh <file>
#
# The issue names each check, how it ended and where to read it, and nothing
# of what it found: the issue is public, and a finding may be a fault nobody
# has fixed yet. A comment is written only when the checks that are red change,
# so a mail means news. The issue is found by its title and by who opened it: a
# stranger can open one under the same title, and would then hold the alarm.
set -eu
repo=${GITHUB_REPOSITORY:?}
report=$1
title='A check on main is not green'
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

if [ ! -s "${report}" ]; then
	echo 'The report is empty, so nothing is known.' >&2
	exit 1
fi
open=$(gh api "repos/${repo}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100" \
	--jq "[.[] | select(.title == \"${title}\")][0].number // empty")

if [ "$(cat "${report}")" = green ]; then
	if [ -n "${open}" ]; then
		gh api -X POST "repos/${repo}/issues/${open}/comments" -f body='Every check on main is green again.' --silent
		gh api -X PATCH "repos/${repo}/issues/${open}" -f state=closed --silent
		echo "Closed issue ${open}."
	fi
	exit 0
fi

awk -F '\t' 'NF != 3 { bad = 1 } { print "- [" $1 "](" $3 "): " $2 } END { exit bad }' "${report}" >"${tmp}/list" || {
	echo 'The report has a line this does not read.' >&2
	exit 1
}
{
	echo 'Nobody waits for these checks, so they say it here. The newest answer of each is not green:'
	echo
	cat "${tmp}/list"
	echo
	echo 'Find out why before the next change and before a release. A check that fails now and then fails for a reason too, so do not only run it again. When the newest answer of each is green, this issue closes itself.'
} >"${tmp}/body"

if [ -z "${open}" ]; then
	gh api -X POST "repos/${repo}/issues" -f title="${title}" -F body=@"${tmp}/body" --jq '"Opened issue \(.number)."'
	exit 0
fi
# The links move every night with the runs; what is red is what is compared.
red() { tr -d '\r' | sed -n 's/^- \[\(.*\)\](.*): \(.*\)$/\1: \2/p'; }
gh api "repos/${repo}/issues/${open}" --jq .body >"${tmp}/before"
if [ "$(red <"${tmp}/before")" != "$(red <"${tmp}/list")" ]; then
	{
		echo 'What is not green has changed:'
		echo
		cat "${tmp}/list"
	} >"${tmp}/comment"
	gh api -X POST "repos/${repo}/issues/${open}/comments" -F body=@"${tmp}/comment" --silent
fi
gh api -X PATCH "repos/${repo}/issues/${open}" -F body=@"${tmp}/body" --silent
echo "Issue ${open} says what is red now."
