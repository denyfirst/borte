package release

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// file returns a file of the repository with plain line ends.
func file(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// code leaves out the lines that are only a comment.
func code(text string) string {
	var lines []string
	for line := range strings.SplitSeq(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

var jobName = regexp.MustCompile(`^  ([a-z0-9-]+):$`)

// jobs splits a workflow into its jobs, without comments.
func jobs(t *testing.T, name string) map[string]string {
	t.Helper()
	_, after, ok := strings.Cut(code(file(t, ".github/workflows/"+name)), "\njobs:\n")
	if !ok {
		t.Fatalf("%s has no jobs", name)
	}
	found, job := map[string]string{}, ""
	for line := range strings.SplitSeq(after, "\n") {
		if m := jobName.FindStringSubmatch(line); m != nil {
			job = m[1]
			continue
		}
		found[job] += line + "\n"
	}
	if found[""] != "" {
		t.Fatalf("%s: no job holds %q", name, found[""])
	}
	return found
}

func workflows(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(root, ".github/workflows/*"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	var names []string
	for _, p := range paths {
		names = append(names, filepath.Base(p))
	}
	return names
}

var (
	runsOn   = regexp.MustCompile(`(?m)^    runs-on: (.*)$`)
	pinned   = regexp.MustCompile(`^(ubuntu-24\.04|windows-2025)$`)
	anAction = regexp.MustCompile(`(?m)^\s*(- )?uses:`)
	aTag     = "grep -Eqx 'v[0-9]+"
	itsChars = "'' | *[!A-Za-z0-9.-]*)"
)

// What every workflow keeps to: no right it did not ask for, no action of
// somebody else's, a runner that does not change by itself, and no tag matched
// line by line before its characters are.
func TestEveryWorkflowKeepsTheRules(t *testing.T) {
	for _, name := range workflows(t) {
		text := code(file(t, ".github/workflows/"+name))
		if !strings.Contains(text, "\npermissions: {}\n") {
			t.Errorf("%s does not begin with no rights", name)
		}
		if anAction.MatchString(text) {
			t.Errorf("%s uses an action", name)
		}
		for job, body := range jobs(t, name) {
			on := runsOn.FindAllStringSubmatch(body, -1)
			if len(on) != 1 || !pinned.MatchString(on[0][1]) {
				t.Errorf("%s: job %s does not name its runner by version: %q", name, job, on)
			}
			if !strings.Contains(body, "\n    permissions:") {
				t.Errorf("%s: job %s does not say which rights it needs", name, job)
			}
			for before, rest, ok := strings.Cut(body, aTag); ok; before, rest, ok = strings.Cut(rest, aTag) {
				if !strings.Contains(before, itsChars) {
					t.Errorf("%s: job %s matches a tag line by line before it refuses other characters", name, job)
				}
			}
		}
	}
}

// reaches finds a line that can bring something in from outside, or send it
// there. git may say where it is without being listed.
var (
	reaches = regexp.MustCompile(`\bgit\b|\bgh\b|\b(curl|wget|docker|podman|npx?|pip3?)\b|\bgo (run|install|get)\b|https?:|\b(origin|FETCH_HEAD|heads)\b`)
	itsHead = "git rev-parse HEAD)"
	fetches = []string{
		"git init -q",
		`git remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"`,
		`git fetch -q --depth 1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"`,
		`git checkout -q --detach "refs/tags/${TAG}"`,
	}
	stopsElsewhere = "if [ \"$(git rev-parse HEAD)\" != \"${CHECKED}\" ]; then\n" +
		"            echo \"::error::${TAG} is not on the commit the tag job checked.\" >&2\n            exit 1\n          fi\n"
)

// main's copy of the tag check runs only in a job that holds no token. Every
// other job of a release workflow waits for that one, builds the commit it
// checked, runs nothing of main, and reaches outside in the lines written here
// and in no other.
func TestTheReleaseWorkflowsRunOnlyWhatTheyMust(t *testing.T) {
	outside := map[string]map[string][]string{
		"build-release.yml": {"build": append(slices.Clone(fetches),
			`open="$(gh pr list --repo "${GITHUB_REPOSITORY}" --state open --base main \`,
			"go install golang.org/x/vuln/cmd/govulncheck@v1.9.0",
			`if gh release view "${TAG}" >/dev/null 2>&1; then`,
			`if [ "$(gh release view "${TAG}" --json isDraft --jq .isDraft)" != "true" ]; then`,
			`gh release delete "${TAG}" --yes`,
			`gh release create "${TAG}" dist/* --draft --verify-tag --title "${TAG}" \`,
		)},
		"reproduce.yml": {"reproduce": append(slices.Clone(fetches),
			`gh release download "${TAG}" --dir published`,
			// main's release key, compared with the tag's and never run.
			`curl -fsSL "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/main/.allowed_signers" \`,
		)},
	}
	for name, listed := range outside {
		all := jobs(t, name)
		tag := all["tag"]
		for _, need := range []string{
			"    permissions: {}\n",
			`git fetch -q --no-tags origin "+refs/tags/${TAG}:refs/tags/${TAG}" \` + "\n            \"+refs/heads/main:refs/remotes/origin/main\"\n",
			`git show refs/remotes/origin/main:scripts/check-release-tag.sh >"${RUNNER_TEMP}/check-release-tag.sh"` + "\n",
			`sh "${RUNNER_TEMP}/check-release-tag.sh" "${TAG}" refs/remotes/origin/main` + "\n",
			`printf 'commit=%s\n' "$(git rev-parse "refs/tags/${TAG}^{commit}")" >>"${GITHUB_OUTPUT}"` + "\n",
			"      commit: ${{ steps.check.outputs.commit }}\n",
		} {
			if !strings.Contains(tag, need) {
				t.Errorf("%s: the tag job no longer holds %q", name, need)
			}
		}
		if strings.Contains(tag, "github.token") || strings.Contains(tag, "secrets") {
			t.Errorf("%s: the tag job holds a token", name)
		}
		if len(all) != 1+len(listed) {
			t.Errorf("%s has %d jobs, not the tag's and %d more", name, len(all), len(listed))
		}
		for job, want := range listed {
			body := all[job]
			if !strings.Contains(body, "    needs: tag\n") {
				t.Errorf("%s: job %s does not wait for the tag job", name, job)
			}
			if !strings.Contains(body, "          CHECKED: ${{ needs.tag.outputs.commit }}\n") || !strings.Contains(body, stopsElsewhere) {
				t.Errorf("%s: job %s does not stop on another commit than the tag job checked", name, job)
			}
			var got []string
			for line := range strings.SplitSeq(body, "\n") {
				line = strings.TrimSpace(line)
				if reaches.MatchString(strings.ReplaceAll(line, itsHead, "")) && !strings.HasPrefix(line, "GH_") && !strings.HasPrefix(line, "--notes") {
					got = append(got, line)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: job %s reaches outside in\n%s\nnot in\n%s", name, job, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}

	build := code(file(t, ".github/workflows/build-release.yml"))
	if !strings.Contains(build, "\nconcurrency:\n  group: build-release-${{ inputs.tag || github.ref_name }}\n  cancel-in-progress: false\n") {
		t.Error("two builds of one tag can run at once, or one that has begun is cancelled")
	}
	// In this order: nothing runs beside the build, the record is on the list,
	// and what does not pass is not staged.
	at := 0
	for _, step := range []string{
		"Refuse to build while a pull request waits on main\n        if: github.event_name == 'push'\n",
		"Build\n        run: bash scripts/build.sh \"${TAG}\" dist\n", ">dist/BUILD\n", "sha256sum -- *",
		"sh scripts/check-release-list.sh dist \"${TAG}\"", "go vet ./...", "go test ", "govulncheck\" ./...", "gh release create ",
	} {
		i := strings.Index(build[at:], step)
		if i < 0 {
			t.Errorf("build-release.yml does not hold %q in its place", step)
			continue
		}
		at += i
	}
}

// release.ps1 runs on the machine that holds the key, so it reads no file of
// main and asks twice whether the checkout is the tag and nothing else.
func TestTheSigningScriptReadsOnlyTheTag(t *testing.T) {
	text := file(t, "scripts/release.ps1")
	// Windows PowerShell reads a script without a byte-order mark in the
	// machine's own code page, where another character becomes others.
	if i := strings.IndexFunc(text, func(r rune) bool { return r > '~' }); i >= 0 {
		t.Errorf("it holds a character that is not ASCII at byte %d", i)
	}
	script := code(text)
	if strings.Contains(script, "origin/main:") {
		t.Error("it reads a file of main")
	}
	for want, times := range map[string]int{
		"git status --porcelain --untracked-files=all --ignored=matching":                                      1,
		`$itsOwn = '^!! (dist|dist-local)/$'`:                                                                  1,
		"\n    Assert-TagCheckout '":                                                                           2,
		"git fetch --quiet --no-tags origin '+refs/heads/main:refs/remotes/origin/main'":                       1,
		"& $bash.Source scripts/check-release-tag.sh $Tag refs/remotes/origin/main":                            1,
		"& $bash.Source scripts/check-release-list.sh \"dist/$Tag\" $Tag":                                      1,
		"& $bash.Source $buildScript $Tag 'dist-local'":                                                        1,
		"$env:NoDefaultCurrentDirectoryInExePath = '1'":                                                        1,
		"ssh-keygen -Y sign -f $SigningKey -n $Namespace $checksums":                                           1,
		"param(\n    [Parameter(Mandatory = $true)]\n    [ValidatePattern('^v\\d+\\.\\d+\\.\\d+(-rc\\d+)?$')]": 1,
	} {
		if n := strings.Count(script, want); n != times {
			t.Errorf("it holds %q %d times, not %d", want, n, times)
		}
	}
}

// The release build's flags decide its bytes, so they are written once, and
// this machine's own Go settings have no say. -buildvcs marks that command: no
// other build here sets it.
func TestTheReleaseBuildCommandIsWrittenOnce(t *testing.T) {
	var copies []string
	walk(t, func(path, text string) {
		if strings.Contains(text, "go build") && strings.Contains(text, "-build"+"vcs=") {
			copies = append(copies, filepath.ToSlash(path))
		}
	})
	if !slices.Equal(copies, []string{"scripts/build.sh"}) {
		t.Errorf("it is in %q", copies)
	}
	script := code(file(t, "scripts/build.sh"))
	for _, need := range []string{
		"\nexport GOWORK=off\n", "\nexport GOENV=off GOFLAGS='' GOEXPERIMENT='' GOFIPS140=off\n",
		"\nexport GOAMD64=v1 GOARM64=v8.0\n", "\nunset GOOS GOARCH\n", "\nexport GOTOOLCHAIN\n", "CGO_ENABLED=0 GOOS=linux ",
	} {
		if !strings.Contains(script, need) {
			t.Errorf("scripts/build.sh no longer holds %q", need)
		}
	}
	if n := strings.Count(file(t, "docs/VERIFY.md"), "\nbash scripts/build.sh "); n != 1 {
		t.Errorf("docs/VERIFY.md runs scripts/build.sh %d times", n)
	}
}

// main requires "Build and test" by name. It waits for every part it was split
// into, always runs, and passes only if each one did.
func TestTheRequiredCheckWaitsForEveryPart(t *testing.T) {
	all := jobs(t, "ci.yml")
	required := all["build"]
	m := regexp.MustCompile(`(?m)^    needs: \[(.*)\]$`).FindStringSubmatch(required)
	if m == nil {
		t.Fatal("it waits for nothing")
	}
	needs := strings.Split(m[1], ", ")
	for job := range all {
		// These two are required by their own names.
		if job != "build" && job != "analysis" && job != "commit-signatures" && !slices.Contains(needs, job) {
			t.Errorf("it does not wait for %s", job)
		}
	}
	each := strings.TrimSuffix(strings.Repeat("success ", len(needs)), " ")
	for _, need := range []string{
		"    name: Build and test\n    if: always()\n",
		"          RESULTS: ${{ join(needs.*.result, ' ') }}\n",
		"          test \"${RESULTS}\" = '" + each + "'\n",
	} {
		if !strings.Contains(required, need) {
			t.Errorf("it no longer holds %q", need)
		}
	}
	if strings.Contains(code(file(t, ".github/workflows/ci.yml")), "continue-on-error") {
		t.Error("a part may fail and pass")
	}
}

// Each release script is tried by CI, and those that need Windows on Windows.
func TestCITriesEveryReleaseScript(t *testing.T) {
	all := jobs(t, "ci.yml")
	scripts, err := filepath.Glob(filepath.Join(root, "scripts/test-*.sh"))
	if err != nil || len(scripts) < 7 {
		t.Fatalf("%d scripts: %v", len(scripts), err)
	}
	page := file(t, "docs/RELEASING.md")
	for _, path := range scripts {
		name := "scripts/" + filepath.Base(path)
		if !strings.Contains(all["release"], "sh "+name) && !strings.Contains(all["release-windows"], "sh "+name) {
			t.Errorf("CI does not run %s", name)
		}
		if !strings.Contains(page, "| `"+name+"` |") {
			t.Errorf("docs/RELEASING.md does not say what %s tries", name)
		}
		// Such a script passes on Linux without trying everything.
		if text := file(t, name); strings.Contains(text, "powershell.exe") && !strings.Contains(all["release-windows"], "run: sh "+name+"\n") {
			t.Errorf("CI does not run %s on Windows", name)
		}
	}
	for _, need := range []string{
		"    needs: release\n", "    runs-on: windows-2025\n", "          LINUX: ${{ needs.release.outputs.sums }}\n",
		"          if [ -z \"${LINUX}\" ] || [ \"${have}\" != \"${LINUX}\" ]; then\n",
	} {
		if !strings.Contains(all["release-windows"], need) {
			t.Errorf("the Windows job no longer compares its bytes with Linux's: %q", need)
		}
	}
}

// Every scheduled job names a schedule it does not run on, and that one is on
// the list above it: a time changed in one place alone would otherwise leave a
// job that never runs.
func TestEveryScheduledJobStillRuns(t *testing.T) {
	text := code(file(t, ".github/workflows/freshness.yml"))
	var crons []string
	for _, m := range regexp.MustCompile(`(?m)^    - cron: '([^']+)'$`).FindAllStringSubmatch(text, -1) {
		crons = append(crons, m[1])
	}
	if len(crons) != 2 || !regexp.MustCompile(`^\d+ \d+ \* \* \*$`).MatchString(crons[0]) || !regexp.MustCompile(`^\d+ \d+ \* \* \d$`).MatchString(crons[1]) {
		t.Fatalf("the schedules are %q, not a nightly one and a weekly one", crons)
	}
	not := map[string]string{"vulnerabilities": crons[1], "release": crons[1], "versions": crons[0]}
	all := jobs(t, "freshness.yml")
	if len(all) != len(not) {
		t.Errorf("there are %d jobs, not %d", len(all), len(not))
	}
	for job, cron := range not {
		if want := "    if: github.event.schedule != '" + cron + "'\n"; !strings.Contains(all[job], want) || strings.Count(all[job], "\n    if: ") != 1 {
			t.Errorf("job %s does not hold %q alone", job, want)
		}
	}
}

// The pages write the release key out as main trusts it, and fetch none: a
// key fetched from GitHub comes from where the release does. Each names one
// release, or none yet, and never the latest.
func TestThePagesWriteTheReleaseKeyOut(t *testing.T) {
	fields := strings.Fields(trusted(t)[0])
	line := "echo '" + signer + " " + fields[2] + " " + fields[3] + "' > allowed_signers"
	release := regexp.MustCompile(`(?m)^V=(vX\.Y\.Z|v[0-9]+\.[0-9]+\.[0-9]+)$`)
	for _, page := range []string{"docs/INSTALL.md", "docs/VERIFY.md"} {
		text := file(t, page)
		if n := strings.Count(text, "\n"+line+"\n"); n != 1 || strings.Count(text, "> allowed_signers") != 1 {
			t.Errorf("%s writes the key out %d times as a line of its own", page, n)
		}
		if strings.Count(text, "\nV=") != 1 || !release.MatchString(text) {
			t.Errorf("%s does not name one release", page)
		}
		if n := strings.Count(text, "/releases/download/${V}/"); n != 1 || strings.Contains(text, "releases/latest") {
			t.Errorf("%s does not download the release it names", page)
		}
		if !strings.Contains(text, fingerprint) {
			t.Errorf("%s does not show the key's fingerprint", page)
		}
	}
}
