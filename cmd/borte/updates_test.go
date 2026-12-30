package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/updates"
	"github.com/denyfirst/borte/internal/version"
)

// TestTheLinesAreTheGuides: what root pastes is what docs/INSTALL.md has, which
// scripts/test-install-lines.sh runs.
func TestTheLinesAreTheGuides(t *testing.T) {
	file, err := os.ReadFile(filepath.Join("..", "..", "docs", "INSTALL.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, guide, _ := strings.Cut(strings.ReplaceAll(string(file), "\r\n", "\n"), "\n## Upgrading\n")
	guide, _, _ = strings.Cut(guide, "\n## ")
	if n := strings.Count(guide, "\n```sh\n"+upgradeLines+"```\n"); n != 1 {
		t.Errorf("the guide has root's lines %d times:\n%s", n, upgradeLines)
	}
	if n := strings.Count(upgradeLines, noRelease); n != 1 || !strings.HasPrefix(upgradeLines, "V="+noRelease+"\n") {
		t.Errorf("the lines name a release %d times", n)
	}
	if strings.Count(upgradeLines, updates.ReleaseKey) != 1 || strings.Count(upgradeLines, " -n "+updates.Namespace+" ") != 1 {
		t.Error("the lines do not hold a release to denyfirst's key and to Borte's name")
	}

}

func TestRootHearsHowTheGateStands(t *testing.T) {
	found := func(release string) updates.Answer {
		return updates.Answer{Result: updates.Found, Release: release}
	}
	none := updates.Answer{Result: updates.NoRelease}
	for _, c := range []struct {
		runs string
		says updates.Answer
		want string
	}{
		{"v0.2.0", found("v0.2.0"), "This gate runs v0.2.0, the newest release.\n"},
		{version.Development, none, "denyfirst has released no Borte yet. This gate runs one built from source.\n"},
		{"v0.1.0-rc1", none, "denyfirst has released no Borte yet. This gate runs one called v0.1.0-rc1.\n"},
		{version.Development, found("v0.2.0"), "The newest release is v0.2.0, signed by denyfirst. This gate runs one built from\n" +
			"source: only you know whether that is older.\n" +
			"What is new: https://github.com/denyfirst/borte/releases/tag/v0.2.0\n" +
			"How to take it: https://github.com/denyfirst/borte/blob/main/docs/INSTALL.md#upgrading\n"},
		{"v0.3.0-rc1", found("v0.2.0"), "This gate runs v0.3.0-rc1, and the newest release is v0.2.0, an older one.\n"},
		{"v0.9.0", found("v0.10.0"), "Borte v0.10.0 is out, signed by denyfirst. This gate runs v0.9.0.\n" +
			"What is new: https://github.com/denyfirst/borte/releases/tag/v0.10.0\n\n" +
			"Paste these lines on this server to upgrade. They check the signature once more,\n" +
			"and Borte makes a backup first. The pages and web places are away for some\n" +
			"seconds. If anything fails, v0.9.0 comes back.\n\n" +
			"V=v0.10.0\n" + strings.TrimPrefix(upgradeLines, "V=vX.Y.Z\n")},
		{"v0.2.0-rc3", found("v0.2.0"), "Borte v0.2.0 is out, signed by denyfirst. This gate runs v0.2.0-rc3.\n" +
			"What is new: https://github.com/denyfirst/borte/releases/tag/v0.2.0\n\n" +
			"Paste these lines on this server to upgrade. They check the signature once more,\n" +
			"and Borte makes a backup first. The pages and web places are away for some\n" +
			"seconds. If anything fails, v0.2.0-rc3 comes back.\n\n" +
			"V=v0.2.0\n" + strings.TrimPrefix(upgradeLines, "V=vX.Y.Z\n")},
	} {
		var out strings.Builder
		if err := sayNewest(&out, c.runs, c.says); err != nil || out.String() != c.want {
			t.Errorf("%s runs, and %+v (%v):\n%s\nnot\n%s", c.runs, c.says, err, out.String(), c.want)
		}
	}
}

// What root has to look at ends the command as a failure, and shows no lines.
func TestRootIsWarnedOfWhatIsNoGoodNews(t *testing.T) {
	const unknown = "it is not known whether a newer Borte is out: "
	const kept = ", and this gate runs v0.2.0. Either that one was taken back, or somebody keeps the newest from this gate."
	for a, want := range map[updates.Answer]string{
		{Result: updates.NotSigned}:                 "denyfirst did not sign what GitHub gave. Do not upgrade now: somebody may have changed the release there",
		{Result: updates.NoName}:                    unknown + "the name github.com cannot be looked up. ",
		{Result: updates.Inside}:                    unknown + "github.com leads to an address that is not on the internet. ",
		{Result: updates.Unreachable}:               unknown + "GitHub does not answer. ",
		{Result: updates.Untrusted}:                 unknown + "what answers has no certificate for GitHub's name. ",
		{Result: updates.Odd}:                       unknown + "GitHub answers in a way this Borte does not know. ",
		{Result: updates.NoRelease}:                 "GitHub has no release of Borte" + kept,
		{Result: updates.Found, Release: "v0.1.12"}: "GitHub names v0.1.12 as the newest Borte" + kept,
	} {
		var out strings.Builder
		err := sayNewest(&out, "v0.2.0", a)
		if err == nil || !strings.HasPrefix(err.Error(), want) || out.String() != "" {
			t.Errorf("%+v: %v, and %q", a, err, out.String())
			continue
		}
		if a.Result != updates.NotSigned && !strings.HasSuffix(err.Error(), ": "+releasesPage) {
			t.Errorf("%+v does not say where to look: %v", a, err)
		}
	}
}
