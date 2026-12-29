package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAProgramAskedForItsVersionSaysIt(t *testing.T) {
	var out strings.Builder
	if !Print(&out, "borted", []string{"--version"}) || out.String() != "borted development\n" {
		t.Errorf("it said %q", out.String())
	}
	for _, args := range [][]string{nil, {}, {"version"}, {"-version=1"}, {"--version", "install"}, {"install", "--version"}} {
		out.Reset()
		if Print(&out, "borted", args) || out.Len() != 0 {
			t.Errorf("%q was taken for the question: %q", args, out.String())
		}
	}
}

// Every program a release holds answers, on Linux and elsewhere, before it
// reads its own arguments or asks for root.
func TestEveryProgramAnswersItsVersionFirst(t *testing.T) {
	mains, err := filepath.Glob("../../cmd/borte*/main_*.go")
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	for _, path := range mains {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		program := filepath.Base(filepath.Dir(path))
		want := "func main() {\n\tif version.Print(os.Stdout, \"" + program + "\", os.Args[1:]) {\n\t\treturn\n\t}\n"
		if !strings.Contains(strings.ReplaceAll(string(b), "\r\n", "\n"), want) {
			t.Errorf("%s does not answer --version first", path)
		}
		asked++
	}
	if asked != 16 {
		t.Errorf("%d main files were read, not two for each of the eight programs", asked)
	}
}

func TestWhichReleaseIsOlder(t *testing.T) {
	order := []string{"v0.1.0-rc1", "v0.1.0-rc2", "v0.1.0-rc10", "v0.1.0", "v0.1.1-rc1", "v0.1.1", "v0.2.0", "v0.10.0", "v1.0.0", "v2.0.0", "v10.0.0"}
	for i, a := range order {
		for j, b := range order {
			if got := Older(a, b); got != (i < j) {
				t.Errorf("%s older than %s: %t", a, b, got)
			}
		}
	}
	for _, odd := range []string{"development", "", "0.0.1", "v0.0", "v0.0.1.0", "v0.0.1-beta", "v0.0.1-rc", " v0.0.1", "v0.0.1\n", "v0.0.1234567890", "v0.0.-1"} {
		if Older(odd, "v1.0.0") || Older("v0.0.0", odd) {
			t.Errorf("%q was taken for a release", odd)
		}
	}
	if Older("v0.01.0", "v0.1.0") || Older("v0.1.0", "v0.01.0") {
		t.Error("one number written two ways is two releases")
	}
}

func TestACandidateIsNoRelease(t *testing.T) {
	for _, s := range []string{"v0.1.0", "v1.0.0", "v10.20.30", "v0.0.0", "v999999999.0.0"} {
		if !Final(s) {
			t.Errorf("%q is no release", s)
		}
	}
	for _, s := range []string{
		"", "development", "v0.1.0-rc1", "0.1.0", "v0.1", "v0.1.0.0", "V0.1.0", " v0.1.0", "v0.1.0 ", "v0.1.0\n", "v01.1.0", "v0.01.0", "v0.1.00",
		"v0.1.-1", "v0.1.0+x", "v1234567890.0.0", "v0..0", "v0.1.0\nv0.2.0", "v٠.1.0",
	} {
		if Final(s) {
			t.Errorf("%q is a release", s)
		}
	}
	if Final(Development) {
		t.Error("a program built from source is a release")
	}
}
