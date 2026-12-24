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
	if asked != 12 {
		t.Errorf("%d main files were read, not two for each of the six programs", asked)
	}
}
