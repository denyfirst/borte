package release

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	root      = "../.."
	signer    = "releases@denyfirst.dev"
	namespace = "borte-release@denyfirst.dev"
	// The release key's fingerprint, as Denyfirst publishes it.
	fingerprint = "SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y"
)

// trusted returns the lines of .allowed_signers that trust a key.
func trusted(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, ".allowed_signers"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for line := range strings.Lines(string(b)) {
		if line = strings.TrimRight(line, "\r\n"); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

// One key signs for every Denyfirst product, so it is trusted here for
// Borte's releases alone.
func TestTheReleaseKeySignsForBorteAlone(t *testing.T) {
	lines := trusted(t)
	if len(lines) != 1 {
		t.Fatalf("%d keys are trusted: %q", len(lines), lines)
	}
	rest, ok := strings.CutPrefix(lines[0], signer+` namespaces="`+namespace+`" ssh-ed25519 `)
	if !ok {
		t.Fatalf("the key is trusted in another form: %q", lines[0])
	}
	encoded, _, _ := strings.Cut(rest, " ")
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(key)
	if got := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]); got != fingerprint {
		t.Errorf("the key is %s, not %s", got, fingerprint)
	}
}

// walk reads every text a person wrote in the repository, but for this
// package's own tests, which name what they look for.
func walk(t *testing.T, read func(path, text string)) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == ".work" || n == "dist" || n == "dist-local" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasSuffix(path, "_test.go") && filepath.Base(filepath.Dir(path)) == "release" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		read(rel, strings.ReplaceAll(string(b), "\r\n", "\n"))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

var (
	command = regexp.MustCompile(`-Y (?:sign|verify|check-novalidate)\b`)
	named   = regexp.MustCompile(`(?:^|\s)-n\s+(\S+)`)
	// How a script holds the namespace: written once, at the start of a line,
	// and nowhere given another value.
	held = regexp.MustCompile(`(?mi)^\s*\$?namespace\s*=\s*(\S+)`)
)

// Every command in the repository that signs or checks a release names the
// one namespace, or a script's own constant that holds it.
func TestEveryReleaseCommandNamesBortesNamespace(t *testing.T) {
	found := map[string]int{}
	walk(t, func(path, text string) {
		for _, at := range command.FindAllStringIndex(text, -1) {
			found[filepath.ToSlash(path)]++
			// A command may go on over a few lines.
			after := text[at[1]:min(at[1]+300, len(text))]
			name := ""
			if n := named.FindStringSubmatch(after); n != nil {
				name = strings.Trim(n[1], "\"'`\\")
			}
			switch name {
			case "$Namespace", "${namespace}", "${2:-${namespace}}":
				values := held.FindAllStringSubmatch(text, -1)
				if len(values) != 1 {
					t.Errorf("%s gives its namespace %d values", path, len(values))
					continue
				}
				name = strings.Trim(values[0][1], "\"'")
			}
			if name != namespace {
				t.Errorf("%s: %q names no namespace, or another: %q", path, text[at[0]:min(at[1]+120, len(text))], name)
			}
		}
	})
	for _, path := range []string{
		".allowed_signers", ".github/workflows/reproduce.yml", "docs/INSTALL.md", "docs/VERIFY.md",
		"scripts/release.ps1", "scripts/test-install-lines.sh", "scripts/test-release-script.sh",
	} {
		if found[path] == 0 {
			t.Errorf("%s holds no command that signs or checks a release", path)
		}
	}
}

// ssh-keygen takes the line as it is written: a list signed for another
// product, or for none, is refused. A throwaway key stands for the release
// key.
func TestAListSignedForAnotherProductIsRefused(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("no ssh-keygen here")
	}
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	run := func(in string, args ...string) error {
		c := exec.Command(keygen, args...)
		c.Stdin = strings.NewReader(in)
		out, err := c.CombinedOutput()
		t.Logf("%s: %v\n%s", strings.Join(args[:2], " "), err, out)
		return err
	}
	if err := run("", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", at("key")); err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(at("key.pub"))
	if err != nil {
		t.Fatal(err)
	}
	line := trusted(t)[0]
	from := strings.Index(line, "ssh-ed25519 ")
	if from < 0 {
		t.Fatalf("no key in %q", line)
	}
	if err := os.WriteFile(at("signers"), []byte(line[:from]+string(pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	const list = "0000000000000000000000000000000000000000000000000000000000000000  borte\n"
	for _, signed := range []string{namespace, "file", "mohur-release@denyfirst.dev", "git"} {
		if err := os.WriteFile(at("list"), []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := run("", "-Y", "sign", "-f", at("key"), "-n", signed, at("list")); err != nil {
			t.Fatal(err)
		}
		for _, asked := range []string{namespace, signed} {
			err := run(list, "-Y", "verify", "-f", at("signers"), "-I", signer, "-n", asked, "-s", at("list.sig"))
			if (err == nil) != (signed == namespace) {
				t.Errorf("signed in %q and checked in %q: %v", signed, asked, err)
			}
		}
		if err := os.Remove(at("list.sig")); err != nil {
			t.Fatal(err)
		}
	}
}
