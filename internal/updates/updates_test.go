package updates

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/sshsig"
	"github.com/denyfirst/borte/internal/sshsig/sshsigtest"
)

var hash = hex.EncodeToString(make([]byte, 32))

// listOf is a release's list with these files.
func listOf(names ...string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString(hash + "  " + n + "\n")
	}
	return b.String()
}

func release(v string) string {
	return listOf("BUILD", "borte_"+v+"_linux_amd64.tar.gz", "borte_"+v+"_linux_arm64.tar.gz")
}

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

// The key compiled in is the one .allowed_signers trusts, for the namespace
// it trusts it for. When the key changes, both change.
func TestTheReleaseKeyIsTheOneThatSigns(t *testing.T) {
	b, err := os.ReadFile("../../.allowed_signers")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\nreleases@denyfirst.dev namespaces=\"" + Namespace + "\" ssh-ed25519 " + ReleaseKey + " "; strings.Count(string(b), want) != 1 {
		t.Errorf(".allowed_signers does not hold %q", want)
	}
	key, err := sshsig.ParseKey(ReleaseKey)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := base64.StdEncoding.DecodeString(sshsigtest.Key(key))
	if err != nil {
		t.Fatal(err)
	}
	// As the guide shows it, and as denyfirst publishes it.
	sum := sha256.Sum256(blob)
	if got := base64.RawStdEncoding.EncodeToString(sum[:]); got != "ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y" {
		t.Errorf("its fingerprint is SHA256:%s", got)
	}
}

func TestASignedListNamesItsRelease(t *testing.T) {
	public, private := newKey(t)
	list := []byte(release("v0.2.0"))
	sig := sshsigtest.Sign(private, Namespace, list)
	if a := ReadBy(public, "v0.2.0", list, sig); a != (Answer{Result: Found, Release: "v0.2.0"}) {
		t.Errorf("%+v", a)
	}
	// Nobody but denyfirst: the same list and a signature that holds, by a key
	// that is not the one compiled in.
	if a := Read("v0.2.0", list, sig); a != (Answer{Result: NotSigned}) {
		t.Errorf("another key's: %+v", a)
	}
}

func TestAListThatIsNotDenyfirstsNamesNothing(t *testing.T) {
	public, private := newKey(t)
	_, other := newKey(t)
	list := []byte(release("v0.2.0"))
	sig := sshsigtest.Sign(private, Namespace, list)
	for name, c := range map[string]struct {
		release   string
		list, sig []byte
	}{
		"another key's":             {"v0.2.0", list, sshsigtest.Sign(other, Namespace, list)},
		"for Keybash":               {"v0.2.0", list, sshsigtest.Sign(private, "keybash-release@denyfirst.dev", list)},
		"for any file":              {"v0.2.0", list, sshsigtest.Sign(private, "file", list)},
		"changed after it":          {"v0.3.0", []byte(release("v0.3.0")), sig},
		"a hash changed":            {"v0.2.0", []byte(strings.Replace(string(list), "0", "1", 1)), sig},
		"without a signature":       {"v0.2.0", list, nil},
		"without a list":            {"v0.2.0", nil, sig},
		"an older one's, renamed":   {"v0.3.0", list, sig},
		"a newer one's, under this": {"v0.1.0", list, sig},
		"under no name":             {"", list, sig},
	} {
		if a := ReadBy(public, c.release, c.list, c.sig); a != (Answer{Result: NotSigned}) {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

// What denyfirst signed and this Borte cannot read is no warning, and no
// release either.
func TestASignedListThatNamesNoOneRelease(t *testing.T) {
	public, private := newKey(t)
	whole := release("v0.2.0")
	for name, list := range map[string]string{
		"a candidate's":          release("v0.2.0-rc1"),
		"of two releases":        listOf("borte_v0.2.0_linux_amd64.tar.gz", "borte_v0.3.0_linux_arm64.tar.gz"),
		"without an archive":     listOf("BUILD"),
		"of another product":     listOf("keybash_v0.2.0_linux_amd64.tar.gz"),
		"of another system":      listOf("borte_v0.2.0_windows_amd64.tar.gz"),
		"a name twice":           whole + listOf("BUILD"),
		"an archive twice":       whole + listOf("borte_v0.2.0_linux_amd64.tar.gz"),
		"empty":                  "",
		"an empty line":          whole + "\n",
		"no end of the line":     strings.TrimSuffix(whole, "\n"),
		"Windows' lines":         strings.ReplaceAll(whole, "\n", "\r\n"),
		"one space":              strings.Replace(whole, "  ", " ", 1),
		"a star for the space":   strings.Replace(whole, "  ", " *", 1),
		"a short hash":           strings.Replace(whole, "00", "0", 1),
		"a hash in capitals":     strings.Replace(whole, "00", "AA", 1),
		"words after the name":   strings.Replace(whole, "BUILD", "BUILD x", 1),
		"a folder in the name":   strings.Replace(whole, "BUILD", "../BUILD", 1),
		"another way to write 2": release("v0.02.0"),
		"too long":               whole + listOf(strings.Repeat("x", MaxList)),
	} {
		if a := ReadBy(public, "v0.2.0", []byte(list), sshsigtest.Sign(private, Namespace, []byte(list))); a != (Answer{Result: Odd}) {
			t.Errorf("%s: %+v", name, a)
		}
	}
	// A later release may hold more than Borte knows of today.
	more := whole + listOf("borte_v0.2.0_amd64.deb", "SBOM.json")
	if a := ReadBy(public, "v0.2.0", []byte(more), sshsigtest.Sign(private, Namespace, []byte(more))); a.Release != "v0.2.0" {
		t.Errorf("a list with more files: %+v", a)
	}
}

func TestAnAnswerIsAReleaseOrAReason(t *testing.T) {
	good := []Answer{{Found, "v0.2.0"}, {NoRelease, ""}, {NoName, ""}, {Inside, ""}, {Unreachable, ""}, {Untrusted, ""}, {Odd, ""}, {NotSigned, ""}}
	for _, a := range good {
		if !a.Valid() {
			t.Errorf("%+v is none", a)
		}
	}
	for _, a := range []Answer{{}, {Found, ""}, {Found, "v0.2.0-rc1"}, {Found, "development"}, {0, "v0.2.0"}, {NoRelease, "v0.2.0"}, {NotSigned, "v0.2.0"}, {lastResult + 1, ""}, {255, ""}} {
		if a.Valid() {
			t.Errorf("%+v is one", a)
		}
	}
}

// Whatever a signed list holds, it names a release or it does not.
func FuzzReadReleaseList(f *testing.F) {
	for _, s := range []string{release("v0.2.0"), release("v0.2.0-rc1"), listOf("BUILD"), "", "\n", release("v0.2.0") + release("v0.3.0")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, list string) {
		named, ok := releaseOf(list)
		if ok && (!Answer{Found, named}.Valid() || !strings.Contains(list, "  borte_"+named+"_linux_")) {
			t.Fatalf("%q names %q", list, named)
		}
	})
}
