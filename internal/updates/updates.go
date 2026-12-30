// Package updates says what a look for a newer Borte can find, and what of
// GitHub's answer is believed ([ADR 0019]).
//
// denyfirst signs each release's list of files, SHA256SUMS, on a computer of
// its own. The key that signs is compiled in here: one fetched beside the
// files it vouches for would vouch for nothing. The release is named by the
// files on the list, and only once the signature holds.
//
// A signature says who made a release, not that it is the newest. Whoever has
// the key is believed, too.
//
// borte-updates is the one process that looks. It serves this package's
// protocol, and borted and root's command are its clients.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
package updates

import (
	"crypto/ed25519"
	"regexp"
	"strings"

	"github.com/denyfirst/borte/internal/sshsig"
	"github.com/denyfirst/borte/internal/version"
)

// ReleaseKey is denyfirst's release key, as .allowed_signers has it.
const ReleaseKey = "AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR"

// Namespace is what a list of Borte's is signed for. One key signs every
// product of denyfirst's, and this keeps another product's list from being
// taken for a Borte.
const Namespace = "borte-release@denyfirst.dev"

// MaxList bounds a release's list. It has three lines today.
const MaxList = 16 << 10

// Result is how a look ended. It is all that is kept of what GitHub said, but
// for a release's name.
type Result uint8

const (
	Found       Result = 1 // the newest release, signed by denyfirst
	NoRelease   Result = 2 // denyfirst has published none yet
	NoName      Result = 3 // the name github.com could not be looked up
	Inside      Result = 4 // it leads to an address that is not on the internet
	Unreachable Result = 5 // GitHub does not answer, or not now
	Untrusted   Result = 6 // what answers has no certificate for GitHub's name
	Odd         Result = 7 // GitHub answers in a way Borte does not know
	NotSigned   Result = 8 // denyfirst did not sign what GitHub gave

	lastResult = NotSigned
)

// String is how a look ended in words, for the journal and for root.
func (r Result) String() string {
	switch r {
	case Found:
		return "denyfirst signed the newest release"
	case NoRelease:
		return "there is no release yet"
	case NoName:
		return "the name github.com cannot be looked up"
	case Inside:
		return "github.com leads to an address that is not on the internet"
	case Unreachable:
		return "GitHub does not answer"
	case Untrusted:
		return "what answers has no certificate for GitHub's name"
	case Odd:
		return "GitHub answers in a way this Borte does not know"
	case NotSigned:
		return "denyfirst did not sign what GitHub gave"
	}
	return "an unknown result"
}

// Answer is what a look found. Release is set with Found alone.
type Answer struct {
	Result  Result
	Release string
}

// Valid reports whether a is an answer: a result, and the name of a release
// with Found and with nothing else.
func (a Answer) Valid() bool {
	if a.Result == Found {
		return version.Final(a.Release)
	}
	return a.Result > Found && a.Result <= lastResult && a.Release == ""
}

// Read is the answer that a list and its signature give, both as GitHub gave
// them for that release.
func Read(release string, list, signature []byte) Answer {
	key, err := sshsig.ParseKey(ReleaseKey)
	if err != nil {
		return Answer{Result: NotSigned} // TestTheReleaseKeyIsTheOneThatSigns
	}
	return ReadBy(key, release, list, signature)
}

// ReadBy is Read for another key, a test's.
func ReadBy(key ed25519.PublicKey, release string, list, signature []byte) Answer {
	if sshsig.Verify(key, Namespace, list, signature) != nil {
		return Answer{Result: NotSigned}
	}
	named, ok := releaseOf(string(list))
	if !ok {
		return Answer{Result: Odd}
	}
	if named != release {
		// The list of one release under another's name. denyfirst signed
		// nothing of that name.
		return Answer{Result: NotSigned}
	}
	return Answer{Result: Found, Release: named}
}

var (
	// line is one of the list, as sha256sum writes it.
	line = regexp.MustCompile(`^[0-9a-f]{64}  ([A-Za-z0-9][A-Za-z0-9._-]*)$`)
	// archive is the file on it that a server takes.
	archive = regexp.MustCompile(`^borte_(v[0-9.]+)_linux_(?:amd64|arm64)\.tar\.gz$`)
)

// releaseOf is the release whose archives a list names. Every line has to be
// a hash and a file's name, no name stands there twice, and all archives are
// of one release. A candidate's list names none. Files that Borte does not
// know may be on it: a later release may have more of them.
func releaseOf(list string) (string, bool) {
	if len(list) > MaxList || !strings.HasSuffix(list, "\n") {
		return "", false
	}
	found, seen := "", map[string]bool{}
	for l := range strings.Lines(list) {
		m := line.FindStringSubmatch(strings.TrimSuffix(l, "\n"))
		if m == nil || seen[m[1]] {
			return "", false
		}
		seen[m[1]] = true
		if a := archive.FindStringSubmatch(m[1]); a != nil {
			if found != "" && a[1] != found {
				return "", false
			}
			found = a[1]
		}
	}
	return found, version.Final(found)
}
