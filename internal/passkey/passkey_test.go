package passkey_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
)

var party = func() passkey.Party {
	p, ok := passkey.NewParty("gate.example.org")
	if !ok {
		panic("no party")
	}
	return p
}()

func challenge(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, passkey.ChallengeSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func handle(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, passkey.HandleSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

var algs = []int{passkey.ES256, passkey.EdDSA, passkey.RS256}

// A passkey of each algorithm, synced or on one device, is added and then
// signs twice. One on a device counts up from 1; a synced one keeps 0, and
// is let through each time.
func TestAPasskeyOfEachAlgorithmIsAddedAndUsed(t *testing.T) {
	for _, alg := range algs {
		for _, synced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d synced %v", alg, synced), func(t *testing.T) {
				a, h := passkeytest.New(party, alg, synced), handle(t)
				ch := challenge(t)
				k, err := passkey.CheckCreation(party, ch, a.Create(ch, h))
				if err != nil {
					t.Fatal(err)
				}
				if k.Alg != alg || k.Synced != synced || k.Count != 0 || len(k.ID) != 16 {
					t.Fatalf("%+v", k)
				}
				for i := uint32(1); i <= 2; i++ {
					ch := challenge(t)
					got, err := passkey.CheckAssertion(party, ch, h, k, a.Get(ch, k.ID))
					if err != nil {
						t.Fatalf("use %d: %v", i, err)
					}
					want := i
					if synced {
						want = 0
					}
					if got != want {
						t.Fatalf("use %d: counter %d, want %d", i, got, want)
					}
					k.Count = got
				}
			})
		}
	}
}

// What a new passkey must be, one check at a time: each change below
// leaves everything else right, and is refused.
func TestEachCheckOnANewPasskeyRefusesOnItsOwn(t *testing.T) {
	a, h := passkeytest.New(party, passkey.ES256, false), handle(t)
	ch := challenge(t)
	good := a.Create(ch, h)
	if _, err := passkey.CheckCreation(party, ch, good); err != nil {
		t.Fatalf("the good one: %v", err)
	}
	other, err := passkeytest.Key(passkey.ES256)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	// An RSA key past the limit is refused by its size alone, so no one
	// waits for a real one: its modulus need not be a product of primes.
	big4352 := new(big.Int).Lsh(big.NewInt(1), 4351)
	big4352.Add(big4352, big.NewInt(1))
	large := &rsa.PublicKey{N: big4352, E: 65537}
	flags := a.Flags() | passkey.FlagAttested
	authWith := func(name string, f byte, id []byte) []byte { return passkeytest.AuthData(name, f, 0, id) }
	for name, change := range map[string]func(c *passkey.Creation){
		"type get": func(c *passkey.Creation) { c.ClientData = passkeytest.ClientData("webauthn.get", ch, party.Origin) },
		"another challenge": func(c *passkey.Creation) {
			c.ClientData = passkeytest.ClientData("webauthn.create", challenge(t), party.Origin)
		},
		"another origin": func(c *passkey.Creation) {
			c.ClientData = passkeytest.ClientData("webauthn.create", ch, "https://evil.example.org")
		},
		"http": func(c *passkey.Creation) {
			c.ClientData = passkeytest.ClientData("webauthn.create", ch, "http://gate.example.org")
		},
		"a port": func(c *passkey.Creation) {
			c.ClientData = passkeytest.ClientData("webauthn.create", ch, "https://gate.example.org:8443")
		},
		"cross-origin": func(c *passkey.Creation) {
			c.ClientData = []byte(strings.Replace(string(c.ClientData), `"crossOrigin":false`, `"crossOrigin":true`, 1))
		},
		"a top origin": func(c *passkey.Creation) {
			c.ClientData = []byte(strings.Replace(string(c.ClientData), `}`, `,"topOrigin":"https://evil.example.org"}`, 1))
		},
		"client data not JSON": func(c *passkey.Creation) { c.ClientData = []byte("webauthn.create") },
		"client data not UTF-8": func(c *passkey.Creation) {
			// Go's JSON would take this, as U+FFFD.
			c.ClientData = []byte(strings.Replace(string(c.ClientData), `}`, `,"x":"`+"\xff"+`"}`, 1))
		},
		"client data too long": func(c *passkey.Creation) {
			c.ClientData = []byte(strings.Replace(string(c.ClientData), `}`, `,"x":"`+strings.Repeat("a", passkey.ClientMax)+`"}`, 1))
		},
		"challenge padded": func(c *passkey.Creation) {
			c.ClientData = []byte(strings.Replace(string(c.ClientData), `","crossOrigin"`, `=","crossOrigin"`, 1))
		},
		"a parent domain": func(c *passkey.Creation) { c.AuthData = authWith("example.org", flags, c.ID) },
		"another name":    func(c *passkey.Creation) { c.AuthData = authWith("gate.example.org.evil.test", flags, c.ID) },
		"not present": func(c *passkey.Creation) {
			c.AuthData = authWith(party.Name, flags&^passkey.FlagPresent, c.ID)
		},
		"not verified": func(c *passkey.Creation) {
			c.AuthData = authWith(party.Name, flags&^passkey.FlagVerified, c.ID)
		},
		"synced but not eligible": func(c *passkey.Creation) {
			c.AuthData = authWith(party.Name, flags|passkey.FlagSynced, c.ID)
		},
		"no credential flag":    func(c *passkey.Creation) { c.AuthData = authWith(party.Name, flags&^passkey.FlagAttested, c.ID) },
		"no credential":         func(c *passkey.Creation) { c.AuthData = c.AuthData[:37] },
		"credential cut short":  func(c *passkey.Creation) { c.AuthData = c.AuthData[:55+len(c.ID)] },
		"another credential ID": func(c *passkey.Creation) { c.ID = bytes.Repeat([]byte{7}, len(c.ID)) },
		"no ID":                 func(c *passkey.Creation) { c.ID = nil },
		"an empty ID on both sides": func(c *passkey.Creation) {
			c.ID = []byte{}
			c.AuthData = authWith(party.Name, flags, c.ID)
		},
		"an ID past the limit": func(c *passkey.Creation) {
			c.ID = bytes.Repeat([]byte{7}, passkey.IDMax+1)
			c.AuthData = authWith(party.Name, flags, c.ID)
		},
		"auth data too long": func(c *passkey.Creation) {
			c.AuthData = append(c.AuthData, make([]byte, passkey.AuthMax)...)
		},
		"another algorithm named":          func(c *passkey.Creation) { c.Algorithm = passkey.EdDSA },
		"an algorithm Borte does not take": func(c *passkey.Creation) { c.Algorithm = -35 },
		"no key":                           func(c *passkey.Creation) { c.PublicKey = nil },
		"a key that is not one":            func(c *passkey.Creation) { c.PublicKey = []byte("not a key") },
		"a P-384 key":                      func(c *passkey.Creation) { c.PublicKey = passkeytest.SPKI(p384.Public()) },
		"a 1024-bit RSA key": func(c *passkey.Creation) {
			c.PublicKey, c.Algorithm = passkeytest.SPKI(small.Public()), passkey.RS256
		},
		"a 4352-bit RSA key": func(c *passkey.Creation) {
			c.PublicKey, c.Algorithm = passkeytest.SPKI(large), passkey.RS256
		},
		"a key too long": func(c *passkey.Creation) { c.PublicKey = append(c.PublicKey, make([]byte, passkey.KeyMax)...) },
	} {
		c := good
		c.ID, c.ClientData, c.AuthData, c.PublicKey = bytes.Clone(good.ID), bytes.Clone(good.ClientData), bytes.Clone(good.AuthData), bytes.Clone(good.PublicKey)
		change(&c)
		if _, err := passkey.CheckCreation(party, ch, c); !errors.Is(err, passkey.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Another key under the same ID still checks here: the key is the
	// passkey's own word, and nothing signs at creation.
	c := good
	c.PublicKey = passkeytest.SPKI(other.Public())
	if _, err := passkey.CheckCreation(party, ch, c); err != nil {
		t.Errorf("another key: %v", err)
	}
	// A party that is not the pages' name checks nothing.
	for _, bad := range []passkey.Party{{}, {Name: "gate", Origin: "https://gate"}, {Name: "10.77.0.1", Origin: "https://10.77.0.1"}, {Name: party.Name}} {
		if _, err := passkey.CheckCreation(bad, ch, good); !errors.Is(err, passkey.ErrRefused) {
			t.Errorf("party %+v: %v", bad, err)
		}
	}
}

// What a passkey's signature must be, one check at a time.
func TestEachCheckOnAUseRefusesOnItsOwn(t *testing.T) {
	a, h := passkeytest.New(party, passkey.EdDSA, false), handle(t)
	ch := challenge(t)
	k, err := passkey.CheckCreation(party, ch, a.Create(ch, h))
	if err != nil {
		t.Fatal(err)
	}
	b := passkeytest.New(party, passkey.EdDSA, false)
	stranger, err := passkey.CheckCreation(party, ch, b.Create(ch, h))
	if err != nil {
		t.Fatal(err)
	}
	ch = challenge(t)
	good := a.Get(ch, k.ID)
	if _, err := passkey.CheckAssertion(party, ch, h, k, good); err != nil {
		t.Fatalf("the good one: %v", err)
	}
	// Each case signs what it changes, so only the one check can fail.
	key := a.Signer(k.ID)
	resign := func(x *passkey.Assertion) { x.Signature = passkeytest.Sign(key, x.AuthData, x.ClientData) }
	auth := func(name string, f byte, n uint32) []byte { return passkeytest.AuthData(name, f, n, nil) }
	f := a.Flags()
	for name, change := range map[string]func(x *passkey.Assertion){
		"type create": func(x *passkey.Assertion) {
			x.ClientData = passkeytest.ClientData("webauthn.create", ch, party.Origin)
			resign(x)
		},
		"another challenge": func(x *passkey.Assertion) {
			x.ClientData = passkeytest.ClientData("webauthn.get", challenge(t), party.Origin)
			resign(x)
		},
		"another origin": func(x *passkey.Assertion) {
			x.ClientData = passkeytest.ClientData("webauthn.get", ch, "https://web.gate.example.org")
			resign(x)
		},
		"cross-origin": func(x *passkey.Assertion) {
			x.ClientData = []byte(strings.Replace(string(x.ClientData), `"crossOrigin":false`, `"crossOrigin":true`, 1))
			resign(x)
		},
		"a parent domain": func(x *passkey.Assertion) { x.AuthData = auth("example.org", f, 5); resign(x) },
		"not present":     func(x *passkey.Assertion) { x.AuthData = auth(party.Name, f&^passkey.FlagPresent, 5); resign(x) },
		"not verified":    func(x *passkey.Assertion) { x.AuthData = auth(party.Name, f&^passkey.FlagVerified, 5); resign(x) },
		"eligible now, though not when made": func(x *passkey.Assertion) {
			x.AuthData = auth(party.Name, f|passkey.FlagEligible, 5)
			resign(x)
		},
		"synced but not eligible": func(x *passkey.Assertion) {
			x.AuthData = auth(party.Name, f|passkey.FlagSynced, 5)
			resign(x)
		},
		"auth data short":     func(x *passkey.Assertion) { x.AuthData = x.AuthData[:36]; resign(x) },
		"auth data changed":   func(x *passkey.Assertion) { x.AuthData = auth(party.Name, f, 99) },
		"client data changed": func(x *passkey.Assertion) { x.ClientData = append(x.ClientData[:len(x.ClientData)-1], ' ', '}') },
		"signed by another key": func(x *passkey.Assertion) {
			x.Signature = passkeytest.Sign(b.Signer(stranger.ID), x.AuthData, x.ClientData)
		},
		"no signature":         func(x *passkey.Assertion) { x.Signature = nil },
		"a signature too long": func(x *passkey.Assertion) { x.Signature = append(x.Signature, make([]byte, passkey.SignatureMax)...) },
		"another passkey's ID": func(x *passkey.Assertion) { x.ID = stranger.ID },
		"no ID":                func(x *passkey.Assertion) { x.ID = nil },
		"another user handle":  func(x *passkey.Assertion) { x.UserHandle = handle(t) },
		"a short user handle":  func(x *passkey.Assertion) { x.UserHandle = h[:16] },
	} {
		x := good
		x.ID, x.ClientData, x.AuthData, x.Signature, x.UserHandle = bytes.Clone(good.ID), bytes.Clone(good.ClientData),
			bytes.Clone(good.AuthData), bytes.Clone(good.Signature), bytes.Clone(good.UserHandle)
		change(&x)
		if _, err := passkey.CheckAssertion(party, ch, h, k, x); !errors.Is(err, passkey.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The passkey as kept must match too: another algorithm, or a key
	// that no longer parses, checks nothing.
	for name, kept := range map[string]passkey.Passkey{
		"kept as another algorithm": {ID: k.ID, Key: k.Key, Alg: passkey.ES256},
		"kept with no key":          {ID: k.ID, Alg: k.Alg},
		"kept as synced":            {ID: k.ID, Key: k.Key, Alg: k.Alg, Synced: true},
	} {
		if _, err := passkey.CheckAssertion(party, ch, h, kept, good); !errors.Is(err, passkey.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := passkey.CheckAssertion(party, ch, nil, k, good); !errors.Is(err, passkey.ErrRefused) {
		t.Errorf("an owner with no handle: %v", err)
	}
	none := good
	none.UserHandle = nil
	if _, err := passkey.CheckAssertion(party, ch, nil, k, none); !errors.Is(err, passkey.ErrRefused) {
		t.Errorf("no handle on either side: %v", err)
	}
}

// TestAUseWithNoUserHandleChecks: a browser may send no user handle when
// the page lists the passkeys it takes, as a passkey used from another
// device may: an iPhone's from a Windows computer. The handle is not
// signed, so the passkey's ID and its signature still name it, and every
// other check still holds: with no handle, another key's signature,
// another passkey's ID or a counter gone back are refused as before.
func TestAUseWithNoUserHandleChecks(t *testing.T) {
	for _, alg := range algs {
		a, h := passkeytest.New(party, alg, false), handle(t)
		ch := challenge(t)
		k, err := passkey.CheckCreation(party, ch, a.Create(ch, h))
		if err != nil {
			t.Fatal(err)
		}
		for name, given := range map[string][]byte{"none": nil, "empty": {}} {
			ch := challenge(t)
			use := a.Get(ch, k.ID)
			use.UserHandle = given
			count, err := passkey.CheckAssertion(party, ch, h, k, use)
			if err != nil || count <= k.Count {
				t.Fatalf("alg %d, a handle %s: %d %v", alg, name, count, err)
			}
			k.Count = count
		}

		b := passkeytest.New(party, alg, false)
		stranger, err := passkey.CheckCreation(party, ch, b.Create(ch, h))
		if err != nil {
			t.Fatal(err)
		}
		ch = challenge(t)
		for name, change := range map[string]func(x *passkey.Assertion){
			"signed by another key": func(x *passkey.Assertion) {
				x.Signature = passkeytest.Sign(b.Signer(stranger.ID), x.AuthData, x.ClientData)
			},
			"another passkey's ID": func(x *passkey.Assertion) { x.ID = stranger.ID },
		} {
			x := a.Get(ch, k.ID)
			x.UserHandle = nil
			change(&x)
			if _, err := passkey.CheckAssertion(party, ch, h, k, x); !errors.Is(err, passkey.ErrRefused) {
				t.Errorf("alg %d, no handle and %s: %v", alg, name, err)
			}
		}
		again := a.Get(ch, k.ID)
		again.UserHandle = nil
		k.Count += 1 << 20
		if _, err := passkey.CheckAssertion(party, ch, h, k, again); !errors.Is(err, passkey.ErrCounter) {
			t.Errorf("alg %d, no handle and a counter gone back: %v", alg, err)
		}
	}
}

// A counter must grow, unless both the passkey and its record keep 0. One
// that went back is refused as ErrCounter, after its signature verified,
// and says the counter it sent.
func TestTheCounterMustGrowUnlessItStaysAtZero(t *testing.T) {
	a, h := passkeytest.New(party, passkey.ES256, false), handle(t)
	ch := challenge(t)
	k, err := passkey.CheckCreation(party, ch, a.Create(ch, h))
	if err != nil {
		t.Fatal(err)
	}
	key := a.Signer(k.ID)
	for _, c := range []struct {
		kept, sent uint32
		ok         bool
	}{
		{0, 0, true}, {0, 1, true}, {5, 6, true}, {5, 4000000000, true},
		{5, 5, false}, {5, 4, false}, {5, 0, false}, {1, 0, false},
	} {
		ch := challenge(t)
		cd := passkeytest.ClientData("webauthn.get", ch, party.Origin)
		ad := passkeytest.AuthData(party.Name, a.Flags(), c.sent, nil)
		x := passkey.Assertion{ID: k.ID, ClientData: cd, AuthData: ad, Signature: passkeytest.Sign(key, ad, cd), UserHandle: h}
		kept := k
		kept.Count = c.kept
		got, err := passkey.CheckAssertion(party, ch, h, kept, x)
		if c.ok && (err != nil || got != c.sent) {
			t.Errorf("kept %d, sent %d: %d, %v", c.kept, c.sent, got, err)
		}
		if !c.ok && (!errors.Is(err, passkey.ErrCounter) || got != c.sent) {
			t.Errorf("kept %d, sent %d: %d, %v, want the counter refused", c.kept, c.sent, got, err)
		}
	}
	// A bad signature with a counter gone back is refused as any bad
	// signature: the counter is not looked at until the signature checks.
	ch = challenge(t)
	cd := passkeytest.ClientData("webauthn.get", ch, party.Origin)
	ad := passkeytest.AuthData(party.Name, a.Flags(), 1, nil)
	x := passkey.Assertion{ID: k.ID, ClientData: cd, AuthData: ad, Signature: passkeytest.Sign(key, ad, []byte("other")), UserHandle: h}
	kept := k
	kept.Count = 9
	if _, err := passkey.CheckAssertion(party, ch, h, kept, x); !errors.Is(err, passkey.ErrRefused) {
		t.Errorf("a bad signature: %v", err)
	}
}

// The party is the pages' name exactly, at https://.
func TestThePartyIsThePagesNameAlone(t *testing.T) {
	if p, ok := passkey.NewParty("gate.example.org"); !ok || p.Name != "gate.example.org" || p.Origin != "https://gate.example.org" {
		t.Errorf("%+v, %v", p, ok)
	}
	for _, bad := range []string{"", "gate", "Gate.example.org", "10.77.0.1", "gate.example.org.", "gate.example.org:443", "*.example.org", "https://gate.example.org"} {
		if _, ok := passkey.NewParty(bad); ok {
			t.Errorf("%q is a party", bad)
		}
	}
}

// A passkey's name is a name by Borte's rule, of up to 40 characters.
func TestAPasskeysNameIsAPlainShortLine(t *testing.T) {
	for _, good := range []string{"Work laptop", "Nigar's iPhone", "Office laptop on the third floor, desk 4", strings.Repeat("ə", 32), "YubiKey 5C"} {
		if !passkey.ValidName(good) {
			t.Errorf("%q refused", good)
		}
	}
	for _, bad := range []string{"", " laptop", "laptop ", "lap\ntop", "lap\u200btop", "Office laptop on the third floor, desk 42", strings.Repeat("ə", 33), "\xff"} {
		if passkey.ValidName(bad) {
			t.Errorf("%q taken", bad)
		}
	}
}

// The challenge the page sends back is read from the client data, and only
// a challenge of the right size is, from client data within its bounds.
func TestTheClientDataGivesItsChallenge(t *testing.T) {
	ch := challenge(t)
	good := passkeytest.ClientData("webauthn.get", ch, party.Origin)
	if got, ok := passkey.ClientChallenge(good); !ok || !bytes.Equal(got, ch) {
		t.Errorf("%x, %v", got, ok)
	}
	with := func(field string) []byte { return []byte(strings.Replace(string(good), `}`, `,"x":"`+field+`"}`, 1)) }
	if _, ok := passkey.ClientChallenge(with(strings.Repeat("a", passkey.ClientMax-len(good)-7))); !ok {
		t.Error("client data at its bound gave no challenge")
	}
	for _, bad := range [][]byte{nil, []byte("{}"), []byte(`{"challenge":"abc"}`), []byte(`{"challenge":"` + strings.Repeat("A", 43) + `="}`),
		passkeytest.ClientData("webauthn.get", ch[:16], party.Origin), []byte("\xff"),
		with("\xff"), with(strings.Repeat("a", passkey.ClientMax-len(good)-6))} {
		if _, ok := passkey.ClientChallenge(bad); ok {
			t.Errorf("%.60q gave a challenge", bad)
		}
	}
}
