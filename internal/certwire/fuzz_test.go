package certwire

import (
	"bytes"
	"testing"

	"github.com/denyfirst/borte/internal/issuer"
)

// FuzzDecodeCertRequest holds, for any bytes: Decode never panics, and a request it
// takes is one Encode writes back byte for byte, with its fields in range.
func FuzzDecodeCertRequest(f *testing.F) {
	for _, r := range requests() {
		b, err := Encode(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Decode(b)
		if err != nil {
			return
		}
		again, err := Encode(r)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("took %x as %+v, written back as %x (%v)", b, r, again, err)
		}
		if (r.Verb == State || r.Verb == Hand) != r.Which.Valid() {
			t.Fatalf("took verb %d about certificate %d", r.Verb, r.Which)
		}
		switch r.Verb {
		case When:
			if !r.Held.NotBefore.Before(r.Held.NotAfter) || r.Held.ID != "" && !issuer.ValidCertID(r.Held.ID) {
				t.Fatalf("took %+v", r.Held)
			}
		case Issue:
			if len(r.CSR) == 0 || len(r.CSR) > issuer.MaxRequest || !r.Yes.Valid() {
				t.Fatalf("took a request of %d bytes and the yes %+v", len(r.CSR), r.Yes)
			}
		case Hand:
			if !r.Yes.Valid() || !r.Yes.Hand {
				t.Fatalf("took the yes %+v", r.Yes)
			}
		}
	})
}

// FuzzDecodeCertReply holds, for any bytes and verb: DecodeReply never panics,
// takes only an answer the verb takes, and what it takes EncodeReply
// writes back byte for byte.
func FuzzDecodeCertReply(f *testing.F) {
	for _, x := range replies() {
		b, err := EncodeReply(x.verb, x.r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(x.verb), b)
	}
	f.Fuzz(func(t *testing.T, v uint8, b []byte) {
		verb := Verb(v)
		r, err := DecodeReply(verb, b)
		if err != nil {
			return
		}
		if !verb.Takes(r.Kind) {
			t.Fatalf("took kind %d as an answer to verb %d", r.Kind, verb)
		}
		again, err := EncodeReply(verb, r)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("took %x as %+v, written back as %x (%v)", b, r, again, err)
		}
		if r.Kind == KindTerms && !issuer.ValidTerms(r.Terms) {
			t.Fatalf("took terms %q", r.Terms)
		}
		if (r.Kind == KindHand) != r.Hand.Valid() {
			t.Fatalf("took the record %+v", r.Hand)
		}
	})
}
