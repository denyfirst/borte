package proxywire

import (
	"bytes"
	"testing"
)

// FuzzDecodeProxyRequest holds that whatever Decode takes is a request Encode
// writes back byte for byte, with a part valid on its own.
func FuzzDecodeProxyRequest(f *testing.F) {
	for _, s := range samples() {
		b, err := Encode(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decode(data)
		if err != nil {
			return
		}
		again, err := Encode(r)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("took %x, which encodes to %x, %v", data, again, err)
		}
		if r.Verb == Table && !ValidTable(r.Places) {
			t.Fatalf("took a part that is no table: %+v", r.Places)
		}
	})
}

// FuzzDecodeProxyReply holds the same for answers, to every verb.
func FuzzDecodeProxyReply(f *testing.F) {
	for _, s := range []struct {
		v Verb
		r Reply
	}{
		{Table, Reply{Kind: KindServed, Table: 3}},
		{Wait, Reply{Kind: KindNews, Table: 3, Stops: []Stop{{Number: 1, Shown: own}, {Number: 2, Shown: public}}}},
		{Look, Reply{Kind: KindShown, Cert: other}},
		{Look, Reply{Kind: KindLookFailed, Why: NotHTTPS}},
		{Holds, Reply{Kind: KindHeld, Leaf: []byte{0x30, 1}}},
		{Order, Reply{Kind: KindStage, Stage: 3}},
		{Order, Reply{Kind: KindFailed, Fail: FailCA, Stage: 4, Reason: 2, Wait: 60e9}},
	} {
		b, err := EncodeReply(s.v, s.r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(byte(s.v), b)
	}
	f.Fuzz(func(t *testing.T, verb byte, data []byte) {
		v := Verb(verb%6 + 1)
		r, err := DecodeReply(v, data)
		if err != nil {
			return
		}
		again, err := EncodeReply(v, r)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("verb %d took %x, which encodes to %x, %v", v, data, again, err)
		}
	})
}
