package netwire

import (
	"bytes"
	"net/netip"
	"testing"
)

// FuzzDecodeRequest holds, for any bytes: Decode never panics, and whatever
// it accepts has a socket and encodes back to exactly the same bytes, so a
// message has one form and nothing in it is ignored.
func FuzzDecodeRequest(f *testing.F) {
	for _, s := range samples {
		b, err := Encode(s.r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{Version})
	f.Add([]byte{Version, byte(Lock), 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 77, 0, 5})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decode(data)
		if err != nil {
			return
		}
		if r.Verb.Socket() == 0 {
			t.Fatalf("accepted verb %d, which has no socket", r.Verb)
		}
		again, err := Encode(r)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted %x, which encodes to %x, %v", data, again, err)
		}
	})
}

// FuzzDecodeReply holds the same for replies, read as the reply to each
// sample request in turn.
func FuzzDecodeReply(f *testing.F) {
	f.Add([]byte{Version, byte(AddPeer), byte(OK)})
	f.Add([]byte{Version, byte(May), byte(OK), 0, 0, 0, 0, 0x70, 0xdb, 0xd8, 0x80})
	f.Add([]byte{Version, byte(May), byte(Locked)})
	f.Add([]byte{Version, byte(RemovePeer), byte(Locked)})
	f.Add(append([]byte{Version, byte(AddPeer), byte(OK)}, bytes.Repeat([]byte{7}, 64)...))
	page, err := EncodeReply(Request{Verb: Peers}, Reply{Status: OK, Peers: []PeerInfo{
		{Key: [32]byte{1}, Addr: netip.MustParseAddr("10.77.0.9"), Admin: true, Endpoint: netip.MustParseAddrPort("203.0.113.7:51820")},
		{Key: [32]byte{2}, Addr: netip.MustParseAddr("10.77.0.10"), Until: 1893456000, Unlocked: 1764670000},
	}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(page)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, s := range samples {
			r, err := DecodeReply(s.r, data)
			if err != nil {
				continue
			}
			again, err := EncodeReply(s.r, r)
			if err != nil || !bytes.Equal(again, data) {
				t.Fatalf("verb %d: accepted %x, which encodes to %x, %v", s.r.Verb, data, again, err)
			}
			if s.r.Verb == May && r.Status != OK && r.Status != Locked && r.Status != Refused {
				t.Fatalf("May answered %d", r.Status)
			}
			if s.r.Verb != May && r.Status == Locked {
				t.Fatalf("verb %d answered May's locked", s.r.Verb)
			}
		}
	})
}
