package rootwire

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

var (
	key  = bytes.Repeat([]byte{7}, 32)
	seed = strings.Repeat("A", 32)
	dev  = netip.MustParseAddr("10.77.0.10")
)

func requests() map[string]Request {
	return map[string]Request{
		"add here":   {Verb: AdminAdd, Name: "Leyla", Device: dev, Key: key, PSK: true, Seed: seed, Code: "123456"},
		"add remote": {Verb: AdminAdd, Name: "Leyla", Device: dev, Key: key, Seed: seed, Code: "123456"},
		"list":       {Verb: AdminList},
		"remove":     {Verb: AdminRemove, Name: "Leyla"},
		"undo":       {Verb: AdminRemove, Name: "Leyla", Revoke: true},
	}
}

func codes(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("7KQ4-M2XD-P9T%c", 'A'+i)
	}
	return out
}

func TestRequestsTravelInTheirOneForm(t *testing.T) {
	for name, r := range requests() {
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, err := DecodeRequest(b)
		if err != nil || !reflect.DeepEqual(back, r) {
			t.Fatalf("%s: read back %+v, %v", name, back, err)
		}
	}
}

// A field the verb does not use, or a value out of shape, is refused both
// when writing and when reading.
func TestARequestOutOfShapeIsRefused(t *testing.T) {
	add := requests()["add here"]
	bad := map[string]Request{
		"no verb":              {Name: "Leyla"},
		"an unknown verb":      {Verb: "admin-promote", Name: "Leyla"},
		"list with a name":     {Verb: AdminList, Name: "Leyla"},
		"list with revoke":     {Verb: AdminList, Revoke: true},
		"remove with a device": {Verb: AdminRemove, Name: "Leyla", Device: dev},
		"remove with a key":    {Verb: AdminRemove, Name: "Leyla", Key: key},
		"remove with a code":   {Verb: AdminRemove, Name: "Leyla", Code: "123456"},
		"remove with no name":  {Verb: AdminRemove},
	}
	for name, change := range map[string]func(*Request){
		"add with revoke":       func(r *Request) { r.Revoke = true },
		"add with no name":      func(r *Request) { r.Name = "" },
		"add with a long name":  func(r *Request) { r.Name = strings.Repeat("a", MaxName+1) },
		"add with two lines":    func(r *Request) { r.Name = "Le\nyla" },
		"add with no device":    func(r *Request) { r.Device = netip.Addr{} },
		"add with a 4-in-6":     func(r *Request) { r.Device = netip.MustParseAddr("::ffff:10.77.0.10") },
		"add with a zone":       func(r *Request) { r.Device = netip.MustParseAddr("fe80::1%wg0") },
		"add with a short key":  func(r *Request) { r.Key = key[:31] },
		"add with no key":       func(r *Request) { r.Key = nil },
		"add with a short seed": func(r *Request) { r.Seed = seed[:31] },
		"add with no code":      func(r *Request) { r.Code = "" },
		"add with a long code":  func(r *Request) { r.Code = "1234567" },
	} {
		r := add
		r.Key = bytes.Clone(add.Key)
		change(&r)
		bad[name] = r
	}
	for name, r := range bad {
		if _, err := EncodeRequest(r); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: written", name)
		}
	}
	// Read as sent by something other than this package.
	for name, text := range map[string]string{
		"an unknown field":    `{"verb":"admin-list","admin":true}`,
		"two messages":        `{"verb":"admin-list"}{"verb":"admin-list"}`,
		"something after":     `{"verb":"admin-list"} x`,
		"an array":            `[{"verb":"admin-list"}]`,
		"null":                `null`,
		"nothing":             ``,
		"a name for list":     `{"verb":"admin-list","name":"Leyla"}`,
		"a device not parsed": `{"verb":"admin-add","name":"L","device":"10.77.0","key":"` + strings.Repeat("A", 43) + `=","seed":"` + seed + `","code":"123456"}`,
		"a key not base64":    `{"verb":"admin-add","name":"L","device":"10.77.0.10","key":"!","seed":"` + seed + `","code":"123456"}`,
		"too large":           `{"verb":"admin-list"}` + strings.Repeat(" ", MaxMessage),
		"a field twice cased": `{"verb":"admin-list","Verb":"admin-add"}`,
	} {
		if _, err := DecodeRequest([]byte(text)); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: read", name)
		}
	}
}

func TestRepliesTravelInTheirVerbsOneForm(t *testing.T) {
	reqs := requests()
	good := map[string][2]any{
		"added here":    {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10)}},
		"added remote":  {reqs["add remote"], Reply{OK: true, ServerKey: key, Recovery: codes(10)}},
		"listed none":   {reqs["list"], Reply{OK: true}},
		"listed":        {reqs["list"], Reply{OK: true, Admins: []Admin{{Name: "Leyla", Device: dev, Added: 1, RecoveryLeft: 10, InSet: true}}}},
		"removed":       {reqs["remove"], Reply{OK: true, Device: dev, Fate: LeftSet}},
		"removed, out":  {reqs["remove"], Reply{OK: true, Device: dev, Fate: WasOut}},
		"removed, gone": {reqs["remove"], Reply{OK: true, Device: dev, Fate: WasGone}},
		"revoked":       {reqs["undo"], Reply{OK: true, Device: dev, Fate: Revoked}},
		"revoked, gone": {reqs["undo"], Reply{OK: true, Device: dev, Fate: WasGone}},
		"refused":       {reqs["add here"], Reply{Why: "an admin has that name already"}},
	}
	for name, pair := range good {
		req, r := pair[0].(Request), pair[1].(Reply)
		b, err := EncodeReply(req, r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, err := DecodeReply(req, b)
		if err != nil || !reflect.DeepEqual(back, r) {
			t.Fatalf("%s: read back %+v, %v", name, back, err)
		}
	}
	bad := map[string][2]any{
		"a preshared key not asked for":  {reqs["add remote"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10)}},
		"no preshared key when asked":    {reqs["add here"], Reply{OK: true, ServerKey: key, Recovery: codes(10)}},
		"no server key":                  {reqs["add here"], Reply{OK: true, PSK: key, Recovery: codes(10)}},
		"nine recovery codes":            {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(9)}},
		"a recovery code on two lines":   {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: append(codes(9), "a\nb")}},
		"admins in an add":               {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10), Admins: []Admin{}}},
		"keys in a list":                 {reqs["list"], Reply{OK: true, ServerKey: key}},
		"an admin with no device":        {reqs["list"], Reply{OK: true, Admins: []Admin{{Name: "Leyla", Added: 1}}}},
		"an admin with eleven codes":     {reqs["list"], Reply{OK: true, Admins: []Admin{{Name: "Leyla", Device: dev, Added: 1, RecoveryLeft: 11}}}},
		"too many admins":                {reqs["list"], Reply{OK: true, Admins: make([]Admin, MaxAdmins+1)}},
		"removed with no device":         {reqs["remove"], Reply{OK: true, Fate: LeftSet}},
		"removed with no fate":           {reqs["remove"], Reply{OK: true, Device: dev}},
		"a fate no one knows":            {reqs["remove"], Reply{OK: true, Device: dev, Fate: "lost"}},
		"revoked when not asked":         {reqs["remove"], Reply{OK: true, Device: dev, Fate: Revoked}},
		"set left, asked to revoke":      {reqs["undo"], Reply{OK: true, Device: dev, Fate: LeftSet}},
		"kept when asked to revoke":      {reqs["undo"], Reply{OK: true, Device: dev, Fate: WasOut}},
		"a fate in a list":               {reqs["list"], Reply{OK: true, Fate: WasGone}},
		"a fate in an add":               {reqs["add remote"], Reply{OK: true, ServerKey: key, Recovery: codes(10), Fate: LeftSet}},
		"a refusal with a fate":          {reqs["remove"], Reply{Why: "no", Fate: WasGone}},
		"a refusal with no reason":       {reqs["remove"], Reply{}},
		"a refusal with two lines":       {reqs["remove"], Reply{Why: "no\nreason"}},
		"a refusal that carries a key":   {reqs["add here"], Reply{Why: "no", ServerKey: key}},
		"a refusal that carries codes":   {reqs["add here"], Reply{Why: "no", Recovery: codes(10)}},
		"a refusal with a long reason":   {reqs["remove"], Reply{Why: strings.Repeat("a", MaxWhy+1)}},
		"done with a reason":             {reqs["remove"], Reply{OK: true, Device: dev, Fate: LeftSet, Why: "and why"}},
		"a reply to a request not valid": {Request{Verb: "admin-promote"}, Reply{OK: true}},
	}
	for name, pair := range bad {
		req, r := pair[0].(Request), pair[1].(Reply)
		if _, err := EncodeReply(req, r); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: written", name)
		}
	}
	// A reply read against another verb is refused.
	b, _ := EncodeReply(reqs["add here"], good["added here"][1].(Reply))
	if _, err := DecodeReply(reqs["add remote"], b); !errors.Is(err, ErrMessage) {
		t.Error("a reply with a preshared key was read for a request without one")
	}
	if _, err := DecodeReply(reqs["list"], []byte(`{"ok":true,"extra":1}`)); !errors.Is(err, ErrMessage) {
		t.Error("a reply with an unknown field was read")
	}
}

func TestMessagesNeverPrint(t *testing.T) {
	req := requests()["add here"]
	reply := Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		for _, v := range []any{req, &req, reply, &reply} {
			out := fmt.Sprintf(verb, v)
			if !strings.Contains(out, "redacted") || strings.Contains(out, seed) || strings.Contains(out, "7KQ4") {
				t.Errorf("%s printed %s", verb, out)
			}
		}
	}
}

func FuzzDecodeRootRequest(f *testing.F) {
	for _, r := range requests() {
		b, _ := EncodeRequest(r)
		f.Add(b)
	}
	f.Add([]byte(`{"verb":"admin-list","x":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := DecodeRequest(data)
		if err != nil {
			return
		}
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatalf("a request read could not be written: %v", err)
		}
		again, err := DecodeRequest(b)
		if err != nil || !reflect.DeepEqual(again, r) {
			t.Fatalf("a request does not read back the same: %v", err)
		}
	})
}
