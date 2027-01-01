package main

import (
	"context"
	"crypto/x509"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/telling"
	"github.com/denyfirst/borte/internal/version"
)

func TestTheAuditLogSaysThatRootTurnedNoticesOnOrOff(t *testing.T) {
	r, _ := newRoot(t)
	on := func(when string, want ...string) {
		t.Helper()
		var got []string
		_ = r.db.View(func(tx *bolt.Tx) error {
			s, err := telling.Read(tx)
			for _, c := range s.On {
				got = append(got, c.Channel.String()+" to "+c.To)
			}
			return err
		})
		if !slices.Equal(got, want) {
			t.Errorf("%s borted has %q on, not %q", when, got, want)
		}
	}
	// What was off already is not turned off once more in the log.
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.NoticeNote, Note: rootwire.NoteNoticesOff, Channel: notice.Mail}); !reply.OK || len(r.audit(t)) != 0 {
		t.Errorf("off already: %+v, %d records", reply, len(r.audit(t)))
	}
	for _, tt := range []struct {
		req rootwire.Request
		say string
		on  []string
	}{
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Telegram, Name: "IT on call"}, "Root turned on notices by Telegram, to IT on call.", []string{"Telegram to IT on call"}},
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Mail, Name: "it@example.org and 2 more"}, "Root turned on notices by mail, to it@example.org and 2 more.", []string{"Telegram to IT on call", "mail to it@example.org and 2 more"}},
		{rootwire.Request{Note: rootwire.NoteNoticesOff, Channel: notice.Telegram}, "Root turned off notices by Telegram.", []string{"mail to it@example.org and 2 more"}},
		{rootwire.Request{Note: rootwire.NoteNoticesOff, Channel: notice.Mail}, "Root turned off notices by mail.", nil},
		// Somebody else named the chat. What looks like a secret in it is
		// left out, and that notices were turned on is said all the same.
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Telegram, Name: "Ops 7KQ4-M2XD-P9TA"}, "Root turned on notices by Telegram, to Ops [withheld].", []string{"Telegram to Ops 7KQ4-M2XD-P9TA"}},
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Telegram, Name: strings.TrimSpace(strings.Repeat("123456 ", 18))},
			"Root turned on notices by Telegram, to " + strings.TrimSpace(strings.Repeat("[withheld] ", 18)) + ".", []string{"Telegram to " + strings.TrimSpace(strings.Repeat("123456 ", 18))}},
	} {
		tt.req.Verb = rootwire.NoticeNote
		if _, err := rootwire.EncodeRequest(tt.req); err != nil {
			t.Fatalf("not a request root sends: %+v", tt.req)
		}
		if reply := r.handle(context.Background(), tt.req); !reply.OK {
			t.Fatalf("refused: %s", reply.Why)
		}
		if got := r.audit(t)[0]; got.Actor != "root" || got.Action != "notices" || got.Outcome != audit.Done || got.Say != tt.say {
			t.Errorf("%+v", got)
		}
		on("after "+tt.say, tt.on...)
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.NoticeNote, Note: rootwire.NoteNoticesOff, Channel: notice.Mail}); reply.OK {
		t.Error("a record that was not written was said to be")
	}
}

// A certificate is told of when its card on the gate's page is red, as the
// kind that says who renews it.
func TestTheCertificatesToldOfAreThoseTheGatesPageShowsRed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	leaf := func(days int) *x509.Certificate {
		return &x509.Certificate{NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)}
	}
	for name, tt := range map[string]struct {
		card   pages.Cert
		hidden bool
		want   notice.Kind // 0 for none
	}{
		"the pages', renewed by Borte":             {pages.Cert{Leaf: leaf(10), Orders: "Let's Encrypt"}, false, 0},
		"the pages', not renewed":                  {pages.Cert{Leaf: leaf(10), Orders: "Let's Encrypt", Failed: "no"}, false, notice.PagesCert},
		"the pages', not renewed, with time left":  {pages.Cert{Leaf: leaf(20), Orders: "Let's Encrypt", Failed: "no"}, false, 0},
		"the pages', ended":                        {pages.Cert{Leaf: leaf(0), Orders: "Let's Encrypt"}, false, notice.PagesCert},
		"the pages', root's own":                   {pages.Cert{Leaf: leaf(10)}, false, notice.PagesOwnCert},
		"the pages', root's own, with time left":   {pages.Cert{Leaf: leaf(20)}, false, 0},
		"none for the pages":                       {pages.Cert{}, false, 0},
		"the web places', not renewed":             {pages.Cert{Places: true, Leaf: leaf(10), Orders: "Let's Encrypt", Failed: "no"}, false, notice.PlacesCert},
		"the web places', which waits for another": {pages.Cert{Places: true, Leaf: leaf(10), Orders: "Let's Encrypt", Failed: "no", WaitsForPages: true}, false, 0},
		"the web places', root's own":              {pages.Cert{Places: true, Leaf: leaf(10)}, false, notice.PlacesOwnCert},
		"none for the web places yet":              {pages.Cert{Places: true, Orders: "Let's Encrypt", Failed: "no"}, false, 0},
		"the web places', of which there are none": {pages.Cert{Places: true, Leaf: leaf(0)}, true, 0},
		"the pages', by hand, due":                 {pages.Cert{Leaf: leaf(14), Orders: "Let's Encrypt", Hand: true, Next: now}, false, notice.PagesHand},
		"the pages', by hand, not due":             {pages.Cert{Leaf: leaf(10), Orders: "Let's Encrypt", Hand: true, Next: now.Add(time.Second)}, false, 0},
		"the pages', by hand, not due, one failed": {pages.Cert{Leaf: leaf(10), Orders: "Let's Encrypt", Hand: true, Next: now.Add(time.Second), Failed: "no"}, false, 0},
		"the pages', by hand, asked for":           {pages.Cert{Leaf: leaf(10), Orders: "Let's Encrypt", Hand: true, Record: issuer.Hand{Seen: issuer.SeenNone}, Next: now}, false, notice.PagesHand},
		"the pages', by hand, ended":               {pages.Cert{Leaf: leaf(0), Orders: "Let's Encrypt", Hand: true, Failed: "no"}, false, notice.PagesHand},
		"the web places', by hand, due":            {pages.Cert{Places: true, Leaf: leaf(7), Orders: "Let's Encrypt", Hand: true}, false, notice.PlacesHand},
		"none for the web places yet, by hand":     {pages.Cert{Places: true, Orders: "Let's Encrypt", Hand: true}, false, 0},
		"the pages', by hand, due early":           {pages.Cert{Leaf: leaf(15), Orders: "Let's Encrypt", Hand: true, Next: now}, false, notice.PagesEarly},
		"the web places', by hand, due early":      {pages.Cert{Places: true, Leaf: leaf(60), Orders: "Let's Encrypt", Hand: true, Next: now}, false, notice.PlacesEarly},
	} {
		got := certCards{func(*bolt.Tx) (pages.Cert, bool) { return tt.card, !tt.hidden }}.urgent(nil, now)
		var want []telling.Certificate
		if tt.want != 0 {
			want = []telling.Certificate{{Kind: tt.want, Until: tt.card.Leaf.NotAfter}}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %+v, not %+v", name, got, want)
		}
	}
}

// A newer Borte is told of only by a teller that knows which one runs.
func TestTheTellerKnowsWhichReleaseRuns(t *testing.T) {
	if got := tellerOf(nil, nil, nil, slog.New(slog.DiscardHandler)); got.Running == "" || got.Running != version.Release() {
		t.Errorf("the teller takes %q for the release that runs, not %q", got.Running, version.Release())
	}
}
