package main

import (
	"context"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/rootwire"
)

func TestTheAuditLogSaysThatRootTurnedNoticesOnOrOff(t *testing.T) {
	r, _ := newRoot(t)
	for _, tt := range []struct {
		req rootwire.Request
		say string
	}{
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Telegram, Name: "IT on call"}, "Root turned on notices by Telegram, to IT on call."},
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Mail, Name: "it@example.org and 2 more"}, "Root turned on notices by mail, to it@example.org and 2 more."},
		{rootwire.Request{Note: rootwire.NoteNoticesOff, Channel: notice.Telegram}, "Root turned off notices by Telegram."},
		{rootwire.Request{Note: rootwire.NoteNoticesOff, Channel: notice.Mail}, "Root turned off notices by mail."},
		// Somebody else named the chat. What looks like a secret in it is
		// left out, and that notices were turned on is said all the same.
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Telegram, Name: "Ops 7KQ4-M2XD-P9TA"}, "Root turned on notices by Telegram, to Ops [withheld]."},
		{rootwire.Request{Note: rootwire.NoteNoticesOn, Channel: notice.Telegram, Name: strings.TrimSpace(strings.Repeat("123456 ", 18))},
			"Root turned on notices by Telegram, to " + strings.TrimSpace(strings.Repeat("[withheld] ", 18)) + "."},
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
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.NoticeNote, Note: rootwire.NoteNoticesOff, Channel: notice.Mail}); reply.OK {
		t.Error("a record that was not written was said to be")
	}
}
