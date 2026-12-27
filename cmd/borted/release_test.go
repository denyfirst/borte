package main

import (
	"testing"

	"github.com/denyfirst/borte/internal/audit"
)

func TestTheAuditLogSaysWhichReleaseRunsTheGate(t *testing.T) {
	r, _ := newRoot(t)
	records := len(r.audit(t))
	for _, tt := range []struct{ release, say string }{
		{"v0.1.0", ""}, // the gate's first release is no change
		{"v0.1.0", ""}, // nor is a start
		{"v0.2.0", "Borte v0.2.0 runs this gate now. Before it, v0.1.0 did."},
		{"v0.2.0", ""},
	} {
		if err := noteRelease(r.db, rootNow, tt.release); err != nil {
			t.Fatal(err)
		}
		if tt.say != "" {
			records++
		}
		all := r.audit(t)
		if len(all) != records {
			t.Fatalf("%s: %d records, not %d", tt.release, len(all), records)
		}
		if tt.say == "" {
			continue
		}
		if got := all[0]; got.Actor != "Borte" || got.Action != "upgrade" || got.Outcome != audit.Done || got.Say != tt.say || got.Time != rootNow.Unix() {
			t.Errorf("%+v", got)
		}
	}
	// What the log does not take changes nothing, and is said again next time.
	if err := noteRelease(r.db, rootNow, "v\n3"); err == nil {
		t.Error("a record of two lines was taken")
	}
	if err := noteRelease(r.db, rootNow, "v0.2.0"); err != nil || len(r.audit(t)) != records {
		t.Errorf("a release that was not noted is kept: %v", err)
	}
}
