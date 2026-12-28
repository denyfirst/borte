package pages

import (
	"testing"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/telling"
)

// toldAs holds a record these pages wrote to the notice that it goes out as,
// 0 for none: a notice goes by the record's action, which the pages write.
// It reports whether the record failed that.
func toldAs(t *testing.T, r audit.Record, want notice.Kind) (failed bool) {
	t.Helper()
	got, told := telling.KindOf(r)
	if told != (want != 0) || told && got != want {
		t.Errorf("the record %q, %q, goes out as %d (%v), not %d", r.Action, r.Say, got, told, want)
		return true
	}
	return false
}

// Whatever a notice goes by has its word on the audit page.
func TestWhatIsToldHasItsWordOnTheAuditPage(t *testing.T) {
	for _, action := range []string{signInRecovery, signInClosed, unlockClosed, placeOutside} {
		if _, ok := kinds[action]; !ok {
			t.Errorf("the audit page does not name %q", action)
		}
	}
}
