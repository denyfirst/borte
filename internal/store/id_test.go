package store

import (
	"strings"
	"testing"
)

func TestValidIDIsExactlyWhatNewIDWrites(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		id, err := NewID()
		if err != nil || !ValidID([]byte(id)) || seen[id] {
			t.Fatalf("%q %v", id, err)
		}
		seen[id] = true
	}
	id, _ := NewID()
	for _, bad := range []string{"", id[:31], id + "0", strings.ToUpper(id), id[:31] + "g", "../" + id[3:], id[:31] + "\x00", strings.Repeat(" ", 32)} {
		if ValidID([]byte(bad)) {
			t.Fatalf("%q was taken", bad)
		}
	}
}
