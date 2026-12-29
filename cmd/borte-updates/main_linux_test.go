//go:build linux

package main

import (
	"log/slog"
	"os"
	"strings"
	"testing"
)

// It holds nothing worth taking, and stays that way only as a user of its own.
func TestItRunsAsAUserOfItsOwn(t *testing.T) {
	uid, want := uint32(os.Getuid()), "not as borted's" // #nosec G115 -- a Linux UID fits in uint32.
	if uid == 0 {
		uid, want = 981, "not as root"
	}
	if err := run(config{BortedUID: uid}, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("as user %d, with borted as %d: %v", os.Getuid(), uid, err)
	}
}
