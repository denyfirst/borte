//go:build linux

package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/notice"
)

// A channel is on only with a credential systemd handed over. One that cannot
// be read leaves its channel off, and the journal says which, not what.
func TestAChannelsSettingsComeOnlyFromSystemd(t *testing.T) {
	const secret = "the settings, with a secret"
	name := install.TelegramCredential
	write := func(content string, mode os.FileMode) string {
		dir := t.TempDir()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for what, c := range map[string]struct {
		dir   string
		want  string
		wrong bool
	}{
		"no credentials":            {"", "", false},
		"none for this channel":     {t.TempDir(), "", false},
		"one":                       {write(secret, 0o400), secret, false},
		"one others may read":       {write(secret, 0o404), "", true},
		"one too long":              {write(strings.Repeat("x", notice.MaxSettings+1), 0o400), "", true},
		"a folder that is not full": {"credentials", "", true},
	} {
		t.Setenv("CREDENTIALS_DIRECTORY", c.dir)
		var said bytes.Buffer
		got := kept(name, slog.New(slog.NewTextHandler(&said, nil)))
		if string(got) != c.want || (got == nil) != (c.want == "") {
			t.Errorf("%s: %d bytes", what, len(got))
		}
		if s := said.String(); c.wrong != strings.Contains(s, name) || strings.Contains(s, "secret") {
			t.Errorf("%s: logged %q", what, s)
		}
	}
	// An empty file is no channel that is off: it is settings nobody can use.
	t.Setenv("CREDENTIALS_DIRECTORY", write("", 0o400))
	if got := kept(name, slog.New(slog.DiscardHandler)); got == nil {
		t.Error("an empty credential reads as a channel root never turned on")
	}
}
