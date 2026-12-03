//go:build linux

package seal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// credentials makes a directory as systemd's credentials directory holds
// the key.
func credentials(t *testing.T, content []byte, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if content != nil {
		if err := os.WriteFile(filepath.Join(dir, Credential), content, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, Credential), mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadTakesTheCredentialSystemdDecrypted(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, KeySize)
	k, err := Load(credentials(t, secret, 0o440))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Seal("u", "o", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	same, _ := New(secret)
	if got, err := same.Open("u", "o", sealed); err != nil || string(got) != "x" {
		t.Fatalf("Load's keys are not the credential's: %v", err)
	}
}

func TestLoadRefusesAnythingElse(t *testing.T) {
	good := bytes.Repeat([]byte{9}, KeySize)
	for name, dir := range map[string]string{
		"no file":        credentials(t, nil, 0),
		"empty":          credentials(t, []byte{}, 0o400),
		"one byte short": credentials(t, good[:KeySize-1], 0o400),
		"one byte more":  credentials(t, append(bytes.Clone(good), 0), 0o400),
		"world-readable": credentials(t, good, 0o444),
		"relative":       "credentials",
		"not clean":      credentials(t, good, 0o400) + "/.",
	} {
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// A link, even to a good key, is not the credential.
	dir := t.TempDir()
	target := filepath.Join(credentials(t, good, 0o400), Credential)
	if err := os.Symlink(target, filepath.Join(dir, Credential)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("a link was taken")
	}
	// A link inside the directory, to a good key beside it.
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key"), good, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("key", filepath.Join(dir, Credential)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("a link inside the directory was taken")
	}
	// A directory in its place.
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, Credential), 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); !errors.Is(err, ErrKey) {
		t.Errorf("a directory: %v", err)
	}
}
