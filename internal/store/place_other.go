//go:build !linux

package store

// checkPlace does nothing here. Borte runs on Linux only; elsewhere the
// store opens without the check so that its tests run.
func checkPlace(string) error { return nil }
