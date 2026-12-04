// Package credential reads a file systemd hands a service with
// LoadCredential=: its own copy, in the directory $CREDENTIALS_DIRECTORY
// names, which no other user may read.
package credential

import "errors"

var (
	// ErrPath is a credentials directory that is not an absolute, clean
	// path.
	ErrPath = errors.New("the credentials directory must be an absolute, clean path")
	// ErrNotPrivate is a credential that is not a regular file, or that
	// another user may read or write.
	ErrNotPrivate = errors.New("a credential must be a regular file no other user can read")
	// ErrTooLarge is a credential longer than its reader takes.
	ErrTooLarge = errors.New("the credential is larger than Borte takes")
)
