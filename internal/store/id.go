package store

import (
	"crypto/rand"
	"encoding/hex"
)

// NewID names a new object: 128 random bits as 32 small hexadecimal digits.
// The pages name every object by such an ID, so no ID says how many came
// before it or can be guessed from another.
func NewID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// ValidID reports whether id is exactly what NewID writes.
func ValidID(id []byte) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
