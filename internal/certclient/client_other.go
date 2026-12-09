//go:build !linux

package certclient

import (
	"context"
	"errors"
	"time"
)

var errLinuxOnly = errors.New("certclient: borte-certd runs only on Linux")

// New returns a client that never connects: borte-certd runs only on
// Linux.
func New(string, uint32) *Client {
	return &Client{dial: func(context.Context, time.Time) (conn, error) { return nil, errLinuxOnly }}
}
