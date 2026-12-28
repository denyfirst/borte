//go:build !linux

package noticeclient

import (
	"context"
	"errors"
	"time"
)

var errLinuxOnly = errors.New("noticeclient: borte-notice runs only on Linux")

// New returns a client that never connects: borte-notice runs only on
// Linux.
func New(string, uint32) *Client {
	return &Client{dial: func(context.Context, time.Time) (conn, error) { return nil, errLinuxOnly }}
}
