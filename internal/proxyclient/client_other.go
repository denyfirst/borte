//go:build !linux

package proxyclient

import (
	"context"
	"errors"
	"time"
)

var errLinuxOnly = errors.New("proxyclient: borte-proxy runs only on Linux")

// New returns a client that never connects: borte-proxy runs only on
// Linux.
func New(_ string, _ uint32, pages string) *Client {
	return &Client{wildcard: "*." + pages, dial: func(context.Context, time.Time) (conn, error) { return nil, errLinuxOnly }}
}
