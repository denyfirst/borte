//go:build linux

package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	// tableHandle is NFTA_TABLE_HANDLE, the number the kernel gives a table
	// as it is made. No later table has it.
	tableHandle = 4
	// lookAnew is how long Keep relies on the kernel telling it of changes.
	lookAnew = 5 * time.Second
)

// Keep watches that the table New made stays in the kernel, until ctx ends.
// `nft flush ruleset` takes every table of the host's away, and so does
// nftables.service whenever it starts, stops or reloads the file Debian and
// Ubuntu bring. Without Borte's table the kernel forwards whatever a device
// sends, to any address, locked or not. Borte cannot keep root from taking a
// table away, so the kernel is asked after every change to the host's rules,
// and as soon as the table is gone, or another has its name, a new one takes
// its place in one transaction. It holds no grant, so no device reaches any
// place, and Keep says the table was lost: what devices may reach comes back
// with borte-netd's next start.
//
// With an error the kernel may hold no table of Borte's.
func (f *Firewall) Keep(ctx context.Context) (lost bool, err error) {
	events, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return false, fmt.Errorf("watching the host's nftables rules: %w", err)
	}
	defer context.AfterFunc(ctx, func() { _ = events.Close() })()
	defer events.Close()
	// Joined first and looked at then, so nothing in between is missed.
	if err := events.JoinGroup(unix.NFNLGRP_NFTABLES); err != nil && ctx.Err() == nil {
		return false, fmt.Errorf("watching the host's nftables rules: %w", err)
	}
	for {
		if stood, err := f.stand(); err != nil || !stood {
			return !stood, err
		}
		// What changed does not matter, nor whether it was too much to be
		// told: either way the kernel is asked.
		err := events.SetReadDeadline(time.Now().Add(lookAnew))
		if err == nil {
			_, err = events.Receive()
		}
		if ctx.Err() != nil {
			return false, nil
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, unix.ENOBUFS) {
			return false, fmt.Errorf("watching the host's nftables rules: %w", err)
		}
	}
}

// stand says whether the kernel still holds the table f made, and when it
// does not, puts an empty one there.
func (f *Firewall) stand() (stood bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now, err := handleOfTable()
	if err == nil && now == f.handle {
		return true, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("asking the kernel for Borte's nftables table: %w", err)
	}
	_ = f.conn.CloseLasting() // answers to a change the lost table did not take may wait on it
	f.ends = false
	if err := f.install(); err != nil {
		return false, fmt.Errorf("this host's nftables rules were cleared and Borte's could not be put back: %w", err)
	}
	return false, nil
}

// handleOfTable returns the handle of the `inet borte` table the kernel holds
// now, or fs.ErrNotExist when it holds none.
func handleOfTable() (uint64, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	name, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_TABLE_NAME, Data: []byte(TableName + "\x00")}})
	if err != nil {
		return 0, err
	}
	// Every nfnetlink message begins with its family, a version and a
	// resource, both 0 here.
	const head = 4
	answers, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETTABLE), Flags: netlink.Request | netlink.Acknowledge},
		Data:   append([]byte{byte(nftables.TableFamilyINet), 0, 0, 0}, name...),
	})
	if errors.Is(err, unix.ENOENT) {
		return 0, fs.ErrNotExist
	}
	if err != nil {
		return 0, err
	}
	for _, a := range answers {
		if len(a.Data) < head {
			continue
		}
		attrs, err := netlink.NewAttributeDecoder(a.Data[head:])
		if err != nil {
			return 0, err
		}
		attrs.ByteOrder = binary.BigEndian
		for attrs.Next() {
			if attrs.Type() == tableHandle {
				return attrs.Uint64(), attrs.Err()
			}
		}
		if err := attrs.Err(); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("the kernel gave the table no handle")
}
