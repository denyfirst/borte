//go:build linux

package firewall

import (
	"errors"
	"slices"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// Stands reports whether the kernel holds Borte's table, with rules in the two
// chains that hold devices back, and whether it opens any place yet, for a
// device or for borte-proxy. It changes nothing, and any program of root's may
// ask.
func Stands() (holds, opens bool, err error) {
	conn, err := nftables.New()
	if err != nil {
		return false, false, err
	}
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, false, err
	}
	i := slices.IndexFunc(tables, func(t *nftables.Table) bool { return t.Name == TableName })
	if i < 0 {
		return false, false, nil
	}
	table := tables[i]
	for _, name := range []string{chainForward, chainInput} {
		rules, err := conn.GetRules(table, &nftables.Chain{Name: name, Table: table})
		if errors.Is(err, unix.ENOENT) || err == nil && len(rules) == 0 {
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
	}
	for _, name := range []string{setGrants, setLocked, setBackends4, setBackends6} {
		set, err := conn.GetSetByName(table, name)
		if errors.Is(err, unix.ENOENT) {
			return false, false, nil // a table of that name that is not Borte's
		}
		if err != nil {
			return false, false, err
		}
		elements, err := conn.GetSetElements(set)
		if err != nil {
			return false, false, err
		}
		opens = opens || len(elements) != 0
	}
	return true, opens, nil
}
