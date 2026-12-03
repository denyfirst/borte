//go:build linux

// Command borte is root's command line on a Borte gate: it installs Borte,
// puts the pages' certificate in place, and enrols, lists and revokes
// devices. It talks to borte-netd as borted through a child that holds
// borted's UID alone, because borte-netd refuses root.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == relayCommand {
		os.Exit(relay(os.Stdin, os.Stdout, os.Stderr))
	}
	c, err := parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, errUsage) && err != errUsage {
			fmt.Fprintln(os.Stderr, "borte:", strings.TrimPrefix(err.Error(), errUsage.Error()+": "))
		}
		fmt.Fprint(os.Stderr, "\n"+usage)
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "borte: run it as root: sudo borte", strings.Join(os.Args[1:], " "))
		os.Exit(2)
	}
	switch c.name {
	case cmdInstall:
		err = runInstall(c, os.Stdout)
	case cmdCertificate:
		err = runCertificate(c, os.Stdout)
	case cmdAdd:
		err = runAdd(c, os.Stdout)
	case cmdList:
		err = runList(os.Stdout)
	case cmdRevoke:
		err = runRevoke(c, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte:", err)
		os.Exit(1)
	}
}
