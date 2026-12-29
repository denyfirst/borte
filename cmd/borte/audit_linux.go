//go:build linux

package main

import (
	"fmt"
	"io"

	"github.com/denyfirst/borte/internal/auditcheck"
)

// runAuditCheck checks a copy of the audit log, in the files a log server
// wrote it to. It needs no root and no gate, and changes nothing.
func runAuditCheck(c command, stdout io.Writer) error {
	var log auditcheck.Copy
	for _, path := range c.files {
		if err := readCopy(&log, path); err != nil {
			return err
		}
	}
	return sayCopy(stdout, log.Report(), len(c.files))
}

func readCopy(log *auditcheck.Copy, path string) error {
	f, _, err := openFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := log.Read(path, f); err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	return nil
}
