package pages

import (
	"crypto/tls"
	"time"

	"github.com/denyfirst/borte/internal/privfile"
)

// ReadCertificate reads the pages' certificate and key from borted's own
// directory, each a file of owner's alone, and accepts them as
// ParseCertificate does. A missing file is fs.ErrNotExist: borted has no
// certificate yet.
func ReadCertificate(dir string, owner uint32, name string, now time.Time) (*tls.Certificate, error) {
	chain, err := privfile.Read(dir, CertFile, owner, MaxCertFile)
	if err != nil {
		return nil, err
	}
	key, err := privfile.Read(dir, KeyFile, owner, MaxCertFile)
	if err != nil {
		return nil, err
	}
	return ParseCertificate(chain, key, name, now)
}
