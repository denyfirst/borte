package appcert

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

var (
	// ErrEnded is a public certificate for the name held that is outside its
	// dates by this server's clock. It is the certificate held, so nothing
	// is known to have changed.
	ErrEnded = errors.New("the app's certificate has ended, or this server's clock is wrong")
	// ErrNoRoots is a public certificate that cannot be judged.
	ErrNoRoots = errors.New("this server's list of public authorities could not be read, so the app's certificate cannot be checked")
)

// OtherError is an app that shows another certificate than the one it is
// held to.
type OtherError struct{ Shown Cert }

func (e *OtherError) Error() string { return "the app shows another certificate: " + e.Shown.ID() }

// Check judges chain, what an app shows, its own certificate first. It
// returns nil only for the certificate c holds the app to: one a public
// authority made for c's name, valid now, or the very one of c's SHA-256,
// whatever its dates. Any other is an *OtherError.
func (c Cert) Check(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	if len(chain) == 0 || len(chain) > maxChain {
		return ErrNotHTTPS
	}
	leaf := chain[0]
	if !c.Public() {
		if sha256.Sum256(leaf.Raw) == c.SHA256 {
			return nil
		}
		return &OtherError{judge(chain, roots, now)}
	}
	if roots == nil {
		return ErrNoRoots
	}
	if leaf.VerifyHostname(c.Name) != nil { // a "*." name only as it stands
		return &OtherError{judge(chain, roots, now)}
	}
	between := x509.NewCertPool()
	for _, i := range chain[1:] {
		between.AddCert(i)
	}
	verifies := func(at time.Time) bool {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: at})
		return err == nil
	}
	switch {
	case verifies(now):
		return nil
	case now.After(leaf.NotAfter) && verifies(leaf.NotAfter), now.Before(leaf.NotBefore) && verifies(leaf.NotBefore):
		return ErrEnded
	}
	return &OtherError{judge(chain, roots, now)}
}

// VerifyingConfig is the TLS Borte opens an app with. It asks for name, as
// Look does, and completes a handshake only with an app that shows the
// certificate c holds it to and proves it has the key.
func (c Cert) VerifyingConfig(name string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		ServerName: name,
		MinVersion: tls.VersionTLS12,
		// crypto/tls would check the certificate against the name asked for,
		// which it need not be made for: an app is known by the name an admin
		// took, or by its SHA-256. So Check judges it in crypto/tls's stead,
		// in every handshake, resumed ones too.
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection checks every certificate, and refuses all but c's.
		VerifyConnection: func(s tls.ConnectionState) error {
			return c.Check(s.PeerCertificates, roots, time.Now())
		},
	}
}
