package issuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"

	"github.com/denyfirst/borte/internal/hostname"
)

// Bounds.
const (
	// MaxRequest is the longest certificate request taken. borted's is
	// about 250 bytes.
	MaxRequest = 4 << 10
	// MaxChain bounds the certificates the CA may send, as borted bounds
	// an uploaded chain.
	MaxChain = 6
)

var (
	// ErrRequest is a certificate request the issuer does not send.
	ErrRequest = errors.New("issuer: the certificate request is refused")
	errChain   = errors.New("issuer: the CA sent a chain that does not fit the request")
)

// oidSubjectAltName is the one extension a request may ask for.
var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// CheckRequest reads csr, a certificate request in DER, and takes it only
// as one for which, at a gate whose pages are at name: signed by its own
// key, an ECDSA P-256 key, asking for the one name that certificate holds
// and nothing else — no other name, no address, no extension but the names
// — with no subject but that name, if any. So a request for the pages'
// certificate never asks for a wildcard, and one for the web places' never
// for the pages' name.
func CheckRequest(csr []byte, which Which, name string) (*x509.CertificateRequest, error) {
	if !which.Valid() || !hostname.Valid(name) || len(csr) == 0 || len(csr) > MaxRequest {
		return nil, ErrRequest
	}
	holds := which.Holds(name)
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil || req.CheckSignature() != nil {
		return nil, ErrRequest
	}
	key, ok := req.PublicKey.(*ecdsa.PublicKey)
	switch {
	case !ok || key.Curve != elliptic.P256() || req.SignatureAlgorithm != x509.ECDSAWithSHA256:
		return nil, ErrRequest
	case !slices.Equal(req.DNSNames, []string{holds}):
		return nil, ErrRequest
	case len(req.IPAddresses)+len(req.EmailAddresses)+len(req.URIs) != 0:
		return nil, ErrRequest
	case len(req.Subject.Names) > 1 || len(req.Subject.Names) == 1 && req.Subject.CommonName != holds:
		return nil, ErrRequest
	}
	for _, e := range req.Extensions {
		if !e.Id.Equal(oidSubjectAltName) {
			return nil, ErrRequest
		}
	}
	return req, nil
}
