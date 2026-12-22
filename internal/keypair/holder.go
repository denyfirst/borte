package keypair

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/privfile"
)

var (
	// ErrKey is a new key that could not be made.
	ErrKey = errors.New("keypair: no key could be made")
	// ErrKeep is a new certificate that passed every check but could not
	// be written; the one in use stays.
	ErrKeep = errors.New("keypair: the new certificate could not be written")
)

// Read reads a certificate and its key from files in dir, each a file of
// owner's alone, and accepts them for name as ParseCertificate does. A
// missing file is fs.ErrNotExist: there is no certificate yet.
func Read(dir string, owner uint32, files Files, name string, now time.Time) (*tls.Certificate, error) {
	chain, err := privfile.Read(dir, files.Cert, owner, MaxFile)
	if err != nil {
		return nil, err
	}
	key, err := privfile.Read(dir, files.Key, owner, MaxFile)
	if err != nil {
		return nil, err
	}
	return ParseCertificate(chain, key, name, now)
}

// Holder keeps a certificate and its key in its process's own directory,
// and serves it. Reading the files again and keeping a new certificate
// take turns, so a certificate read before a new one was kept never
// replaces it.
type Holder struct {
	*Certificates
	dir   string
	owner uint32
	files Files
	log   *slog.Logger
	mu    sync.Mutex
}

// NewHolder returns an empty holder of the certificate for name, whose
// files are in dir, owner's alone. log, when not nil, hears what it reads
// and keeps.
func NewHolder(name, dir string, owner uint32, files Files, log *slog.Logger) *Holder {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Holder{Certificates: NewCertificates(name), dir: dir, owner: owner, files: files, log: log}
}

// Load reads the certificate at start, and again when asked. One that is
// refused never replaces the one in use.
func (h *Holder) Load() {
	h.mu.Lock()
	defer h.mu.Unlock()
	cert, err := Read(h.dir, h.owner, h.files, h.name, time.Now())
	switch {
	case errors.Is(err, fs.ErrNotExist) && h.Current() == nil:
		// Without the pages' certificate no page opens. A gate with no web
		// place has no wildcard and needs none, so that is no warning.
		level, say := slog.LevelWarn, "there is no certificate yet, so every handshake is refused until one is in place"
		if h.files == PlacesFiles {
			level, say = slog.LevelInfo, "there is no certificate for the web places yet, so every handshake is refused; borted has one ordered once there is a web place"
		}
		h.log.Log(context.Background(), level, say,
			"certificate", filepath.Join(h.dir, h.files.Cert), "key", filepath.Join(h.dir, h.files.Key))
	case err != nil:
		h.log.Error("the certificate was not taken; the one in use, if any, stays", "why", err.Error())
	default:
		h.Set(cert)
		h.log.Info("serving the certificate", "name", h.name, "until", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
}

// Keep writes a new certificate and its key, the key first, and serves it.
// If the process stops between the two, the files do not match at the
// next start; there is then no certificate, and a new one is ordered at
// once.
func (h *Holder) Keep(chainPEM, keyPEM []byte, cert *tls.Certificate) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := privfile.Write(h.dir, h.files.Key, h.owner, keyPEM); err != nil {
		return err
	}
	if err := privfile.Write(h.dir, h.files.Cert, h.owner, chainPEM); err != nil {
		return err
	}
	h.Set(cert)
	h.log.Info("serving the certificate", "name", h.name, "until", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// Issuer is borte-certd as the holder of a key reaches it, on its own
// socket. *certclient.Client is one.
type Issuer interface {
	Issue(ctx context.Context, csr []byte, yes issuer.Yes, stage func(issuer.Stage)) ([][]byte, error)
}

// Getter gets a new certificate for Name from borte-certd and puts it in
// use. borted's renewer runs it for the pages; borte-proxy runs it for the
// web places when borted asks.
type Getter struct {
	Name  string
	Certd Issuer
	// Keep writes the new certificate and its key and serves it. Until it
	// returns nil, the certificate in use stays.
	Keep func(chainPEM, keyPEM []byte, cert *tls.Certificate) error
	Now  func() time.Time // time.Now when nil
}

// Get makes a new key, sends borte-certd only a request for Name signed by
// it, under yes, and keeps what comes back only after the checks of
// ParseCertificate and only when each certificate of the chain signed the
// one before it. stage, when not nil, hears each stage as it begins. It
// returns the new certificate, or why there is none: ErrKey, ErrKeep, an
// error with ErrCertificate for a certificate refused, or borte-certd's own
// failure. The key never leaves the process.
func (g Getter) Get(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	key, csr, err := Request(g.Name)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKey, err)
	}
	chain, err := g.Certd.Issue(ctx, csr, yes, stage)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	chainPEM, keyPEM, cert, err := Accept(chain, key, g.Name, now())
	if err != nil {
		return nil, err
	}
	if err := g.Keep(chainPEM, keyPEM, cert); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeep, err)
	}
	return cert.Leaf, nil
}

// Request makes a new ECDSA P-256 key and a certificate request for name
// alone, signed by it. Only the request leaves the process.
func Request(name string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{name}, SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, csr, nil
}

// Accept turns the chain borte-certd sent, leaf first, into the files the
// holder keeps, and takes it only as an uploaded certificate is taken: for
// name alone and key, and valid now. It also takes it only when each
// certificate of the chain was signed by the one after it.
func Accept(chain [][]byte, key *ecdsa.PrivateKey, name string, now time.Time) (chainPEM, keyPEM []byte, cert *tls.Certificate, err error) {
	for _, der := range chain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if cert, err = ParseCertificate(chainPEM, keyPEM, name, now); err != nil {
		return nil, nil, nil, err
	}
	certs := make([]*x509.Certificate, len(chain))
	for n, der := range chain {
		if certs[n], err = x509.ParseCertificate(der); err != nil {
			return nil, nil, nil, err
		}
	}
	for n := range len(certs) - 1 {
		if certs[n].CheckSignatureFrom(certs[n+1]) != nil {
			return nil, nil, nil, fmt.Errorf("%w: certificate %d of the chain did not sign the one before it", ErrCertificate, n+2)
		}
	}
	return chainPEM, keyPEM, cert, nil
}
