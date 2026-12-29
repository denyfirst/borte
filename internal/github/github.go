// Package github asks GitHub which Borte is the newest ([ADR 0019]).
//
// Three requests, each a plain GET with nothing of the gate in it: which
// release is the newest, its list of files, and the list's signature. Nothing
// is followed by itself. The first answer has to name a release of Borte's,
// and each file has to come from GitHub or from where GitHub keeps files.
// Connections go to port 443 of an address on the internet, over TLS 1.3, and
// each answer is read to a bound. What GitHub says beyond that is not looked
// at, and the answer is a release that denyfirst signed, or one of the reasons
// package updates has.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
package github

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/outside"
	"github.com/denyfirst/borte/internal/sshsig"
	"github.com/denyfirst/borte/internal/updates"
	"github.com/denyfirst/borte/internal/version"
)

const (
	host     = "github.com"
	releases = "https://" + host + "/denyfirst/borte/releases/"
	listName = "SHA256SUMS"
	sigName  = "SHA256SUMS.sig"
)

// stores are where GitHub keeps the files of releases, and sends whoever asks
// for one.
var stores = []string{"release-assets.githubusercontent.com", "objects.githubusercontent.com"}

// Bounds of one look.
const (
	// lookWait bounds all of it, from the first name's lookup on.
	lookWait = 45 * time.Second
	// answerWait is how long GitHub may take to begin an answer.
	answerWait = 15 * time.Second
	// maxHeard bounds what one connection is read, its TLS handshakes and
	// the answers' headers included. GitHub's headers take 6 KB.
	maxHeard   = 256 << 10
	maxHeaders = 64 << 10
)

// Asker asks GitHub.
type Asker struct {
	roots *x509.CertPool
	dial  func(ctx context.Context, host string, port uint16, most int) (net.Conn, error)
	read  func(release string, list, signature []byte) updates.Answer
	wait  time.Duration
}

// New returns an Asker that trusts the system's authorities for GitHub's
// name, and denyfirst's release key for the list.
func New() *Asker { return &Asker{dial: outside.Dial, read: updates.Read, wait: lookWait} }

// Newest looks for the newest release.
func (a *Asker) Newest(ctx context.Context) updates.Answer {
	ctx, cancel := context.WithTimeout(ctx, a.wait)
	defer cancel()
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            a.connect,
		TLSClientConfig:        &tls.Config{RootCAs: a.roots, MinVersion: tls.VersionTLS13},
		TLSHandshakeTimeout:    outside.Wait,
		ResponseHeaderTimeout:  answerWait,
		MaxResponseHeaderBytes: maxHeaders,
		DisableCompression:     true, // a small answer may unpack to a very large one
		ForceAttemptHTTP2:      true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	release, bad := newest(ctx, client)
	if bad != 0 {
		return updates.Answer{Result: bad}
	}
	list, bad := file(ctx, client, release, listName, updates.MaxList)
	if bad != 0 {
		return updates.Answer{Result: bad}
	}
	signature, bad := file(ctx, client, release, sigName, sshsig.MaxArmored)
	if bad != 0 {
		return updates.Answer{Result: bad}
	}
	return a.read(release, list, signature)
}

// connect is the way to GitHub and to nowhere else, whatever address it is
// given.
func (a *Asker) connect(ctx context.Context, _, address string) (net.Conn, error) {
	to, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || to != host && !slices.Contains(stores, to) {
		return nil, errElsewhere
	}
	return a.dial(ctx, to, 443, maxHeard)
}

var errElsewhere = errors.New("github: not where GitHub keeps releases")

// newest asks which release is the newest. GitHub sends whoever asks for a
// file of the latest release to that release's own address.
func newest(ctx context.Context, client *http.Client) (string, updates.Result) {
	resp, bad := get(ctx, client, releases+"latest/download/"+listName)
	if bad != 0 {
		return "", bad
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", updates.NoRelease
	}
	to, err := resp.Location()
	if err != nil || !sent(resp) {
		return "", updates.Odd
	}
	release, _ := strings.CutSuffix(strings.TrimPrefix(to.String(), releases+"download/"), "/"+listName)
	if !version.Final(release) || to.String() != address(release, listName) {
		return "", updates.Odd
	}
	return release, 0
}

// address is where GitHub has a release's file.
func address(release, name string) string {
	return releases + "download/" + release + "/" + name
}

// file reads one file of a release, from GitHub or from where it sends for
// it. A release without that file is one that denyfirst did not sign.
func file(ctx context.Context, client *http.Client, release, name string, most int64) ([]byte, updates.Result) {
	resp, bad := get(ctx, client, address(release, name))
	if bad != 0 {
		return nil, bad
	}
	defer resp.Body.Close()
	if sent(resp) {
		to, err := resp.Location()
		if err != nil || !stored(to) {
			return nil, updates.Odd
		}
		if resp, bad = get(ctx, client, to.String()); bad != 0 {
			return nil, bad
		}
		defer resp.Body.Close()
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, updates.NotSigned
	default:
		return nil, updates.Odd
	}
	// maxHeard would stop it too, later.
	b, err := io.ReadAll(io.LimitReader(resp.Body, most+1))
	if err != nil {
		return nil, failed(err)
	}
	if int64(len(b)) > most {
		return nil, updates.Odd
	}
	return b, 0
}

// stored reports whether u is where GitHub keeps files.
func stored(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && slices.Contains(stores, u.Host)
}

// sent reports whether GitHub sends whoever asked to another address.
func sent(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// get asks for one address. What it returns without a Result is an answer,
// whose body the caller closes.
func get(ctx context.Context, client *http.Client, address string) (*http.Response, updates.Result) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, updates.Odd
	}
	req.Header.Set("User-Agent", "borte")
	resp, err := client.Do(req)
	if err != nil {
		return nil, failed(err)
	}
	if code := resp.StatusCode; code == http.StatusTooManyRequests || code >= 500 {
		resp.Body.Close()
		return nil, updates.Unreachable
	}
	return resp, 0
}

// failed says how a request ended that brought no answer.
func failed(err error) updates.Result {
	var name *net.DNSError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, outside.ErrInside):
		return updates.Inside
	case errors.As(err, &name):
		return updates.NoName
	case errors.As(err, &cert):
		return updates.Untrusted
	case errors.Is(err, outside.ErrTooMuch):
		return updates.Odd
	}
	return updates.Unreachable
}
