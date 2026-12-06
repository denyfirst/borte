package issuer

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"
)

// Waits between orders.
const (
	// FirstBackoff is the wait after one failed order; each failure in a
	// row doubles it, up to LastBackoff. One try an hour stays well inside
	// Let's Encrypt's limit of five failed checks an hour.
	FirstBackoff = time.Hour
	LastBackoff  = 24 * time.Hour
	// RenewNowGap is how long after the last try "Renew now" may start
	// another.
	RenewNowGap = 10 * time.Minute
)

// Backoff is the wait before the next order after failures failed orders
// in a row: none before the first, then an hour, doubling to a day.
func Backoff(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := FirstBackoff
	for range failures - 1 {
		if d *= 2; d >= LastBackoff {
			return LastBackoff
		}
	}
	return d
}

// MayRenewNow reports whether "Renew now" may start an order: none is
// running, and the last try, if any, began at least RenewNowGap before now.
func MayRenewNow(running bool, lastTry, now time.Time) bool {
	return !running && (lastTry.IsZero() || !now.Before(lastTry.Add(RenewNowGap)))
}

// HTTPClient is how borte-certd reaches the CA and deSEC: TLS 1.3 with
// roots (the system's when nil), no proxy taken from the environment, no
// redirect followed, and every wait bounded.
func HTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			IdleConnTimeout:        time.Minute,
			ForceAttemptHTTP2:      true,
		},
		Timeout:       time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
