package issuer

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestBackoffDoublesFromAnHourToADay(t *testing.T) {
	for failures, want := range map[int]time.Duration{
		-1: 0, 0: 0, 1: time.Hour, 2: 2 * time.Hour, 3: 4 * time.Hour, 4: 8 * time.Hour,
		5: 16 * time.Hour, 6: 24 * time.Hour, 7: 24 * time.Hour, 1000: 24 * time.Hour,
	} {
		if got := Backoff(failures); got != want {
			t.Errorf("Backoff(%d) = %v, want %v", failures, got, want)
		}
	}
}

func TestRenewNowWaitsTenMinutesAfterTheLastTryAndForAnOrderRunning(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		running bool
		last    time.Time
		ok      bool
	}{
		{false, time.Time{}, true},
		{false, now.Add(-RenewNowGap), true},
		{false, now.Add(-RenewNowGap + time.Second), false},
		{false, now.Add(time.Hour), false}, // a clock set back
		{true, time.Time{}, false},
		{true, now.Add(-time.Hour), false},
	} {
		if got := MayRenewNow(c.running, c.last, now); got != c.ok {
			t.Errorf("MayRenewNow(%v, %v) = %v", c.running, c.last, got)
		}
	}
}

func TestHTTPClientTakesNoProxyNoRedirectAndTLS13Only(t *testing.T) {
	// Go never sends a request for a loopback address through a proxy, so
	// a proxy is ruled out by the client's own fields.
	hc := HTTPClient(nil)
	if tr, ok := hc.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Error("the client may take a proxy")
	}
	if hc.Timeout <= 0 || hc.Timeout > time.Minute {
		t.Errorf("one request may take %v", hc.Timeout)
	}

	var elsewhere atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	hc = HTTPClient(srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatalf("the server was not reached: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || elsewhere.Load() != 0 {
		t.Errorf("the redirect was followed: %d", resp.StatusCode)
	}

	old := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	defer old.Close()
	hc = HTTPClient(old.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	if resp, err := hc.Get(old.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("a server without TLS 1.3 was reached")
	}
}
