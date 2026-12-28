package lab

import (
	"html"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var answerHead = regexp.MustCompile(`<div class="answer">\s*<h2>([^<]*)</h2>`)

// waysOf is the page that says how far the person's device called name gets.
func (p *phone) waysOf(t *testing.T, name string) string {
	t.Helper()
	return p.find(t, "/devices", `href="(/devices/check\?device=[0-9a-f]+)"[^>]*>`+regexp.QuoteMeta(name)+`</a>`)
}

// answers says that the admin's page answers with one of heads, as soon as a
// page that watches would, and gives the page.
func (p *phone) answers(t *testing.T, path string, heads ...string) string {
	t.Helper()
	var got string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		_, page := p.open(t, "https://"+gateName+path)
		if m := answerHead.FindStringSubmatch(page); m != nil {
			got = html.UnescapeString(m[1])
			for _, h := range heads {
				if got == h {
					return page
				}
			}
		}
	}
	t.Errorf("the page %s answers %q, not %q", path, got, heads)
	return ""
}

// anotherKey is a configuration with another preshared key than the gate's.
func anotherKey(t *testing.T, conf string) (changed string, right wgtypes.Key) {
	t.Helper()
	line := regexp.MustCompile(`(?m)^PresharedKey = (.*)$`)
	m := line.FindStringSubmatch(conf)
	if m == nil {
		t.Fatal("the configuration has no preshared key")
	}
	right, err := wgtypes.ParseKey(m[1])
	if err != nil {
		t.Fatal(err)
	}
	other, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return line.ReplaceAllLiteralString(conf, "PresharedKey = "+other.String()), right
}

// startsAnewWith has the phone's app switch its tunnel off and on with
// another preshared key.
func (p *phone) startsAnewWith(t *testing.T, psk wgtypes.Key) {
	t.Helper()
	d, err := p.wg.Device("wg0")
	if err != nil || len(d.Peers) != 1 {
		t.Fatalf("%s's tunnel: %v", p.name, err)
	}
	was := d.Peers[0]
	if err := p.wg.ConfigureDevice("wg0", wgtypes.Config{ReplacePeers: true, Peers: []wgtypes.PeerConfig{
		{PublicKey: was.PublicKey, PresharedKey: &psk, Endpoint: was.Endpoint, AllowedIPs: was.AllowedIPs}}}); err != nil {
		t.Fatal(err)
	}
}

// calls sends something to the gate, whatever comes back.
func (p *phone) calls() {
	_ = p.ns.in(func() error {
		c, err := net.DialTimeout("tcp4", netip.AddrPortFrom(p.dns, 443).String(), patience)
		if err == nil {
			_ = c.Close()
		}
		return err
	})
}

// asksAnApp has the gate ask the wiki's app whether it answers.
func (p *phone) asksAnApp(t *testing.T, path string) {
	t.Helper()
	page := p.answers(t, path, "It does connect. Which place does not open?")
	m := regexp.MustCompile(`data-ask-app="([^"]+)"`).FindStringSubmatch(page)
	if m == nil || strings.Contains(page, "It answers") {
		t.Fatalf("the page offers to ask no app, or has asked it already:\n%s", page)
	}
	p.must(t, "/api/places/ask", map[string]string{"id": m[1]}, nil)
	if page = p.answers(t, path, "It does connect. Which place does not open?"); !strings.Contains(page, `<span class="state on">It answers</span>`) {
		t.Errorf("the wiki's app was asked, and the page says:\n%s", page)
	}
}
