package web

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The pages' colours live in borte.css as custom properties: the light ones
// on :root, and the dark ones twice, once for the system's dark unless light
// was chosen and once for a chosen dark. These tests read the file the pages
// will be served from, so a colour changed there is a colour tested here.

var (
	lightBlock  = regexp.MustCompile(`(?s)\n:root \{(.*?)\n\}`)
	systemDark  = regexp.MustCompile(`(?s)@media screen and \(prefers-color-scheme: dark\) \{\s*:root:not\(\[data-theme="light"\]\) \{(.*?)\n  \}`)
	chosenDark  = regexp.MustCompile(`(?s)@media screen \{\s*:root\[data-theme="dark"\] \{(.*?)\n  \}`)
	colourToken = regexp.MustCompile(`(--[a-z0-9-]+):\s*(#[0-9a-f]{6});`)
)

type palette map[string]string

func readCSS(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("borte.css")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func block(t *testing.T, css string, re *regexp.Regexp, name string) string {
	t.Helper()
	m := re.FindStringSubmatch(css)
	if m == nil {
		t.Fatalf("borte.css has no %s block", name)
	}
	return m[1]
}

func colours(body string) palette {
	p := palette{}
	for _, m := range colourToken.FindAllStringSubmatch(body, -1) {
		p[m[1]] = m[2]
	}
	return p
}

// schemes returns the light palette and the dark one, which is the light
// palette with the dark block's colours over it.
func schemes(t *testing.T) map[string]palette {
	t.Helper()
	css := readCSS(t)
	light := colours(block(t, css, lightBlock, "light :root"))
	dark := palette{}
	for k, v := range light {
		dark[k] = v
	}
	for k, v := range colours(block(t, css, chosenDark, "chosen dark")) {
		dark[k] = v
	}
	return map[string]palette{"light": light, "dark": dark}
}

// The two dark blocks must say the same thing, or the system's dark and a
// chosen dark would differ.
func TestBothDarkBlocksAreTheSame(t *testing.T) {
	css := readCSS(t)
	system := strings.TrimSpace(block(t, css, systemDark, "system dark"))
	chosen := strings.TrimSpace(block(t, css, chosenDark, "chosen dark"))
	if system != chosen {
		t.Error("the system's dark and the chosen dark differ")
	}
}

// Every colour the light scheme sets, the dark scheme sets too, so nothing
// light is left behind on a dark page.
func TestEveryColourHasADarkValue(t *testing.T) {
	css := readCSS(t)
	light := colours(block(t, css, lightBlock, "light :root"))
	dark := colours(block(t, css, chosenDark, "chosen dark"))
	if len(light) < 20 {
		t.Fatalf("found only %d colours in the light block; the parser has lost them", len(light))
	}
	for k := range light {
		if _, ok := dark[k]; !ok {
			t.Errorf("%s has no dark value", k)
		}
	}
	for k := range dark {
		if _, ok := light[k]; !ok {
			t.Errorf("%s is set only in dark", k)
		}
	}
}

// Where text of one colour stands on a surface of another. Each row is a
// colour and the surfaces it is drawn on in borte.css.
var textOn = []struct {
	text     string
	surfaces []string
}{
	{"--ink", []string{"--paper", "--paper-sunk", "--card", "--tool-wash", "--ok-wash", "--warn-wash", "--bad-wash",
		"--face-1", "--face-2", "--face-3", "--face-4", "--face-5", "--face-6"}},
	{"--ink-soft", []string{"--paper", "--paper-sunk", "--card", "--tool-wash", "--ok-wash", "--warn-wash", "--bad-wash"}},
	{"--ink-faint", []string{"--paper", "--paper-sunk", "--card", "--tool-wash", "--ok-wash", "--warn-wash", "--bad-wash"}},
	{"--tool", []string{"--paper", "--paper-sunk", "--card", "--tool-wash"}},
	{"--link", []string{"--paper", "--paper-sunk", "--card", "--tool-wash"}},
	{"--on-accent", []string{"--accent", "--accent-hover"}},
	{"--ok", []string{"--paper", "--paper-sunk", "--card", "--ok-wash"}},
	{"--warn", []string{"--paper", "--paper-sunk", "--card", "--warn-wash"}},
	{"--bad", []string{"--paper", "--paper-sunk", "--card", "--bad-wash"}},
	{"--brand", []string{"--paper", "--card"}},
	{"--on-danger", []string{"--danger", "--danger-hover"}},
	{"--paper", []string{"--ink-faint", "--ink"}}, // a disabled button; the rail's tips
}

// WCAG 2.2's 4.5:1 for normal text holds for every pair, in both schemes,
// even where the text is large enough to need only 3:1.
func TestEveryTextColourReadsOnEverySurface(t *testing.T) {
	for name, p := range schemes(t) {
		for _, row := range textOn {
			for _, s := range row.surfaces {
				fg, bg := p[row.text], p[s]
				if fg == "" || bg == "" {
					t.Errorf("%s: %s or %s is not a colour", name, row.text, s)
					continue
				}
				if r := contrast(t, fg, bg); r < 4.5 {
					t.Errorf("%s: %s %s on %s %s is %.2f:1, want at least 4.5:1", name, row.text, fg, s, bg, r)
				}
			}
		}
	}
}

// Borte blue is the family's: the values docs/brand.md names, in both
// schemes.
func TestBorteBlueIsTheOneBrandNames(t *testing.T) {
	want := map[string][2]string{
		"--tool":         {"#2453c7", "#8fb0ff"},
		"--accent":       {"#2453c7", "#2f5fd0"},
		"--accent-hover": {"#1a3f99", "#3563d6"},
		"--link":         {"#1f4fb5", "#93b4ff"},
		"--on-accent":    {"#ffffff", "#ffffff"},
	}
	s := schemes(t)
	for k, w := range want {
		if got := s["light"][k]; got != w[0] {
			t.Errorf("light %s is %s, want %s", k, got, w[0])
		}
		if got := s["dark"][k]; got != w[1] {
			t.Errorf("dark %s is %s, want %s", k, got, w[1])
		}
	}
}

// Green, amber and red say only how something stands, and the
// organisation's red belongs to the denyfirst credit. They are the family's
// values, and Borte blue stays at least 60° of hue away from each of them.
func TestBorteBlueStaysApartFromTheVerdicts(t *testing.T) {
	family := map[string][2]string{
		"--ok":    {"#1f6a44", "#6fbf92"},
		"--warn":  {"#845900", "#d9a23c"},
		"--bad":   {"#b3202e", "#ff7c86"},
		"--brand": {"#c42b3a", "#ed4552"},
	}
	s := schemes(t)
	for i, name := range []string{"light", "dark"} {
		p := s[name]
		for k, w := range family {
			if p[k] != w[i] {
				t.Errorf("%s %s is %s, want the family's %s", name, k, p[k], w[i])
			}
		}
		for _, blue := range []string{"--tool", "--accent", "--accent-hover", "--link"} {
			for k := range family {
				if d := hueDistance(t, p[blue], p[k]); d < 60 {
					t.Errorf("%s: %s %s is %.0f° from %s %s, want at least 60°", name, blue, p[blue], d, k, p[k])
				}
			}
		}
	}
}

// Every colour comes from the palette, so the tests above see it. The one
// exception is the QR code's white, which stays white in both schemes so
// that a camera reads it.
func TestEveryColourComesFromThePalette(t *testing.T) {
	css := readCSS(t)
	for _, re := range []*regexp.Regexp{lightBlock, systemDark, chosenDark} {
		css = strings.Replace(css, block(t, css, re, re.String()), "", 1)
	}
	css = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(css, "")
	hex := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
	for _, line := range strings.Split(css, "\n") {
		found := hex.FindAllString(line, -1)
		if len(found) == 0 {
			continue
		}
		if strings.HasPrefix(line, ".qr {") && len(found) == 1 && found[0] == "#ffffff" {
			continue
		}
		t.Errorf("a colour outside the palette: %s", strings.TrimSpace(line))
	}
	named := regexp.MustCompile(`(?i)[:\s](white|black|red|blue|green|gray|grey|orange|yellow|purple)\s*[;},)]`)
	for _, m := range named.FindAllString(css, -1) {
		t.Errorf("a named colour outside the palette: %q", strings.TrimSpace(m))
	}
}

// The style sheet loads only the font beside it, and nothing can import or
// run from it.
func TestTheStyleSheetLoadsOnlyTheFont(t *testing.T) {
	css := readCSS(t)
	urls := regexp.MustCompile(`url\(([^)]*)\)`).FindAllStringSubmatch(css, -1)
	if len(urls) != 1 || urls[0][1] != `"schibsted-grotesk.woff2"` {
		t.Errorf("borte.css loads %v, want only the font", urls)
	}
	for _, banned := range []string{"@import", "expression(", "javascript:", "behavior:", "-moz-binding"} {
		if strings.Contains(strings.ToLower(css), banned) {
			t.Errorf("borte.css carries %s", banned)
		}
	}
}

// The font is the family's file, byte for byte the one Keybash serves, as
// docs/third-party/README.md says.
func TestTheFontIsTheFamilysFile(t *testing.T) {
	b, err := os.ReadFile("schibsted-grotesk.woff2")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("wOF2")) {
		t.Error("schibsted-grotesk.woff2 is not a WOFF2 file")
	}
	const family = "4c8b93f431d462c696e12b9d6a033feb3394d36e66e781357c496b95d8a75e05"
	if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != family {
		t.Errorf("the font's SHA-256 is %s, want the family's %s", got, family)
	}
}

// The icon sprite is shapes and nothing else, as the tab icon is.
func TestTheIconsAreShapesOnly(t *testing.T) {
	b, err := os.ReadFile("icons.svg")
	if err != nil {
		t.Fatal(err)
	}
	svg := string(b)
	if n := strings.Count(svg, "<symbol "); n < 30 {
		t.Errorf("the sprite has %d symbols", n)
	}
	for _, banned := range []string{"<script", "href", "<style", "style=", "url(", "<use", "<image", "<foreignObject", "<a ", "<animate", "<set"} {
		if strings.Contains(svg, banned) {
			t.Errorf("the sprite carries %s", banned)
		}
	}
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(svg) {
		t.Error("the sprite carries an event handler")
	}
	for _, id := range regexp.MustCompile(`<symbol id="([^"]+)"`).FindAllStringSubmatch(svg, -1) {
		if !strings.HasPrefix(id[1], "i-") {
			t.Errorf("symbol %s is not named i-…", id[1])
		}
	}
}

// The mockups obey the Content Security Policy the pages will be served
// under (ADR 0007): no inline style, no inline script, no event handler,
// nothing from another origin.
func TestTheMockupsNeedNoInlineStyleOrScript(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "design", "*.html"))
	if err != nil || len(files) < 8 {
		t.Fatalf("found %d mockups: %v", len(files), err)
	}
	script := regexp.MustCompile(`<script\b[^>]*>`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		html := string(b)
		for _, banned := range []string{"style=", "<style", "javascript:", "http://", "https://", "//fonts."} {
			if strings.Contains(html, banned) {
				t.Errorf("%s carries %s", filepath.Base(f), banned)
			}
		}
		if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(html) {
			t.Errorf("%s carries an event handler", filepath.Base(f))
		}
		for _, tag := range script.FindAllString(html, -1) {
			if !regexp.MustCompile(`^<script src="[a-z-]+\.js" defer>$`).MatchString(tag) {
				t.Errorf("%s has %s, want only a local script file", filepath.Base(f), tag)
			}
		}
		if n, m := strings.Count(html, "<script"), len(script.FindAllString(html, -1)); n != m {
			t.Errorf("%s has a script tag the check could not read", filepath.Base(f))
		}
	}
}

// A test of the tests: the arithmetic agrees with WCAG's own examples.
func TestContrastArithmetic(t *testing.T) {
	for _, c := range []struct {
		fg, bg string
		want   float64
	}{
		{"#000000", "#ffffff", 21},
		{"#ffffff", "#ffffff", 1},
		{"#767676", "#ffffff", 4.54},
		{"#2453c7", "#ffffff", 6.69},
	} {
		if got := contrast(t, c.fg, c.bg); math.Abs(got-c.want) > 0.01 {
			t.Errorf("contrast(%s, %s) = %.3f, want %.2f", c.fg, c.bg, got, c.want)
		}
	}
	if d := hueDistance(t, "#ff0000", "#00ff00"); math.Abs(d-120) > 0.5 {
		t.Errorf("red to green is %.1f°, want 120°", d)
	}
	if d := hueDistance(t, "#ff0000", "#ff0080"); math.Abs(d-30) > 0.5 {
		t.Errorf("red to rose is %.1f°, want 30° across 0°", d)
	}
}

func rgb(t *testing.T, hex string) [3]float64 {
	t.Helper()
	if len(hex) != 7 || hex[0] != '#' {
		t.Fatalf("%q is not #rrggbb", hex)
	}
	var c [3]float64
	for i := range c {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatalf("%q: %v", hex, err)
		}
		c[i] = float64(v) / 255
	}
	return c
}

// luminance is WCAG 2.2's relative luminance.
func luminance(t *testing.T, hex string) float64 {
	c := rgb(t, hex)
	for i, v := range c {
		if v <= 0.04045 {
			c[i] = v / 12.92
		} else {
			c[i] = math.Pow((v+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2]
}

func contrast(t *testing.T, a, b string) float64 {
	la, lb := luminance(t, a), luminance(t, b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func hue(t *testing.T, hex string) float64 {
	c := rgb(t, hex)
	r, g, b := c[0], c[1], c[2]
	hi, lo := math.Max(r, math.Max(g, b)), math.Min(r, math.Min(g, b))
	d := hi - lo
	if d == 0 {
		t.Fatalf("%s has no hue", hex)
	}
	var h float64
	switch hi {
	case r:
		h = math.Mod((g-b)/d, 6)
	case g:
		h = (b-r)/d + 2
	default:
		h = (r-g)/d + 4
	}
	h *= 60
	if h < 0 {
		h += 360
	}
	return h
}

func hueDistance(t *testing.T, a, b string) float64 {
	d := math.Abs(hue(t, a) - hue(t, b))
	return math.Min(d, 360-d)
}

// The real pages obey the same policy as the mockups, and the script uses
// no sink Trusted Types would stop: it writes text alone.
func TestThePagesNeedNoInlineStyleOrScriptAndNoHTMLSink(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("templates", "*.html"))
	if err != nil || len(files) < 3 {
		t.Fatalf("found %d templates: %v", len(files), err)
	}
	// The only addresses a page may spell out, each whole and once: the link
	// to a web place under the gate's own name, on the Places page and on an
	// unlocked device's, what the add form shows of an app's address, and the
	// links to Borte's releases, which tell GitHub nothing of where an admin
	// came from. None makes the browser fetch anything.
	spelled := map[string][]string{"places.html": {
		`<a href="https://{{.Web}}">`,
		`People open https://<span class="nobr" data-web-label></span>`,
		`placeholder="http://10.20.1.88"`,
		`<span class="mono">http://</span> or <span class="mono">https://</span>, an address inside the ceiling`,
	}, "unlock.html": {
		`<a class="chip ok" href="https://{{.Go}}" title="Opens {{.Go}}">`,
	}, "gate.html": {
		`<a href="https://github.com/denyfirst/borte/releases" target="_blank" rel="noopener noreferrer">`,
		`<a href="https://github.com/denyfirst/borte/releases/tag/{{.Newest}}" target="_blank" rel="noopener noreferrer">`,
	}}
	script := regexp.MustCompile(`<script\b[^>]*>`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		html := string(b)
		for _, own := range spelled[filepath.Base(f)] {
			if n := strings.Count(html, own); n != 1 {
				t.Errorf("%s has %q %d times, want once", filepath.Base(f), own, n)
			}
			html = strings.Replace(html, own, "", 1)
		}
		for _, banned := range []string{"style=", "<style", "javascript:", "http://", "https://", "//fonts.", "<iframe", "<object", "<embed"} {
			if strings.Contains(html, banned) {
				t.Errorf("%s carries %s", filepath.Base(f), banned)
			}
		}
		if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(html) {
			t.Errorf("%s carries an event handler", filepath.Base(f))
		}
		for _, tag := range script.FindAllString(html, -1) {
			if tag != `<script src="{{asset "/assets/borte.js"}}" defer>` {
				t.Errorf("%s has %s, want only the pages' script", filepath.Base(f), tag)
			}
		}
		if strings.Count(html, "<script") != len(script.FindAllString(html, -1)) {
			t.Errorf("%s has a script tag the check could not read", filepath.Base(f))
		}
	}
	js := string(Script)
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
		"srcdoc", "createContextualFragment", "DOMParser", "trustedTypes", "sessionStorage", "indexedDB", "caches.",
		"navigator.storage", "http://", "https://"} {
		if strings.Contains(js, sink) {
			t.Errorf("borte.js uses %s", sink)
		}
	}
	// The browser keeps one thing for the pages' script, under one key:
	// the IDs of the person's passkeys the device itself saved or used,
	// read, written and cleared there alone (ADR 0011).
	kept := js
	for _, use := range []string{`const hereKey = "borte-passkeys-here";`, "localStorage.getItem(hereKey)",
		"localStorage.setItem(hereKey, JSON.stringify(ids.slice(-10)))", "localStorage.removeItem(hereKey)"} {
		if strings.Count(kept, use) != 1 {
			t.Errorf("borte.js has %q %d times, not once", use, strings.Count(kept, use))
		}
		kept = strings.Replace(kept, use, "", 1)
	}
	for _, other := range []string{"localStorage", "hereKey ="} {
		if strings.Contains(kept, other) {
			t.Errorf("borte.js uses %s beyond the passkeys this device holds", other)
		}
	}
	if regexp.MustCompile(`set(Timeout|Interval)\(\s*["'\x60]`).MatchString(js) {
		t.Error("borte.js gives a timer a string to run")
	}
}

// The script sets two cookies, the theme's and the menu's fold, as ADR 0007
// says: under the pages' name alone (__Host-), only over HTTPS, never sent
// from another site. The theme's holds only light or dark, and choosing the
// system's scheme clears it; the fold's holds only "folded", and opening the
// menu clears it. It reads no cookie: the server draws both.
func TestTheScriptSetsOnlyTheThemeAndFoldCookies(t *testing.T) {
	js := string(Script)
	want := []string{
		"document.cookie = `__Host-borte-theme=${t}; Path=/; Secure; SameSite=Strict; Max-Age=31536000`;",
		`document.cookie = "__Host-borte-theme=; Path=/; Secure; SameSite=Strict; Max-Age=0";`,
		`document.cookie = "__Host-borte-rail=folded; Path=/; Secure; SameSite=Strict; Max-Age=31536000";`,
		`document.cookie = "__Host-borte-rail=; Path=/; Secure; SameSite=Strict; Max-Age=0";`,
	}
	if n := strings.Count(js, "document.cookie"); n != len(want) {
		t.Fatalf("borte.js names document.cookie %d times", n)
	}
	for _, w := range want {
		if strings.Count(js, w) != 1 {
			t.Errorf("borte.js does not set %s", w)
		}
	}
	// The first is set only for light or dark.
	guard := `if (t === "light" || t === "dark") {`
	if i, j := strings.Index(js, guard), strings.Index(js, want[0]); i < 0 || j < i || strings.Contains(js[i:j], "}") {
		t.Error("borte.js sets the theme cookie outside its guard")
	}
}
