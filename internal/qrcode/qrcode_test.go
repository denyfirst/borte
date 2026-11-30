package qrcode

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"testing"
)

// corpus is Keybash's: every length from 1 to 213 bytes (versions 1 to 10 at
// level M), inputs for which the penalty rules choose each of the eight
// masks, and authenticator key URIs.
func corpus() []string {
	var out []string
	for length := 1; length <= 213; length++ {
		s := "k"
		for i := 0; len(s) < length; i++ {
			sum := sha256.Sum256([]byte("keybash-qr-" + strconv.Itoa(length) + "-" + strconv.Itoa(i)))
			s += hex.EncodeToString(sum[:]) + "&/:?=."
		}
		out = append(out, s[:length])
	}
	out = append(out, "ka", "kd5a8df1158491b89c", "otpauth://totp/Keybash:u0?secret=f322ba8ea890ba4cd424&issuer=Keybash",
		"kcf650", "k2c", "kefcce84493b6aad98697225c8b11e", "otpauth://totp/Keybash:u6?secret=8c787adc7b3ea7f2ae25&issuer=Keybash",
		"otpauth://totp/Keybash:u249?secret=413ec1981336b2ff7093&issuer=Keybash")
	for _, user := range []string{"a", "alice", "alice.ops-1", "bob_admin", "x-y.z", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		out = append(out, "otpauth://totp/Keybash:"+user+"?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Keybash")
	}
	return out
}

// Keybash's digest of every corpus code, row by row as "0" and "1", as an
// independent encoder drew them (github.com/boombuler/barcode, level M) and
// an independent reader (jsQR 1.4.0) decoded them back. Reproducing it
// shows that computing the layouts, rather than tabulating them, changed
// nothing for versions 1 to 10 at level M.
const keybashDrew = "d083cee6309d4ab6c03b82bf40e50c40ae8b68888af4f84593fdf7e9d7660353"

func TestLevelMDrawsWhatKeybashDrew(t *testing.T) {
	all := sha256.New()
	masks := map[int]bool{}
	for _, input := range corpus() {
		rows, err := Encode([]byte(input), M)
		if err != nil {
			t.Fatalf("refused %d bytes", len(input))
		}
		for _, row := range rows {
			line := make([]byte, len(row))
			for x, dark := range row {
				line[x] = '0'
				if dark {
					line[x] = '1'
				}
			}
			all.Write(line)
		}
		_, mask := formatOf(t, rows)
		masks[mask] = true
	}
	if len(masks) != 8 {
		t.Fatal("the corpus no longer reaches every mask")
	}
	if got := hex.EncodeToString(all.Sum(nil)); got != keybashDrew {
		t.Fatalf("codes differ from Keybash's: %s", got)
	}
}

// ISO/IEC 18004's worked example, as thonky.com's QR tutorial gives it:
// "HELLO WORLD" at 1-M, data codewords and their error correction.
func TestErrorCorrectionMatchesThePublishedExample(t *testing.T) {
	data := []byte{32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17}
	want := []byte{196, 35, 39, 119, 235, 215, 231, 226, 93, 23}
	if got := remainder(data, 10); !bytes.Equal(got, want) {
		t.Fatalf("error correction %v, want %v", got, want)
	}
}

// The byte-mode capacities of ISO/IEC 18004 table 7, versions 1 to 20. They
// are a second, independent record of the two tabulated rows: each depends
// on the blocks and their error correction codewords.
var published = [2][MaxVersion + 1]int{
	L: {0, 17, 32, 53, 78, 106, 134, 154, 192, 230, 271, 321, 367, 425, 458, 520, 586, 644, 718, 792, 858},
	M: {0, 14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666},
}

func TestCapacitiesMatchTheStandard(t *testing.T) {
	for _, level := range []Level{L, M} {
		for v := 1; v <= MaxVersion; v++ {
			want := published[level][v]
			if got := (8*layoutOf(v, level).dataCodewords() - 4 - countBits(v)) / 8; got != want {
				t.Errorf("level %d version %d holds %d bytes, the standard says %d", level, v, got, want)
			}
			// Exactly that many bytes is this version; one more is the next.
			rows, err := Encode(bytes.Repeat([]byte("b"), want), level)
			if err != nil || len(rows) != 17+4*v {
				t.Errorf("level %d: %d bytes drew %d modules, want version %d (%v)", level, want, len(rows), v, err)
			}
			rows, err = Encode(bytes.Repeat([]byte("b"), want+1), level)
			if v < MaxVersion && (err != nil || len(rows) != 17+4*(v+1)) {
				t.Errorf("level %d: %d bytes drew %d modules, want version %d", level, want+1, len(rows), v+1)
			}
			if v == MaxVersion && (!errors.Is(err, ErrTooLong) || rows != nil) {
				t.Errorf("level %d: %d bytes were not refused", level, want+1)
			}
		}
	}
	if _, err := Encode([]byte("x"), Level(2)); err == nil {
		t.Fatal("a level other than L or M was drawn")
	}
}

// ISO/IEC 18004 table E.1, versions 2 to 20.
var publishedCentres = map[int][]int{
	2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34},
	7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50}, 11: {6, 30, 54}, 12: {6, 32, 58}, 13: {6, 34, 62},
	14: {6, 26, 46, 66}, 15: {6, 26, 48, 70}, 16: {6, 26, 50, 74}, 17: {6, 30, 54, 78}, 18: {6, 30, 56, 82},
	19: {6, 30, 58, 86}, 20: {6, 34, 62, 90},
}

func TestAlignmentCentresMatchTheStandard(t *testing.T) {
	if alignCentres(1) != nil {
		t.Fatal("version 1 has an alignment pattern")
	}
	for v, want := range publishedCentres {
		if got := alignCentres(v); !slices.Equal(got, want) {
			t.Errorf("version %d: %v, want %v", v, got, want)
		}
	}
}

// Every version's function patterns leave exactly its codewords' modules
// plus the standard's remainder bits: 0, 7 for versions 2 to 6, 0 for 7 to
// 13, 3 for 14 to 20.
func TestLayoutsFillTheirSymbols(t *testing.T) {
	for _, level := range []Level{L, M} {
		for v := 1; v <= MaxVersion; v++ {
			l := layoutOf(v, level)
			total := l.dataCodewords() + (l.groups[0][0]+l.groups[1][0])*l.ecPerBlock
			free := 0
			for _, row := range newSymbol(v, l).reserved {
				for _, used := range row {
					if !used {
						free++
					}
				}
			}
			remainderBits := map[bool]int{v >= 2 && v <= 6: 7, v >= 14: 3}[true]
			if free != 8*total+remainderBits || free != rawModules(v) {
				t.Fatalf("level %d version %d: %d codewords, %d data modules, %d raw", level, v, total, free, rawModules(v))
			}
			if l.groups[0][0] < 1 || l.groups[1][1] != l.groups[0][1]+1 {
				t.Fatalf("level %d version %d: block groups %v", level, v, l.groups)
			}
		}
	}
}

// formatOf reads and checks both copies of the format information and
// returns the level and the mask.
func formatOf(t *testing.T, rows [][]bool) (Level, int) {
	t.Helper()
	n := len(rows)
	first, second := 0, 0
	for i := range 15 {
		var x, y int
		switch {
		case i < 6:
			x, y = 8, i
		case i < 8:
			x, y = 8, i+1
		case i == 8:
			x, y = 7, 8
		default:
			x, y = 14-i, 8
		}
		if rows[y][x] {
			first |= 1 << i
		}
		x, y = n-1-i, 8
		if i >= 8 {
			x, y = 8, n-15+i
		}
		if rows[y][x] {
			second |= 1 << i
		}
	}
	data := (first ^ 0x5412) >> 10
	rem := data
	for range 10 {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	if first != second || (data<<10|rem)^0x5412 != first || !rows[n-8][8] {
		t.Fatal("format information is damaged, or its copies differ")
	}
	switch data >> 3 {
	case 0b01:
		return L, data & 7
	case 0b00:
		return M, data & 7
	}
	t.Fatal("format information names a level other than L or M")
	return 0, 0
}

func bch18(version int) int {
	rem := version
	for range 12 {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	return rem
}

// readBack decodes a code as a reader would: format, version information,
// unmasked codewords in placement order, blocks whose error correction
// syndromes are zero, then the byte-mode segment.
func readBack(t *testing.T, rows [][]bool) []byte {
	t.Helper()
	n := len(rows)
	version := (n - 17) / 4
	if n < 21 || n > 17+4*MaxVersion || (n-17)%4 != 0 {
		t.Fatalf("%d modules is no version from 1 to %d", n, MaxVersion)
	}
	for _, row := range rows {
		if len(row) != n {
			t.Fatal("not square")
		}
	}
	level, mask := formatOf(t, rows)
	if version >= 7 {
		for i := range 18 {
			a, b := n-11+i%3, i/3
			if rows[b][a] != ((version<<12|bch18(version))>>i&1 == 1) || rows[a][b] != rows[b][a] {
				t.Fatal("version information is wrong")
			}
		}
	}
	l := layoutOf(version, level)
	reserved := newSymbol(version, l).reserved
	var bits []bool
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := (right+1)&2 == 0
		for vert := range n {
			y := vert
			if upward {
				y = n - 1 - vert
			}
			for x := right; x >= right-1; x-- {
				if !reserved[y][x] {
					bits = append(bits, rows[y][x] != masked(mask, x, y))
				}
			}
		}
	}
	blocks := l.groups[0][0] + l.groups[1][0]
	total := l.dataCodewords() + blocks*l.ecPerBlock
	if slices.Contains(bits[8*total:], true) {
		t.Fatal("remainder modules are not light")
	}
	codewords := make([]byte, total)
	for i := range codewords {
		for _, bit := range bits[8*i : 8*i+8] {
			codewords[i] <<= 1
			if bit {
				codewords[i] |= 1
			}
		}
	}
	sized := make([][]byte, 0, blocks)
	for _, group := range l.groups {
		for range group[0] {
			sized = append(sized, make([]byte, 0, group[1]+l.ecPerBlock))
		}
	}
	next := 0
	for i := range max(l.groups[0][1], l.groups[1][1]) {
		for b, group := 0, 0; b < blocks; b++ {
			if b == l.groups[0][0] {
				group = 1
			}
			if i < l.groups[group][1] {
				sized[b] = append(sized[b], codewords[next])
				next++
			}
		}
	}
	for range l.ecPerBlock {
		for b := range sized {
			sized[b] = append(sized[b], codewords[next])
			next++
		}
	}
	var data []byte
	for b, block := range sized {
		for j := range l.ecPerBlock {
			syndrome := byte(0)
			for _, c := range block {
				syndrome = mul(syndrome, exp[j]) ^ c
			}
			if syndrome != 0 {
				t.Fatalf("block %d fails error correction", b)
			}
		}
		data = append(data, block[:len(block)-l.ecPerBlock]...)
	}
	at := 0
	take := func(width int) int {
		v := 0
		for range width {
			v = v<<1 | int(data[at>>3]>>(7-at&7)&1)
			at++
		}
		return v
	}
	if take(4) != 0b0100 {
		t.Fatal("not byte mode")
	}
	out := make([]byte, take(countBits(version)))
	for i := range out {
		out[i] = byte(take(8))
	}
	return out
}

func TestEveryCodeReadsBack(t *testing.T) {
	inputs := append(corpus(), "", "\x00\xff binary \x80")
	for _, level := range []Level{L, M} {
		for v := 1; v <= MaxVersion; v++ {
			full := bytes.Repeat([]byte{byte(v), 0xa5, '\n'}, published[level][v]/3+1)[:published[level][v]]
			inputs = append(inputs, string(full))
		}
	}
	for _, level := range []Level{L, M} {
		for _, input := range inputs {
			if len(input) > published[level][MaxVersion] {
				continue
			}
			rows, err := Encode([]byte(input), level)
			if err != nil {
				t.Fatalf("level %d refused %d bytes", level, len(input))
			}
			if got, _ := formatOf(t, rows); got != level {
				t.Fatalf("drawn at level %d, asked for %d", got, level)
			}
			if got := readBack(t, rows); string(got) != input {
				t.Fatalf("level %d: read back %d bytes, want %d", level, len(got), len(input))
			}
		}
	}
}
