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
			if got, err := Read(rows); err != nil || string(got) != input {
				t.Fatalf("level %d: read back %d bytes, want %d: %v", level, len(got), len(input), err)
			}
		}
	}
}

// TestADamagedCodeIsNotRead: Read gives back what was written or nothing. No
// module, and no two, can be turned to make it say something else.
func TestADamagedCodeIsNotRead(t *testing.T) {
	for name, text := range map[string]string{"small": "Leyla", "with its version in it": string(bytes.Repeat([]byte("k"), 150))} {
		rows, err := Encode([]byte(text), M)
		if err != nil {
			t.Fatal(err)
		}
		for i := range len(rows) * len(rows) {
			x, y := i%len(rows), i/len(rows)
			rows[y][x] = !rows[y][x]
			if got, err := Read(rows); !errors.Is(err, ErrUnread) {
				t.Fatalf("%s: with the module at %d, %d turned it reads %q, %v", name, x, y, got, err)
			}
			rows[y][x] = !rows[y][x]
		}
	}
	square := func(n int) [][]bool {
		out := make([][]bool, n)
		for i := range out {
			out[i] = make([]bool, n)
		}
		return out
	}
	crooked := square(21)
	crooked[20] = crooked[20][:20]
	for name, rows := range map[string][][]bool{"nothing": nil, "one module": square(1), "between two sizes": square(23),
		"larger than any": square(17 + 4*(MaxVersion+1)), "all light": square(21), "a row too short": crooked} {
		if got, err := Read(rows); !errors.Is(err, ErrUnread) {
			t.Errorf("%s reads %q, %v", name, got, err)
		}
	}
}
