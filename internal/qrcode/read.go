package qrcode

import (
	"errors"
	"slices"
	"strings"
)

// ErrUnread is what Read says of anything but a whole code as Encode draws it.
var ErrUnread = errors.New("qrcode: that is not a code Encode drew")

// Read gives back what a code says: its format, its version, the codewords
// in the order they were placed, and the blocks, whose error correction must
// find nothing to correct. It mends no damage and knows no other form than
// Encode's.
//
// Borte's programs draw codes and read none. The tests do, where they stand
// for a phone.
func Read(rows [][]bool) ([]byte, error) {
	n := len(rows)
	version := (n - 17) / 4
	if n < 21 || n > 17+4*MaxVersion || (n-17)%4 != 0 {
		return nil, ErrUnread
	}
	for _, row := range rows {
		if len(row) != n {
			return nil, ErrUnread
		}
	}
	level, mask, err := readFormat(rows)
	if err != nil {
		return nil, err
	}
	l := layoutOf(version, level)
	// What every code of this version and level has in the same modules: the
	// finders, the timing, the version's own number and this mask's format.
	drawn := newSymbol(version, l)
	drawn.drawFormat(level, mask)
	var bits []bool
	for y, row := range rows {
		for x, dark := range row {
			if drawn.reserved[y][x] && dark != drawn.dark[y][x] {
				return nil, ErrUnread
			}
		}
	}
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
				if !drawn.reserved[y][x] {
					bits = append(bits, rows[y][x] != masked(mask, x, y))
				}
			}
		}
	}
	blocks := l.groups[0][0] + l.groups[1][0]
	total := l.dataCodewords() + blocks*l.ecPerBlock
	if slices.Contains(bits[8*total:], true) {
		return nil, ErrUnread // the modules left over are light
	}
	data, err := unblock(l, blocks, octets(bits[:8*total]))
	if err != nil {
		return nil, err
	}
	return bytesIn(data, version)
}

// readFormat reads the format information's first copy: the level and the
// mask. Read compares both copies with what the two make.
func readFormat(rows [][]bool) (Level, int, error) {
	at := make([]bool, 0, 5)
	for x := range 5 { // bits 14 to 10, on row 8 from the left
		at = append(at, rows[8][x])
	}
	data := number(at) ^ 0x5412>>10
	for level, bits := range levelBits {
		if data>>3 == bits {
			return Level(level), data & 7, nil
		}
	}
	return 0, 0, ErrUnread // a level Encode has not
}

// unblock puts the codewords back into their blocks, checks each block's
// error correction and gives back the data alone.
func unblock(l layout, blocks int, codewords []byte) ([]byte, error) {
	sized := make([][]byte, blocks)
	next := 0
	take := func(b int) {
		sized[b] = append(sized[b], codewords[next])
		next++
	}
	for i := range max(l.groups[0][1], l.groups[1][1]) {
		for b := range blocks {
			group := 0
			if b >= l.groups[0][0] {
				group = 1
			}
			if i < l.groups[group][1] {
				take(b)
			}
		}
	}
	for range l.ecPerBlock {
		for b := range blocks {
			take(b)
		}
	}
	var data []byte
	for _, block := range sized {
		for j := range l.ecPerBlock {
			syndrome := byte(0)
			for _, c := range block {
				syndrome = mul(syndrome, exp[j]) ^ c
			}
			if syndrome != 0 {
				return nil, ErrUnread
			}
		}
		data = append(data, block[:len(block)-l.ecPerBlock]...)
	}
	return data, nil
}

// bytesIn reads the one byte-mode segment data begins with.
func bytesIn(data []byte, version int) ([]byte, error) {
	bits := make([]bool, 0, 8*len(data))
	for _, b := range data {
		for i := range 8 {
			bits = append(bits, b>>(7-i)&1 == 1)
		}
	}
	const mode = 4 // bits
	head := mode + countBits(version)
	if number(bits[:mode]) != 0b0100 {
		return nil, ErrUnread
	}
	count := number(bits[mode:head])
	if head+8*count > len(bits) {
		return nil, ErrUnread
	}
	return octets(bits[head : head+8*count]), nil
}

// octets puts whole bytes together from their bits.
func octets(bits []bool) []byte {
	out := make([]byte, len(bits)/8)
	for i, b := range bits {
		if b {
			out[i/8] |= 0x80 >> (i % 8)
		}
	}
	return out
}

// number is what bits say, the first of them the greatest.
func number(bits []bool) int {
	v := 0
	for _, b := range bits {
		v <<= 1
		if b {
			v |= 1
		}
	}
	return v
}

// ReadTerminal reads the first code that Terminal drew in text, off the screen
// as a phone would.
func ReadTerminal(text string) ([]byte, error) {
	var rows [][]bool
	for line := range strings.Lines(text) {
		body, drawn := strings.CutPrefix(strings.TrimRight(line, "\r\n"), drawIn)
		if !drawn && rows != nil {
			break
		}
		if !drawn {
			continue
		}
		var upper, lower []bool
		for _, r := range strings.TrimSuffix(body, drawEnd) {
			upper = append(upper, r == '█' || r == '▀')
			lower = append(lower, r == '█' || r == '▄')
		}
		rows = append(rows, upper, lower)
	}
	if len(rows) < 2*quietZone || len(rows) < len(rows[0]) || len(rows[0]) < 2*quietZone {
		return nil, ErrUnread
	}
	rows = rows[quietZone : len(rows[0])-quietZone]
	for y := range rows {
		if len(rows[y]) != len(rows)+2*quietZone {
			return nil, ErrUnread
		}
		rows[y] = rows[y][quietZone : len(rows[y])-quietZone]
	}
	return Read(rows)
}
