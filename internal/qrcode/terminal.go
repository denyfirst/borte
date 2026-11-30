package qrcode

import "strings"

// quietZone is the light margin a reader needs around a code, in modules.
const quietZone = 4

// Terminal draws a code for a text terminal: two module rows to a line,
// with the upper and lower half blocks, inside the quiet zone. Each line
// sets black on bright white with ANSI colours and resets them at its end,
// so the code reads the same on a dark or a light terminal.
func Terminal(rows [][]bool) string {
	n := len(rows) + 2*quietZone
	at := func(x, y int) bool {
		x, y = x-quietZone, y-quietZone
		return y >= 0 && y < len(rows) && x >= 0 && x < len(rows[y]) && rows[y][x]
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		b.WriteString("\x1b[30;107m")
		for x := range n {
			switch top, bottom := at(x, y), at(x, y+1); {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}
