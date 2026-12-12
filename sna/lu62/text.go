package lu62

import (
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// EBCDICText returns the printable text of EBCDIC (CCSID 37) bytes, with
// runs of other bytes and blanks collapsed to single spaces, for
// diagnostic text a partner sends, such as the job named in a refusal.
func EBCDICText(b []byte) string {
	var text []rune
	for _, x := range b {
		r := charmap.CodePage037.DecodeByte(x)
		if r <= ' ' || r > '~' {
			r = ' '
		}
		if r == ' ' && (len(text) == 0 || text[len(text)-1] == ' ') {
			continue
		}
		text = append(text, r)
	}
	return strings.TrimSpace(string(text))
}
