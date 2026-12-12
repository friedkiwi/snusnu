package tn5250

import (
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// EBCDIC code page 37 values used by this package.
const (
	ebcdicSpace    = 0x40
	ebcdicQuestion = 0x6F
)

var cp037 [256]rune

func init() {
	for i := range cp037 {
		cp037[i] = charmap.CodePage037.DecodeByte(byte(i))
	}
}

// EncodeString converts s to EBCDIC code page 37. Characters with no
// printable CCSID 37 equivalent become '?'.
func EncodeString(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		b, ok := charmap.CodePage037.EncodeRune(r)
		if !ok || b < ebcdicSpace || b == 0xFF {
			b = ebcdicQuestion
		}
		out = append(out, b)
	}
	return out
}

// DecodeString converts EBCDIC code page 37 to a string. Nulls and other
// control bytes (below X'40') become spaces.
func DecodeString(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c < ebcdicSpace || c == 0xFF {
			sb.WriteByte(' ')
			continue
		}
		sb.WriteRune(cp037[c])
	}
	return sb.String()
}

// isInvariant reports whether r is in the EBCDIC invariant character set,
// which displays the same in every single-byte EBCDIC code page.
func isInvariant(r rune) bool {
	switch {
	case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune(" +<=>%&*\"'(),_-./:;?", r)
}

// Sanitize replaces every character outside the EBCDIC invariant set with
// '?', so text displays the same whatever code page the client uses.
func Sanitize(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if !isInvariant(r) {
			r = '?'
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
