package printer

import (
	"regexp"
	"strings"
)

// EndsPrintFile reports whether a completed printer data chain closes one
// host spool file. V5R4 opens each file with only-in-chain setup requests
// that ask for definite response, sends the body as one exception-response
// chain, and closes it with a last-in-chain request asking for definite
// response (observed on 2026-11-30 for three consecutive spool files). The
// definite response to that last element is the printer's acknowledgement
// that the whole file was accepted.
func EndsPrintFile(last LU4PIU) bool {
	return !last.Response && !last.Expedited && last.Session == LU4PrintSession &&
		last.RH[0]&3 == 1 && last.RH[1]&0x80 != 0 && last.RH[1]&0x10 == 0
}

var trailingPageNumber = regexp.MustCompile(`(?i)\s+page\s+\d+$`)

// PrintFileTitle derives a display title from the first non-blank line of
// a rendered file, such as an IBM i listing header. It collapses runs of
// spaces, drops a trailing page number, and limits the length to 80 runes.
func PrintFileTitle(pages []Page) string {
	for _, page := range pages {
		for _, line := range page.Lines() {
			title := strings.Join(strings.Fields(line), " ")
			if title == "" {
				continue
			}
			title = trailingPageNumber.ReplaceAllString(title, "")
			if runes := []rune(title); len(runes) > 80 {
				title = string(runes[:80])
			}
			return title
		}
	}
	return ""
}
