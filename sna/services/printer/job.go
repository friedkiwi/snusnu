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

var columnGap = regexp.MustCompile(`\S+(?: \S+)*`)

// PrintFileTitle derives a display title from the first non-blank line of
// a rendered file. IBM i listing headers lay out product, title, date and
// page number in columns separated by wide gaps; the title is the column
// whose centre is nearest the centre of the page. Plain lines are used
// whole after collapsing runs of spaces. The result has at most 80 runes.
func PrintFileTitle(pages []Page) string {
	for _, page := range pages {
		width := page.Width()
		for _, line := range page.Lines() {
			spans := columnGap.FindAllStringIndex(line, -1)
			if len(spans) == 0 {
				continue
			}
			best := spans[0]
			if len(spans) > 2 {
				centre := width
				bestDistance := -1
				for _, span := range spans {
					distance := span[0] + span[1] - centre
					if distance < 0 {
						distance = -distance
					}
					if bestDistance < 0 || distance < bestDistance {
						best, bestDistance = span, distance
					}
				}
			} else {
				best = []int{spans[0][0], spans[len(spans)-1][1]}
			}
			title := strings.Join(strings.Fields(line[best[0]:best[1]]), " ")
			if runes := []rune(title); len(runes) > 80 {
				title = string(runes[:80])
			}
			return title
		}
	}
	return ""
}
