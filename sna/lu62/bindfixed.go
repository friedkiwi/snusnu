package lu62

// The fixed part of a BIND RU (bytes 0-26) mixes fields that select the
// kind of session, which a template captured from one partner pins, with
// fields each partner chooses and the secondary negotiates in RSP(BIND).
// OS/400 releases differ in the second kind, so templates compare only the
// first (SNA Formats, BIND):
//
//   - bytes 8, 9, 12, 13: the pacing windows; each response sets its own.
//   - bytes 10, 11: the maximum RU sizes (X'ab' = a*2**b). Any valid size is
//     accepted and the response lowers it to what this end takes
//     (negotiateRUSizes): V5R4 offers X'C7' or X'8C', V4R4 X'86' or X'C7',
//     V3R2 X'86'.
//   - byte 23: the security support indicators. Bits 0-1 are retired and
//     the rest offer conversation-level security the concentrator's
//     services never use; responses declare none. V3R2 sends X'80', V4R4
//     and later X'94'.
//   - byte 25: X'40' is the limited-resource session indicator (bit 1).
//     Native V5R4 links set it and AnyNet nodes and V3R2 clear it; any other
//     value is refused by these templates.
//
// The LU 6.2 services' own BINDs are checked against the architecture
// instead (validLU62Fixed in bindnegotiate.go).

// fixedBindMatches reports whether ru, a BIND RU, has the fixed part of
// template apart from the negotiable fields above.
func fixedBindMatches(ru, template []byte) bool {
	if len(ru) < 27 || len(template) < 27 {
		return false
	}
	for i := range 27 {
		switch i {
		case 8, 9, 12, 13, 23:
		case 10, 11:
			if decodeRUSize(ru[i]) < 8 {
				return false
			}
		case 25:
			if ru[i] != 0 && ru[i] != 0x40 {
				return false
			}
		default:
			if ru[i] != template[i] {
				return false
			}
		}
	}
	return true
}

// negotiateRUSizes sets a response's maximum RU sizes (fixed bytes 10 and
// 11) to the request's, each lowered to limit when larger: the secondary
// of a negotiable BIND may reduce them, and the partner then sends no RU
// longer than this end takes.
func negotiateRUSizes(response, request []byte, limit byte) {
	for _, i := range []int{10, 11} {
		response[i] = request[i]
		if decodeRUSize(request[i]) > decodeRUSize(limit) {
			response[i] = limit
		}
	}
}
