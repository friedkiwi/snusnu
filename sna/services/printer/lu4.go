package printer

import "errors"

// ErrLU4 means an encapsulated 5494 LU 4 PIU is malformed or unsupported.
var ErrLU4 = errors.New("invalid 5494 LU 4 PIU")

// MaxFID3PIUBytes admits a 1536-byte inner RU, which V5R4 negotiates over
// AnyNet (BIND RU sizes C7/C7); over LLC it asks for 1408 bytes (B7/B7).
// The D824 GDS around such a PIU is 1545 bytes and so spans two outer RUs.
const MaxFID3PIUBytes = 5 + 1536

// MaxPrinterRUSize is the largest inner LU 4 RU size code accepted in a
// printer BIND (C7: 12 x 2^7 = 1536 bytes).
const MaxPrinterRUSize = 0xc7

// LU4PIU is the FID3 PIU carried inside a 5494 LU 6.2 controller session.
// The enclosing APPC GDS is deliberately outside this type: its private
// layout is not established by the published 5494 reference.
type LU4PIU struct {
	Address   byte
	Session   LU4Session
	Expedited bool
	Response  bool
	RH        [3]byte
	RU        []byte
}

type LU4Session byte

const (
	LU4PhysicalSession LU4Session = 0 // SS-PU, LSID 00 for controller management
	LU4SystemSession   LU4Session = 1 // SS-LU, LSID bits 01
	LU4PrintSession    LU4Session = 3 // LU-LU, LSID bits 11
)

// ParseLU4PIU validates the IBM 5494 FID3 header and copies the RU. On the
// LU-LU session it also admits single-element DFC requests and their
// responses (RH 4B and CB), such as the CANCEL that ends a refused chain.
// RH byte 2 may carry the bracket and change-direction indicators, which
// the device does not need. Station addresses are six bits; the enclosing
// controller application must
// correlate the address with an authenticated printer device.
func ParseLU4PIU(data []byte) (LU4PIU, error) {
	if len(data) < 5 || len(data) > MaxFID3PIUBytes || (data[0] != 0x3c && data[0] != 0x3d) ||
		(data[1]&0xc0 != 0x40 && data[1]&0xc0 != 0xc0 && data[1] != 0) ||
		(data[2]&0x08 != 0 && data[2] != 0x6b && data[2] != 0xeb &&
			!(data[1] == 0 && (data[2] == 0x0b || data[2] == 0x8b)) &&
			!(data[1]>>6 == byte(LU4PrintSession) && (data[2] == 0x4b || data[2] == 0xcb))) || data[4]&^byte(0xe0) != 0 {
		return LU4PIU{}, ErrLU4
	}
	if data[2]&0x80 != 0 && data[2]&3 != 3 {
		return LU4PIU{}, ErrLU4
	}
	return LU4PIU{Address: data[1] & 0x3f, Session: LU4Session(data[1] >> 6), Expedited: data[0] == 0x3d,
		Response: data[2]&0x80 != 0, RH: [3]byte{data[2], data[3], data[4]}, RU: append([]byte(nil), data[5:]...)}, nil
}

// Encode reproduces one validated FID3 PIU. Callers must preserve the
// request's shared-address and pacing bits when constructing responses.
func (p LU4PIU) Encode() ([]byte, error) {
	if p.Address > 63 || (p.Session != LU4SystemSession && p.Session != LU4PrintSession &&
		!(p.Session == LU4PhysicalSession && p.Address == 0)) ||
		(p.RH[0]&0x08 != 0 && p.RH[0] != 0x6b && p.RH[0] != 0xeb &&
			!(p.Session == LU4PhysicalSession && (p.RH[0] == 0x0b || p.RH[0] == 0x8b)) &&
			!(p.Session == LU4PrintSession && (p.RH[0] == 0x4b || p.RH[0] == 0xcb))) ||
		p.RH[2]&^byte(0xe0) != 0 || (p.Response && p.RH[0]&0x83 != 0x83) || len(p.RU) > MaxFID3PIUBytes-5 {
		return nil, ErrLU4
	}
	first := byte(0x3c)
	if p.Expedited {
		first = 0x3d
	}
	return append([]byte{first, byte(p.Session)<<6 | p.Address, p.RH[0], p.RH[1], p.RH[2]}, p.RU...), nil
}

// ACTLUResponseRU is the IBM-defined positive response for an available
// printer. It identifies an LU 4 device, not a display, to the host.
func ACTLUResponseRU(request []byte) ([]byte, error) {
	// Control vectors may follow the three fixed bytes; they are not used.
	if len(request) < 3 || request[0] != 0x0d || (request[1] != 1 && request[1] != 2) || request[2] != 1 {
		return nil, ErrLU4
	}
	return []byte{0x0d, 1, 1, 0, 0x84, 0, 0, 0}, nil
}

// IsPrinterBind reports whether a complete inner LU 4 BIND has the base
// printer profile documented by the 5494. Full negotiation still belongs
// to the device-session state machine.
func IsPrinterBind(p LU4PIU) bool {
	if p.Session != LU4PrintSession || !p.Expedited || p.Response || p.RH[0]&0xe0 != 0x60 || len(p.RU) < 26 {
		return false
	}
	r := p.RU
	return r[0] == 0x31 && r[1] == 0 && r[2] == 7 && r[3] == 7 && r[14] == 4 && r[15]&0xc0 == 0xc0 && (r[23] == 0 || r[23] == 0x80)
}

// PositiveLU4Response prepares a response PIU for a complete request. The
// caller must not send it until the associated operation, including any
// durable print-data acceptance, has completed.
func PositiveLU4Response(request LU4PIU, responseRU []byte) (LU4PIU, error) {
	chain := request.RH[0] & 3
	if request.Response || (chain != 1 && chain != 3) || request.RH[1]&0xa0 == 0 ||
		request.RH[1]&0x10 != 0 || len(responseRU) > MaxFID3PIUBytes-5 {
		return LU4PIU{}, ErrLU4
	}
	response := request
	response.Response = true
	response.RH[0] |= 0x83
	response.RH[1] &^= 0x10
	response.RH[2] = 0
	response.RU = append([]byte(nil), responseRU...)
	return response, nil
}

// NeedsIsolatedPacingResponse reports whether request carries a session-level
// pacing indicator that no positive response will piggyback. A definite
// response to a complete chain preserves the indicator and paces the sender;
// exception-response requests and non-final chain elements get no response.
func NeedsIsolatedPacingResponse(request LU4PIU) bool {
	if request.Response || request.Expedited || request.RH[1]&0x01 == 0 {
		return false
	}
	chainEnd := request.RH[0]&1 != 0
	return !chainEnd || request.RH[1]&0x10 != 0 || request.RH[1]&0xa0 == 0
}

// IsolatedPacingResponse builds the FID3 IPR (RH 83 01 00, no RU) that lets
// the host send its next pacing window on the inner LU-LU session.
func IsolatedPacingResponse(request LU4PIU) (LU4PIU, error) {
	if !NeedsIsolatedPacingResponse(request) {
		return LU4PIU{}, ErrLU4
	}
	return LU4PIU{Address: request.Address, Session: request.Session, Response: true, RH: [3]byte{0x83, 0x01, 0}}, nil
}

// CandidatePrinterBindResponseRU negotiates the IBM-defined base 3812 LU 4
// profile. It is a candidate only: the enclosing LU 6.2 session must have
// completed its own BIND, and the controller must have announced this device.
// maxRU is the selected encoded maximum, bounded by the outer LU 6.2 session.
// BIND RU sizes use the SNA a×2^b encoding; the host may offer more than the
// responder's supported size, which is negotiated down in the response.
func CandidatePrinterBindResponseRU(request LU4PIU, maxRU byte) ([]byte, error) {
	// Optional fields may follow the 26-byte fixed part; only a BIND
	// without cryptography (byte 26 zero) is served, and the response
	// carries the fixed part alone.
	if !IsPrinterBind(request) || len(request.RU) > 26 && request.RU[26] != 0 || !validPrinterBindRUSize(maxRU) || printerBindRUSize(maxRU) > MaxFID3PIUBytes {
		return nil, ErrLU4
	}
	r := request.RU[:26]
	if (r[4] != 0xf0 && r[4] != 0xb0) || r[5] != 0xb0 || r[6] != 0x10 || r[7] != 0x81 ||
		r[8]&0x40 != 0 || r[9]&0xc0 != 0 || !validPrinterBindRUSize(r[10]) ||
		!validPrinterBindRUSize(r[11]) || r[14] != 4 || r[15] != 0xc0 ||
		r[16] != 0 || r[17] != 0 || r[18] != 0 || r[19] != 0 || r[20] != 0 ||
		r[21] != 0 || r[22] != 0 || (r[23] != 0 && r[23] != 0x80) || r[24] != 0 || r[25]&^byte(1) != 0 {
		return nil, ErrLU4
	}
	response := append([]byte(nil), r...)
	if response[9] == 0 || response[9] > 7 {
		response[9] = 7
	}
	if printerBindRUSize(response[10]) > printerBindRUSize(maxRU) {
		response[10] = maxRU
	}
	if printerBindRUSize(response[11]) > printerBindRUSize(maxRU) {
		response[11] = maxRU
	}
	if response[12]&0x80 != 0 {
		response[12] = response[9]
	}
	response[25] = 0 // no printer code download
	return response, nil
}

func validPrinterBindRUSize(code byte) bool {
	size := printerBindRUSize(code)
	return size >= 256 && size <= 65535
}

func printerBindRUSize(code byte) int {
	return int(code>>4) << (code & 0x0f)
}

// NegativeLU4Response prepares a negative response carrying sense data for
// request: the sense-data-included and response-type bits set, then the
// four sense bytes and up to three bytes of the request RU, as SNA defines
// for a negative response. Any request that asks for a response, definite
// or exception, may be answered negatively. pacing piggybacks a pacing
// response on it.
func NegativeLU4Response(request LU4PIU, sense uint32, pacing bool) (LU4PIU, error) {
	if request.Response || request.RH[1]&0xa0 == 0 || sense>>24 == 0 {
		return LU4PIU{}, ErrLU4
	}
	response := request
	response.Response = true
	response.RH[0] |= 0x87
	response.RH[1] = request.RH[1]&0xa2 | 0x10
	if pacing {
		response.RH[1] |= 0x01
	}
	response.RH[2] = 0
	ru := []byte{byte(sense >> 24), byte(sense >> 16), byte(sense >> 8), byte(sense)}
	response.RU = append(ru, request.RU[:min(3, len(request.RU))]...)
	return response, nil
}
