package lu62

// BackLevelBindParams describes the BIND a back-level LEN node, a System/36
// running SSP, sends for an LU 6.2 session. Names are unqualified.
type BackLevelBindParams struct {
	PLU, SLU string
	// Mode is SNASVCMG or the blank mode ("").
	Mode string
	// Instance is the middle of the session instance subfield (user data
	// key X'03': X'00', Instance, X'10'); any value serves.
	Instance [2]byte
}

// backLevelFixed is the fixed part of an SSP 7.5 BIND: FM profile 19, TS
// profile 7, pacing window 7 each way, PS usage X'0823' at bytes 23-24.
// Bytes 10 and 11 (the RU sizes) are set per mode.
var backLevelFixed = []byte{0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x50, 0xb1, 7, 0, 0x87, 0x87, 0x80, 7, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 8, 0x23, 0, 0}

// BuildBackLevelBind returns the BIND request, in the form SSP sends one
// System/36 to another: non-extended, unqualified names, no FQPCID and
// no class of service. SNASVCMG offers 256-byte RUs and the blank mode
// 1024-byte RUs, as SSP does.
func BuildBackLevelBind(p BackLevelBindParams) (Unit, error) {
	plu, err1 := encodeSymbol(p.PLU, 8)
	slu, err2 := encodeSymbol(p.SLU, 8)
	if err1 != nil || err2 != nil || p.PLU == "" || p.SLU == "" || p.PLU == p.SLU || p.Mode != "" && p.Mode != "SNASVCMG" {
		return Unit{}, ErrBindParams
	}
	pad := func(b []byte) []byte {
		for len(b) < 8 {
			b = append(b, 0x40)
		}
		return b
	}
	plu, slu = pad(plu), pad(slu)
	ru := append([]byte(nil), backLevelFixed...)
	if p.Mode == "SNASVCMG" {
		ru[10], ru[11] = 0x85, 0x85
	}
	ru = append(ru, 8)
	ru = append(ru, plu...)
	mode, err := encodeModeField(p.Mode, ProfileAS400)
	if err != nil {
		return Unit{}, err
	}
	user := []byte{0}
	user = append(user, mode...)
	user = append(user, 5, 3, 0, p.Instance[0], p.Instance[1], 0x10)
	user = append(user, 9, 4)
	user = append(user, plu...)
	ru = append(ru, byte(len(user)))
	ru = append(ru, user...)
	ru = append(ru, 0, 8)
	ru = append(ru, slu...)
	u := Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: ru}
	if b, err := ParseBind(envelopeUnit(u)); err != nil || b == nil || b.PLU != p.PLU || b.SLU != p.SLU || b.Mode != p.Mode {
		return Unit{}, ErrBindParams
	}
	return u, nil
}
