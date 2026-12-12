package lu62

import "errors"

var ErrAttach = errors.New("invalid LU 6.2 FMH-5 Attach")

// Attach is the start of a partner's FMH-5 Attach (EventAttach).
type Attach struct {
	// TPN is the transaction program name field as sent: EBCDIC text, or
	// a binary architecture TPN such as X'06F1' (CNOS) or X'30F0F6F6'
	// (the 5494 controller).
	TPN []byte
	// TPName is TPN as text, empty when TPN is not a type-A symbol string.
	TPName string
	// PIP reports that program initialization parameters follow.
	PIP bool
	Raw []byte
}

// ParseAttach reads the TP name of an FMH-5 Attach (command X'02FF'): its
// length byte, type 5, the command code, the PIP indicator byte, three
// bytes of fixed fields, then the TP name with its length. The caller
// decides which transaction programs it runs.
func ParseAttach(fmh []byte) (*Attach, error) {
	if len(fmh) < 11 || int(fmh[0]) != len(fmh) || fmh[1]&0x7f != 5 || fmh[2] != 2 || fmh[3] != 0xff || fmh[5] != 3 {
		return nil, ErrAttach
	}
	n := int(fmh[9])
	if n < 1 || n > 64 || 10+n > len(fmh) {
		return nil, ErrAttach
	}
	a := &Attach{TPN: append([]byte(nil), fmh[10:10+n]...), PIP: fmh[4]&8 != 0, Raw: append([]byte(nil), fmh...)}
	if name, err := decodeName(a.TPN, false); err == nil {
		a.TPName = name
	}
	return a, nil
}
