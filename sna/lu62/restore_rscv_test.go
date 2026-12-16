package lu62

import (
	"bytes"
	"testing"
)

// A positive RSP(BIND) gets back the route the origin sent; the rest of
// the response is unchanged. A negative response, or one without a route,
// is left alone.
func TestRestoreResponseRSCV(t *testing.T) {
	origin := []byte{1, 1, 0x0e, 0x46, 0x0c, 0x80, 1, 8, 0xe2, 0xd5, 0xe4, 0xe2, 0xd5, 0xe4, 0x4b, 0xe2, 0x00}
	substitute := []byte{2, 2, 0x05, 0x46, 0x03, 0x80, 1, 0, 0x05, 0x46, 0x03, 0x80, 1, 0}
	fixed := append([]byte(nil), profileCPSVCMGFixed...)
	ru := append(fixed, 0, 0, 0, 0)
	ru = append(ru, 0x2b, byte(len(substitute)))
	ru = append(ru, substitute...)
	ru = append(ru, 0x60, 2, 9, 9)
	rsp := Unit{Expedited: true, RH: [3]byte{0xeb, 0x80, 0}, RU: ru}
	got, changed, err := RestoreResponseRSCV(rsp, origin)
	if err != nil || !changed {
		t.Fatalf("restore: %t %v", changed, err)
	}
	if data, err := RSCV(got); err != nil || !bytes.Equal(data, origin) {
		t.Fatalf("restored route %x %v", data, err)
	}
	if !bytes.HasSuffix(got.RU, []byte{0x60, 2, 9, 9}) || !bytes.Equal(got.RU[:31], ru[:31]) || got.RH != rsp.RH {
		t.Fatalf("response changed besides its route: %x", got.RU)
	}
	if data, _ := RSCV(rsp); !bytes.Equal(data, substitute) {
		t.Fatal("input response modified")
	}

	negative := Unit{Expedited: true, RH: [3]byte{0xfb, 0x80, 0}, RU: []byte{8, 0x35, 0, 0}}
	if out, changed, err := RestoreResponseRSCV(negative, origin); err != nil || changed || !bytes.Equal(out.RU, negative.RU) {
		t.Fatalf("negative response: %t %v", changed, err)
	}
	bare := Unit{Expedited: true, RH: [3]byte{0xeb, 0x80, 0}, RU: append(append([]byte(nil), fixed...), 0, 0, 0, 0)}
	if _, changed, err := RestoreResponseRSCV(bare, origin); err != nil || changed {
		t.Fatalf("response without a route: %t %v", changed, err)
	}
}
