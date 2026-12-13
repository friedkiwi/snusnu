package lu62

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

// rscvRoute is the X'2B' Route Selection vector an APPN end node appends
// when it routes a BIND to SNUSNU.SVC itself: one hop over TG 1.
const rscvRoute = "2b13010111460f80010ae2d5e4e2d5e44be2e5c300"

func readReducedBind(t *testing.T, name string) []byte {
	t.Helper()
	encoded, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	reduced, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{0x2f, 0, 1, 2}, reduced...)
}

// A live APPN guest's SNASVCMG BIND to SNUSNU.PING carries X'2B' after
// X'60' and X'2C'. Names, instance and PCID are sanitized.
func TestSNASVCMGPingBindWithRouteSelectionVector(t *testing.T) {
	request := readReducedBind(t, "appn_snasvcmg_ping_bind_rscv.hex")
	bind, err := ParseBind(request)
	if err != nil || bind == nil || bind.PLU != "NETAAAAA.LUAA" || bind.SLU != "SNUSNU.PING" || bind.Mode != "SNASVCMG" {
		t.Fatalf("BIND identity: %+v, %v", bind, err)
	}
	response, err := CandidateStandaloneUserResponse(request, bind.PLU, bind.SLU, 1)
	if err != nil {
		t.Fatal(err)
	}
	fq, err := RequestFQPCID(request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(hex.EncodeToString(response), hex.EncodeToString(fq)) {
		t.Fatal("RSP(BIND) must end with the FQPCID alone, not the route")
	}
}

func TestBindTrailingVectors(t *testing.T) {
	cos := "2c0a04087bc3d6d5d5c5c3e3"
	for _, tc := range []struct {
		name    string
		tail    string
		cos, ok bool
	}{
		{"none", "", false, true},
		{"cos", cos, true, true},
		{"cos and route", cos + rscvRoute, true, true},
		{"route first", rscvRoute + cos, true, true},
		{"x66", cos + "6602abcd", true, true},
		{"duplicate cos", cos + cos, false, false},
		{"short cos", "2c0904087bc3d6d5d5c5c3", false, false},
		{"route overruns", cos + "2b1301", false, false},
		{"hop count above maximum", "2b020102", false, false},
		{"unknown vector skipped", cos + "0e0100", true, true},
		{"unknown vector overruns", cos + "0e0300", false, false},
		{"truncated key", "2c", false, false},
	} {
		tail, err := hex.DecodeString(tc.tail)
		if err != nil {
			t.Fatal(err)
		}
		gotCOS, gotOK := bindTrailingVectors(tail)
		if gotCOS != tc.cos || gotOK != tc.ok {
			t.Errorf("%s: got cos=%v ok=%v, want cos=%v ok=%v", tc.name, gotCOS, gotOK, tc.cos, tc.ok)
		}
	}
}

// The blank-mode user BIND that follows CNOS carries the same route.
func TestUserBindWithRouteSelectionVector(t *testing.T) {
	request := readReducedBind(t, "v5r4_ee_bind_request.hex")
	bind, err := ParseBind(request)
	if err != nil || bind == nil {
		t.Fatalf("BIND: %+v, %v", bind, err)
	}
	route, _ := hex.DecodeString(rscvRoute)
	withRoute := append(append([]byte(nil), request...), route...)
	if _, err := CandidateStandaloneUserResponse(withRoute, bind.PLU, bind.SLU, 1); err != nil {
		t.Fatalf("user BIND with X'2B': %v", err)
	}
	// A vector this end does not use is skipped; one past the RU is not.
	unknown := append(append([]byte(nil), request...), 0x0e, 1, 0)
	if _, err := CandidateStandaloneUserResponse(unknown, bind.PLU, bind.SLU, 1); err != nil {
		t.Fatalf("unknown trailing vector refused: %v", err)
	}
	overrun := append(append([]byte(nil), request...), 0x0e, 3, 0)
	if _, err := CandidateStandaloneUserResponse(overrun, bind.PLU, bind.SLU, 1); !errors.Is(err, ErrUserBind) {
		t.Fatalf("overrunning trailing vector admitted: %v", err)
	}
}

// An IBM i over LLC sends the blank-mode PING BIND with the V4R4 RU sizes
// and no adaptive pacing (X'00' at byte 25). Names, instance and PCID are
// sanitized.
func TestLLCIBMiBlankModePingBindWithoutAdaptivePacing(t *testing.T) {
	request := readReducedBind(t, "llc_ibmi_blank_ping_bind.hex")
	bind, err := ParseBind(request)
	if err != nil || bind == nil || bind.PLU != "NETAAA.LUAAA" || bind.SLU != "SNUSNU.PING" || bind.Mode != "" {
		t.Fatalf("BIND identity: %+v, %v", bind, err)
	}
	if _, err := CandidateUserResponse(request, bind.PLU, bind.SLU, []byte{1}, 1); err != nil {
		t.Fatalf("native profile refused byte 25 X'00': %v", err)
	}
	response, err := CandidateStandaloneUserResponse(request, bind.PLU, bind.SLU, 1)
	if err != nil {
		t.Fatal(err)
	}
	if response[9+25] != 0 {
		t.Fatalf("RSP(BIND) byte 25 = %#x, want the request's X'00'", response[9+25])
	}
}

// The FQPCID is found by its key when another control vector precedes it.
func TestRequestFQPCIDAfterAnotherVector(t *testing.T) {
	request := readReducedBind(t, "appn_snasvcmg_ping_bind_rscv.hex")
	want, err := RequestFQPCID(request)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := bindFields(request[9:])
	o += 9
	moved := append(append(append([]byte(nil), request[:o]...), 0x2c, 0x0a, 4, 8, 0x7b, 0xc3, 0xd6, 0xd5, 0xd5, 0xc5, 0xc3, 0xe3), request[o:]...)
	got, err := RequestFQPCID(moved)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("FQPCID after X'2C': %x %v, want %x", got, err, want)
	}
}
