package rws

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/printer"
)

type step struct {
	line int
	at   time.Time
	in   []byte
	out  [][]byte
}

func loadExchange(t *testing.T, name string) []step {
	t.Helper()
	file, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var steps []step
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<16)
	for n := 1; scanner.Scan(); n++ {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		data, err := hex.DecodeString(fields[len(fields)-1])
		if err != nil {
			t.Fatalf("%s:%d: %v", name, n, err)
		}
		switch {
		case fields[0] == "H" && len(fields) == 3:
			at, err := time.Parse("15:04:05", fields[1])
			if err != nil {
				t.Fatalf("%s:%d: %v", name, n, err)
			}
			at = time.Date(2026, 11, 30, at.Hour(), at.Minute(), at.Second(), 0, time.UTC)
			steps = append(steps, step{line: n, at: at, in: data})
		case fields[0] == "C" && len(fields) == 2 && len(steps) != 0:
			steps[len(steps)-1].out = append(steps[len(steps)-1].out, correctedCapture(data))
		default:
			t.Fatalf("%s:%d: malformed fixture line", name, n)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return steps
}

// correctedCapture applies the one deliberate change from the captured
// controller output: the QA probe sent its UNBIND with three zero bytes
// before the FQPCID, which V5R4 rejected with sense 10020000. The
// controller now sends four, as IBM i does.
func correctedCapture(data []byte) []byte {
	if len(data) > 15 && data[0] == 0x2f && bytes.Equal(data[6:15], []byte{0x6b, 0x80, 0, 0x32, 1, 0, 0, 0, 0x60}) {
		return append(append(append([]byte(nil), data[:14]...), 0), data[14:]...)
	}
	return data
}

// randomFrom returns the random bytes the controller consumed in a capture,
// in order: for each source SNASVCMG BIND its instance and four token bytes,
// and for each controller BIND its PCID, recovered from their FQPCIDs.
func randomFrom(t *testing.T, steps []step) []byte {
	t.Helper()
	var random []byte
	for _, s := range steps {
		for _, out := range s.out {
			if len(out) < 10 || out[0] != 0x2f || out[6] != 0x6b || out[9] != 0x31 {
				continue
			}
			fq, err := lu62.RequestFQPCID(out)
			if err != nil {
				t.Fatal(err)
			}
			random = append(random, fq[2:10]...)
			if out[2] == sourceDAF {
				random = append(random, 1, 2, 3, 4)
			}
		}
	}
	if len(random) < 20 {
		t.Fatal("capture lacks controller BINDs")
	}
	return random
}

type testSpool struct {
	current   []byte
	files     [][]byte
	discards  int
	appendErr error
}

func (s *testSpool) Append(data []byte) error {
	if s.appendErr != nil {
		return s.appendErr
	}
	s.current = append(s.current, data...)
	return nil
}

func (s *testSpool) Commit() error {
	s.files = append(s.files, s.current)
	s.current = nil
	return nil
}

func (s *testSpool) Discard() {
	if len(s.current) != 0 {
		s.discards++
	}
	s.current = nil
}

func newReplay(t *testing.T, steps []step, spool *testSpool) (*Controller, *time.Time) {
	t.Helper()
	now := new(time.Time)
	c, err := New(Config{ControllerLU: "SNUSNU.SVC", ManagementLUs: []string{"SNUSNU.PRINTER"}, HostLU: "SOLNET.S1054504",
		Spool: spool, Rand: bytes.NewReader(randomFrom(t, steps)), Now: func() time.Time { return *now }, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	return c, now
}

func replay(t *testing.T, name string, c *Controller, now *time.Time, steps []step) {
	t.Helper()
	for _, s := range steps {
		*now = s.at
		out, err := c.Receive(s.in)
		if err != nil {
			t.Fatalf("%s:%d: %x: %v", name, s.line, s.in, err)
		}
		if len(out) != len(s.out) {
			t.Fatalf("%s:%d: sent %d PIUs, captured %d:\n got %x\nwant %x", name, s.line, len(out), len(s.out), out, s.out)
		}
		for i := range out {
			if !bytes.Equal(out[i], s.out[i]) {
				t.Fatalf("%s:%d: PIU %d\n got %x\nwant %x", name, s.line, i, out[i], s.out[i])
			}
		}
	}
}

func TestReplayCapturedExchanges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sizes []int
		title string
	}{
		{"v5r4_llc_minimal.txt", []int{571}, "Library List"},
		{"v5r4_llc_three_files.txt", []int{571, 9879, 635}, ""},
		// The three files of this run total the 11202 bytes saved by the lab.
		{"v5r4_llc_ipr.txt", []int{9879, 571, 752}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := loadExchange(t, tc.name)
			spool := &testSpool{}
			c, now := newReplay(t, steps, spool)
			replay(t, tc.name, c, now, steps)
			if c.Phase() != ControllerActive || spool.discards != 0 || len(spool.current) != 0 {
				t.Fatalf("after replay: phase=%s discards=%d partial=%d", c.Phase(), spool.discards, len(spool.current))
			}
			if len(spool.files) != len(tc.sizes) || c.Files() != len(tc.sizes) {
				t.Fatalf("committed %d files, want %d", len(spool.files), len(tc.sizes))
			}
			for i, file := range spool.files {
				pages, err := printer.RenderSCS(file)
				if len(file) != tc.sizes[i] || err != nil || len(pages) == 0 {
					t.Fatalf("file %d: %d bytes, %d pages, %v", i, len(file), len(pages), err)
				}
				if i == 0 && tc.title != "" && !strings.Contains(strings.Join(pages[0].Lines(), "\n"), tc.title) {
					t.Fatalf("file lacks %q", tc.title)
				}
			}
			if c.DeviceName() != "SNUSNU.SVC/01" {
				t.Fatalf("device name %q", c.DeviceName())
			}
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func expectOut(t *testing.T, c *Controller, in []byte, want ...[]byte) {
	t.Helper()
	out, err := c.Receive(in)
	if err != nil {
		t.Fatalf("%x: %v", in, err)
	}
	if len(out) != len(want) {
		t.Fatalf("%x: sent %x, want %x", in, out, want)
	}
	for i := range out {
		if !bytes.Equal(out[i], want[i]) {
			t.Fatalf("%x: PIU %d\n got %x\nwant %x", in, i, out[i], want[i])
		}
	}
}

// After the writer's inner UNBIND, V5R4 deactivates the printer with DACTLU
// and may later activate and bind it again.
func TestPrinterDACTLUAndRebind(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_three_files.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "three files", c, now, steps)
	grant := mustHex(t, "2c0002010000830100")
	expectOut(t, c, mustHex(t, "2c0001020017039120000ad8243d416b80000e"), grant,
		mustHex(t, "2c0002010017039120000ad8243d41eb80000e"))
	if _, err := c.Receive(mustHex(t, "2c00010200180391200023d8243dc16b800031000707b0b010810007b7b7000004c000000000000000000000")); err == nil {
		t.Fatal("LU 4 BIND accepted after DACTLU")
	}

	steps = loadExchange(t, "v5r4_llc_three_files.txt")
	spool = &testSpool{}
	c, now = newReplay(t, steps, spool)
	replay(t, "three files", c, now, steps)
	expectOut(t, c, mustHex(t, "2c00010200180391200023d8243dc16b800031000707b0b010810007b7b7000004c000000000000000000000"), grant,
		mustHex(t, "2c00020100180391200023d8243dc1eb800031000707b0b010810007b7b7000004c000000000000000000000"))
	expectOut(t, c, mustHex(t, "2c0001020019039120000bd8243cc1038000c10c"), grant,
		mustHex(t, "2c00020100190391200009d8243cc1838000"))
	if len(spool.current) != 2 {
		t.Fatalf("rebound printer data: %x", spool.current)
	}
}

// A circuit lost mid-file, or an inner UNBIND mid-file, never publishes it.
func TestPartialFileIsDiscarded(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	var cut int
	for i, s := range steps {
		if bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x02}) { // first body element
			cut = i + 1
			break
		}
	}
	if cut == 0 {
		t.Fatal("fixture lacks a chained body")
	}
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "minimal", c, now, steps[:cut])
	if len(spool.current) == 0 || len(spool.files) != 0 {
		t.Fatalf("partial file state: %d bytes, %d files", len(spool.current), len(spool.files))
	}
	c.Close()
	if spool.discards != 1 || len(spool.files) != 0 {
		t.Fatalf("circuit loss: discards=%d files=%d", spool.discards, len(spool.files))
	}
	if _, err := c.Receive(steps[cut].in); err == nil {
		t.Fatal("closed controller accepted data")
	}

	spool = &testSpool{}
	c, now = newReplay(t, steps, spool)
	replay(t, "minimal", c, now, steps[:cut])
	expectOut(t, c, mustHex(t, "2c00010200f0039120000bd8243dc16b80003201"), mustHex(t, "2c0002010000830100"),
		mustHex(t, "2c00020100f0039120000ad8243dc1eb800032"))
	if spool.discards != 1 || len(spool.files) != 0 {
		t.Fatalf("inner UNBIND: discards=%d files=%d", spool.discards, len(spool.files))
	}
}

func TestFileSizeAndDurabilityFailures(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	c.cfg.MaxFileBytes = 200
	var err error
	for _, s := range steps {
		*now = s.at
		if _, err = c.Receive(s.in); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrProtocol) || c.Phase() != Failed || len(spool.files) != 0 || spool.current != nil {
		t.Fatalf("oversized file: err=%v phase=%s files=%d", err, c.Phase(), len(spool.files))
	}

	spool = &testSpool{appendErr: errors.New("disk full")}
	c, now = newReplay(t, steps, spool)
	for _, s := range steps {
		*now = s.at
		out, err := c.Receive(s.in)
		if err != nil {
			if out != nil || !errors.Is(err, spool.appendErr) {
				t.Fatalf("failed append: out=%x err=%v", out, err)
			}
			return
		}
	}
	t.Fatal("append failure was acknowledged")
}

// A blank-mode CNOS reaching the controller's LU (seen on the central
// instance, 2026-12-12: an APPC request for SNUSNU.SVC with mode BLANK,
// limits 8/4/4) is answered "mode name not recognized" (SNA Formats X'1210', byte
// 4 X'08', modifier X'02'). The SNASVCMG session ends normally and the
// controller keeps waiting for STRMOD QRMTWSC instead of ending.
func TestCNOSForAnotherModeIsRefusedNotFatal(t *testing.T) {
	bind := mustHex(t, "2d00010200006b800031001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147abbd93e780001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047abbd93e78000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba8f0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	bindResponse := mustHex(t, "2d0002010000eb800031001307b0b0513307018686810706020000000000000000234000001a000902e2d5c1e2e5c3d4c70203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba8f0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3")
	cnos := mustHex(t, "2c00010200010b91200c0502ff0003d000000206f100191210020000000000080004000400084040404040404040")
	refusal := mustHex(t, "2c000201000103910100191210080200000000080004000400084040404040404040")
	fq, err := lu62.RequestFQPCID(bind)
	if err != nil {
		t.Fatal(err)
	}
	unbind := append(mustHex(t, "2d00010200006b8000320100000000"), fq...)
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	c, _ := newReplay(t, steps, &testSpool{})
	expectOut(t, c, bind, bindResponse)
	ipr := []byte{0x2d, 0, 2, 1, 0, 0, 0x83, 1, 0}
	out, err := c.Receive(cnos)
	if err != nil || len(out) != 2 || !bytes.Equal(out[0], ipr) || !bytes.Equal(out[1], refusal) {
		t.Fatalf("blank-mode CNOS: %x %v", out, err)
	}
	expectOut(t, c, []byte{0x2c, 0, 1, 2, 0, 0, 0x83, 1, 0})
	expectOut(t, c, []byte{0x2c, 0, 1, 2, 0, 2, 0x4b, 0x91, 0, 0x70}, ipr, []byte{0x2c, 0, 2, 1, 0, 2, 0x4b, 0xb0, 0, 0x70})
	expectOut(t, c, unbind, []byte{0x2d, 0, 2, 1, 0, 0, 0xeb, 0x80, 0, 0x32})
	if c.Phase() != AwaitHostManagement {
		t.Fatalf("phase after a refused mode %s", c.Phase())
	}
}

// ENDMOD QRMTWSC makes IBM i send a CNOS reset (captured 2026-11-30 on a
// fresh link, circuit 404663a8). The controller accepts it, ends its own
// sessions and waits for the next STRMOD, keeping the link up.
func TestCNOSResetEndsModeWithoutFailure(t *testing.T) {
	bind := mustHex(t, "2d00010200006b800031001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147abbd93e780001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047abbd93e78000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba8f0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	bindResponse := mustHex(t, "2d0002010000eb800031001307b0b0513307018686810706020000000000000000234000001a000902e2d5c1e2e5c3d4c70203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba8f0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3")
	reset := mustHex(t, "2c00010200010b91200c0502ff0003d000000206f10018121002000210000000000000000007d8d9d4e3e6e2c3")
	resetReply := mustHex(t, "2c0002010001039101001812100a000210000000000000000007d8d9d4e3e6e2c3")
	fq, err := lu62.RequestFQPCID(bind)
	if err != nil {
		t.Fatal(err)
	}
	managementUnbind := append(mustHex(t, "2d00010200006b8000320100000000"), fq...)
	withAddress := func(data []byte, oaf byte) []byte {
		out := append([]byte(nil), data...)
		out[3] = oaf
		return out
	}
	runManagement := func(c *Controller, oaf byte) {
		t.Helper()
		ipr := []byte{0x2d, 0, oaf, 1, 0, 0, 0x83, 1, 0}
		response := append([]byte(nil), bindResponse...)
		response[2] = oaf
		expectOut(t, c, withAddress(bind, oaf), response)
		reply := append([]byte(nil), resetReply...)
		reply[2] = oaf
		out, err := c.Receive(withAddress(reset, oaf))
		if err != nil || len(out) != 2 || !bytes.Equal(out[0], ipr) || !bytes.Equal(out[1], reply) {
			t.Fatalf("reset CNOS: %x %v", out, err)
		}
		expectOut(t, c, []byte{0x2c, 0, 1, oaf, 0, 0, 0x83, 1, 0})
		bisReply := []byte{0x2c, 0, oaf, 1, 0, 2, 0x4b, 0xb0, 0, 0x70}
		expectOut(t, c, []byte{0x2c, 0, 1, oaf, 0, 2, 0x4b, 0x91, 0, 0x70}, ipr, bisReply)
		expectOut(t, c, withAddress(managementUnbind, oaf), []byte{0x2d, 0, oaf, 1, 0, 0, 0xeb, 0x80, 0, 0x32})
		if c.Phase() != AwaitHostManagement {
			t.Fatalf("phase after reset %s", c.Phase())
		}
	}

	// On a link without active sessions only the management conversation flows.
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	runManagement(c, 2)

	// With the printer active (and mid-file), the controller also ends the
	// controller session it bound. The device session and its partial file
	// survive the reset until IBM i UNBINDs that session.
	var cut int
	for i, s := range steps {
		if bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x02}) {
			cut = i + 1
			break
		}
	}
	c, now = newReplay(t, steps, spool)
	replay(t, "minimal", c, now, steps[:cut])
	response := append([]byte(nil), bindResponse...)
	response[2] = 3
	expectOut(t, c, withAddress(bind, 3), response)
	out, err := c.Receive(withAddress(reset, 3))
	if err != nil || len(out) != 3 || out[2][0] != 0x2f || out[2][2] != 1 || out[2][3] != 2 || out[2][9] != 0x32 {
		t.Fatalf("active reset: %x %v", out, err)
	}
	if spool.discards != 0 || len(spool.current) == 0 || c.Phase() != AwaitHostManagement {
		t.Fatalf("active reset: discards=%d phase=%s", spool.discards, c.Phase())
	}
	// IBM i ends the device session it bound; the controller agrees.
	expectOut(t, c, mustHex(t, "2d00010200006b80003201"), mustHex(t, "2d0002010000eb800032"))
	if spool.discards != 1 {
		t.Fatalf("device UNBIND kept the partial file: discards=%d", spool.discards)
	}
	// A later STRMOD starts the exchange again from the source CNOS.
	ipr := []byte{0x2d, 0, 3, 1, 0, 0, 0x83, 1, 0}
	expectOut(t, c, []byte{0x2c, 0, 1, 3, 0, 0, 0x83, 1, 0})
	expectOut(t, c, []byte{0x2c, 0, 1, 3, 0, 2, 0x4b, 0x91, 0, 0x70}, ipr, []byte{0x2c, 0, 3, 1, 0, 2, 0x4b, 0xb0, 0, 0x70})
	expectOut(t, c, withAddress(managementUnbind, 3), []byte{0x2d, 0, 3, 1, 0, 0, 0xeb, 0x80, 0, 0x32})
	expectOut(t, c, steps[0].in, steps[0].out...)
	if c.Phase() != AwaitHostManagement {
		t.Fatalf("phase %s", c.Phase())
	}
}

func TestRejectsUnauthenticatedManagementBind(t *testing.T) {
	c, err := New(Config{ControllerLU: "SNUSNU.SVC", HostLU: "OTHER.LU", Spool: &testSpool{}})
	if err != nil {
		t.Fatal(err)
	}
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	if _, err := c.Receive(steps[0].in); !errors.Is(err, ErrProtocol) {
		t.Fatalf("BIND from another LU: %v", err)
	}
}

// After the writer's inner UNBIND, ENDMOD and STRMOD (production run on
// 2026-11-30), V5R4 kept its device session and sent the next file's LU 4
// BIND on it, without a new device BIND or Attach.
func TestEndModKeepsDeviceSessionForNextFile(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_endmod.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "endmod", c, now, steps)
	if c.Phase() != ControllerActive || len(spool.files) != 2 || len(spool.files[0]) != 571 || len(spool.files[1]) != 9879 {
		t.Fatalf("after STRMOD: phase=%s files=%d", c.Phase(), len(spool.files))
	}
	grant := mustHex(t, "2c0002010000830100")
	expectOut(t, c, mustHex(t, "2c00010200140391200023d8243dc16b800031000707b0b010810007b7b7000004c000000000000000000000"), grant,
		mustHex(t, "2c00020100140391200023d8243dc1eb800031000707b0b010810007b7b7000004c000000000000000000000"))
	expectOut(t, c, mustHex(t, "2d00010280004b8000c900010001"), mustHex(t, "2d0002018000cb8000"))
	expectOut(t, c, mustHex(t, "2c0001020015039120000bd8243cc1038100c10c"), grant, mustHex(t, "2c00020100150391200009d8243cc1838100"))
	expectOut(t, c, mustHex(t, "2c0001020016039120000bd8243cc1029000c1c2"), grant, mustHex(t, "2c00020100160391200005d82302"))
	expectOut(t, c, mustHex(t, "2c0001020017039120000ad8243cc10180000c"), grant, mustHex(t, "2c00020100170391200009d8243cc1838000"))
	if len(spool.files) != 3 || !bytes.Equal(spool.files[2], []byte{0xc1, 0x0c, 0xc1, 0xc2, 0x0c}) {
		t.Fatalf("file after ENDMOD/STRMOD: %x", spool.files)
	}
}

// anynetSteps returns the minimal capture up to and including the inner LU 4
// BIND, with the BIND's RU sizes changed to C7/C7 as V5R4 asks over AnyNet
// (router-anynet3.log, 2026-11-30T10:44:41Z):
//
//	2c0001020003 039120 0023d8243dc16b800031000707b0b010810007c7c7000004c0...
func anynetSteps(t *testing.T) []step {
	t.Helper()
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	b7, c7 := []byte{0x07, 0xb7, 0xb7, 0}, []byte{0x07, 0xc7, 0xc7, 0}
	for i, s := range steps {
		if !bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3d, 0xc1, 0x6b, 0x80, 0, 0x31}) {
			continue
		}
		steps[i].in = bytes.Replace(s.in, b7, c7, 1)
		for j := range s.out {
			steps[i].out[j] = bytes.Replace(s.out[j], b7, c7, 1)
		}
		return steps[:i+1]
	}
	t.Fatal("capture lacks the inner LU 4 BIND")
	return nil
}

// AnyNet carries 1536-byte inner RUs. Their 1545-byte D824 records span
// two outer RUs of one outer chain.
func TestAnyNetC7BindAndSpanningD824Records(t *testing.T) {
	steps := anynetSteps(t)
	if !bytes.Contains(steps[len(steps)-1].out[1], []byte{0xeb, 0x80, 0, 0x31, 0, 7, 7, 0xb0, 0xb0, 0x10, 0x81, 0, 7, 0xc7, 0xc7}) {
		t.Fatalf("expected C7/C7 echo: %x", steps[len(steps)-1].out[1])
	}
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "anynet", c, now, steps)

	scs := bytes.Repeat([]byte{0x40}, 1536)
	inner := append([]byte{0x3c, 0xc1, 0x02, 0x91, 0}, scs...) // first in chain, ER, paced
	gds := append([]byte{0x06, 0x09, 0xd8, 0x24}, inner...)
	if len(gds) != 1545 {
		t.Fatalf("GDS length %d", len(gds))
	}
	outer := func(seq byte, rh []byte, ru []byte) []byte {
		return append(append([]byte{0x2c, 0, 1, 2, 0, seq}, rh...), ru...)
	}
	grant := mustHex(t, "2c0002010000830100")
	// First outer element: 1536 bytes of the record, no change direction.
	expectOut(t, c, outer(4, []byte{0x02, 0x91, 0}, gds[:1536]), grant)
	if len(spool.current) != 0 {
		t.Fatal("partial record reached the spool")
	}
	// Last element completes it and passes the turn: the owed inner IPR.
	expectOut(t, c, outer(5, []byte{0x01, 0x91, 0x20}, gds[1536:]), grant,
		mustHex(t, "2c00020100050391200009d8243cc1830100"))
	if !bytes.Equal(spool.current, scs) {
		t.Fatalf("spooled %d bytes", len(spool.current))
	}
	// Two records in one RU, the second closing the file.
	middle := []byte{0, 0x0a, 0xd8, 0x24, 0x3c, 0xc1, 0x00, 0x90, 0, 0xc1}
	closing := []byte{0, 0x0a, 0xd8, 0x24, 0x3c, 0xc1, 0x01, 0x80, 0, 0x0c}
	expectOut(t, c, outer(6, []byte{0x03, 0x91, 0x20}, append(middle, closing...)), grant,
		mustHex(t, "2c00020100060391200009d8243cc1838000"))
	if len(spool.files) != 1 || !bytes.Equal(spool.files[0], append(append(scs, 0xc1), 0x0c)) {
		t.Fatalf("file: %d", len(spool.files))
	}

	// A record may not outlive its outer chain.
	if _, err := c.Receive(outer(7, []byte{0x03, 0x91, 0x20}, gds[:1536])); !errors.Is(err, ErrProtocol) {
		t.Fatalf("record past chain end: %v", err)
	}
}

// Varying the 5494 controller off on V5R4 (AnyNet, 2026-11-30) sent DFC
// LUSTAT 0006 on the device session after the inner DACTLU. It carries no
// GDS record and must not reset the circuit.
func TestDeviceSessionLUSTATIsNotGDSData(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_three_files.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "three files", c, now, steps)
	grant := mustHex(t, "2c0002010000830100")
	expectOut(t, c, mustHex(t, "2c0001020017039120000ad8243d416b80000e"), grant,
		mustHex(t, "2c0002010017039120000ad8243d41eb80000e"))
	expectOut(t, c, mustHex(t, "2c00010200184b90010400060000"))
	// A LUSTAT asking for a definite response is answered with the bracket
	// identifier, as between LU 6.2s (SNA Formats, FID2 SNF): X'8000' for
	// the session's first bracket, whose begin bracket was implied.
	expectOut(t, c, mustHex(t, "2c00010200194b80000400060000"),
		mustHex(t, "2c0002018000cb800004"))
	// The device session still carries GDS records afterwards.
	expectOut(t, c, mustHex(t, "2c000102001a039120000cd8243d416b80000d0101"), grant,
		mustHex(t, "2c000201001a0391200011d8243d41eb80000d01010084000000"))
}

// VRYCFG SNUPRT *OFF / *ON with the mode left started (V5R4 and V4R4 over
// LLC, 2026-11-30). On vary-off the host ends the printer, sends BIS on the
// device session and SIGNALs for the controller-session turn; it then ends
// both sessions. The controller re-binds its session with backoff until
// IBM i accepts it again after vary-on, and the bring-up repeats.
func TestVaryOffEndsSessionsAndControllerRetries(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	c.cfg.Rand = io.MultiReader(bytes.NewReader(randomFrom(t, steps)), bytes.NewReader(bytes.Repeat([]byte{0x5a}, 64)))
	replay(t, "minimal", c, now, steps)
	if !c.controllerTurn {
		t.Fatal("the host's last PSID acknowledgement passed the turn to the controller")
	}
	grant := mustHex(t, "2c0002010000830100")
	// Captured vary-off sequence (router-llc-final2.log), renumbered to
	// continue the minimal capture's device session.
	expectOut(t, c, mustHex(t, "2c0001020008039120000bd8243dc16b80003201"), grant,
		mustHex(t, "2c0002010008039120000ad8243dc1eb800032"))
	expectOut(t, c, mustHex(t, "2c0001020009039120000ad8243d416b80000e"), grant,
		mustHex(t, "2c0002010009039120000ad8243d41eb80000e"))
	expectOut(t, c, mustHex(t, "2c000102000a4b91010400060000"), grant)
	expectOut(t, c, mustHex(t, "2c000102000b4b910070"), grant, mustHex(t, "2c000201000b4bb00070"))
	sequence := c.controllerSequence + 1
	expectOut(t, c, mustHex(t, "2f00020180004b8000c900010001"), mustHex(t, "2f0001028000cb8000"),
		[]byte{0x2e, 0, 1, 2, byte(sequence >> 8), byte(sequence), 0x03, 0x90, 0x20})
	if c.controllerTurn {
		t.Fatal("turn kept after SIGNAL")
	}
	expectOut(t, c, mustHex(t, "2e00020100054b910070"), mustHex(t, "2e0001020000830100"), []byte{0x2e, 0, 1, 2, 0, byte(sequence + 1), 0x4b, 0xb0, 0, 0x70})
	expectOut(t, c, mustHex(t, "2d00010200006b80003201"), mustHex(t, "2d0002010000eb800032"))
	expectOut(t, c, mustHex(t, "2f00020100006b80003201"), mustHex(t, "2f0001020000eb800032"))
	if c.Phase() != AwaitControllerRetry || c.deviceBound || len(spool.files) != 1 {
		t.Fatalf("after vary-off: phase=%s device=%t files=%d", c.Phase(), c.deviceBound, len(spool.files))
	}

	start := *now
	tick := func(after time.Duration) [][]byte {
		t.Helper()
		*now = start.Add(after)
		out, err := c.Tick()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	isBind := func(out [][]byte) bool {
		return len(out) == 1 && bytes.HasPrefix(out[0], mustHex(t, "2f00010200006b800031"))
	}
	if out := tick(4 * time.Second); out != nil {
		t.Fatalf("early retry: %x", out)
	}
	if out := tick(5 * time.Second); !isBind(out) {
		t.Fatalf("first retry: %x", out)
	}
	// Still varied off: IBM i refuses the BIND.
	expectOut(t, c, mustHex(t, "2f0002010000eb900008640000"))
	if out := tick(14 * time.Second); out != nil || c.retryDelay != 10*time.Second {
		t.Fatalf("retry before the doubled delay: %x %s", out, c.retryDelay)
	}
	if out := tick(15 * time.Second); !isBind(out) {
		t.Fatalf("second retry: %x", out)
	}
	var bindResponse, attach []byte
	var restart int
	for i, s := range steps {
		if len(s.in) > 10 && bytes.HasPrefix(s.in, mustHex(t, "2f0002010000eb800031")) {
			bindResponse, attach = s.in, s.out[0]
		}
		if bytes.Contains(s.in, []byte{0xd8, 0x22, 0, 0}) && s.in[0] == 0x2e {
			restart = i
			break
		}
	}
	expectOut(t, c, bindResponse, attach)
	// IBM i refuses the conversation itself: D822 with a nonzero status and
	// a trailer naming the failing QND5MAIN job, then FMH-7 08640000 with a
	// conditional end bracket (RH 09 80 01). The controller waits for the
	// FMH-7 and keeps the session for a new Attach. It does not answer the
	// FMH-7: IBM i ends the session (UNBIND FE, sense 200E0000) when it
	// receives a positive response to it.
	expectOut(t, c, mustHex(t, "2e0002010001029000"+"0016d8228908"+"e2e5c361d8e4e2c5d961f1f2f3f4f5f6"))
	if !c.refusalPending || !strings.Contains(c.refusalReason, "SVC/QUSER/123456") {
		t.Fatalf("D822 refusal: pending=%t reason=%q", c.refusalPending, c.refusalReason)
	}
	expectOut(t, c, mustHex(t, "2e0002010002098001"+"07070864000000"))
	if c.Phase() != AwaitControllerRetry || c.retryDelay != 20*time.Second || !c.controllerBound || c.refusals != 2 {
		t.Fatalf("after FMH-7: phase=%s delay=%s bound=%t refusals=%d", c.Phase(), c.retryDelay, c.controllerBound, c.refusals)
	}
	// The retry is a new Attach on the same session, continuing its
	// sequence numbers.
	reattach := append([]byte(nil), attach...)
	reattach[5] = 2
	if out := tick(35 * time.Second); len(out) != 1 || !bytes.Equal(out[0], reattach) {
		t.Fatalf("re-Attach: %x", out)
	}
	// Refused again, but the FMH-7 never arrives: after fmh7Wait the
	// controller UNBINDs the session and later re-BINDs it. The delay stays
	// at the 20 s cap, inside IBM i's 30 s idle-disconnect window.
	expectOut(t, c, mustHex(t, "2e0002010003029000"+"0008d8228912f800"))
	if out := tick(35*time.Second + fmh7Wait - time.Second); out != nil {
		t.Fatalf("UNBIND before fmh7Wait: %x", out)
	}
	unbind := tick(35*time.Second + fmh7Wait)
	if len(unbind) != 1 || !bytes.HasPrefix(unbind[0], mustHex(t, "2f00010200006b8000320100000000")) ||
		c.controllerBound || c.retryDelay != maxRetryDelay || c.refusals != 3 {
		t.Fatalf("no FMH-7: %x bound=%t delay=%s refusals=%d", unbind, c.controllerBound, c.retryDelay, c.refusals)
	}
	if out := tick(35*time.Second + fmh7Wait + maxRetryDelay); !isBind(out) {
		t.Fatalf("re-BIND: %x", out)
	}
	expectOut(t, c, bindResponse, attach)
	// After vary-on the bring-up repeats as captured: D822, the address-56
	// setup, PSID, the host's new device session and the printer ACTLU.
	var end int
	for i, s := range steps {
		if bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3d, 0x41, 0x6b, 0x80, 0, 0x0d}) {
			end = i + 1
			break
		}
	}
	replay(t, "minimal after vary-on", c, now, steps[restart:end])
	// The accepted conversation keeps the backoff until it is proven.
	if c.Phase() != ControllerActive || !c.deviceAttached || c.retryDelay != maxRetryDelay || c.refusals != 3 {
		t.Fatalf("after vary-on: phase=%s attached=%t delay=%s refusals=%d", c.Phase(), c.deviceAttached, c.retryDelay, c.refusals)
	}
	*now = c.attachedAt.Add(provenConversation)
	if out, err := c.Tick(); out != nil || err != nil || c.retryDelay != 0 || c.refusals != 0 {
		t.Fatalf("proven: %x %v delay=%s refusals=%d", out, err, c.retryDelay, c.refusals)
	}
}

// Each refused attempt costs IBM i a QND5MAIN job and job log, so the
// controller stops after maxRefusals and waits for a fresh host BIND.
func TestControllerStopsAfterRefusalsAndResumesOnHostBind(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	c.cfg.Rand = io.MultiReader(bytes.NewReader(randomFrom(t, steps)), bytes.NewReader(bytes.Repeat([]byte{0x5a}, 256)))
	var events []Event
	c.cfg.OnEvent = func(e Event) { events = append(events, e) }
	replay(t, "minimal", c, now, steps)
	expectOut(t, c, mustHex(t, "2f00020100006b80003201"), mustHex(t, "2f0001020000eb800032"))
	at := *now
	var delays []time.Duration
	for i := 0; i < maxRefusals; i++ {
		delays = append(delays, c.retryDelay)
		at = at.Add(c.retryDelay)
		*now = at
		out, err := c.Tick()
		if err != nil || len(out) != 1 || !bytes.HasPrefix(out[0], mustHex(t, "2f00010200006b800031")) {
			t.Fatalf("attempt %d: %x %v", i+1, out, err)
		}
		expectOut(t, c, mustHex(t, "2f0002010000eb900008640000"))
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 20 * time.Second, 20 * time.Second, 20 * time.Second}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("retry delays %v, want %v", delays, want)
		}
	}
	if c.Phase() != ControllerStopped || c.refusals != maxRefusals || events[len(events)-1] != EventStopped {
		t.Fatalf("after %d refusals: phase=%s events=%v", maxRefusals, c.Phase(), events)
	}
	*now = at.Add(time.Hour)
	if out, err := c.Tick(); out != nil || err != nil {
		t.Fatalf("stopped controller retried: %x %v", out, err)
	}
	// STRMOD starts a host management session: the controller resumes.
	expectOut(t, c, steps[0].in, steps[0].out...)
	if c.Phase() != AwaitControllerRetry || c.refusals != 0 {
		t.Fatalf("after host BIND: phase=%s refusals=%d", c.Phase(), c.refusals)
	}
	if out, err := c.Tick(); err != nil || len(out) != 1 || !bytes.HasPrefix(out[0], mustHex(t, "2f00010200006b800031")) {
		t.Fatalf("resumed: %x %v", out, err)
	}
}

// VRYCFG SNUPRT *OFF and *ON with the 2723cda build (V5R4 over LLC,
// qa-final5.log and router-llc-final5.log, 2026-11-30). After ending the
// printer and the device session, IBM i SIGNALs for the controller-session
// turn and sends REQMS (X'410304', type 4 with reset) on the controller's
// SS-PU address. It kept the controller session bound; on vary-on it
// SIGNALled again and ended the conversation with LUSTAT 0006 and a
// conditional end bracket. That build ignored the REQMS and never started a
// new conversation, so SNUPRT stayed VARY ON PENDING.
func TestVaryOffREQMSAndVaryOnReattach(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_vary_off.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "vary off", c, now, steps)
	if len(spool.files) != 1 || c.deviceBound || c.Phase() != ControllerActive || c.controllerSequence != 0x0e {
		t.Fatalf("after capture: files=%d device=%t phase=%s sequence=%x", len(spool.files), c.deviceBound, c.Phase(), c.controllerSequence)
	}
	// REQMS, as captured: a positive response opens an outer chain, and the
	// RECFMS type 4 reply (5494 Functions Reference) closes it with change
	// direction: CNM header echoed, solicited type 4, node identification
	// block X'073', reserved bytes, X'FF' and no counters or log entries.
	expectOut(t, c, mustHex(t, "2e000201000f039020"+"0011d824"+"3c000b8000"+"4103040000000084"),
		mustHex(t, "2e000102000f029100"+"000cd824"+"3c008b8000"+"410304"),
		mustHex(t, "2e0001020010019120"+"0018d824"+"3c000b8000"+"41038400000000"+"84"+"07300000"+"0000"+"ff"))
	if c.controllerTurn {
		t.Fatal("turn kept after RECFMS")
	}
	// The host's positive response to RECFMS (not captured: this record is
	// modelled on its PSID acknowledgements) needs nothing further.
	expectOut(t, c, mustHex(t, "2e0002010010039020"+"000cd824"+"3c008b8000"+"410384"))
	// Vary-on, as captured: SIGNAL, then LUSTAT 0006 with CEB.
	expectOut(t, c, mustHex(t, "2f00020180004b8000c900010001"), mustHex(t, "2f0001028000cb8000"), mustHex(t, "2e0001020011039020"))
	expectOut(t, c, mustHex(t, "2e00020100104b90010400060000"))
	if c.Phase() != AwaitControllerRetry || !c.controllerBound || c.refusals != 0 || c.retryDelay != firstRetryDelay {
		t.Fatalf("after vary-on: phase=%s bound=%t refusals=%d delay=%s", c.Phase(), c.controllerBound, c.refusals, c.retryDelay)
	}
	start := *now
	*now = start.Add(firstRetryDelay - time.Second)
	if out, err := c.Tick(); out != nil || err != nil {
		t.Fatalf("early Attach: %x %v", out, err)
	}
	// A new Attach on the still-bound session, continuing its sequence.
	*now = start.Add(firstRetryDelay)
	out, err := c.Tick()
	attach := mustHex(t, "2e0001020012"+"0b9120"+"110502ff0803d000000430f0f6f6000000001212f5000e12e203200100380404d40730")
	if err != nil || len(out) != 1 || !bytes.Equal(out[0], attach) {
		t.Fatalf("re-Attach: %x %v\nwant %x", out, err, attach)
	}
	if c.Phase() != ControllerActive {
		t.Fatalf("after re-Attach: phase=%s", c.Phase())
	}
}

// V3R2 sends station 56 a shorter chained D822/02 than V5R4. The controller
// takes the length from the structured field, notices the first fragment
// with D823/02 and answers the last with D822/10, then the bring-up and the
// print go on as in the V5R4 capture.
func TestV3R2StationStructuredFieldLength(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	var v3r2 [][]byte
	for _, line := range strings.Split(string(mustRead(t, "testdata/v3r2_d822_fragments.txt")), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			v3r2 = append(v3r2, mustHex(t, line))
		}
	}
	if len(v3r2) != 3 {
		t.Fatalf("%d V3R2 fragments", len(v3r2))
	}
	// Swap the V5R4 fragments (the PIUs carrying D824 X'3CF8' with SNF 6, 7
	// and 8) for V3R2's.
	swapped := 0
	for i := range steps {
		in := steps[i].in
		if len(in) > 15 && in[0] == 0x2e && in[4] == 0 && in[5] >= 6 && in[5] <= 8 &&
			bytes.Equal(in[11:15], []byte{0xd8, 0x24, 0x3c, 0xf8}) && swapped == int(in[5])-6 {
			steps[i].in = v3r2[swapped]
			swapped++
		}
	}
	if swapped != 3 {
		t.Fatalf("swapped %d fragments", swapped)
	}
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	replay(t, "v5r4_llc_minimal.txt with V3R2 D822", c, now, steps)
	if c.Phase() != ControllerActive || len(spool.files) != 1 {
		t.Fatalf("after replay: phase=%s files=%d", c.Phase(), len(spool.files))
	}
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The device Attach is found by its FMH-5, not by V5R4's RH: a release
// that sends it without the pacing indicator, or with other fixed-field
// lengths, still attaches the printer.
func TestDeviceAttachRUIgnoresReleaseRH(t *testing.T) {
	fmh := []byte{14, 5, 2, 0xff, 8, 3, 0xd0, 0, 0x40, 4, 0x30, 0xf0, 0xf6, 0xf3}
	ru := append(append([]byte(nil), fmh...), 0, 5, 0x12, 0xf5, PrinterAddress)
	for _, rh := range [][3]byte{{0x0b, 0x91, 0x20}, {0x0b, 0x90, 0x20}, {0x0b, 0x80, 0x20}, {0x0b, 0x91, 0}} {
		if attach, device := deviceAttachRU(Unit{RH: rh, RU: ru}); !attach || !device {
			t.Fatalf("RH %x: attach %v device %v", rh, attach, device)
		}
	}
	other := append([]byte(nil), ru...)
	other[13] = 0xf6 // the controller TP
	if attach, device := deviceAttachRU(Unit{RH: [3]byte{0x0b, 0x90, 0x20}, RU: other}); !attach || device {
		t.Fatalf("other TP: attach %v device %v", attach, device)
	}
	if attach, _ := deviceAttachRU(Unit{RH: [3]byte{0x03, 0x90, 0x20}, RU: ru}); attach {
		t.Fatal("FMD without the format indicator read as an Attach")
	}
}
