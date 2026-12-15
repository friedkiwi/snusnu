package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/xid3"
	"github.com/gorilla/websocket"
)

type printerFixtureStep struct {
	at  time.Time
	in  []byte
	out [][]byte
}

func loadPrinterFixture(t *testing.T, name string) []printerFixtureStep {
	t.Helper()
	file, err := os.Open("../../../sna/services/printer/rws/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var steps []printerFixtureStep
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<16)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		data, err := hex.DecodeString(fields[len(fields)-1])
		if err != nil {
			t.Fatal(err)
		}
		if fields[0] == "H" {
			at, err := time.Parse("15:04:05", fields[1])
			if err != nil {
				t.Fatal(err)
			}
			steps = append(steps, printerFixtureStep{at: time.Date(2026, 11, 30, at.Hour(), at.Minute(), at.Second(), 0, time.UTC), in: data})
		} else {
			// The probe's UNBIND lacked one zero byte before the FQPCID (V5R4
			// rejected it); the controller sends IBM i's own form.
			if len(data) > 15 && data[0] == 0x2f && bytes.Equal(data[6:15], []byte{0x6b, 0x80, 0, 0x32, 1, 0, 0, 0, 0x60}) {
				data = append(append(append([]byte(nil), data[:14]...), 0), data[14:]...)
			}
			steps[len(steps)-1].out = append(steps[len(steps)-1].out, data)
		}
	}
	return steps
}

// printerFixtureRandom recovers the source SNASVCMG instance and controller
// PCID that the captured controller BINDs carried.
func printerFixtureRandom(t *testing.T, steps []printerFixtureStep) []byte {
	t.Helper()
	var instance, pcid []byte
	for _, s := range steps {
		for _, out := range s.out {
			if len(out) > 10 && out[0] == 0x2f && out[6] == 0x6b && out[9] == 0x31 {
				fq, err := lu62.RequestFQPCID(out)
				if err != nil {
					t.Fatal(err)
				}
				if out[2] == 0 {
					instance = fq[2:10]
				} else {
					pcid = fq[2:10]
				}
			}
		}
	}
	return append(append(append([]byte(nil), instance...), 1, 2, 3, 4), pcid...)
}

func openTestPrinterCircuit(t *testing.T, a *App, lu string) (*websocket.Conn, []byte, string) {
	t.Helper()
	ctx := context.Background()
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, owner+"@example.test", "unused", store.Now(), "SOLNET"); err != nil {
		t.Fatal(err)
	}
	_, token, err := a.DB.CreateRouter(ctx, owner, "IBM i router")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	conn, welcome := connectTestRouterVersion(t, "ws"+strings.TrimPrefix(srv.URL, "http")+"/router/v1/ws", token, "snusnu.v2")
	routes := expectTestBody(t, conn, "routes").GetOriginRoutes()
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "SOLNET", Name: "PRTGUEST"}}},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SOLNET", Name: "S1054504"}, HostingCp: &wire.SnaName{Netid: "SOLNET", Name: "PRTGUEST"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	var routeID uint64
	for _, route := range routes.Snapshot.Routes {
		if unit := route.GetLogicalUnit(); unit != nil && unit.Lu.Name == lu {
			routeID = route.Id
		}
	}
	if routeID == 0 {
		t.Fatalf("service LU %s not advertised", lu)
	}
	source := &wire.RouteReference{RouterId: welcome.RouterId, Epoch: welcome.ConnectionEpoch, RouteId: 2, RouteGeneration: 1}
	target := &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: routes.Snapshot.Epoch, RouteId: routeID, RouteGeneration: 1}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 1, Target: target, SourceRoute: source, ReceiveAllowanceBytes: 1500, Profile: wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC}})
	result := expectTestBody(t, conn, "result").GetOpenResult()
	if !result.Accepted {
		t.Fatalf("printer open rejected: %+v", result)
	}
	return conn, result.CircuitId, owner
}

func activateTestPrinterLink(t *testing.T, conn *websocket.Conn, circuit []byte) {
	t.Helper()
	sendType1 := func(info []byte) {
		sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: circuit, Event: &wire.CircuitEvent_Type1{Type1: &wire.DlcType1{Kind: wire.Type1Kind_TYPE1_KIND_XID, Dsap: 4, Ssap: 4, PollFinal: true, Information: info}}}})
		event := expectTestBody(t, conn, "event").GetCircuitEvent()
		if event.GetType1() == nil || !event.GetType1().Response {
			t.Fatalf("missing XID response: %+v", event)
		}
	}
	sendType1(nil)
	peer, err := xid3.NewLocal("SOLNET.PRTGUEST", "PRTGUEST", [4]byte{0xff, 0xf2, 0x34, 0x56}, 1, xid3.Primary)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := peer.Bytes()
	sendType1(data)
	if err := peer.SetState(xid3.Proceeding); err != nil {
		t.Fatal(err)
	}
	data, _ = peer.Bytes()
	sendType1(data)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: circuit, Event: &wire.CircuitEvent_LinkReady{LinkReady: &wire.LinkReady{}}}})
}

// waitTestPrinterLinkUp waits until the service has taken the LinkReady
// of circuit. activateTestPrinterLink returns once it is sent; units on
// the circuit queue behind it, but a task that looks the link up from
// elsewhere (linkFor) races its handling.
func waitTestPrinterLinkUp(t *testing.T, a *App, circuit []byte) {
	t.Helper()
	id, _ := uuidString(circuit)
	eventually(t, "printer link "+id+" up", func() bool {
		a.printerService.mu.Lock()
		c := a.printerService.circuits[id]
		a.printerService.mu.Unlock()
		return c != nil && c.link.up.Load()
	})
}

// readTestPIU returns the next SNA information event, skipping the
// service's inbound credits.
func readTestPIU(t *testing.T, conn *websocket.Conn) []byte {
	t.Helper()
	for {
		envelope := readTestEnvelope(t, conn)
		if envelope.GetCircuitCredit() != nil || envelope.GetManagedCpBindings() != nil {
			continue
		}
		data := envelope.GetCircuitEvent().GetSnaInformation()
		if data == nil {
			t.Fatalf("wanted SNA information, got %T", envelope.Body)
		}
		return data
	}
}

func sendTestPIU(t *testing.T, conn *websocket.Conn, circuit, data []byte) {
	t.Helper()
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: circuit, Event: &wire.CircuitEvent_SnaInformation{SnaInformation: data}}})
}

// The production concentrator answers the captured V5R4 LLC exchange byte
// for byte and stores the spool file for the router's authenticated owner.
func TestPrinterServiceStoresCapturedSpoolFile(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	steps := loadPrinterFixture(t, "v5r4_llc_minimal.txt")
	var clock atomic.Int64
	a.printerService.rand = bytes.NewReader(printerFixtureRandom(t, steps))
	a.printerService.now = func() time.Time { return time.Unix(clock.Load(), 0).UTC() }
	conn, circuit, owner := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
	// Credit well ahead so replies are not held for router credit.
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 1 << 20}})
	for i, s := range steps {
		clock.Store(s.at.Unix())
		sendTestPIU(t, conn, circuit, s.in)
		for j, want := range s.out {
			got := readTestPIU(t, conn)
			if !bytes.Equal(got, want) {
				t.Fatalf("step %d PIU %d:\n got %x\nwant %x", i, j, got, want)
			}
		}
	}
	var jobs []store.PrintJob
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var err error
		if jobs, err = a.DB.ListPrintJobs(ctx, owner, "", 50, 0); err != nil {
			t.Fatal(err)
		}
		if len(jobs) != 0 {
			break
		}
	}
	if len(jobs) != 1 || jobs[0].ByteCount != 571 || jobs[0].DeviceName != "SNUSNU.SVC/01" ||
		jobs[0].SourceNetID != "SOLNET" || jobs[0].SourceCP != "PRTGUEST" || jobs[0].SourceLU != "S1054504" || jobs[0].Title != "" || jobs[0].Spool != nil {
		t.Fatalf("stored jobs: %+v", jobs)
	}
}

// Losing the circuit mid-file leaves no job and no partial spool behind.
func TestPrinterServiceDiscardsFileOnCircuitLoss(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	steps := loadPrinterFixture(t, "v5r4_llc_minimal.txt")
	a.printerService.rand = bytes.NewReader(printerFixtureRandom(t, steps))
	conn, circuit, owner := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 1 << 20}})
	for _, s := range steps {
		sendTestPIU(t, conn, circuit, s.in)
		for range s.out {
			readTestPIU(t, conn)
		}
		if bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x02}) {
			break // first element of the file body
		}
	}
	partials := func() []string {
		matches, _ := os.ReadDir(a.printDir)
		var names []string
		for _, entry := range matches {
			if strings.HasSuffix(entry.Name(), ".partial") {
				names = append(names, entry.Name())
			}
		}
		return names
	}
	if len(partials()) != 1 {
		t.Fatalf("partial spool files: %v", partials())
	}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: circuit}})
	for deadline := time.Now().Add(5 * time.Second); len(partials()) != 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	jobs, err := a.DB.ListPrintJobs(ctx, owner, "", 50, 0)
	if len(partials()) != 0 || err != nil || len(jobs) != 0 {
		t.Fatalf("after circuit loss: partial=%v jobs=%+v err=%v", partials(), jobs, err)
	}
}

func TestPrinterServiceAdvertisesControllerLUs(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, route := range a.hub.local.snapshot.Routes {
		if unit := route.GetLogicalUnit(); unit != nil {
			names = append(names, unit.Lu.Netid+"."+unit.Lu.Name)
		}
	}
	if strings.Join(names, ",") != "SNUSNU.PING,SNUSNU.PRINTER,SNUSNU.SVC,SNUSNU.TN5250" {
		t.Fatalf("service LUs: %v", names)
	}
}

// Over AnyNet, V5R4 binds the printer with 1536-byte inner RUs (C7/C7). The
// relay's 1496-byte BTU then FID2-segments the outer PIU that carries the
// first 1536 bytes of a 1545-byte D824 record; the record itself spans two
// outer chain elements.
func TestPrinterServiceReassemblesAnyNetSegments(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	steps := loadPrinterFixture(t, "v5r4_llc_minimal.txt")
	b7, c7 := []byte{0x07, 0xb7, 0xb7, 0}, []byte{0x07, 0xc7, 0xc7, 0}
	for i, s := range steps {
		if bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3d, 0xc1, 0x6b, 0x80, 0, 0x31}) {
			steps[i].in = bytes.Replace(s.in, b7, c7, 1)
			for j := range s.out {
				steps[i].out[j] = bytes.Replace(s.out[j], b7, c7, 1)
			}
			steps = steps[:i+1]
			break
		}
	}
	var clock atomic.Int64
	a.printerService.rand = bytes.NewReader(printerFixtureRandom(t, steps))
	a.printerService.now = func() time.Time { return time.Unix(clock.Load(), 0).UTC() }
	conn, circuit, owner := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 1 << 20}})
	expect := func(want ...[]byte) {
		t.Helper()
		for i, w := range want {
			if got := readTestPIU(t, conn); !bytes.Equal(got, w) {
				t.Fatalf("PIU %d:\n got %x\nwant %x", i, got, w)
			}
		}
	}
	for _, s := range steps {
		clock.Store(s.at.Unix())
		sendTestPIU(t, conn, circuit, s.in)
		expect(s.out...)
	}
	if !bytes.Contains(steps[len(steps)-1].out[1], c7[1:3]) {
		t.Fatal("C7/C7 BIND was not echoed")
	}
	scs := bytes.Repeat(append(bytes.Repeat([]byte{0xc1}, 63), 0x15), 24) // 24 lines of 63 characters and NL
	gds := append([]byte{0x06, 0x09, 0xd8, 0x24, 0x3c, 0xc1, 0x02, 0x91, 0}, scs...)
	first := append([]byte{0x2c, 0, 1, 2, 0, 4, 0x02, 0x91, 0}, gds[:1536]...)
	segments, err := piu.Segment(first, 1496)
	if err != nil || len(segments) != 2 {
		t.Fatalf("segments: %d %v", len(segments), err)
	}
	grant, _ := hex.DecodeString("2c0002010000830100")
	sendTestPIU(t, conn, circuit, segments[0])
	sendTestPIU(t, conn, circuit, segments[1])
	expect(grant)
	sendTestPIU(t, conn, circuit, append([]byte{0x2c, 0, 1, 2, 0, 5, 0x01, 0x91, 0x20}, gds[1536:]...))
	ipr, _ := hex.DecodeString("2c00020100050391200009d8243cc1830100")
	expect(grant, ipr)
	sendTestPIU(t, conn, circuit, []byte{0x2c, 0, 1, 2, 0, 6, 0x03, 0x91, 0x20, 0, 0x0a, 0xd8, 0x24, 0x3c, 0xc1, 0x01, 0x80, 0, 0x0c})
	response, _ := hex.DecodeString("2c00020100060391200009d8243cc1838000")
	expect(grant, response)
	jobs, err := a.DB.ListPrintJobs(ctx, owner, "", 50, 0)
	if err != nil || len(jobs) != 1 || jobs[0].ByteCount != 1537 {
		t.Fatalf("stored jobs: %+v %v", jobs, err)
	}
}
