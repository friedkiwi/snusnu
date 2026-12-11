package server

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
)

// collectTestEnvelopes reads conn in the background, so a test can send
// without knowing how many replies come back. The returned function waits
// until the connection has been quiet for quiet and returns everything
// read; conn is unusable for reading afterwards.
func collectTestEnvelopes(conn *websocket.Conn) func(quiet time.Duration) []*wire.WsEnvelope {
	var mu sync.Mutex
	var out []*wire.WsEnvelope
	last := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var envelope wire.WsEnvelope
			if proto.Unmarshal(payload, &envelope) != nil {
				return
			}
			mu.Lock()
			out, last = append(out, &envelope), time.Now()
			mu.Unlock()
		}
	}()
	return func(quiet time.Duration) []*wire.WsEnvelope {
		for {
			mu.Lock()
			idle := time.Since(last)
			mu.Unlock()
			if idle >= quiet {
				break
			}
			time.Sleep(quiet / 10)
		}
		conn.SetReadDeadline(time.Now())
		<-done
		mu.Lock()
		defer mu.Unlock()
		return out
	}
}

// fileRefusedSense finds an inner negative response with sense 0812 for
// the printer station in a D824 record.
func fileRefusedSense(data []byte) bool {
	i := bytes.Index(data, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x87})
	return i >= 0 && bytes.HasPrefix(data[i+7:], []byte{8, 0x12, 0, 0})
}

func printerPartials(t *testing.T, a *App) []string {
	t.Helper()
	entries, _ := os.ReadDir(a.printDir)
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".partial") {
			names = append(names, entry.Name())
		}
	}
	return names
}

// Over quota, the native-DLC printer circuit refuses the file with a
// negative response (sense 0812) and stays up; nothing is stored.
func TestPrinterServiceRefusesFileOverQuota(t *testing.T) {
	a := testApp(t)
	a.Config.PrintQuota = PrintQuota{Bytes: 100, Jobs: PrintQuotaUnlimited}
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
	received := collectTestEnvelopes(conn)
	for _, s := range steps {
		sendTestPIU(t, conn, circuit, s.in)
		time.Sleep(5 * time.Millisecond)
	}
	refused := false
	for _, envelope := range received(time.Second) {
		if envelope.GetCircuitReset() != nil || envelope.GetCircuitClose() != nil {
			t.Fatalf("circuit ended: %v", envelope)
		}
		refused = refused || fileRefusedSense(envelope.GetCircuitEvent().GetSnaInformation())
	}
	jobs, err := a.DB.ListPrintJobs(ctx, owner, "", 50, 0)
	if !refused || err != nil || len(jobs) != 0 || len(printerPartials(t, a)) != 0 {
		t.Fatalf("refused=%t jobs=%d err=%v partials=%v", refused, len(jobs), err, printerPartials(t, a))
	}
	a.printerService.mu.Lock()
	open := len(a.printerService.circuits)
	a.printerService.mu.Unlock()
	if open != 1 {
		t.Fatalf("%d printer circuits open", open)
	}
}
