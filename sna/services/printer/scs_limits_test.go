package printer

import (
	"runtime"
	"testing"
	"time"
)

// repeatTo fills a MaxJobBytes stream with unit, the largest file the
// controller accepts. Streams are built in memory, not kept as fixtures.
func repeatTo(prefix, unit []byte) []byte {
	data := make([]byte, 0, MaxJobBytes)
	data = append(data, prefix...)
	for len(data)+len(unit) <= MaxJobBytes {
		data = append(data, unit...)
	}
	return data
}

// worstCaseStreams are 32 MiB streams aimed at the renderer's per-byte
// costs: format orders on an empty page (each once reallocated the page),
// page sizes alternating as the page fills, a full grid of cells, and one
// cell overwritten forever.
func worstCaseStreams() map[string][]byte {
	fullRow := append([]byte{0x34, 0xc0, 0x01}, make([]byte, 255)...)
	for i := 3; i < len(fullRow); i++ {
		fullRow[i] = 0xc1
	}
	fullRow = append(fullRow, 0x15)
	return map[string][]byte{
		"SHF orders on an empty page":    repeatTo(nil, []byte{0x2b, 0xc1, 0x02, 0x64, 0x2b, 0xc1, 0x02, 0x65}),
		"SVF and SPPS orders":            repeatTo(nil, []byte{0x2b, 0xc2, 0x02, 0x40, 0x2b, 0xd2, 0x06, 0x40, 0x2f, 0xd0, 0x3d, 0xe0, 0x2b, 0xc2, 0x02, 0x41}),
		"format orders between text":     repeatTo(nil, []byte{0x2b, 0xc1, 0x02, 0x64, 0xc1, 0x2b, 0xc1, 0x02, 0x65, 0x0c}),
		"full 255x255 pages":             repeatTo([]byte{0x2b, 0xc1, 0x02, 0xff, 0x2b, 0xc2, 0x02, 0xff}, fullRow),
		"one cell overwritten":           repeatTo(nil, []byte{0x0d, 0xc1}),
		"positioning without characters": repeatTo(nil, []byte{0x34, 0xc4, 0x01, 0x34, 0xc0, 0x01}),
	}
}

// allocatedBy reports the bytes the Go heap allocated while f ran.
func allocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestRenderWorstCaseStreamsAreBounded proves that no 32 MiB stream makes
// the renderer do more than linear work. It measures allocation, which does
// not depend on machine speed: a stream may allocate at most its page image
// (MaxCells one-byte cells) plus a fixed allowance for page headers and
// lines, and format orders on an empty page allocate almost nothing. The
// quadratic renderer this replaces allocated a new row table for each
// order, tens of gigabytes for these streams.
func TestRenderWorstCaseStreamsAreBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("renders 32 MiB streams")
	}
	const fixed = 8 << 20
	for name, data := range worstCaseStreams() {
		if allocated := allocatedBy(func() { RenderSCS(data) }); allocated > MaxCells+fixed {
			t.Errorf("%s: allocated %d bytes", name, allocated)
		}
	}
	data := worstCaseStreams()["SHF orders on an empty page"]
	var err error
	if allocated := allocatedBy(func() { _, err = RenderSCS(data) }); allocated > 1<<20 {
		t.Errorf("format orders allocated %d bytes", allocated)
	}
	if err == nil {
		t.Error("a stream of 4 million format orders rendered")
	}
}

// TestRenderWorstCaseStreamsAreFast is a coarse wall-clock guard against a
// return of the quadratic renderer (seconds per stream). The budget is
// generous for shared CI machines; BenchmarkRenderWorstCase gives the real
// numbers (tens of milliseconds). The race detector slows rendering several
// times over, so the check is skipped under it; the allocation test above
// still applies.
func TestRenderWorstCaseStreamsAreFast(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("timing check skipped in -short mode and under the race detector")
	}
	for name, data := range worstCaseStreams() {
		start := time.Now()
		RenderSCS(data)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("%s: %v", name, elapsed)
		}
	}
}

func TestRenderFormatOrderLimit(t *testing.T) {
	ok := repeatTo(nil, []byte{0x2b, 0xc1, 0x02, 0x64})[:4*MaxFormatOrders]
	pages, err := RenderSCS(append(ok, 0xc1))
	if err != nil || len(pages) != 1 || pages[0].Width() != 100 || pages[0].Lines()[0] != "A" {
		t.Fatalf("%d orders: %v", MaxFormatOrders, err)
	}
	if _, err := RenderSCS(append(ok, 0x2b, 0xc1, 0x02, 0x64)); err == nil {
		t.Fatal("accepted more than MaxFormatOrders orders")
	}
}

func TestRenderSCSLimit(t *testing.T) {
	// Two rows of the default 132-position page.
	data := []byte{0xc1, 0x15, 0xc2}
	if _, err := RenderSCSLimit(data, 2*DefaultColumns); err != nil {
		t.Fatal(err)
	}
	if _, err := RenderSCSLimit(data, 2*DefaultColumns-1); err == nil {
		t.Fatal("cell limit not applied")
	}
}

func BenchmarkRenderWorstCase(b *testing.B) {
	for name, data := range worstCaseStreams() {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				RenderSCS(data)
			}
		})
	}
}
