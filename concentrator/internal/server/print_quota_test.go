package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"golang.org/x/text/encoding/charmap"
)

func TestParsePrintQuota(t *testing.T) {
	q, err := ParsePrintQuota("", "", "")
	if err != nil || q != (PrintQuota{Bytes: 1 << 30, Jobs: 10000, MinFreeBytes: 1 << 30}) {
		t.Fatalf("defaults: %+v %v", q, err)
	}
	q, err = ParsePrintQuota("512M", "-1", "0")
	if err != nil || q != (PrintQuota{Bytes: 512 << 20, Jobs: PrintQuotaUnlimited, MinFreeBytes: -1}) {
		t.Fatalf("explicit: %+v %v", q, err)
	}
	for _, tc := range []struct{ value, want string }{{"2GiB", "2147483648"}, {"10 KB", "10240"}, {"1t", "1099511627776"}, {"12345", "12345"}} {
		q, err := ParsePrintQuota(tc.value, "", "")
		if err != nil || strconv.FormatInt(q.Bytes, 10) != tc.want {
			t.Errorf("%q: %d %v", tc.value, q.Bytes, err)
		}
	}
	for _, bad := range [][3]string{{"0", "", ""}, {"-2", "", ""}, {"1X", "", ""}, {"", "0", ""}, {"", "1.5", ""}, {"", "", "-1"}, {"9999999T", "", ""}} {
		if _, err := ParsePrintQuota(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

type quotaTest struct {
	a      *App
	owner  string
	source LocalPeer
}

func newQuotaTest(t *testing.T, q PrintQuota) *quotaTest {
	t.Helper()
	a := testApp(t)
	a.Config.PrintQuota = q
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(context.Background(), "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, owner+"@example.test", "unused", store.Now(), ""); err != nil {
		t.Fatal(err)
	}
	return &quotaTest{a: a, owner: owner, source: LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}}
}

func (q *quotaTest) jobs(t *testing.T) int {
	t.Helper()
	usage, err := q.a.DB.PrintUsage(context.Background(), q.owner)
	if err != nil {
		t.Fatal(err)
	}
	return int(usage.Jobs)
}

func (q *quotaTest) partials(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(q.a.printDir, "printer-*.partial"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestPrintJobQuotaRefusesBeforeData(t *testing.T) {
	q := newQuotaTest(t, PrintQuota{Bytes: 1 << 20, Jobs: 2})
	testPrintJob(t, q.a, q.owner, "one", 0)
	var spool printerSpool
	t.Cleanup(spool.close)
	if err := spool.appendFor(q.a, q.source, testPrintSCS); err != nil {
		t.Fatalf("second job refused: %v", err)
	}
	// A second circuit of the same owner: its file would be the third job.
	var other printerSpool
	t.Cleanup(other.close)
	if err := other.appendFor(q.a, q.source, testPrintSCS); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("third concurrent job: %v", err)
	}
	if other.livePath() != "" || len(q.partials(t)) != 1 {
		t.Fatalf("refused data was written: %q %v", other.livePath(), q.partials(t))
	}
	if err := spool.finish(context.Background(), q.a, q.source, "SNUPRT01"); err != nil {
		t.Fatal(err)
	}
	if q.jobs(t) != 2 {
		t.Fatalf("%d jobs", q.jobs(t))
	}
	if err := spool.appendFor(q.a, q.source, testPrintSCS); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("job over quota: %v", err)
	}
	spool.close()
	if pending := q.a.printPending.get(q.owner); pending != (printPending{}) {
		t.Fatalf("reservation kept: %+v", pending)
	}
}

func TestPrintByteQuotaRefusesDuringAppend(t *testing.T) {
	q := newQuotaTest(t, PrintQuota{Bytes: 1000, Jobs: PrintQuotaUnlimited})
	var spool printerSpool
	t.Cleanup(spool.close)
	chunk := bytes.Repeat([]byte{0xc1}, 400)
	for i := range 2 {
		if err := spool.appendFor(q.a, q.source, chunk); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	if err := spool.appendFor(q.a, q.source, chunk); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("over quota: %v", err)
	}
	if spool.size != 800 {
		t.Fatalf("refused chunk written: %d bytes", spool.size)
	}
	// Another circuit of the same owner shares the remaining 200 bytes.
	var other printerSpool
	t.Cleanup(other.close)
	if err := other.appendFor(q.a, q.source, chunk); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("concurrent file over quota: %v", err)
	}
	if err := other.appendFor(q.a, q.source, chunk[:200]); err != nil {
		t.Fatalf("concurrent file within quota: %v", err)
	}
	other.close()
	spool.close()
	if pending := q.a.printPending.get(q.owner); pending != (printPending{}) {
		t.Fatalf("reservation kept: %+v", pending)
	}
	if len(q.partials(t)) != 0 {
		t.Fatalf("partials left: %v", q.partials(t))
	}
}

// The printer circuit's spool charges its authenticated owner from the
// first byte of each file.
func TestPrinterCircuitSpoolEnforcesQuota(t *testing.T) {
	q := newQuotaTest(t, PrintQuota{Bytes: 1000, Jobs: PrintQuotaUnlimited})
	spool := &printerCircuitSpool{a: q.a, source: q.source, device: "SNUSNU.SVC/01"}
	t.Cleanup(spool.Discard)
	if err := spool.Append(bytes.Repeat([]byte{0xc1}, 600)); err != nil {
		t.Fatal(err)
	}
	if err := spool.Commit(); err != nil {
		t.Fatal(err)
	}
	fresh := &printerCircuitSpool{a: q.a, source: q.source, device: "SNUSNU.SVC/01"}
	t.Cleanup(fresh.Discard)
	if err := fresh.Append(bytes.Repeat([]byte{0xc2}, 600)); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("new circuit's file over quota: %v", err)
	}
	fresh.Discard()
	if q.jobs(t) != 1 || len(q.partials(t)) != 0 {
		t.Fatalf("jobs %d partials %v", q.jobs(t), q.partials(t))
	}
}

// A spool appended without an owner (the QA printer probe passes only the
// directory) is still held to the quota when the file commits, and from
// then on while appending.
func TestPrintQuotaWithoutBoundOwner(t *testing.T) {
	q := newQuotaTest(t, PrintQuota{Bytes: 1000, Jobs: PrintQuotaUnlimited})
	testPrintJob(t, q.a, q.owner, "first", 0)
	var spool printerSpool
	t.Cleanup(spool.close)
	if err := spool.append(q.a.printDir, bytes.Repeat([]byte{0xc1}, 600)); err != nil {
		t.Fatal(err)
	}
	if err := spool.finish(context.Background(), q.a, q.source, "SNUPRT01"); err != nil {
		t.Fatal(err)
	}
	if err := spool.append(q.a.printDir, bytes.Repeat([]byte{0xc2}, 600)); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("bound spool over quota: %v", err)
	}
	spool.close()

	var unbound printerSpool
	t.Cleanup(unbound.close)
	if err := unbound.append(q.a.printDir, bytes.Repeat([]byte{0xc3}, 600)); err != nil {
		t.Fatal(err)
	}
	if err := unbound.finish(context.Background(), q.a, q.source, "SNUPRT01"); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("commit over quota: %v", err)
	}
	unbound.close()
	if q.jobs(t) != 2 || len(q.partials(t)) != 0 {
		t.Fatalf("jobs %d partials %v", q.jobs(t), q.partials(t))
	}
}

func TestPrintDiskFloorRefusesData(t *testing.T) {
	q := newQuotaTest(t, PrintQuota{MinFreeBytes: 1 << 20})
	saved := printDiskFreeHook
	t.Cleanup(func() { printDiskFreeHook = saved })
	free := int64(1<<20 + 100)
	printDiskFreeHook = func(string) (int64, bool) { return free, true }
	var spool printerSpool
	t.Cleanup(spool.close)
	if err := spool.appendFor(q.a, q.source, make([]byte, 100)); err != nil {
		t.Fatalf("within floor: %v", err)
	}
	if err := spool.appendFor(q.a, q.source, make([]byte, 101)); !errors.Is(err, errPrintStorageFull) {
		t.Fatalf("below floor: %v", err)
	}
	free = 1 << 30
	if err := spool.appendFor(q.a, q.source, make([]byte, 101)); err != nil {
		t.Fatalf("after space returns: %v", err)
	}
}

func TestPrintsPageShowsUsage(t *testing.T) {
	a := testApp(t)
	a.Config.PrintQuota = PrintQuota{Bytes: 2 << 20, Jobs: 1}
	owner, cookie, _ := uiUser(t, a, "usage@example.com", "user", "usage-password-123")
	page := uiGet(t, a, "/prints", cookie)
	if body := page.Body.String(); page.Code != 200 || !strings.Contains(body, "Storage: 0 bytes of 2 MiB used, 0 of 1 prints.") || strings.Contains(body, "storage is full") {
		t.Fatalf("empty usage: %d %s", page.Code, body)
	}
	testPrintJob(t, a, owner, "one", 0)
	page = uiGet(t, a, "/prints", cookie)
	if body := page.Body.String(); !strings.Contains(body, "Storage: 13 bytes of 2 MiB used, 1 of 1 prints.") || !strings.Contains(body, "Your print storage is full.") {
		t.Fatalf("full usage: %s", body)
	}
}

func TestPrintPDFIsCachedAndCounted(t *testing.T) {
	a := testApp(t)
	owner, cookie, session := uiUser(t, a, "pdfcache@example.com", "user", "pdfcache-password-123")
	job := testPrintJob(t, a, owner, "cached", 0)
	first := uiGet(t, a, "/prints/"+job.ID+"/pdf", cookie)
	if first.Code != 200 || first.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("PDF: %d %s", first.Code, first.Body.String())
	}
	checkPDFStructure(t, first.Body.Bytes())
	cached := filepath.Join(a.printDir, job.ID+".pdf")
	data, err := os.ReadFile(cached)
	if err != nil || !bytes.Equal(data, first.Body.Bytes()) {
		t.Fatalf("cached PDF: %v", err)
	}
	usage, err := a.DB.PrintUsage(context.Background(), owner)
	if err != nil || usage.Bytes != job.ByteCount+int64(len(data)) {
		t.Fatalf("usage %+v %v, PDF %d bytes", usage, err, len(data))
	}
	// The cached copy is served as is.
	if err := os.WriteFile(cached, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if again := uiGet(t, a, "/prints/"+job.ID+"/pdf", cookie); again.Code != 200 || again.Body.Len() != len(data)+1 {
		t.Fatalf("cached PDF not served: %d %d", again.Code, again.Body.Len())
	}
	// Deleting the job removes the cached PDF.
	w := postForm(a, "/prints/delete", url.Values{"csrf": {session.CSRF}, "id": {job.ID}, "confirm": {"yes"}}, cookie)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", w.Code)
	}
	if _, err := os.Stat(cached); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cached PDF kept: %v", err)
	}

	// Over the quota the PDF is served but not kept.
	small := testPrintJob(t, a, owner, "uncached", 0)
	a.Config.PrintQuota = PrintQuota{Bytes: small.ByteCount + 10}
	if pdf := uiGet(t, a, "/prints/"+small.ID+"/pdf", cookie); pdf.Code != 200 {
		t.Fatalf("PDF over quota: %d", pdf.Code)
	}
	if _, err := os.Stat(filepath.Join(a.printDir, small.ID+".pdf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PDF over quota cached: %v", err)
	}
	if entries, _ := filepath.Glob(filepath.Join(a.printDir, "*.tmp")); len(entries) != 0 {
		t.Fatalf("temporary files left: %v", entries)
	}
}

func TestPrintRenderSlotsBoundConcurrency(t *testing.T) {
	a := testApp(t)
	owner, cookie, _ := uiUser(t, a, "slots@example.com", "user", "slots-password-123")
	job := testPrintJob(t, a, owner, "busy", 0)
	saved := printRenderWait
	printRenderWait = 20 * time.Millisecond
	t.Cleanup(func() { printRenderWait = saved })
	for range printRenderSlots {
		printRenderSem <- struct{}{}
	}
	busy := uiGet(t, a, "/prints/"+job.ID, cookie)
	pdf := uiGet(t, a, "/prints/"+job.ID+"/pdf", cookie)
	for range printRenderSlots {
		<-printRenderSem
	}
	if busy.Code != http.StatusServiceUnavailable || pdf.Code != http.StatusServiceUnavailable {
		t.Fatalf("with every slot taken: preview %d, PDF %d", busy.Code, pdf.Code)
	}
	if page := uiGet(t, a, "/prints/"+job.ID, cookie); page.Code != 200 {
		t.Fatalf("after slots free: %d", page.Code)
	}
}

// ebcdicLines encodes text lines as an SCS stream, one new line each.
func ebcdicLines(t *testing.T, lines ...string) []byte {
	t.Helper()
	var out []byte
	for _, line := range lines {
		encoded, err := charmap.CodePage037.NewEncoder().Bytes([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		out = append(append(out, encoded...), 0x15)
	}
	return out
}

// A user's own short document laid out like a separator page is stored as
// a print, not withheld and used as the next print's title.
func TestUserDocumentLikeSeparatorIsStored(t *testing.T) {
	s := newSeparatorTest(t)
	document := ebcdicLines(t,
		"     *.Customer  . . . . . :   ACME",
		"     *.Order number  . . . :   12345",
		"     *.Job name  . . . . . :   PAYROLL",
		"     *.User name . . . . . :   CLERK",
		"     *.Date  . . . . . . . :   12/11/26")
	if err := s.spool.Append(document); err != nil {
		t.Fatal(err)
	}
	if err := s.spool.Commit(); err != nil {
		t.Fatal(err)
	}
	jobs := s.jobs(t)
	if len(jobs) != 1 || jobs[0].ByteCount != int64(len(document)) || jobs[0].Spool != nil || jobs[0].Title != "" {
		t.Fatalf("document not stored as an untitled job: %+v", jobs)
	}
	if s.spool.spool.separator != nil {
		t.Fatalf("document held as a separator: %+v", s.spool.spool.separator)
	}
}
