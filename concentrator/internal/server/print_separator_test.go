package server

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
)

// separatorCapture reads a V4R4 or V5R4 print file captured on 2026-11-30
// from a writer started with FILESEP(1). Each *_separator_* file arrived
// immediately before the file of the same name without "separator".
func separatorCapture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../../sna/services/printer/testdata/separator", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type separatorTest struct {
	a      *App
	owner  string
	spool  *printerCircuitSpool
	cookie *http.Cookie
}

func newSeparatorTest(t *testing.T) *separatorTest {
	t.Helper()
	a := testApp(t)
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(context.Background(), "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, owner+"@example.test", "unused", store.Now(), ""); err != nil {
		t.Fatal(err)
	}
	source := LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "SOLNET", CP: "PRTGUEST", LU: "S1054504"}
	spool := &printerCircuitSpool{a: a, source: source, device: "SNUSNU.SVC/01"}
	t.Cleanup(spool.Discard)
	token, _, err := a.DB.NewSession(context.Background(), owner, "full")
	if err != nil {
		t.Fatal(err)
	}
	return &separatorTest{a: a, owner: owner, spool: spool, cookie: &http.Cookie{Name: "snusnu_session", Value: token}}
}

// send delivers one file to the circuit spool the way the controller does:
// appended in chain elements, then committed.
func (s *separatorTest) send(t *testing.T, name string) []byte {
	t.Helper()
	data := separatorCapture(t, name)
	for rest := data; len(rest) != 0; {
		n := min(len(rest), 256)
		if err := s.spool.Append(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := s.spool.Commit(); err != nil {
		t.Fatal(err)
	}
	return data
}

func (s *separatorTest) jobs(t *testing.T) []store.PrintJob {
	t.Helper()
	jobs, err := s.a.DB.ListPrintJobs(context.Background(), s.owner, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	return jobs
}

// spoolFiles lists the print directory: only stored jobs may remain.
func (s *separatorTest) spoolFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(s.a.printDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestSeparatorPageMetadataIsAttachedToNextFile(t *testing.T) {
	s := newSeparatorTest(t)
	s.send(t, "v5r4_separator_qprtlibl.scs")
	if jobs := s.jobs(t); len(jobs) != 0 {
		t.Fatalf("separator stored as a job: %+v", jobs)
	}
	if files := s.spoolFiles(t); len(files) != 0 {
		t.Fatalf("separator left files: %v", files)
	}
	want := s.send(t, "v5r4_qprtlibl.scs")
	jobs := s.jobs(t)
	if len(jobs) != 1 {
		t.Fatalf("jobs: %+v", jobs)
	}
	job := jobs[0]
	if job.Title != "QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)" || job.Spool == nil {
		t.Fatalf("job: %+v", job)
	}
	if got := *job.Spool; got.Source != store.PrintSpoolSeparator || got.JobName != "DSP04" || got.JobUser != "QSECOFR" || got.JobNumber != "003207" ||
		got.FileName != "QPRTLIBL" || got.FileNumber != 6 || got.JobSystemName != "PRTGUEST" || got.Created != "11/30/26 14:53:23" ||
		len(got.Fields) != 11 || got.Fields[10] != (store.PrintSpoolField{Label: "Copy number", Value: "001"}) {
		t.Fatalf("metadata: %+v", got)
	}
	_, raw, err := s.a.readPrintJob(context.Background(), s.owner, job.ID)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("stored SCS is not the spool file: %d bytes, %v", len(raw), err)
	}
	if files := s.spoolFiles(t); len(files) != 1 || files[0] != job.ID+".scs" {
		t.Fatalf("print directory: %v", files)
	}
	// The separator applies to one file only.
	s.send(t, "v5r4_qsysprt.scs")
	if jobs = s.jobs(t); len(jobs) != 2 {
		t.Fatalf("second file: %+v", jobs)
	}
	for _, j := range jobs {
		if j.ID != job.ID && (j.Spool != nil || j.Title != "") {
			t.Fatalf("second file took the first file's metadata: %+v", j)
		}
	}

	// The job page and the list show the metadata, without the notice.
	page := joinTags(uiGet(t, s.a, "/prints/"+job.ID, s.cookie).Body.String())
	for _, want := range []string{
		"<h1>QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)</h1>",
		`<dt class="col-sm-2">Spool file</dt><dd class="col-sm-10"><code>QPRTLIBL</code>, file number 6</dd>`,
		`<dt class="col-sm-2">Job</dt><dd class="col-sm-10"><code>003207/QSECOFR/DSP04</code></dd>`,
		`<dt class="col-sm-2">User</dt><dd class="col-sm-10">QSECOFR</dd>`,
		`<dt class="col-sm-2">Job system</dt><dd class="col-sm-10">PRTGUEST</dd>`,
		"11/30/26 14:53:23",
		"From the IBM i separator page",
		`<th scope="row" class="fw-normal">Job system name</th><td><code>PRTGUEST</code></td>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("job page lacks %q: %s", want, page)
		}
	}
	if strings.Contains(page, "FILESEP") {
		t.Fatalf("job with metadata shows the notice: %s", page)
	}
	list := uiGet(t, s.a, "/prints?q=dsp04", s.cookie).Body.String()
	if !strings.Contains(list, "<code>QPRTLIBL</code> <span class=\"text-muted\">file 6</span>") || !strings.Contains(list, "QSECOFR<br><code>003207/QSECOFR/DSP04</code>") || strings.Contains(list, "FILESEP") {
		t.Fatalf("list: %s", list)
	}
}

func TestPrintFileWithoutSeparatorIsUntitled(t *testing.T) {
	s := newSeparatorTest(t)
	s.send(t, "v4r4_qprtlibl.scs")
	jobs := s.jobs(t)
	if len(jobs) != 1 || jobs[0].Title != "" || jobs[0].Spool != nil || jobs[0].PageCount != 1 {
		t.Fatalf("jobs: %+v", jobs)
	}
	notice := "STRPRTWTR DEV(<var>printer</var>) FILESEP(1)"
	page := uiGet(t, s.a, "/prints/"+jobs[0].ID, s.cookie).Body.String()
	if !strings.Contains(page, "<h1>Untitled print</h1>") || !strings.Contains(page, "This print has no job or spool file details.") ||
		!strings.Contains(page, notice) || !strings.Contains(page, "reply <kbd>G</kbd>") || strings.Contains(page, "Library List</h1>") {
		t.Fatalf("job page: %s", page)
	}
	list := uiGet(t, s.a, "/prints", s.cookie).Body.String()
	if !strings.Contains(list, "Some prints have no job or spool file details.") || !strings.Contains(list, notice) ||
		!strings.Contains(list, `class="fst-italic">Untitled print</a>`) || !strings.Contains(list, `<td colspan="2" class="text-muted">Unavailable</td>`) {
		t.Fatalf("list: %s", list)
	}
}

func TestSecondSeparatorReplacesUnusedOne(t *testing.T) {
	s := newSeparatorTest(t)
	s.send(t, "v4r4_separator_qprtlibl.scs")
	s.send(t, "v4r4_separator_qsysprt.scs")
	s.send(t, "v4r4_qsysprt.scs")
	jobs := s.jobs(t)
	if len(jobs) != 1 || jobs[0].Spool == nil || jobs[0].Spool.FileName != "QSYSPRT" || jobs[0].Spool.FileNumber != 3 ||
		jobs[0].Spool.Created != "" || jobs[0].Spool.JobSystemName != "" || jobs[0].Title != "QSYSPRT (job 000873/QSECOFR/DSP03, file 3)" {
		t.Fatalf("jobs: %+v %+v", jobs, jobs[0].Spool)
	}
	if files := s.spoolFiles(t); len(files) != 1 {
		t.Fatalf("print directory: %v", files)
	}
}

// Ending the circuit closes its controller, which discards the spool; a
// held separator goes with it.
func TestSeparatorIsDroppedWhenCircuitEnds(t *testing.T) {
	s := newSeparatorTest(t)
	controller, err := rws.New(rws.Config{ControllerLU: printerControllerLU, HostLU: "SOLNET.S1054504", Spool: s.spool})
	if err != nil {
		t.Fatal(err)
	}
	s.send(t, "v5r4_separator_qprtlibl.scs")
	if s.spool.spool.separator == nil {
		t.Fatal("separator not held")
	}
	controller.Close()
	if s.spool.spool.separator != nil {
		t.Fatal("separator survived the circuit")
	}
	// A later file on the device (a new circuit in practice) has no metadata.
	s.send(t, "v5r4_qprtlibl.scs")
	if jobs := s.jobs(t); len(jobs) != 1 || jobs[0].Spool != nil || jobs[0].Title != "" {
		t.Fatalf("jobs: %+v", jobs)
	}
}

func TestPrintSearchMatchesSpoolMetadata(t *testing.T) {
	s := newSeparatorTest(t)
	s.send(t, "v5r4_separator_qprtlibl.scs")
	s.send(t, "v5r4_qprtlibl.scs")
	s.send(t, "v5r4_qsysprt.scs")
	jobs := s.jobs(t)
	if len(jobs) != 2 {
		t.Fatalf("jobs: %+v", jobs)
	}
	// Clear the title so only the metadata columns can match.
	if _, err := s.a.DB.Exec(context.Background(), "UPDATE print_jobs SET title=''"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"qprtlibl", "PRTLIB", "003207/qsecofr", "003207/QSECOFR/DSP04"} {
		found, err := s.a.DB.ListPrintJobs(context.Background(), s.owner, q, 50, 0)
		if err != nil || len(found) != 1 || found[0].Spool == nil || found[0].Spool.FileName != "QPRTLIBL" {
			t.Fatalf("search %q: %+v %v", q, found, err)
		}
	}
	if found, err := s.a.DB.ListPrintJobs(context.Background(), s.owner, "qsysprt", 50, 0); err != nil || len(found) != 0 {
		t.Fatalf("search for a file without metadata: %+v %v", found, err)
	}
	if list := uiGet(t, s.a, "/prints?q=qprtlibl", s.cookie).Body.String(); !strings.Contains(list, "<code>QPRTLIBL</code>") || strings.Count(list, `name="id" value=`) != 1 {
		t.Fatalf("list search: %s", list)
	}
}

func TestPrintJobTitleFormat(t *testing.T) {
	for _, tc := range []struct {
		info printer.SeparatorInfo
		want string
	}{
		{printer.SeparatorInfo{JobName: "DSP04", User: "QSECOFR", JobNumber: "003207", FileName: "QPRTLIBL", FileNumber: "000006", CopyNumber: "001"}, "QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)"},
		{printer.SeparatorInfo{JobName: "DSP04", User: "QSECOFR", JobNumber: "003207", FileName: "QPRTLIBL", FileNumber: "0006", CopyNumber: "002"}, "QPRTLIBL (job 003207/QSECOFR/DSP04, file 6, copy 2)"},
		{printer.SeparatorInfo{FileName: "QSYSPRT"}, "QSYSPRT"},
		{printer.SeparatorInfo{JobName: "DSP04"}, "Spool file (job DSP04)"},
		// Labels in another language: kept as fields, but no title.
		{printer.SeparatorInfo{Fields: []printer.SeparatorField{{Label: "Nom du travail", Value: "DSP04"}}}, ""},
	} {
		if got := printJobTitle(printSpoolInfo(tc.info), tc.info.CopyNumber); got != tc.want {
			t.Errorf("%+v: title %q, want %q", tc.info, got, tc.want)
		}
	}
	info := printSpoolInfo(printer.SeparatorInfo{FileName: "A\x00B" + strings.Repeat("x", 100), FileNumber: "x1"})
	if strings.ContainsRune(info.FileName, 0) || len(info.FileName) != maxSeparatorText || info.FileNumber != 0 {
		t.Fatalf("unsanitised metadata: %+v", info)
	}
}
