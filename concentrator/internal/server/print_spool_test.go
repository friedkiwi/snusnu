package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
)

func TestPrintJobStorageUsesAuthenticatedOwner(t *testing.T) {
	a := testApp(t)
	owner, other := store.RandomUUID(), store.RandomUUID()
	for _, id := range []string{owner, other} {
		if _, err := a.DB.Exec(context.Background(), "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", id, id+"@example.test", "unused", store.Now(), ""); err != nil {
			t.Fatal(err)
		}
	}
	source := LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}
	// SHF selects 80 print positions; "<&" checks the preview escapes text.
	raw := []byte{0x2b, 0xc1, 0x02, 80, 0x34, 0xc4, 2, 0xc1, 0xc2, 0xc3, 0x4c, 0x50, 0x0c}
	separator := &printer.SeparatorInfo{JobName: "REPORTS", User: "GUEST", JobNumber: "000123", FileName: "QPRTRPT", FileNumber: "000002",
		Fields: []printer.SeparatorField{{Label: "Job name", Value: "REPORTS"}, {Label: "File name", Value: "QPRTRPT"}}}
	job, err := a.savePrintJob(context.Background(), source, "SNUPRT01", separator, raw)
	if err != nil {
		t.Fatal(err)
	}
	if job.OwnerID != owner || job.SourceNetID != "PEERNET" || job.SourceCP != "HOST" || job.SourceLU != "PRT1" || job.PageCount != 1 {
		t.Fatalf("job metadata: %+v", job)
	}
	stored, got, err := a.readPrintJob(context.Background(), owner, job.ID)
	if err != nil || stored.ID != job.ID || !bytes.Equal(got, raw) {
		t.Fatalf("stored job: %+v %x %v", stored, got, err)
	}
	if _, _, err := a.readPrintJob(context.Background(), other, job.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other owner read job: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.printDir, job.ID+".scs")); err != nil {
		t.Fatal(err)
	}
	jobs, err := a.DB.ListPrintJobs(context.Background(), owner, "rpt", 50, 0)
	if err != nil || len(jobs) != 1 || jobs[0].ID != job.ID {
		t.Fatalf("owner search: %+v %v", jobs, err)
	}
	jobs, err = a.DB.ListPrintJobs(context.Background(), other, "", 50, 0)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("other owner list: %+v %v", jobs, err)
	}
	ownerToken, _, err := a.DB.NewSession(context.Background(), owner, "full")
	if err != nil {
		t.Fatal(err)
	}
	otherToken, _, err := a.DB.NewSession(context.Background(), other, "full")
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie := &http.Cookie{Name: "snusnu_session", Value: ownerToken}
	otherCookie := &http.Cookie{Name: "snusnu_session", Value: otherToken}
	list := uiGet(t, a, "/prints?q=rpt", ownerCookie)
	if list.Code != 200 || !strings.Contains(list.Body.String(), "QPRTRPT (job 000123/GUEST/REPORTS, file 2)") || !strings.Contains(list.Body.String(), "PEERNET.HOST / PRT1") {
		t.Fatalf("print list: %d %s", list.Code, list.Body.String())
	}
	preview := uiGet(t, a, "/prints/"+job.ID, ownerCookie)
	if preview.Code != 200 || !strings.Contains(preview.Body.String(), "ABC") || !strings.Contains(preview.Body.String(), "Download greenbar PDF") {
		t.Fatalf("print preview: %d %s", preview.Code, preview.Body.String())
	}
	body := preview.Body.String()
	for _, want := range []string{
		`<link href="/assets/print.css" rel="stylesheet">`,
		`<figure class="greenbar">`,
		`<div class="greenbar-scroll" tabindex="0" role="region" aria-label="Page 1 of the print job">`,
		`<pre style="--cols:80;--rows:66">` + "\nABC&lt;&amp;\n</pre>",
		`(80 × 66)`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("print preview lacks %q: %s", want, body)
		}
	}
	if strings.Count(body, `class="greenbar-strip"`) != 2 || strings.Contains(body, "<script>") {
		t.Fatalf("print preview sheet markup: %s", body)
	}
	pdf := uiGet(t, a, "/prints/"+job.ID+"/pdf", ownerCookie)
	if pdf.Code != 200 || !bytes.HasPrefix(pdf.Body.Bytes(), []byte("%PDF-1.4")) {
		t.Fatalf("print PDF: %d %s", pdf.Code, pdf.Body.String())
	}
	for _, path := range []string{"/prints", "/prints/" + job.ID, "/prints/" + job.ID + "/pdf"} {
		response := uiGet(t, a, path, otherCookie)
		if strings.Contains(response.Body.String(), "QPRTRPT") || strings.Contains(response.Body.String(), "ABC") || (path != "/prints" && response.Code != 404) {
			t.Fatalf("other owner path %s: %d %s", path, response.Code, response.Body.String())
		}
	}
}

func TestPrinterSpoolPublishesOnlyAfterCompleteTurn(t *testing.T) {
	a := testApp(t)
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(context.Background(), "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, owner+"@example.test", "unused", store.Now(), ""); err != nil {
		t.Fatal(err)
	}
	source := LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}
	var spool printerSpool
	t.Cleanup(spool.close)
	first := []byte{0x34, 0xc4, 1, 0xc1}
	last := []byte{0xc2, 0xc3, 0x0c}
	if err := spool.append(a.printDir, first); err != nil {
		t.Fatal(err)
	}
	jobs, err := a.DB.ListPrintJobs(context.Background(), owner, "", 50, 0)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("incomplete spool published: %+v %v", jobs, err)
	}
	if err := spool.append(a.printDir, last); err != nil {
		t.Fatal(err)
	}
	if err := spool.finish(context.Background(), a, source, "SNUPRT01"); err != nil {
		t.Fatal(err)
	}
	jobs, err = a.DB.ListPrintJobs(context.Background(), owner, "", 50, 0)
	if err != nil || len(jobs) != 1 || jobs[0].DeviceName != "SNUPRT01" || jobs[0].SourceLU != "PRT1" {
		t.Fatalf("completed spool metadata: %+v %v", jobs, err)
	}
	_, raw, err := a.readPrintJob(context.Background(), owner, jobs[0].ID)
	if err != nil || !bytes.Equal(raw, append(first, last...)) {
		t.Fatalf("assembled spool: %x %v", raw, err)
	}
	if spool.path != "" || spool.file != nil || spool.size != 0 {
		t.Fatalf("partial spool retained: path=%q size=%d", spool.path, spool.size)
	}
}

func TestPrintJobWithoutPreviewIsStoredAndDownloadable(t *testing.T) {
	a := testApp(t)
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(context.Background(), "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, owner+"@example.test", "unused", store.Now(), ""); err != nil {
		t.Fatal(err)
	}
	source := LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}
	// A truncated multibyte control: the host accepted the file, but the
	// preview renderer cannot interpret it.
	raw := []byte{0xc1, 0x2b, 0xd2, 0x09}
	job, err := a.savePrintJob(context.Background(), source, "SNUPRT01", nil, raw)
	if err != nil {
		t.Fatalf("unrenderable file rejected: %v", err)
	}
	if job.PageCount != 0 || job.Title != "" || job.Spool != nil {
		t.Fatalf("job metadata: %+v", job)
	}
	token, _, err := a.DB.NewSession(context.Background(), owner, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	page := uiGet(t, a, "/prints/"+job.ID, cookie)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "No preview is available") || strings.Contains(page.Body.String(), "Download greenbar PDF") {
		t.Fatalf("no-preview page: %d %s", page.Code, page.Body.String())
	}
	if pdf := uiGet(t, a, "/prints/"+job.ID+"/pdf", cookie); pdf.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PDF of unrenderable file: %d", pdf.Code)
	}
	scs := uiGet(t, a, "/prints/"+job.ID+"/scs", cookie)
	if scs.Code != 200 || !bytes.Equal(scs.Body.Bytes(), raw) {
		t.Fatalf("raw download: %d %x", scs.Code, scs.Body.Bytes())
	}
}

// The greenbar preview is paper: a dark browser or site theme must not turn
// it into light text on dark bars (#14).
func TestGreenbarPreviewIgnoresDarkTheme(t *testing.T) {
	css, err := os.ReadFile(filepath.Join("assets", "print.css"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dark := range []string{"prefers-color-scheme", "data-bs-theme"} {
		if strings.Contains(string(css), dark) {
			t.Fatalf("print.css restyles the sheet for a dark theme (%s)", dark)
		}
	}
	if !strings.Contains(string(css), "color-scheme: light") {
		t.Fatal("print.css does not pin the sheet to a light color scheme")
	}
}
