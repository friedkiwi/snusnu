package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

var testPrintSCS = []byte{0x2b, 0xc1, 0x02, 80, 0x34, 0xc4, 2, 0xc1, 0xc2, 0xc3, 0x4c, 0x50, 0x0c}

// testPrintJob stores a job without separator metadata and gives it a title
// so tests can tell jobs apart.
func testPrintJob(t *testing.T, a *App, owner, title string, age time.Duration) store.PrintJob {
	t.Helper()
	source := LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}
	job, err := a.savePrintJob(context.Background(), source, "SNUPRT01", nil, testPrintSCS)
	if err != nil {
		t.Fatal(err)
	}
	job.Title = title
	if _, err = a.DB.Exec(context.Background(), "UPDATE print_jobs SET title=? WHERE id=?", title, job.ID); err != nil {
		t.Fatal(err)
	}
	if age > 0 {
		job.CreatedAt -= int64(age / time.Second)
		if _, err = a.DB.Exec(context.Background(), "UPDATE print_jobs SET created_at=? WHERE id=?", job.CreatedAt, job.ID); err != nil {
			t.Fatal(err)
		}
	}
	return job
}

func printJobStored(t *testing.T, a *App, id string) (row, file bool) {
	t.Helper()
	row, err := a.DB.PrintJobExists(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(a.printDir, id+".scs"))
	return row, err == nil
}

func TestParsePrintRetention(t *testing.T) {
	for _, tc := range []struct {
		def, max         string
		wantDef, wantMax int
		wantErr          bool
	}{
		{"", "", 30, 365, false},
		{"7", "90", 7, 90, false},
		{" 365 ", "365", 365, 365, false},
		{"-1", "-1", -1, -1, false},
		{"30", "-1", 30, -1, false},
		{"", "-1", 30, -1, false},
		{"-1", "", 0, 0, true},
		{"-1", "365", 0, 0, true},
		{"400", "365", 0, 0, true},
		{"", "10", 0, 0, true},
		{"0", "", 0, 0, true},
		{"", "0", 0, 0, true},
		{"-2", "", 0, 0, true},
		{"36501", "-1", 0, 0, true},
		{"thirty", "", 0, 0, true},
	} {
		def, max, err := ParsePrintRetention(tc.def, tc.max)
		if (err != nil) != tc.wantErr || (!tc.wantErr && (def != tc.wantDef || max != tc.wantMax)) {
			t.Errorf("ParsePrintRetention(%q,%q) = %d,%d,%v", tc.def, tc.max, def, max, err)
		}
	}
	a := testApp(t)
	if a.Config.PrintRetentionDays != DefaultPrintRetentionDays || a.Config.PrintRetentionMaxDays != DefaultPrintRetentionMaxDays {
		t.Fatalf("unset retention config: %+v", a.Config)
	}
	cfg := a.Config
	cfg.DataDir = t.TempDir()
	cfg.PrintRetentionDays, cfg.PrintRetentionMaxDays = -1, 365
	if _, err := NewApp(a.DB, cfg); err == nil {
		t.Fatal("NewApp accepted keep-forever default under a finite maximum")
	}
}

func TestPrintRetentionChoiceBounds(t *testing.T) {
	bounded := printRetentionPolicy{Default: 30, Max: 365}
	for choice, ok := range map[int]bool{0: true, 1: true, 365: true, 366: false, -1: false, -2: false} {
		if err := bounded.validateChoice(choice); (err == nil) != ok {
			t.Errorf("bounded choice %d: %v", choice, err)
		}
	}
	unlimited := printRetentionPolicy{Default: -1, Max: -1}
	for choice, ok := range map[int]bool{0: true, -1: true, 36500: true, 36501: false, -2: false} {
		if err := unlimited.validateChoice(choice); (err == nil) != ok {
			t.Errorf("unlimited choice %d: %v", choice, err)
		}
	}
	for _, tc := range []struct {
		p            printRetentionPolicy
		choice, want int
	}{
		{bounded, 0, 30}, {bounded, 10, 10}, {bounded, 1000, 365}, {bounded, -1, 365},
		{unlimited, 0, -1}, {unlimited, 1000, 1000}, {unlimited, -1, -1},
		{printRetentionPolicy{Default: 30, Max: -1}, 0, 30},
	} {
		if got := tc.p.effective(tc.choice); got != tc.want {
			t.Errorf("%+v effective(%d) = %d, want %d", tc.p, tc.choice, got, tc.want)
		}
	}

	a := testApp(t)
	id, cookie, session := uiUser(t, a, "retention@example.com", "user", "retention-password-123")
	page := uiGet(t, a, "/prints", cookie)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Prints are deleted after 30 days.") {
		t.Fatalf("default retention on Prints: %d %s", page.Code, page.Body.String())
	}
	settings := uiGet(t, a, "/settings", cookie)
	if body := settings.Body.String(); settings.Code != 200 || !strings.Contains(body, `id="print-retention"`) || !strings.Contains(body, `max="365"`) || strings.Contains(body, `value="keep"`) {
		t.Fatalf("settings retention form: %d %s", settings.Code, body)
	}
	post := func(form url.Values) int {
		form.Set("csrf", session.CSRF)
		return postForm(a, "/settings/print-retention", form, cookie).Code
	}
	for _, form := range []url.Values{
		{"retention": {"days"}, "days": {"366"}},
		{"retention": {"days"}, "days": {"0"}},
		{"retention": {"days"}, "days": {"x"}},
		{"retention": {"keep"}},
		{"retention": {"forever"}},
	} {
		if code := post(form); code != http.StatusBadRequest {
			t.Errorf("out-of-bounds choice %v: %d", form, code)
		}
	}
	if code := postForm(a, "/settings/print-retention", url.Values{"retention": {"days"}, "days": {"90"}}, cookie).Code; code != http.StatusForbidden {
		t.Fatalf("retention without CSRF: %d", code)
	}
	if code := post(url.Values{"retention": {"days"}, "days": {"90"}}); code != http.StatusSeeOther {
		t.Fatalf("save 90 days: %d", code)
	}
	if got, _ := a.DB.PrintRetention(context.Background(), id); got != 90 {
		t.Fatalf("stored retention %d", got)
	}
	if body := uiGet(t, a, "/prints", cookie).Body.String(); !strings.Contains(body, "Prints are deleted after 90 days.") {
		t.Fatalf("chosen retention on Prints: %s", body)
	}
	// The administrator lowers the maximum: the stored choice is kept but
	// clamped.
	a.Config.PrintRetentionMaxDays = 60
	if body := uiGet(t, a, "/prints", cookie).Body.String(); !strings.Contains(body, "Prints are deleted after 60 days.") {
		t.Fatalf("clamped retention on Prints: %s", body)
	}
	if body := uiGet(t, a, "/settings", cookie).Body.String(); !strings.Contains(body, "exceeds the concentrator's maximum of 60 days") {
		t.Fatalf("clamped retention in Settings: %s", body)
	}
	a.Config.PrintRetentionDays, a.Config.PrintRetentionMaxDays = -1, -1
	if code := post(url.Values{"retention": {"keep"}}); code != http.StatusSeeOther {
		t.Fatalf("keep with unlimited maximum: %d", code)
	}
	if body := uiGet(t, a, "/prints", cookie).Body.String(); !strings.Contains(body, "Prints are kept until you delete them.") {
		t.Fatalf("keep retention on Prints: %s", body)
	}
	if code := post(url.Values{"retention": {"default"}}); code != http.StatusSeeOther {
		t.Fatalf("back to default: %d", code)
	}
	if got, _ := a.DB.PrintRetention(context.Background(), id); got != 0 {
		t.Fatalf("stored default retention %d", got)
	}
}

func TestPrintRetentionPurge(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	day := 24 * time.Hour
	defaultUser, _, _ := uiUser(t, a, "default@example.com", "user", "retention-password-123")
	weekUser, _, _ := uiUser(t, a, "week@example.com", "user", "retention-password-123")
	longUser, _, _ := uiUser(t, a, "long@example.com", "user", "retention-password-123")
	keepUser, _, _ := uiUser(t, a, "keep@example.com", "user", "retention-password-123")
	for id, days := range map[string]int{weekUser: 7, longUser: 1000, keepUser: -1} {
		if err := a.DB.SetPrintRetention(ctx, id, days); err != nil {
			t.Fatal(err)
		}
	}
	defaultOld := testPrintJob(t, a, defaultUser, "Default old", 31*day)
	defaultNew := testPrintJob(t, a, defaultUser, "Default new", 29*day)
	weekOld := testPrintJob(t, a, weekUser, "Week old", 8*day)
	weekNew := testPrintJob(t, a, weekUser, "Week new", 6*day)
	// 1000 days and keep-forever were allowed before the maximum was 365;
	// both are clamped to 365 at purge time.
	longOld := testPrintJob(t, a, longUser, "Long old", 366*day)
	longNew := testPrintJob(t, a, longUser, "Long new", 364*day)
	keepOld := testPrintJob(t, a, keepUser, "Keep old", 400*day)
	// A spool file already gone does not stop its row being purged.
	missing := testPrintJob(t, a, defaultUser, "Missing file", 40*day)
	if err := os.Remove(filepath.Join(a.printDir, missing.ID+".scs")); err != nil {
		t.Fatal(err)
	}
	n, err := a.purgeExpiredPrintJobs(ctx, time.Now())
	if err != nil || n != 5 {
		t.Fatalf("purge removed %d: %v", n, err)
	}
	for _, job := range []store.PrintJob{defaultOld, weekOld, longOld, keepOld, missing} {
		if row, file := printJobStored(t, a, job.ID); row || file {
			t.Errorf("%s survived purge: row %v file %v", job.Title, row, file)
		}
	}
	for _, job := range []store.PrintJob{defaultNew, weekNew, longNew} {
		if row, file := printJobStored(t, a, job.ID); !row || !file {
			t.Errorf("%s purged early: row %v file %v", job.Title, row, file)
		}
	}

	// Default -1: users who did not choose keep everything; a user's own
	// choice still applies, and an unlimited maximum lets keep mean keep.
	a.Config.PrintRetentionDays, a.Config.PrintRetentionMaxDays = -1, -1
	ancientDefault := testPrintJob(t, a, defaultUser, "Ancient default", 5000*day)
	ancientKeep := testPrintJob(t, a, keepUser, "Ancient keep", 5000*day)
	weekOlder := testPrintJob(t, a, weekUser, "Week older", 10*day)
	if n, err = a.purgeExpiredPrintJobs(ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("unlimited purge removed %d: %v", n, err)
	}
	if row, _ := printJobStored(t, a, weekOlder.ID); row {
		t.Fatal("user's 7-day choice ignored under default -1")
	}
	for _, job := range []store.PrintJob{ancientDefault, ancientKeep, longNew} {
		if row, file := printJobStored(t, a, job.ID); !row || !file {
			t.Errorf("%s purged under -1: row %v file %v", job.Title, row, file)
		}
	}

	// The maintenance task runs the same purge. With a 30-day default and a
	// 365-day maximum restored, both 5000-day-old jobs expire.
	a.Config.PrintRetentionDays, a.Config.PrintRetentionMaxDays = 30, 365
	result, err := a.maintenance.run(ctx, "purge-expired-prints", "manual", "test")
	if err != nil || result != "Deleted 2 expired print jobs." {
		t.Fatalf("maintenance task: %q %v", result, err)
	}
	for _, job := range []store.PrintJob{ancientDefault, ancientKeep} {
		if row, file := printJobStored(t, a, job.ID); row || file {
			t.Errorf("%s survived restored limits: row %v file %v", job.Title, row, file)
		}
	}
}

func TestOrphanPrintFilesAreRemoved(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, cookie, session := uiUser(t, a, "orphans@example.com", "user", "orphan-password-123")
	kept := testPrintJob(t, a, owner, "Kept", 0)
	orphanSCS := filepath.Join(a.printDir, store.RandomUUID()+".scs")
	orphanTmp := filepath.Join(a.printDir, store.RandomUUID()+".tmp")
	// A cached PDF whose job is gone, and a PDF render's leftover file.
	orphanPDF := filepath.Join(a.printDir, store.RandomUUID()+".pdf")
	orphanPDFTmp := filepath.Join(a.printDir, store.RandomUUID()+".pdf-12345.tmp")
	orphans := []string{orphanSCS, orphanTmp, orphanPDF, orphanPDFTmp}
	unrelated := []string{filepath.Join(a.printDir, "notes.scs"), filepath.Join(a.printDir, "printer-1.partial"), filepath.Join(a.printDir, store.RandomUUID()+".pdf.bak"),
		filepath.Join(a.printDir, kept.ID+".pdf")}
	for _, path := range append(append([]string(nil), orphans...), unrelated...) {
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A running sweep leaves fresh files alone: savePrintJob may not have
	// recorded them yet.
	if n, err := a.removeOrphanPrintFiles(ctx, time.Hour); err != nil || n != 0 {
		t.Fatalf("sweep touched fresh files: %d %v", n, err)
	}
	if n, err := a.removeOrphanPrintFiles(ctx, 0); err != nil || n != len(orphans) {
		t.Fatalf("startup sweep removed %d: %v", n, err)
	}
	for _, path := range orphans {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("orphan %s survived: %v", path, err)
		}
	}
	for _, path := range unrelated {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("unrelated %s removed: %v", path, err)
		}
	}
	if row, file := printJobStored(t, a, kept.ID); !row || !file {
		t.Fatalf("recorded job removed: row %v file %v", row, file)
	}

	// Both print tasks run at startup: an orphan older than the guard and an
	// expired job go; a fresh orphan stays until a later run.
	startupOrphan := filepath.Join(a.printDir, store.RandomUUID()+".tmp")
	freshOrphan := filepath.Join(a.printDir, store.RandomUUID()+".scs")
	for _, path := range []string{startupOrphan, freshOrphan} {
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-printOrphanMinAge - time.Minute)
	if err := os.Chtimes(startupOrphan, old, old); err != nil {
		t.Fatal(err)
	}
	expired := testPrintJob(t, a, owner, "Expired at startup", 31*24*time.Hour)
	a.StartMaintenance(ctx)
	defer func() {
		shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = a.ShutdownBackground(shutdownCtx)
	}()
	waitTaskStatus(t, a, "print-orphan-files", "success")
	waitTaskStatus(t, a, "purge-expired-prints", "success")
	if _, err := os.Stat(startupOrphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup kept orphan: %v", err)
	}
	if _, err := os.Stat(freshOrphan); err != nil {
		t.Fatalf("startup removed a fresh file: %v", err)
	}
	if row, file := printJobStored(t, a, expired.ID); row || file {
		t.Fatalf("startup kept expired job: row %v file %v", row, file)
	}

	// Deleting the account cascades the rows and removes their files.
	other, _, _ := uiUser(t, a, "bystander@example.com", "user", "orphan-password-123")
	bystander := testPrintJob(t, a, other, "Bystander", 0)
	w := postForm(a, "/settings/delete", url.Values{"csrf": {session.CSRF}, "confirm": {"DELETE"}, "password": {"orphan-password-123"}}, cookie)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("delete account: %d %s", w.Code, w.Body.String())
	}
	if row, file := printJobStored(t, a, kept.ID); row || file {
		t.Fatalf("deleted user's job remains: row %v file %v", row, file)
	}
	if _, err := os.Stat(filepath.Join(a.printDir, kept.ID+".pdf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted user's cached PDF remains: %v", err)
	}
	if row, file := printJobStored(t, a, bystander.ID); !row || !file {
		t.Fatalf("other user's job removed: row %v file %v", row, file)
	}
}

func TestPrintJobReadState(t *testing.T) {
	a := testApp(t)
	owner, cookie, session := uiUser(t, a, "reader@example.com", "user", "reader-password-123")
	other, otherCookie, otherSession := uiUser(t, a, "other@example.com", "user", "reader-password-123")
	preview := testPrintJob(t, a, owner, "Preview job", 3*time.Second)
	pdf := testPrintJob(t, a, owner, "PDF job", 2*time.Second)
	scs := testPrintJob(t, a, owner, "SCS job", time.Second)
	theirs := testPrintJob(t, a, other, "Their job", 0)
	unread := func(id string) int {
		n, err := a.DB.CountUnreadPrintJobs(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	viewed := func(id string) bool {
		job, err := a.DB.PrintJobByID(context.Background(), owner, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.ViewedAt != 0
	}
	list := uiGet(t, a, "/prints", cookie).Body.String()
	if !strings.Contains(list, `<a class="nav-link" href="/prints">Prints <span class="badge rounded-pill text-bg-light">3<span class="visually-hidden"> unread</span></span></a>`) {
		t.Fatalf("nav unread count: %s", list)
	}
	if strings.Count(list, `<tr class="fw-bold">`) != 3 || strings.Count(list, `<span class="badge text-bg-primary">unread</span>`) != 3 {
		t.Fatalf("unread rows: %s", list)
	}
	// Another user cannot mark the owner's job read.
	for _, path := range []string{"/prints/" + preview.ID, "/prints/" + pdf.ID + "/pdf", "/prints/" + scs.ID + "/scs"} {
		if code := uiGet(t, a, path, otherCookie).Code; code != http.StatusNotFound {
			t.Fatalf("other user %s: %d", path, code)
		}
	}
	if unread(owner) != 3 {
		t.Fatal("other user's request marked a job read")
	}
	if page := uiGet(t, a, "/prints/"+preview.ID, cookie); page.Code != 200 || !viewed(preview.ID) || strings.Contains(page.Body.String(), "3<span class=\"visually-hidden\"> unread") {
		t.Fatalf("preview did not mark read: %d", page.Code)
	}
	if res := uiGet(t, a, "/prints/"+pdf.ID+"/pdf", cookie); res.Code != 200 || !viewed(pdf.ID) {
		t.Fatalf("PDF did not mark read: %d", res.Code)
	}
	if res := uiGet(t, a, "/prints/"+scs.ID+"/scs", cookie); res.Code != 200 || !viewed(scs.ID) {
		t.Fatalf("SCS did not mark read: %d", res.Code)
	}
	if unread(owner) != 0 || unread(other) != 1 {
		t.Fatalf("unread counts: %d %d", unread(owner), unread(other))
	}
	if list = uiGet(t, a, "/prints", cookie).Body.String(); strings.Contains(list, "fw-bold") || strings.Contains(list, "visually-hidden\"> unread") {
		t.Fatalf("read jobs still unread: %s", list)
	}

	mark := func(c *http.Cookie, csrf, action string, ids ...string) int {
		form := url.Values{"action": {action}, "id": ids, "q": {"job"}, "page": {"1"}}
		if csrf != "" {
			form.Set("csrf", csrf)
		}
		w := postForm(a, "/prints/mark", form, c)
		if w.Code == http.StatusSeeOther && w.Header().Get("Location") != "/prints?q=job" {
			t.Fatalf("mark redirect: %s", w.Header().Get("Location"))
		}
		return w.Code
	}
	if code := mark(cookie, "", "unread", preview.ID); code != http.StatusForbidden {
		t.Fatalf("mark without CSRF: %d", code)
	}
	if code := mark(cookie, session.CSRF, "unread", preview.ID, pdf.ID, theirs.ID); code != http.StatusSeeOther {
		t.Fatalf("mark unread: %d", code)
	}
	if viewed(preview.ID) || viewed(pdf.ID) || !viewed(scs.ID) || unread(owner) != 2 {
		t.Fatal("bulk unread")
	}
	// Mark the other user's job read through them, then try to flip it.
	if code := mark(otherCookie, otherSession.CSRF, "read", theirs.ID); code != http.StatusSeeOther || unread(other) != 0 {
		t.Fatalf("other user's own mark: %d", code)
	}
	if code := mark(cookie, session.CSRF, "unread", theirs.ID); code != http.StatusSeeOther || unread(other) != 0 {
		t.Fatalf("owner marked another user's job: %d", code)
	}
	if code := mark(cookie, session.CSRF, "read", preview.ID, pdf.ID); code != http.StatusSeeOther || unread(owner) != 0 {
		t.Fatalf("bulk read: %d", code)
	}
	if code := mark(cookie, session.CSRF, "read", "not-a-uuid"); code != http.StatusBadRequest {
		t.Fatalf("invalid ID: %d", code)
	}
	if code := mark(cookie, session.CSRF, "archive", preview.ID); code != http.StatusBadRequest {
		t.Fatalf("unknown action: %d", code)
	}
}

func TestPrintJobDelete(t *testing.T) {
	a := testApp(t)
	owner, cookie, session := uiUser(t, a, "deleter@example.com", "user", "deleter-password-123")
	other, otherCookie, otherSession := uiUser(t, a, "victim@example.com", "user", "deleter-password-123")
	single := testPrintJob(t, a, owner, "Single job", 0)
	bulkA := testPrintJob(t, a, owner, "Bulk A", 0)
	bulkB := testPrintJob(t, a, owner, "Bulk B", 0)
	theirs := testPrintJob(t, a, other, "Their job", 0)
	del := func(c *http.Cookie, csrf string, confirm bool, ids ...string) *bytes.Buffer {
		form := url.Values{"id": ids}
		if csrf != "" {
			form.Set("csrf", csrf)
		}
		if confirm {
			form.Set("confirm", "yes")
		}
		w := postForm(a, "/prints/delete", form, c)
		w.Body.WriteString("\ncode=" + http.StatusText(w.Code))
		return w.Body
	}

	page := joinTags(uiGet(t, a, "/prints/"+single.ID, cookie).Body.String())
	if !strings.Contains(page, `<form method="post" action="/prints/delete"><input type="hidden" name="csrf" value="`+session.CSRF+`"><input type="hidden" name="id" value="`+single.ID+`">`) {
		t.Fatalf("job page delete button: %s", page)
	}
	// The job page's button asks for confirmation first.
	body := del(cookie, session.CSRF, false, single.ID).String()
	if !strings.Contains(body, "Permanently delete 1 print job") || !strings.Contains(body, "Single job") || !strings.Contains(body, `name="confirm" value="yes"`) {
		t.Fatalf("confirmation page: %s", body)
	}
	if row, file := printJobStored(t, a, single.ID); !row || !file {
		t.Fatal("unconfirmed delete removed the job")
	}
	if body = del(cookie, "", true, single.ID).String(); !strings.Contains(body, "code=Forbidden") {
		t.Fatalf("delete without CSRF: %s", body)
	}
	if body = del(cookie, otherSession.CSRF, true, single.ID).String(); !strings.Contains(body, "code=Forbidden") {
		t.Fatalf("delete with another session's CSRF: %s", body)
	}
	if body = del(cookie, session.CSRF, true, single.ID).String(); !strings.Contains(body, "code=See Other") {
		t.Fatalf("confirmed delete: %s", body)
	}
	if row, file := printJobStored(t, a, single.ID); row || file {
		t.Fatalf("deleted job remains: row %v file %v", row, file)
	}

	// Another user's job is never shown for confirmation or deleted.
	if body = del(cookie, session.CSRF, false, theirs.ID).String(); !strings.Contains(body, "code=Not Found") || strings.Contains(body, "Their job") {
		t.Fatalf("confirmation for another user's job: %s", body)
	}
	if body = del(cookie, session.CSRF, true, theirs.ID, bulkA.ID).String(); !strings.Contains(body, "code=See Other") {
		t.Fatalf("mixed bulk delete: %s", body)
	}
	if row, file := printJobStored(t, a, theirs.ID); !row || !file {
		t.Fatal("owner deleted another user's job")
	}
	if row, file := printJobStored(t, a, bulkA.ID); row || file {
		t.Fatal("bulk delete kept a selected job")
	}
	if code := uiGet(t, a, "/prints/"+theirs.ID, otherCookie).Code; code != 200 {
		t.Fatalf("other user's job after attack: %d", code)
	}

	// Delete all read: only read jobs go.
	readJob := testPrintJob(t, a, owner, "Read job", 0)
	uiGet(t, a, "/prints/"+readJob.ID+"/scs", cookie)
	uiGet(t, a, "/prints/"+theirs.ID+"/scs", otherCookie)
	if page = uiGet(t, a, "/prints/delete-read", cookie).Body.String(); !strings.Contains(page, "Permanently delete all 1 print job you have opened") {
		t.Fatalf("delete-read page: %s", page)
	}
	if code := postForm(a, "/prints/delete-read", url.Values{"confirm": {"yes"}}, cookie).Code; code != http.StatusForbidden {
		t.Fatalf("delete-read without CSRF: %d", code)
	}
	if code := postForm(a, "/prints/delete-read", url.Values{"csrf": {session.CSRF}, "confirm": {"yes"}}, cookie).Code; code != http.StatusSeeOther {
		t.Fatalf("delete-read: %d", code)
	}
	if row, file := printJobStored(t, a, readJob.ID); row || file {
		t.Fatal("read job survived delete-read")
	}
	if row, _ := printJobStored(t, a, bulkB.ID); !row {
		t.Fatal("delete-read removed an unread job")
	}
	if row, _ := printJobStored(t, a, theirs.ID); !row {
		t.Fatal("delete-read removed another user's read job")
	}
	if code := postForm(a, "/prints/delete", url.Values{"csrf": {session.CSRF}, "confirm": {"yes"}}, cookie).Code; code != http.StatusBadRequest {
		t.Fatalf("delete with no selection: %d", code)
	}
}
