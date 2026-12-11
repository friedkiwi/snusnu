package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
)

type sentMail struct{ to, subject, body string }

// mailApp is a test app that believes SMTP is configured and hands every
// email to the returned channel, or fails with err when it is set.
func mailApp(t *testing.T, fail error) (*App, chan sentMail) {
	t.Helper()
	a := testApp(t)
	a.Config.SMTPAddr, a.Config.SMTPFrom = "smtp.example.net:587", "snusnu@example.net"
	sent := make(chan sentMail, 16)
	a.mailHook = func(to, subject, body string) error {
		sent <- sentMail{to, subject, body}
		return fail
	}
	return a, sent
}

func TestPrintNotifySetting(t *testing.T) {
	a, _ := mailApp(t, nil)
	id, cookie, session := uiUser(t, a, "notify@example.com", "user", "notify-password-123")
	page := uiGet(t, a, "/settings", cookie).Body.String()
	if !strings.Contains(page, `id="print-notify"`) || !strings.Contains(page, "Email me when a new print arrives") || strings.Contains(page, `id="print-notify-on" value="1" checked>`) || strings.Contains(page, "not set up to send email") {
		t.Fatalf("settings notification form: %s", page)
	}
	if on, err := a.DB.PrintNotify(context.Background(), id); err != nil || on {
		t.Fatalf("default setting: %v %v", on, err)
	}
	if code := postForm(a, "/settings/print-notify", url.Values{"notify": {"1"}}, cookie).Code; code != http.StatusForbidden {
		t.Fatalf("setting without CSRF: %d", code)
	}
	if on, _ := a.DB.PrintNotify(context.Background(), id); on {
		t.Fatal("setting changed without CSRF")
	}
	if code := postForm(a, "/settings/print-notify", url.Values{"csrf": {session.CSRF}, "notify": {"1"}}, cookie).Code; code != http.StatusSeeOther {
		t.Fatalf("turn on: %d", code)
	}
	if on, _ := a.DB.PrintNotify(context.Background(), id); !on {
		t.Fatal("setting not stored")
	}
	if page = uiGet(t, a, "/settings", cookie).Body.String(); !strings.Contains(page, `id="print-notify-on" value="1" checked>`) {
		t.Fatalf("setting not shown as on: %s", page)
	}
	if code := postForm(a, "/settings/print-notify", url.Values{"csrf": {session.CSRF}}, cookie).Code; code != http.StatusSeeOther {
		t.Fatalf("turn off: %d", code)
	}
	if on, _ := a.DB.PrintNotify(context.Background(), id); on {
		t.Fatal("setting not cleared")
	}
}

func TestPrintNotifyNeedsSMTP(t *testing.T) {
	a := testApp(t)
	id, cookie, session := uiUser(t, a, "nosmtp@example.com", "user", "nosmtp-password-123")
	page := uiGet(t, a, "/settings", cookie).Body.String()
	if !strings.Contains(page, `id="print-notify-on" value="1" disabled>`) || !strings.Contains(page, "Unavailable: this concentrator is not set up to send email.") {
		t.Fatalf("option not disabled without SMTP: %s", page)
	}
	if code := postForm(a, "/settings/print-notify", url.Values{"csrf": {session.CSRF}, "notify": {"1"}}, cookie).Code; code != http.StatusBadRequest {
		t.Fatalf("turn on without SMTP: %d", code)
	}
	if on, _ := a.DB.PrintNotify(context.Background(), id); on {
		t.Fatal("setting stored without SMTP")
	}
}

func receiveMail(t *testing.T, sent chan sentMail) sentMail {
	t.Helper()
	select {
	case m := <-sent:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no email sent")
	}
	return sentMail{}
}

func TestPrintNotifyEmail(t *testing.T) {
	a, sent := mailApp(t, nil)
	ctx := context.Background()
	id, _, _ := uiUser(t, a, "prints@example.com", "user", "prints-password-123")
	if err := a.DB.SetPrintNotify(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	router, _, err := a.DB.CreateRouter(ctx, id, "Basement gateway")
	if err != nil {
		t.Fatal(err)
	}
	source := LocalPeer{RouterID: router.ID, OwnerID: id, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}
	separator := &printer.SeparatorInfo{JobName: "DSP04", User: "QSECOFR", JobNumber: "003207", FileName: "QPRTLIBL", FileNumber: "6"}
	job, err := a.savePrintJob(ctx, source, "SNUPRT01", separator, testPrintSCS)
	if err != nil {
		t.Fatal(err)
	}
	m := receiveMail(t, sent)
	if m.to != "prints@example.com" || m.subject != "New print: QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)" {
		t.Fatalf("email header: %+v", m)
	}
	for _, want := range []string{
		"A new print is available",
		"http://localhost:8080/prints/" + job.ID,
		"Title:      QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)",
		"Spool file: QPRTLIBL (file 6)",
		"Job:        name DSP04, user QSECOFR, number 003207",
		"Source:     PEERNET.HOST / PRT1 via Basement gateway",
		"Pages:      1",
		"Size:       13 bytes",
		"Received:   " + time.Unix(job.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05 UTC"),
	} {
		if !strings.Contains(m.body, want) {
			t.Errorf("email body lacks %q:\n%s", want, m.body)
		}
	}
	t.Logf("sample email:\nSubject: %s\n\n%s", m.subject, m.body)

	// Without a separator page there is no title, spool file or job.
	if _, err = a.savePrintJob(ctx, source, "SNUPRT01", nil, testPrintSCS); err != nil {
		t.Fatal(err)
	}
	m = receiveMail(t, sent)
	if m.subject != "New print: Untitled print" || strings.Contains(m.body, "Title:") || strings.Contains(m.body, "Job:") {
		t.Fatalf("email without separator: %+v", m)
	}
}

func TestPrintNotifySkipped(t *testing.T) {
	a, sent := mailApp(t, nil)
	ctx := context.Background()
	off, _, _ := uiUser(t, a, "off@example.com", "user", "off-password-12345")
	unverified, _, _ := uiUser(t, a, "unverified@example.com", "user", "unverified-password-1")
	if err := a.DB.SetPrintNotify(ctx, unverified, true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec(ctx, "UPDATE users SET verified_at=0 WHERE id=?", unverified); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{off, unverified} {
		job := testPrintJob(t, a, owner, "", 0)
		if a.deliverPrintNotice(ctx, job) {
			t.Errorf("email sent for owner %s", owner)
		}
	}
	select {
	case m := <-sent:
		t.Fatalf("unexpected email: %+v", m)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestPrintNotifyRateLimit(t *testing.T) {
	a, sent := mailApp(t, nil)
	ctx := context.Background()
	logs := captureLog(t)
	id, _, _ := uiUser(t, a, "busy@example.com", "user", "busy-password-1234")
	other, _, _ := uiUser(t, a, "quiet@example.com", "user", "quiet-password-123")
	for _, u := range []string{id, other} {
		if err := a.DB.SetPrintNotify(ctx, u, true); err != nil {
			t.Fatal(err)
		}
	}
	job := store.PrintJob{ID: store.RandomUUID(), OwnerID: id, SourceNetID: "N", SourceCP: "C", SourceLU: "L", ByteCount: 1, CreatedAt: store.Now()}
	var got []bool
	for i := 0; i < printNoticeLimit+2; i++ {
		got = append(got, a.deliverPrintNotice(ctx, job))
	}
	for i, ok := range got {
		if ok != (i < printNoticeLimit) {
			t.Fatalf("delivery %d = %v; all %v", i, ok, got)
		}
	}
	if len(sent) != printNoticeLimit || !strings.Contains(logs.String(), "over the limit of 2 emails per minute") {
		t.Fatalf("sent %d, log %s", len(sent), logs.String())
	}
	// The limit is per user.
	job.OwnerID = other
	if !a.deliverPrintNotice(ctx, job) {
		t.Fatal("another user's email was limited")
	}
	// A new window admits email again.
	if _, err := a.DB.Exec(ctx, "UPDATE auth_attempts SET reset_at=? WHERE id=?", store.Now()-1, store.Hash("print-notice:"+id)); err != nil {
		t.Fatal(err)
	}
	job.OwnerID = id
	if !a.deliverPrintNotice(ctx, job) {
		t.Fatal("email still limited in a new window")
	}
}

func TestPrintStorageIgnoresMailFailure(t *testing.T) {
	a, sent := mailApp(t, errors.New("mail server down"))
	ctx := context.Background()
	logs := captureLog(t)
	id, _, _ := uiUser(t, a, "down@example.com", "user", "down-password-12345")
	if err := a.DB.SetPrintNotify(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	job := testPrintJob(t, a, id, "", 0)
	receiveMail(t, sent)
	if row, file := printJobStored(t, a, job.ID); !row || !file {
		t.Fatalf("print not stored after mail failure: row=%v file=%v", row, file)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "print notice delivery failed") {
		if time.Now().After(deadline) {
			t.Fatalf("mail failure not logged: %s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A mail server that never answers does not hold up storage either.
	block := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(block) }) })
	b, _ := mailApp(t, nil)
	b.mailHook = func(string, string, string) error { <-block; return nil }
	b.printNoticeQueue = 2
	owner, _, _ := uiUser(t, b, "stuck@example.com", "user", "stuck-password-1234")
	if err := b.DB.SetPrintNotify(ctx, owner, true); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 6; i++ {
			source := LocalPeer{RouterID: store.RandomUUID(), OwnerID: owner, NetID: "PEERNET", CP: "HOST", LU: "PRT1"}
			if _, err := b.savePrintJob(ctx, source, "SNUPRT01", nil, testPrintSCS); err != nil {
				t.Error(err)
				break
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("print storage waited for the mail server")
	}
	if !strings.Contains(logs.String(), "print notice queue full") {
		t.Fatalf("queue overflow not logged: %s", logs.String())
	}
	once.Do(func() { close(block) })
}
