package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/pquerna/otp/totp"
)

// A sign-in waiting for its second factor can be abandoned: logout ends the
// pending session, and still needs the session's CSRF token.
func TestPendingMFASessionCanLogOut(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	password := "pending-logout-password"
	id, _, _ := uiUser(t, a, "pending@example.com", "user", password)
	if _, err := a.DB.Exec(ctx, "UPDATE users SET totp_secret='x' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	w := postForm(a, "/login", url.Values{"email": {"pending@example.com"}, "password": {password}}, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mfa" {
		t.Fatalf("login: %d %s", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	s, err := a.DB.Session(ctx, cookie.Value)
	if err != nil || s.State != "mfa" {
		t.Fatalf("pending session: %+v %v", s, err)
	}
	if w = postForm(a, "/logout", url.Values{"csrf": {"wrong"}}, cookie); w.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF token: %d", w.Code)
	}
	if _, err = a.DB.Session(ctx, cookie.Value); err != nil {
		t.Fatalf("session ended by a forged logout: %v", err)
	}
	w = postForm(a, "/logout", url.Values{"csrf": {s.CSRF}}, cookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("logout: %d %s", w.Code, w.Header().Get("Location"))
	}
	var n int
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM sessions WHERE id=?", s.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("pending session not revoked: %d %v", n, err)
	}
}

// Adding or removing a second factor asks for the current password unless
// the session authenticated within the recent-authentication window.
func TestSecondFactorChangesNeedRecentAuthentication(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	password := "reauth-password-1234"
	id, cookie, s := uiUser(t, a, "reauth@example.com", "user", password)
	if _, err := a.DB.Exec(ctx, "INSERT INTO passkeys(id,user_id,credential) VALUES('k1',?,'{}'),('k2',?,'{}')", id, id); err != nil {
		t.Fatal(err)
	}
	form := func(extra ...string) url.Values {
		v := url.Values{"csrf": {s.CSRF}}
		for i := 0; i+1 < len(extra); i += 2 {
			v.Set(extra[i], extra[i+1])
		}
		return v
	}
	// A session that has not authenticated recently is refused.
	for _, path := range []string{"/settings/passkey/begin", "/settings/passkey/remove", "/settings/totp/begin"} {
		if w := postForm(a, path, form("id", "k1"), cookie); w.Code != http.StatusForbidden {
			t.Fatalf("%s without password: %d %s", path, w.Code, w.Body.String())
		}
		if w := postForm(a, path, form("id", "k1", "current_password", "wrong-password-123"), cookie); w.Code != http.StatusForbidden {
			t.Fatalf("%s with wrong password: %d", path, w.Code)
		}
	}
	var count int
	if err := a.DB.Row(ctx, "SELECT COUNT(*) FROM passkeys WHERE user_id=?", id).Scan(&count); err != nil || count != 2 {
		t.Fatalf("passkeys after refused removal: %d %v", count, err)
	}
	if page := uiGet(t, a, "/settings", cookie); !strings.Contains(page.Body.String(), `name="current_password"`) || !strings.Contains(page.Body.String(), `id="passkey-password"`) {
		t.Fatalf("settings without recent authentication lacks password fields: %s", page.Body.String())
	}
	// The current password admits the change and opens the window.
	if w := postForm(a, "/settings/passkey/remove", form("id", "k1", "current_password", password), cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("remove passkey with password: %d %s", w.Code, w.Body.String())
	}
	if w := postForm(a, "/settings/passkey/begin", form(), cookie); w.Code != http.StatusOK {
		t.Fatalf("add passkey within window: %d %s", w.Code, w.Body.String())
	}
	if page := uiGet(t, a, "/settings", cookie); strings.Contains(page.Body.String(), `id="passkey-password"`) {
		t.Fatal("settings asks for the password within the window")
	}
	w := postForm(a, "/settings/totp/begin", form(), cookie)
	secret := regexp.MustCompile(`<code>([A-Z2-7]+)</code>`).FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || len(secret) != 2 {
		t.Fatalf("start TOTP within window: %d %s", w.Code, w.Body.String())
	}
	code, err := totp.GenerateCode(secret[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w = postForm(a, "/settings/totp/finish", form("code", code), cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("finish TOTP: %d %s", w.Code, w.Body.String())
	}
	// Once the window has passed, the password is needed again.
	a.recentAuth.mu.Lock()
	a.recentAuth.at[s.ID] = store.Now() - recentAuthWindow
	a.recentAuth.mu.Unlock()
	next, err := totp.GenerateCode(secret[1], time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if w = postForm(a, "/settings/totp/remove", form("code", next), cookie); w.Code != http.StatusForbidden {
		t.Fatalf("remove TOTP after window without password: %d", w.Code)
	}
	if w = postForm(a, "/settings/passkey/remove", form("id", "k2"), cookie); w.Code != http.StatusForbidden {
		t.Fatalf("remove passkey after window without password: %d", w.Code)
	}
	if w = postForm(a, "/settings/totp/remove", form("code", next, "current_password", password), cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("remove TOTP with password: %d %s", w.Code, w.Body.String())
	}
}

// Signing in counts as recent authentication, so a fresh session can add a
// passkey straight away.
func TestSignInOpensRecentAuthenticationWindow(t *testing.T) {
	a := testApp(t)
	password := "fresh-signin-password"
	uiUser(t, a, "fresh@example.com", "user", password)
	w := postForm(a, "/login", url.Values{"email": {"fresh@example.com"}, "password": {password}}, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/directory" {
		t.Fatalf("login: %d %s", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	s, err := a.DB.Session(context.Background(), cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if w = postForm(a, "/settings/passkey/begin", url.Values{"csrf": {s.CSRF}}, cookie); w.Code != http.StatusOK {
		t.Fatalf("add passkey after sign-in: %d %s", w.Code, w.Body.String())
	}
}

// Password confirmations are limited per user.
func TestReauthenticationPasswordGuessesAreLimited(t *testing.T) {
	a := testApp(t)
	password := "limited-reauth-password"
	_, cookie, s := uiUser(t, a, "guess@example.com", "user", password)
	for i := 0; i < reauthLimit; i++ {
		if w := postForm(a, "/settings/passkey/remove", url.Values{"csrf": {s.CSRF}, "id": {"x"}, "current_password": {"wrong-password-123"}}, cookie); w.Code != http.StatusForbidden {
			t.Fatalf("guess %d: %d", i, w.Code)
		}
	}
	if w := postForm(a, "/settings/passkey/remove", url.Values{"csrf": {s.CSRF}, "id": {"x"}, "current_password": {password}}, cookie); w.Code != http.StatusTooManyRequests {
		t.Fatalf("password after limit: %d", w.Code)
	}
}

// Parallel wrong passwords for one address, or for many addresses from one
// client IP, are admitted at most loginLimit times per window.
func TestParallelLoginAttemptsStayWithinLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		email  func(i int) string
		remote func(i int) string
	}{
		{"one address", func(int) string { return "target@example.com" }, func(i int) string { return fmt.Sprintf("198.51.100.%d:1234", i+1) }},
		{"one client IP", func(i int) string { return fmt.Sprintf("target%d@example.com", i) }, func(int) string { return "203.0.113.7:1234" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := testApp(t)
			const attempts = 3 * loginLimit
			codes := make(chan int, attempts)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < attempts; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					form := url.Values{"email": {tc.email(i)}, "password": {"wrong-password-123"}}
					r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.RemoteAddr = tc.remote(i)
					w := httptest.NewRecorder()
					a.Handler().ServeHTTP(w, r)
					codes <- w.Code
				}(i)
			}
			close(start)
			wg.Wait()
			close(codes)
			checked := 0
			for code := range codes {
				switch code {
				case http.StatusUnauthorized:
					checked++
				case http.StatusTooManyRequests:
				default:
					t.Fatalf("unexpected status %d", code)
				}
			}
			if checked != loginLimit {
				t.Fatalf("%d passwords checked, want %d", checked, loginLimit)
			}
		})
	}
}

// Delivery failures identify the account without logging its address.
func TestMailFailureLogsOmitAddress(t *testing.T) {
	a := testApp(t)
	a.Config.Development = false
	a.Config.SMTPFrom = "noreply@example.com"
	a.Config.SMTPAddr = "127.0.0.1:1"
	var logs bytes.Buffer
	original := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(original)
	id, _, _ := uiUser(t, a, "secret-address@example.com", "user", "mail-failure-password")
	a.notifyDuplicateRegistration("secret-address@example.com")
	if w := postForm(a, "/password-reset/request", url.Values{"email": {"secret-address@example.com"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("reset request: %d %s", w.Code, w.Body.String())
	}
	out := logs.String()
	if strings.Contains(out, "secret-address") {
		t.Fatalf("address logged: %s", out)
	}
	if !strings.Contains(out, "password reset delivery failed for user "+id) || !strings.Contains(out, "notice delivery failed for address "+a.logAddress("secret-address@example.com")) {
		t.Fatalf("delivery failures not logged: %s", out)
	}
}
