package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// telnetUser creates a verified user with a username and a web session that
// has not authenticated recently.
func telnetUser(t *testing.T, a *App, email, username, password string) (string, *http.Cookie, store.Session) {
	t.Helper()
	id, cookie, s := uiUser(t, a, email, "user", password)
	if username != "" {
		if _, err := a.DB.Exec(context.Background(), "UPDATE users SET username=? WHERE id=?", username, id); err != nil {
			t.Fatal(err)
		}
	}
	return id, cookie, s
}

func telnetSetAt(t *testing.T, a *App, id string) int64 {
	t.Helper()
	at, err := a.DB.TelnetPasswordSetAt(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// Setting, changing and removing the Telnet password needs a recent sign-in
// or the current web password, a CSRF token, and a valid password entered
// twice.
func TestTelnetPasswordWebFlow(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	password := "web-password-telnet-1"
	id, cookie, s := telnetUser(t, a, "telnet-web@example.com", "telnetweb", password)
	form := func(extra ...string) url.Values {
		v := url.Values{"csrf": {s.CSRF}}
		for i := 0; i+1 < len(extra); i += 2 {
			v.Set(extra[i], extra[i+1])
		}
		return v
	}
	page := uiGet(t, a, "/settings", cookie).Body.String()
	for _, want := range []string{`id="telnet-password"`, "Not set.", `action="/settings/telnet-password"`, "<strong>Port 5251</strong> for TLS", "Set Telnet password"} {
		if !strings.Contains(page, want) {
			t.Fatalf("settings page lacks %q", want)
		}
	}
	// A forged form is refused.
	if w := postForm(a, "/settings/telnet-password", url.Values{"csrf": {"wrong"}, "current_password": {password}, "telnet_password": {"Secret123"}, "telnet_password_confirm": {"Secret123"}}, cookie); w.Code != http.StatusForbidden {
		t.Fatalf("without CSRF token: %d", w.Code)
	}
	// Without a recent sign-in the web password is needed.
	if w := postForm(a, "/settings/telnet-password", form("telnet_password", "Secret123", "telnet_password_confirm", "Secret123"), cookie); w.Code != http.StatusForbidden {
		t.Fatalf("without current password: %d %s", w.Code, w.Body.String())
	}
	if w := postForm(a, "/settings/telnet-password", form("current_password", "wrong-password-1234", "telnet_password", "Secret123", "telnet_password_confirm", "Secret123"), cookie); w.Code != http.StatusForbidden {
		t.Fatalf("with wrong current password: %d", w.Code)
	}
	if telnetSetAt(t, a, id) != 0 {
		t.Fatal("Telnet password set without authentication")
	}
	// The password confirms the change and opens the window; invalid
	// values are refused with a clear message.
	for _, c := range []struct{ p, confirm, want string }{
		{"short1", "short1", "8 to 20 letters"},
		{"has space 123", "has space 123", "8 to 20 letters"},
		{"Secret123", "Secret124", "do not match"},
	} {
		w := postForm(a, "/settings/telnet-password", form("current_password", password, "telnet_password", c.p, "telnet_password_confirm", c.confirm), cookie)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%q/%q: %d %s", c.p, c.confirm, w.Code, w.Body.String())
		}
	}
	// The confirmation may differ in case only.
	if w := postForm(a, "/settings/telnet-password", form("telnet_password", "Secret123", "telnet_password_confirm", "SECRET123"), cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("set within window: %d %s", w.Code, w.Body.String())
	}
	if telnetSetAt(t, a, id) == 0 {
		t.Fatal("Telnet password not set")
	}
	page = uiGet(t, a, "/settings", cookie).Body.String()
	if !strings.Contains(page, "Change Telnet password") || !strings.Contains(page, "Remove Telnet password") || strings.Contains(page, "Not set.") {
		t.Fatalf("settings page after setting: %s", page)
	}
	if w := postForm(a, "/settings/telnet-password", form("telnet_password", "Other4567", "telnet_password_confirm", "Other4567"), cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("change: %d %s", w.Code, w.Body.String())
	}
	// Once the window has passed, removal needs the password again.
	a.recentAuth.mu.Lock()
	a.recentAuth.at[s.ID] = store.Now() - recentAuthWindow
	a.recentAuth.mu.Unlock()
	if w := postForm(a, "/settings/telnet-password/remove", form(), cookie); w.Code != http.StatusForbidden {
		t.Fatalf("remove without password: %d", w.Code)
	}
	if w := postForm(a, "/settings/telnet-password/remove", url.Values{"csrf": {"wrong"}, "current_password": {password}}, cookie); w.Code != http.StatusForbidden {
		t.Fatalf("remove without CSRF token: %d", w.Code)
	}
	if telnetSetAt(t, a, id) == 0 {
		t.Fatal("Telnet password removed without authentication")
	}
	if w := postForm(a, "/settings/telnet-password/remove", form("current_password", password), cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}
	if telnetSetAt(t, a, id) != 0 {
		t.Fatal("Telnet password not removed")
	}
	if w := postForm(a, "/settings/telnet-password/remove", form(), cookie); w.Code != http.StatusBadRequest {
		t.Fatalf("remove when none is set: %d", w.Code)
	}
	out := logs.String()
	for _, want := range []string{"telnet password set for user " + id, "telnet password changed for user " + id, "telnet password removed for user " + id} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q: %s", want, out)
		}
	}
	for _, secret := range []string{"Secret123", "SECRET123", "Other4567", "OTHER4567", password} {
		if strings.Contains(out, secret) {
			t.Fatalf("log contains a password: %s", out)
		}
	}
}

// An account without a username cannot have a Telnet password.
func TestTelnetPasswordNeedsUsername(t *testing.T) {
	a := testApp(t)
	password := "web-password-telnet-2"
	id, cookie, s := telnetUser(t, a, "telnet-nouser@example.com", "", password)
	page := uiGet(t, a, "/settings", cookie).Body.String()
	if !strings.Contains(page, `href="/profile/edit">your profile</a>`) || strings.Contains(page, `action="/settings/telnet-password"`) {
		t.Fatalf("settings page without username: %s", page)
	}
	w := postForm(a, "/settings/telnet-password", url.Values{"csrf": {s.CSRF}, "current_password": {password}, "telnet_password": {"Secret123"}, "telnet_password_confirm": {"Secret123"}}, cookie)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "username") {
		t.Fatalf("set without username: %d %s", w.Code, w.Body.String())
	}
	if telnetSetAt(t, a, id) != 0 {
		t.Fatal("Telnet password set without username")
	}
}

func TestTelnetSignOn(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	ctx := context.Background()
	ip := netip.MustParseAddr("198.51.100.7")
	id, _, _ := telnetUser(t, a, "telnet-signon@example.com", "signon_user", "web-password-telnet-3")
	if err := a.DB.SetTelnetPassword(ctx, id, "Secret123"); err != nil {
		t.Fatal(err)
	}
	noTelnet, _, _ := telnetUser(t, a, "telnet-none@example.com", "no_telnet", "web-password-telnet-4")

	u, err := a.TelnetSignOn(ctx, "SIGNON_USER", "SECRET123", ip)
	if err != nil || u.ID != id {
		t.Fatalf("sign-on: %+v %v", u, err)
	}
	if u, err = a.TelnetSignOn(ctx, "signon_user  ", "secret123", ip); err != nil || u.ID != id {
		t.Fatalf("sign-on in lower case: %+v %v", u, err)
	}
	for _, c := range []struct{ user, pass string }{
		{"signon_user", "Secret124"},
		{"nobody", "Secret123"},
		{"no_telnet", "Secret123"},
		{"", "Secret123"},
		{"BAD USER!", "Secret123"},
	} {
		if _, err = a.TelnetSignOn(ctx, c.user, c.pass, ip); !errors.Is(err, ErrTelnetSignOnFailed) {
			t.Fatalf("%q/%q: %v", c.user, c.pass, err)
		}
	}
	// An unverified account cannot sign on.
	if _, err = a.DB.Exec(ctx, "UPDATE users SET verified_at=0 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if _, err = a.TelnetSignOn(ctx, "signon_user", "Secret123", ip); !errors.Is(err, ErrTelnetSignOnFailed) {
		t.Fatalf("unverified: %v", err)
	}
	out := logs.String()
	for _, want := range []string{
		"telnet sign-on succeeded for user " + id + " from 198.51.100.7",
		"telnet sign-on failed for user " + id + " from 198.51.100.7: wrong Telnet password",
		"telnet sign-on failed for an unknown user from 198.51.100.7",
		"telnet sign-on failed for user " + noTelnet + " from 198.51.100.7: no Telnet password set",
		"telnet sign-on failed for user " + id + " from 198.51.100.7: email address not verified",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q: %s", want, out)
		}
	}
	if strings.Contains(strings.ToUpper(out), "SECRET12") {
		t.Fatalf("log contains a password: %s", out)
	}
}

// Failures on the web sign-in and the Telnet sign-on count together, per
// account and per client address.
func TestTelnetSignOnSharesWebLoginLimits(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	ctx := context.Background()
	id, _, _ := telnetUser(t, a, "telnet-limit@example.com", "limit_user", "web-password-telnet-5")
	if err := a.DB.SetTelnetPassword(ctx, id, "Secret123"); err != nil {
		t.Fatal(err)
	}
	// Web failures against the account, from several addresses, lock the
	// account on the Telnet path too, even with the right password.
	for i := 0; i < loginLimit; i++ {
		w := postFormFrom(a, "203.0.113."+string(rune('1'+i%5)), "/login", url.Values{"email": {"telnet-limit@example.com"}, "password": {"wrong-password-123"}})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("web failure %d: %d", i, w.Code)
		}
	}
	if _, err := a.TelnetSignOn(ctx, "limit_user", "Secret123", netip.MustParseAddr("198.51.100.20")); !errors.Is(err, ErrTelnetSignOnLimited) {
		t.Fatalf("telnet after web failures: %v", err)
	}
	if !strings.Contains(logs.String(), "telnet sign-on refused for user "+id+" from 198.51.100.20: too many attempts") {
		t.Fatalf("limit not logged: %s", logs.String())
	}
	// Telnet failures from one address limit the web sign-in from it.
	other := netip.MustParseAddr("198.51.100.30")
	for i := 0; i < loginLimit; i++ {
		if _, err := a.TelnetSignOn(ctx, "user_"+string(rune('a'+i))+"xx", "Secret123", other); !errors.Is(err, ErrTelnetSignOnFailed) {
			t.Fatalf("telnet failure %d: %v", i, err)
		}
	}
	if _, err := a.TelnetSignOn(ctx, "limit_user", "Secret123", other); !errors.Is(err, ErrTelnetSignOnLimited) {
		t.Fatalf("telnet over address limit: %v", err)
	}
	w := postFormFrom(a, "198.51.100.30", "/login", url.Values{"email": {"someone@example.com"}, "password": {"whatever-password"}})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("web sign-in after telnet failures from the same address: %d", w.Code)
	}
	// An unknown username is limited like a known one.
	far := netip.MustParseAddr("192.0.2.99")
	for i := 0; i < loginLimit; i++ {
		a.TelnetSignOn(ctx, "ghost_user", "Secret123", netip.MustParseAddr("192.0.2."+string(rune('1'+i%9))))
	}
	if _, err := a.TelnetSignOn(ctx, "GHOST_USER", "Secret123", far); !errors.Is(err, ErrTelnetSignOnLimited) {
		t.Fatalf("unknown user over limit: %v", err)
	}
}
