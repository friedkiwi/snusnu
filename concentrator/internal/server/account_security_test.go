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

// lockedBuffer collects log output written from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	logs := &lockedBuffer{}
	original := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(original) })
	return logs
}

// totpUser creates a verified user with TOTP enrolled and returns its ID and
// TOTP secret.
func totpUser(t *testing.T, a *App, email, password string) (string, string) {
	t.Helper()
	id, _, _ := uiUser(t, a, email, "user", password)
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "snusnu", AccountName: email})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := a.encrypt(key.Secret())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.DB.Exec(context.Background(), "UPDATE users SET totp_secret=? WHERE id=?", enc, id); err != nil {
		t.Fatal(err)
	}
	return id, key.Secret()
}

// wrongTOTP returns a six-digit code that matches no step in the current
// validation window.
func wrongTOTP(t *testing.T, secret string) string {
	t.Helper()
	for n := 0; ; n++ {
		code := fmt.Sprintf("%06d", n)
		if _, ok := matchTOTP(secret, code, time.Now()); !ok {
			if _, ok = matchTOTP(secret, code, time.Now().Add(30*time.Second)); !ok {
				return code
			}
		}
	}
}

// passwordLogin signs in with the password and returns the MFA session cookie
// and its CSRF token.
func passwordLogin(t *testing.T, a *App, email, password string) (*http.Cookie, string) {
	t.Helper()
	w := postForm(a, "/login", url.Values{"email": {email}, "password": {password}}, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mfa" {
		t.Fatalf("password login: %d %s", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	s, err := a.DB.Session(context.Background(), cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	return cookie, s.CSRF
}

func expireWindow(t *testing.T, a *App, key string) {
	t.Helper()
	if _, err := a.DB.Exec(context.Background(), "UPDATE auth_attempts SET reset_at=0 WHERE id=?", key); err != nil {
		t.Fatal(err)
	}
}

// The audit made 300 TOTP guesses across 30 password logins because each
// login's session got a fresh budget. The budget is now per user.
func TestMFABudgetSurvivesRelogin(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	password := "mfa-budget-password"
	id, secret := totpUser(t, a, "budget@example.com", password)
	wrong := wrongTOTP(t, secret)
	rejected, limited := 0, 0
	for login := 0; login < 5; login++ {
		cookie, csrf := passwordLogin(t, a, "budget@example.com", password)
		for i := 0; i < 10; i++ {
			switch w := postForm(a, "/mfa/totp", url.Values{"csrf": {csrf}, "code": {wrong}}, cookie); w.Code {
			case http.StatusUnauthorized:
				rejected++
			case http.StatusTooManyRequests:
				limited++
			default:
				t.Fatalf("wrong TOTP code: %d %s", w.Code, w.Body.String())
			}
		}
	}
	if rejected != mfaLimit || limited != 50-mfaLimit {
		t.Fatalf("codes checked across logins: %d checked, %d limited; want %d checked", rejected, limited, mfaLimit)
	}

	// Once the short window ends, the 24-hour limit locks TOTP sign-in and
	// emails the user, still across logins.
	expireWindow(t, a, mfaKey(id))
	cookie, csrf := passwordLogin(t, a, "budget@example.com", password)
	for i := 0; i < mfaDailyLimit-mfaLimit; i++ {
		if w := postForm(a, "/mfa/totp", url.Values{"csrf": {csrf}, "code": {wrong}}, cookie); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d before daily lockout: %d", mfaLimit+i+1, w.Code)
		}
	}
	if n := strings.Count(logs.String(), "snusnu sign-in locked"); n != 1 {
		t.Fatalf("lockout notices: %d\n%s", n, logs.String())
	}
	expireWindow(t, a, mfaKey(id))
	cookie, csrf = passwordLogin(t, a, "budget@example.com", password)
	good, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := postForm(a, "/mfa/totp", url.Values{"csrf": {csrf}, "code": {good}}, cookie); w.Code != http.StatusTooManyRequests {
		t.Fatalf("correct code during lockout: %d", w.Code)
	}
	expireWindow(t, a, mfaDailyKey(id))
	if w := postForm(a, "/mfa/totp", url.Values{"csrf": {csrf}, "code": {good}}, cookie); w.Code != http.StatusSeeOther {
		t.Fatalf("correct code after lockout: %d %s", w.Code, w.Body.String())
	}
	if n := strings.Count(logs.String(), "snusnu sign-in locked"); n != 1 {
		t.Fatalf("lockout notices after unlock: %d", n)
	}
}

func TestParallelTOTPAttemptsCannotExceedCap(t *testing.T) {
	a := testApp(t)
	password := "mfa-parallel-password"
	id, secret := totpUser(t, a, "parallel@example.com", password)
	wrong := wrongTOTP(t, secret)
	// Two sessions, to show that sessions share the budget as well.
	cookies, tokens := make([]*http.Cookie, 2), make([]string, 2)
	for i := range cookies {
		cookies[i], tokens[i] = passwordLogin(t, a, "parallel@example.com", password)
	}
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w := postForm(a, "/mfa/totp", url.Values{"csrf": {tokens[i%2]}, "code": {wrong}}, cookies[i%2])
			mu.Lock()
			codes[w.Code]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if codes[http.StatusUnauthorized] != mfaLimit || codes[http.StatusTooManyRequests] != 60-mfaLimit {
		t.Fatalf("parallel TOTP attempts: %v; want %d checked", codes, mfaLimit)
	}
	if n, err := a.attemptCount(context.Background(), mfaDailyKey(id)); err != nil || n != mfaLimit {
		t.Fatalf("daily count %d %v", n, err)
	}
}

func TestTOTPCodeIsAcceptedOnce(t *testing.T) {
	a := testApp(t)
	password := "mfa-replay-password"
	id, secret := totpUser(t, a, "replay@example.com", password)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cookies, tokens := make([]*http.Cookie, 3), make([]string, 3)
	for i := range cookies {
		cookies[i], tokens[i] = passwordLogin(t, a, "replay@example.com", password)
	}
	// Two sessions submit the same code at once: one gets in.
	var wg sync.WaitGroup
	results := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = postForm(a, "/mfa/totp", url.Values{"csrf": {tokens[i]}, "code": {code}}, cookies[i]).Code
		}(i)
	}
	wg.Wait()
	if !(results[0] == http.StatusSeeOther && results[1] == http.StatusUnauthorized) && !(results[1] == http.StatusSeeOther && results[0] == http.StatusUnauthorized) {
		t.Fatalf("same code in parallel: %v", results)
	}
	if w := postForm(a, "/mfa/totp", url.Values{"csrf": {tokens[2]}, "code": {code}}, cookies[2]); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed code: %d", w.Code)
	}
	// A successful code does not count towards the daily lockout.
	if n, err := a.attemptCount(context.Background(), mfaDailyKey(id)); err != nil || n != 2 {
		t.Fatalf("daily count after one success and two rejections: %d %v", n, err)
	}
}

// A successful password sign-in clears the email address's failure counter
// but not the client IP's.
func TestLoginSuccessKeepsIPFailureCount(t *testing.T) {
	a := testApp(t)
	password := "ip-counter-password"
	uiUser(t, a, "ipcount@example.com", "user", password)
	for i := 0; i < 3; i++ {
		if w := postForm(a, "/login", url.Values{"email": {"victim@example.com"}, "password": {"wrong-password-123"}}, nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("failed login: %d", w.Code)
		}
	}
	if w := postForm(a, "/login", url.Values{"email": {"ipcount@example.com"}, "password": {"wrong-password-123"}}, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("failed own login: %d", w.Code)
	}
	if w := postForm(a, "/login", url.Values{"email": {"ipcount@example.com"}, "password": {password}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("login: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/login", nil)
	ipKey, emailKey := a.loginKeys(r, "ipcount@example.com")
	ctx := context.Background()
	if n, err := a.attemptCount(ctx, ipKey); err != nil || n != 4 {
		t.Fatalf("IP failure count after a successful login: %d %v", n, err)
	}
	if n, err := a.attemptCount(ctx, emailKey); err != nil || n != 0 {
		t.Fatalf("email failure count after a successful login: %d %v", n, err)
	}
}

func TestBlocklistShowsNameNotEmail(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, cookie, _ := uiUser(t, a, "blocker@example.com", "user", "blocker-password-123")
	target, _, _ := uiUser(t, a, "private-target@example.com", "user", "target-password-123")
	unnamed, _, _ := uiUser(t, a, "unnamed-target@example.com", "user", "target-password-123")
	if _, err := a.DB.Exec(ctx, "UPDATE users SET username='quietpeer',public_email=0 WHERE id=?", target); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{target, unnamed} {
		if err := a.setBlock(ctx, owner, id, true); err != nil {
			t.Fatal(err)
		}
	}
	page := uiGet(t, a, "/blocks", cookie)
	body := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(body, "quietpeer") || !strings.Contains(body, "Snusnu user") || strings.Contains(body, "private-target@example.com") || strings.Contains(body, "unnamed-target@example.com") {
		t.Fatalf("blocklist: %d %s", page.Code, body)
	}
	_, adminCookie, _ := uiUser(t, a, "blocks-admin@example.com", "admin", "admin-password-1234")
	if page = uiGet(t, a, "/admin/blocks", adminCookie); !strings.Contains(page.Body.String(), "private-target@example.com") {
		t.Fatalf("admin blocklist lost emails: %s", page.Body.String())
	}
}

func postFormFrom(a *App, ip, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = ip + ":40000"
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

func TestDuplicateRegistrationIsIndistinguishable(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	register := func(email, netid string) *httptest.ResponseRecorder {
		return postForm(a, "/register", url.Values{"email": {email}, "netid": {netid}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}, nil)
	}
	fresh := register("taken@example.com", "TAKEN")
	if fresh.Code != http.StatusSeeOther {
		t.Fatalf("register: %d %s", fresh.Code, fresh.Body.String())
	}
	// The same address with an unused NETID, and the response for an
	// unused address, must not differ.
	duplicate := register("taken@example.com", "OTHER1")
	other := register("unused@example.com", "OTHER2")
	same := func(x, y *httptest.ResponseRecorder, ex, ey string) bool {
		return x.Code == y.Code && strings.Replace(x.Header().Get("Location"), url.QueryEscape(ex), "", 1) == strings.Replace(y.Header().Get("Location"), url.QueryEscape(ey), "", 1) && x.Body.String() == y.Body.String()
	}
	if !same(duplicate, other, "taken@example.com", "unused@example.com") || !same(duplicate, fresh, "taken@example.com", "taken@example.com") {
		t.Fatalf("duplicate registration differs: %d %q %q / %d %q %q", duplicate.Code, duplicate.Header().Get("Location"), duplicate.Body.String(), other.Code, other.Header().Get("Location"), other.Body.String())
	}
	var count int
	if err := a.DB.Row(context.Background(), "SELECT COUNT(*) FROM users WHERE email='taken@example.com'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("accounts for the address: %d %v", count, err)
	}
	if err := a.DB.Row(context.Background(), "SELECT COUNT(*) FROM users WHERE netid='OTHER1'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("duplicate registration created an account: %d %v", count, err)
	}
	// The owner is told once a day, not on every attempt.
	register("taken@example.com", "OTHER3")
	if n := strings.Count(logs.String(), "development email to taken@example.com: snusnu registration attempt"); n != 1 {
		t.Fatalf("duplicate registration notices: %d\n%s", n, logs.String())
	}
	// A taken NETID is public and may be reported.
	if w := register("netid-dup@example.com", "TAKEN"); w.Code != http.StatusConflict {
		t.Fatalf("duplicate NETID: %d", w.Code)
	}
}

func TestRegistrationAndResendAreRateLimited(t *testing.T) {
	a := testApp(t)
	captureLog(t)
	register := func(ip string, i int) int {
		return postFormFrom(a, ip, "/register", url.Values{"email": {fmt.Sprintf("rate%d@example.com", i)}, "netid": {fmt.Sprintf("RATE%d", i)}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}).Code
	}
	for i := 0; i < registerIPLimit; i++ {
		if code := register("198.51.100.1", i); code != http.StatusSeeOther {
			t.Fatalf("registration %d: %d", i, code)
		}
	}
	if code := register("198.51.100.1", registerIPLimit); code != http.StatusTooManyRequests {
		t.Fatalf("registration over the per-IP limit: %d", code)
	}
	// The global limit applies whatever the address.
	ctx := context.Background()
	if _, err := a.DB.Exec(ctx, "UPDATE auth_attempts SET count=? WHERE id=?", registerGlobalLimit, store.Hash("register-global")); err != nil {
		t.Fatal(err)
	}
	if code := register("198.51.100.2", 50); code != http.StatusTooManyRequests {
		t.Fatalf("registration over the global limit: %d", code)
	}

	resend := func(ip, email string) int {
		return postFormFrom(a, ip, "/verify/resend", url.Values{"email": {email}}).Code
	}
	for i := 0; i < resendIPLimit; i++ {
		if code := resend("198.51.100.3", fmt.Sprintf("nobody%d@example.com", i)); code != http.StatusSeeOther {
			t.Fatalf("resend %d: %d", i, code)
		}
	}
	if code := resend("198.51.100.3", "nobody-more@example.com"); code != http.StatusTooManyRequests {
		t.Fatalf("resend over the per-IP limit: %d", code)
	}
	if _, err := a.DB.Exec(ctx, "UPDATE auth_attempts SET count=? WHERE id=?", resendGlobalLimit, store.Hash("verify-resend-global")); err != nil {
		t.Fatal(err)
	}
	if code := resend("198.51.100.4", "nobody-else@example.com"); code != http.StatusTooManyRequests {
		t.Fatalf("resend over the global limit: %d", code)
	}
}

func TestUnverifiedUsersArePurged(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	now := store.Now()
	add := func(email, role string, verified, created int64) string {
		id := store.RandomUUID()
		if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,created_at) VALUES(?,?,?,?,?,?)", id, email, "unused", role, verified, created); err != nil {
			t.Fatal(err)
		}
		return id
	}
	stale := add("stale@example.com", "user", 0, now-25*3600)
	if _, err := a.DB.Exec(ctx, "INSERT INTO email_tokens(user_id,code_hash,expires_at) VALUES(?,?,?)", stale, "hash", now-24*3600); err != nil {
		t.Fatal(err)
	}
	recent := add("recent@example.com", "user", 0, now-3600)
	verified := add("verified@example.com", "user", now-48*3600, now-48*3600)
	legacy := add("legacy@example.com", "user", 0, 0)
	result, err := a.maintenance.run(ctx, "expired-records", "manual", "test")
	if err != nil || !strings.Contains(result, "1 unverified accounts") {
		t.Fatalf("expired-records: %q %v", result, err)
	}
	if _, err = a.DB.UserByID(ctx, stale); err == nil {
		t.Fatal("stale unverified account was not purged")
	}
	var tokens int
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM email_tokens WHERE user_id=?", stale).Scan(&tokens); err != nil || tokens != 0 {
		t.Fatalf("purged account's tokens: %d %v", tokens, err)
	}
	for _, id := range []string{recent, verified, legacy} {
		if _, err = a.DB.UserByID(ctx, id); err != nil {
			t.Fatalf("account %s purged: %v", id, err)
		}
	}
	// An account from before schema version 15 gets 24 hours from the
	// first purge that sees it.
	var created int64
	if err = a.DB.Row(ctx, "SELECT created_at FROM users WHERE id=?", legacy).Scan(&created); err != nil || created < now {
		t.Fatalf("legacy account creation time: %d %v", created, err)
	}
	// The address can be registered again.
	if w := postForm(a, "/register", url.Values{"email": {"stale@example.com"}, "netid": {"STALE"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("re-register: %d", w.Code)
	}
}

func TestPasswordResetCodesAreCappedPerAccount(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	uiUser(t, a, "capped@example.com", "user", "capped-password-123")
	codeRE := regexp.MustCompile(`password reset code for capped@example.com: ([0-9]{6})`)
	request := func() {
		if w := postForm(a, "/password-reset/request", url.Values{"email": {"capped@example.com"}}, nil); w.Code != http.StatusSeeOther {
			t.Fatalf("reset request: %d", w.Code)
		}
	}
	complete := func(code string) int {
		return postForm(a, "/password-reset", url.Values{"email": {"capped@example.com"}, "code": {code}, "new_password": {"a-new-long-password"}}, nil).Code
	}
	wrongFor := func(code string) string {
		if code == "000000" {
			return "000001"
		}
		return "000000"
	}
	var last string
	for round := 0; round < 2; round++ {
		request()
		matches := codeRE.FindAllStringSubmatch(logs.String(), -1)
		if len(matches) != round+1 {
			t.Fatalf("round %d codes issued: %d", round, len(matches))
		}
		last = matches[round][1]
		for i := 0; i < 5; i++ {
			if code := complete(wrongFor(last)); code != http.StatusBadRequest {
				t.Fatalf("wrong reset code: %d", code)
			}
		}
	}
	if !strings.Contains(logs.String(), "snusnu password reset locked") {
		t.Fatalf("no lockout notice: %s", logs.String())
	}
	// No further code is issued, and an issued one no longer works.
	request()
	if n := len(codeRE.FindAllStringSubmatch(logs.String(), -1)); n != 2 {
		t.Fatalf("codes issued after the cap: %d", n)
	}
	if _, err := a.DB.Exec(context.Background(), "INSERT INTO password_reset_tokens(user_id,code_hash,expires_at,attempts) SELECT id,?,?,0 FROM users WHERE email='capped@example.com'", "unused", store.Now()+600); err != nil {
		t.Fatal(err)
	}
	if code := complete(last); code != http.StatusBadRequest {
		t.Fatalf("reset code after the cap: %d", code)
	}
}

func TestVerificationCodesAreCappedPerAccount(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	ctx := context.Background()
	codeRE := regexp.MustCompile(`email verification code for vcap@example.com: ([0-9]{6})`)
	if w := postForm(a, "/register", url.Values{"email": {"vcap@example.com"}, "netid": {"VCAP"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("register: %d", w.Code)
	}
	verify := func(code string) int {
		return postForm(a, "/verify", url.Values{"email": {"vcap@example.com"}, "code": {code}}, nil).Code
	}
	var last string
	for round := 0; round < 2; round++ {
		matches := codeRE.FindAllStringSubmatch(logs.String(), -1)
		if len(matches) != round+1 {
			t.Fatalf("round %d codes issued: %d", round, len(matches))
		}
		last = matches[round][1]
		wrong := "000000"
		if last == wrong {
			wrong = "000001"
		}
		for i := 0; i < 5; i++ {
			if code := verify(wrong); code != http.StatusBadRequest {
				t.Fatalf("wrong verification code: %d", code)
			}
		}
		// Let a new code be requested at once.
		if _, err := a.DB.Exec(ctx, "UPDATE email_tokens SET expires_at=? WHERE user_id=(SELECT id FROM users WHERE email='vcap@example.com')", store.Now()+60); err != nil {
			t.Fatal(err)
		}
		if w := postForm(a, "/verify/resend", url.Values{"email": {"vcap@example.com"}}, nil); w.Code != http.StatusSeeOther {
			t.Fatalf("resend: %d", w.Code)
		}
	}
	if n := len(codeRE.FindAllStringSubmatch(logs.String(), -1)); n != 2 {
		t.Fatalf("codes issued after the cap: %d", n)
	}
	if code := verify(last); code != http.StatusBadRequest {
		t.Fatalf("verification after the cap: %d", code)
	}
	if u, err := a.DB.UserByEmail(ctx, "vcap@example.com"); err != nil || u.VerifiedAt != 0 {
		t.Fatalf("account verified after the cap: %+v %v", u, err)
	}
}

func TestPasswordResetRevokesAPIKeysNotRouterCredentials(t *testing.T) {
	a := testApp(t)
	logs := captureLog(t)
	ctx := context.Background()
	owner, cookie, session := uiUser(t, a, "keys@example.com", "user", "keys-password-1234")
	router, _, err := a.DB.CreateRouter(ctx, owner, "Gateway")
	if err != nil {
		t.Fatal(err)
	}
	addKey := func(name string) string {
		secret := store.RandomUUID()
		if _, err := a.DB.Exec(ctx, "INSERT INTO api_clients(id,user_id,name,secret_hash,created_at) VALUES(?,?,?,?,?)", store.RandomUUID(), owner, name, store.Hash(secret), store.Now()); err != nil {
			t.Fatal(err)
		}
		return secret
	}
	apiStatus := func(secret string) int {
		r := httptest.NewRequest("GET", "/api/v1/directory", nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w.Code
	}
	active := func() int {
		var n int
		if err := a.DB.Row(ctx, "SELECT COUNT(*) FROM api_clients WHERE user_id=? AND revoked_at=0", owner).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Settings lists active keys.
	secret := addKey("Nightly export")
	if page := uiGet(t, a, "/settings", cookie); !strings.Contains(page.Body.String(), "Nightly export") || !strings.Contains(page.Body.String(), `name="revoke_api_keys" id="revoke-api-keys" value="1" checked`) {
		t.Fatalf("settings page: %s", page.Body.String())
	}
	if code := apiStatus(secret); code != http.StatusOK {
		t.Fatalf("API key before change: %d", code)
	}
	// A password change without the box keeps keys; with it, revokes them.
	if w := postForm(a, "/settings/password", url.Values{"csrf": {session.CSRF}, "current_password": {"keys-password-1234"}, "new_password": {"keys-password-5678"}}, cookie); w.Code != http.StatusSeeOther || active() != 1 {
		t.Fatalf("change keeping keys: %d active=%d", w.Code, active())
	}
	if w := postForm(a, "/settings/password", url.Values{"csrf": {session.CSRF}, "current_password": {"keys-password-5678"}, "new_password": {"keys-password-9012"}, "revoke_api_keys": {"1"}}, cookie); w.Code != http.StatusSeeOther || active() != 0 {
		t.Fatalf("change revoking keys: %d active=%d", w.Code, active())
	}
	if code := apiStatus(secret); code != http.StatusUnauthorized {
		t.Fatalf("API key after change: %d", code)
	}

	// A password reset always revokes them.
	secret = addKey("Second key")
	if w := postForm(a, "/password-reset/request", url.Values{"email": {"keys@example.com"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("reset request: %d", w.Code)
	}
	code := regexp.MustCompile(`password reset code for keys@example.com: ([0-9]{6})`).FindStringSubmatch(logs.String())
	if len(code) != 2 {
		t.Fatalf("reset code missing: %s", logs.String())
	}
	if w := postForm(a, "/password-reset", url.Values{"email": {"keys@example.com"}, "code": {code[1]}, "new_password": {"keys-password-reset"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}
	if active() != 0 || apiStatus(secret) != http.StatusUnauthorized {
		t.Fatalf("API key survived password reset: active=%d", active())
	}
	var credentials int
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM router_credentials WHERE router_id=? AND revoked_at=0", router.ID).Scan(&credentials); err != nil || credentials != 1 {
		t.Fatalf("router credentials after reset: %d %v", credentials, err)
	}

	// So does an administrator's reset.
	addKey("Third key")
	if err = a.DB.AdminResetPassword(ctx, owner, "unused"); err != nil || active() != 0 {
		t.Fatalf("admin reset: active=%d %v", active(), err)
	}
}

// Users see who reset a circuit by public name; only administrators can see
// or search by email address, including in rows from before schema version 15.
func TestCircuitHistoryHidesActorAndOwnerEmails(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, cookie, _ := uiUser(t, a, "history-owner@example.com", "user", "history-password-1")
	peer, _, _ := uiUser(t, a, "history-peer@example.com", "user", "history-password-2")
	if _, err := a.DB.Exec(ctx, "UPDATE users SET username='peerperson' WHERE id=?", peer); err != nil {
		t.Fatal(err)
	}
	base := circuitHistoryRecord{SourceRouterID: store.RandomUUID(), SourceRouterName: "Owner router", SourceOwnerID: owner, TargetRouterID: store.RandomUUID(), TargetRouterName: "Peer router", TargetOwnerID: peer, Profile: snaCircuitProfile, OpenedAt: 10, ClosedAt: 20, State: "reset", CloseReason: "manual reset"}
	resolved, legacy := base, base
	resolved.ID, resolved.ActorType, resolved.ActorID = store.RandomUUID(), "user", peer
	legacy.ID, legacy.ActorType, legacy.ActorID = store.RandomUUID(), "admin", "gone-admin@example.com"
	insertCircuitHistory(t, a, resolved)
	insertCircuitHistory(t, a, legacy)

	body := uiGet(t, a, "/circuits", cookie).Body.String()
	if !strings.Contains(body, "user: peerperson") || !strings.Contains(body, "admin: former user") || strings.Contains(body, "history-peer@example.com") || strings.Contains(body, "gone-admin@example.com") {
		t.Fatalf("user circuit history: %s", body)
	}
	for _, q := range []string{"history-peer@example.com", "gone-admin", "example.com"} {
		page := circuitHistoryPage{Search: q, PageSize: 50}
		if err := a.circuitHistoryRows(ctx, owner, false, &page); err != nil || len(page.Items) != 0 {
			t.Fatalf("user search %q matched %d rows: %v", q, len(page.Items), err)
		}
	}
	page := circuitHistoryPage{Search: "peerperson", PageSize: 50}
	if err := a.circuitHistoryRows(ctx, owner, false, &page); err != nil || len(page.Items) != 2 {
		t.Fatalf("user search by username: %d %v", len(page.Items), err)
	}
	for q, want := range map[string]int{"history-peer@example.com": 2, "gone-admin": 1} {
		page := circuitHistoryPage{Search: q, PageSize: 50}
		if err := a.circuitHistoryRows(ctx, "", true, &page); err != nil || len(page.Items) != want {
			t.Fatalf("admin search %q: %d %v", q, len(page.Items), err)
		}
	}
	_, adminCookie, _ := uiUser(t, a, "history-admin@example.com", "admin", "history-password-3")
	body = uiGet(t, a, "/admin/circuits", adminCookie).Body.String()
	if !strings.Contains(body, "peerperson (history-peer@example.com)") || !strings.Contains(body, "gone-admin@example.com") {
		t.Fatalf("admin circuit history: %s", body)
	}
}
