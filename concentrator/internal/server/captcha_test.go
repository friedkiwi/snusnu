package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type fakeAssessment struct {
	status  int
	reply   map[string]any
	request map[string]any
	key     string
	path    string
}

func cloudCaptchaApp(t *testing.T, fake *fakeAssessment) *App {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.key, fake.path = r.Header.Get("X-Goog-Api-Key"), r.URL.Path
		if r.URL.Query().Has("key") {
			t.Error("API key sent in the URL")
		}
		_ = json.NewDecoder(r.Body).Decode(&fake.request)
		w.WriteHeader(fake.status)
		_ = json.NewEncoder(w).Encode(fake.reply)
	}))
	t.Cleanup(srv.Close)
	a := testApp(t)
	a.Config.CaptchaSiteKey, a.Config.CaptchaProject, a.Config.CaptchaAPIKey = "6Lsite", "my-project", "AIzaTestKey"
	a.captchaAPIOrigin = srv.URL
	return a
}

func registerWithToken(a *App, token string) *httptest.ResponseRecorder {
	return postForm(a, "/register", url.Values{"email": {"cap@example.com"}, "netid": {"CAP"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}, "g-recaptcha-response": {token}}, nil)
}

func tokenReply(valid bool, reason, host, action string) map[string]any {
	return map[string]any{"tokenProperties": map[string]any{"valid": valid, "invalidReason": reason, "hostname": host, "action": action}, "riskAnalysis": map[string]any{"score": 0.9}}
}

func TestCloudCaptchaAcceptsValidToken(t *testing.T) {
	fake := &fakeAssessment{status: 200, reply: tokenReply(true, "", "localhost", "REGISTER")}
	a := cloudCaptchaApp(t, fake)
	if w := registerWithToken(a, "tok-1"); w.Code != http.StatusSeeOther {
		t.Fatalf("valid token: %d %q", w.Code, w.Body.String())
	}
	if fake.key != "AIzaTestKey" || fake.path != "/v1/projects/my-project/assessments" {
		t.Fatalf("request key %q path %q", fake.key, fake.path)
	}
	event, _ := fake.request["event"].(map[string]any)
	if event["token"] != "tok-1" || event["siteKey"] != "6Lsite" || event["expectedAction"] != "REGISTER" {
		t.Fatalf("assessment event %v", event)
	}
}

func TestCloudCaptchaRejections(t *testing.T) {
	for name, fake := range map[string]*fakeAssessment{
		"invalid token": {status: 200, reply: tokenReply(false, "EXPIRED", "", "")},
		"other host":    {status: 200, reply: tokenReply(true, "", "evil.example", "REGISTER")},
		"other action":  {status: 200, reply: tokenReply(true, "", "localhost", "LOGIN")},
	} {
		if w := registerWithToken(cloudCaptchaApp(t, fake), "tok"); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, w.Code)
		}
	}
	fake := &fakeAssessment{status: 403, reply: map[string]any{"error": map[string]any{"status": "PERMISSION_DENIED", "message": "API key not valid"}}}
	if w := registerWithToken(cloudCaptchaApp(t, fake), "tok"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("API refusal: got %d, want 503", w.Code)
	}
	if w := registerWithToken(cloudCaptchaApp(t, &fakeAssessment{status: 200}), ""); w.Code != http.StatusBadRequest {
		t.Errorf("missing token: got %d, want 400", w.Code)
	}
}

func TestCaptchaWidgetMatchesVerification(t *testing.T) {
	a := cloudCaptchaApp(t, &fakeAssessment{status: 200})
	for path, action := range map[string]string{"/register": "REGISTER", "/password-reset": "PASSWORD_RESET"} {
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		body := rec.Body.String()
		if !strings.Contains(body, captchaCloudScript) || !strings.Contains(body, `data-action="`+action+`"`) {
			t.Errorf("%s: widget script or action missing", path)
		}
	}
	a.Config.CaptchaProject, a.Config.CaptchaAPIKey, a.Config.CaptchaSecret = "", "", "6Lsecret"
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/register", nil))
	if !strings.Contains(rec.Body.String(), captchaClassicScript) {
		t.Error("legacy secret should use the classic widget script")
	}
}

func TestCaptchaConfigCombinations(t *testing.T) {
	for _, c := range []struct {
		cfg Config
		ok  bool
	}{
		{Config{}, true},
		{Config{CaptchaSiteKey: "6L", CaptchaSecret: "6Ls"}, true},
		{Config{CaptchaSiteKey: "6L", CaptchaProject: "p", CaptchaAPIKey: "AIza"}, true},
		{Config{CaptchaSiteKey: "6L"}, false},
		{Config{CaptchaSecret: "6Ls"}, false},
		{Config{CaptchaSiteKey: "6L", CaptchaProject: "p"}, false},
		{Config{CaptchaSiteKey: "6L", CaptchaAPIKey: "AIza"}, false},
		{Config{CaptchaSiteKey: "6L", CaptchaSecret: "AIzaKey"}, false},
		{Config{CaptchaSiteKey: "6L", CaptchaSecret: "6Ls", CaptchaProject: "p", CaptchaAPIKey: "AIza"}, false},
	} {
		if err := validateCaptchaConfig(c.cfg); (err == nil) != c.ok {
			t.Errorf("%+v: err %v, want ok=%v", c.cfg, err, c.ok)
		}
	}
}

func getPage(a *App, path string) string {
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Body.String()
}

func TestVerificationPageHasNoCaptcha(t *testing.T) {
	a := cloudCaptchaApp(t, &fakeAssessment{status: 200})
	if body := getPage(a, "/verify?email=x%40example.com"); strings.Contains(body, "g-recaptcha") {
		t.Fatal("verification page shows reCAPTCHA")
	}
}

func TestLoginCaptchaOnlyAfterAFailure(t *testing.T) {
	fake := &fakeAssessment{status: 200, reply: tokenReply(true, "", "localhost", "LOGIN")}
	a := cloudCaptchaApp(t, fake)
	if strings.Contains(getPage(a, "/login"), "g-recaptcha") {
		t.Fatal("first sign-in shows reCAPTCHA")
	}
	login := func(token string) *httptest.ResponseRecorder {
		form := url.Values{"email": {"nobody@example.com"}, "password": {"wrong-password-123"}}
		if token != "" {
			form.Set("g-recaptcha-response", token)
		}
		return postForm(a, "/login", form, nil)
	}
	w := login("")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("first failed sign-in without reCAPTCHA: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `data-action="LOGIN"`) {
		t.Fatal("failed sign-in page does not ask for reCAPTCHA")
	}
	if !strings.Contains(getPage(a, "/login"), `data-action="LOGIN"`) {
		t.Fatal("sign-in page after a failure does not ask for reCAPTCHA")
	}
	w = login("")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Complete the reCAPTCHA") || !strings.Contains(w.Body.String(), "g-recaptcha") {
		t.Fatalf("sign-in after a failure without a token: %d", w.Code)
	}
	fake.reply = tokenReply(false, "EXPIRED", "", "")
	if w = login("stale"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "g-recaptcha") {
		t.Fatalf("expired token: %d", w.Code)
	}
	fake.reply = tokenReply(true, "", "localhost", "LOGIN")
	if w = login("good"); w.Code != http.StatusUnauthorized {
		t.Fatalf("valid token with a wrong password: %d", w.Code)
	}
}
