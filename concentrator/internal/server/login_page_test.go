package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLoginPageOffersRegistration(t *testing.T) {
	a := testApp(t)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `href="/register">Register a new account</a>`) {
		t.Fatalf("login page (%d) has no registration button", rec.Code)
	}
}

func TestRegistrationNeedsMatchingPasswords(t *testing.T) {
	a := testApp(t)
	w := postForm(a, "/register", url.Values{"email": {"typo@example.com"}, "netid": {"TYPO"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-passwrod"}}, nil)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "passwords do not match") {
		t.Fatalf("mismatched confirmation: %d %q", w.Code, w.Body.String())
	}
	if w = postForm(a, "/register", url.Values{"email": {"typo@example.com"}, "netid": {"TYPO"}, "password": {"a-long-test-password"}}, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("missing confirmation accepted: %d", w.Code)
	}
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/register", nil))
	if !strings.Contains(rec.Body.String(), `name="password_confirm"`) {
		t.Fatal("register page has no password confirmation field")
	}
}
