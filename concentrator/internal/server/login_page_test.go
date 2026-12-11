package server

import (
	"net/http"
	"net/http/httptest"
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
