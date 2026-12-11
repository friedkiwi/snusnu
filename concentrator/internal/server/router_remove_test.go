package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func TestRemoveGatewayAsksForConfirmation(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,?,?,?)", owner, "gw@example.com", "unused", "user", store.Now(), "GWNET"); err != nil {
		t.Fatal(err)
	}
	item, _, err := a.DB.CreateRouter(ctx, owner, "Basement gateway")
	if err != nil {
		t.Fatal(err)
	}
	token, s, err := a.DB.NewSession(ctx, owner, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	exists := func() bool {
		var n int
		if err := a.DB.Row(ctx, "SELECT COUNT(*) FROM routers WHERE id=?", item.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}

	r := httptest.NewRequest(http.MethodGet, "/routers/"+item.ID, nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `href="/routers/`+item.ID+`/remove">Remove gateway</a>`) {
		t.Fatal("gateway page does not link to the confirmation step")
	}

	r = httptest.NewRequest(http.MethodGet, "/routers/"+item.ID+"/remove", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Remove gateway Basement gateway?") || !strings.Contains(w.Body.String(), `name="confirm" value="yes"`) {
		t.Fatalf("confirmation page: %d", w.Code)
	}

	if w = postForm(a, "/routers/"+item.ID+"/delete", url.Values{"csrf": {s.CSRF}}, cookie); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routers/"+item.ID+"/remove" || !exists() {
		t.Fatalf("unconfirmed removal: %d %s, exists=%v", w.Code, w.Header().Get("Location"), exists())
	}
	if w = postForm(a, "/routers/"+item.ID+"/delete", url.Values{"csrf": {s.CSRF}, "confirm": {"yes"}}, cookie); w.Code != http.StatusSeeOther || exists() {
		t.Fatalf("confirmed removal: %d, exists=%v", w.Code, exists())
	}
}
