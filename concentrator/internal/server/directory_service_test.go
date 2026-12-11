package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func TestDirectoryServiceRowsHaveNoProfileLink(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	id := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid,username) VALUES(?,?,?,?,?,?,?)", id, "dir@example.com", "unused", "user", store.Now(), "DIRNET", "dir-user"); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.DB.NewSession(ctx, id, "full")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/directory", nil)
	r.AddCookie(&http.Cookie{Name: "snusnu_session", Value: token})
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "SNUSNU.SVC") || !strings.Contains(body, "snusnu service") {
		t.Fatalf("directory (%d) does not list the services as such", w.Code)
	}
	if strings.Contains(body, "/profiles/"+serviceOwnerID) {
		t.Fatal("directory links the service owner to a profile")
	}
}
