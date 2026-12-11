package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func TestGravatarHashTrimsLowercasesAndUsesSHA256(t *testing.T) {
	// sha256("myemailaddress@example.com"), as documented by Gravatar.
	const want = "84059b07d4be67b806386c0aad8070a23f18836bbaae342275dc0a83414c32ee"
	for _, email := range []string{"myemailaddress@example.com", "  MyEmailAddress@Example.COM \n"} {
		if got := gravatarHash(email); got != want {
			t.Fatalf("gravatarHash(%q) = %s, want %s", email, got, want)
		}
	}
	got := gravatarURL(" User@Example.com", 28)
	if got != "https://gravatar.com/avatar/"+gravatarHash("user@example.com")+"?s=56&d=mp" || strings.Contains(strings.ToLower(got), "example.com/") || strings.Contains(strings.ToLower(got), "user@") {
		t.Fatalf("gravatarURL = %s", got)
	}
	if got := avatarURL("abc", "user@example.com", true, 28); got != "/profiles/abc/picture" {
		t.Fatalf("uploaded picture URL = %s", got)
	}
	img := string(avatarImg("abc", "user@example.com", false, 28))
	for _, want := range []string{`width="28"`, `height="28"`, `alt=""`, `loading="lazy"`, `referrerpolicy="no-referrer"`, "?s=56&amp;d=mp"} {
		if !strings.Contains(img, want) {
			t.Fatalf("avatar markup missing %s: %s", want, img)
		}
	}
}

func TestPagesShowGravatarWithoutEmail(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	admin, owner, viewer := store.RandomUUID(), store.RandomUUID(), store.RandomUUID()
	users := []struct{ id, email, role, netid, username string }{
		{admin, "Admin@Example.com", "admin", "ADMNET", "admin-user"},
		{owner, "  Private.Owner@Example.org ", "user", "OWNNET", "private-owner"},
		{viewer, "viewer@example.net", "user", "VIEWNET", "viewer-user"},
	}
	for _, x := range users {
		if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid,username) VALUES(?,?,?,?,?,?,?)", x.id, x.email, "unused", x.role, store.Now(), x.netid, x.username); err != nil {
			t.Fatal(err)
		}
	}
	for _, blocker := range []string{admin, viewer} {
		if err := a.DB.SetBlock(ctx, blocker, owner, true); err != nil {
			t.Fatal(err)
		}
	}
	routerID := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO routers(id,owner_id,display_name,created_at) VALUES(?,?,?,?)", routerID, owner, "Owner gateway", store.Now()); err != nil {
		t.Fatal(err)
	}
	epoch, err := a.DB.BeginRouterEpoch(ctx, routerID, "192.0.2.30")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.DB.ReplaceRouterSnapshot(ctx, routerID, epoch, 1, []store.RouteExport{{ID: 1, Generation: 1, Kind: "CP", NetID: "OWNNET", Name: "OWNCP"}}); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.DB.NewSession(ctx, admin, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	viewerToken, _, err := a.DB.NewSession(ctx, viewer, "full")
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie := &http.Cookie{Name: "snusnu_session", Value: viewerToken}
	adminAvatar := "https://gravatar.com/avatar/" + gravatarHash("admin@example.com")
	ownerAvatar := "https://gravatar.com/avatar/" + gravatarHash("private.owner@example.org")
	getAs := func(c *http.Cookie, path string) string {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(c)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	get := func(path string) string { t.Helper(); return getAs(cookie, path) }
	navbar := adminAvatar + "?s=56&amp;d=mp"
	for path, want := range map[string][]string{
		"/dashboard":         {navbar},
		"/settings":          {navbar, adminAvatar + "?s=96&amp;d=mp", "https://gravatar.com/"},
		"/profiles/" + admin: {navbar, adminAvatar + "?s=192&amp;d=mp"},
		"/profiles/" + owner: {navbar, ownerAvatar + "?s=192&amp;d=mp"},
		"/directory":         {navbar, ownerAvatar + "?s=48&amp;d=mp"},
		"/blocks":            {navbar, ownerAvatar + "?s=48&amp;d=mp"},
		"/admin/blocks":      {navbar, adminAvatar + "?s=48&amp;d=mp", ownerAvatar + "?s=48&amp;d=mp"},
		"/admin/users":       {navbar, adminAvatar + "?s=48&amp;d=mp", ownerAvatar + "?s=48&amp;d=mp"},
	} {
		body := get(path)
		for _, x := range want {
			if !strings.Contains(body, x) {
				t.Fatalf("%s missing %s", path, x)
			}
		}
		if strings.Contains(strings.ToLower(body), "avatar/admin@") || strings.Contains(strings.ToLower(body), "avatar/private.owner@") || strings.Contains(body, "&#9786;") {
			t.Fatalf("%s leaks an address in an avatar URL or keeps the glyph", path)
		}
	}
	// The owner keeps their address private, so a regular user sees the hash
	// on their profile, the directory and the blocklist, never the address.
	for _, path := range []string{"/profiles/" + owner, "/directory", "/blocks"} {
		body := strings.ToLower(getAs(viewerCookie, path))
		if !strings.Contains(body, ownerAvatar) {
			t.Fatalf("%s misses the owner's avatar for a regular user", path)
		}
		if strings.Contains(body, "private.owner@example.org") {
			t.Fatalf("%s leaks the private address", path)
		}
	}
	// An uploaded picture takes precedence over Gravatar everywhere.
	if _, err = a.DB.Exec(ctx, "UPDATE users SET picture=?,picture_type='image/png' WHERE id=?", []byte("png"), owner); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/profiles/" + owner, "/directory", "/admin/users"} {
		body := get(path)
		if !strings.Contains(body, `src="/profiles/`+owner+`/picture"`) || strings.Contains(body, ownerAvatar) {
			t.Fatalf("%s does not prefer the uploaded picture", path)
		}
	}
}
