package server

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// TestDirectoryGuestSignOn checks that an owner can publish a guest sign-on
// for a system their router advertises (#11), that participants see it on
// that entry's page and as a badge in the directory, not on a differently
// named LU behind it (#26), that others cannot set it, and that an empty
// user profile removes it.
func TestDirectoryGuestSignOn(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, ownerCookie, ownerSession := uiUser(t, a, "guest-owner@example.com", "user", "owner-password-123")
	_, otherCookie, otherSession := uiUser(t, a, "guest-other@example.com", "user", "other-password-123")
	if err := a.DB.UpdateProfile(ctx, owner, "guestowner", "", "", "SOLNET", false); err != nil {
		t.Fatal(err)
	}
	router, _, err := a.DB.CreateRouter(ctx, owner, "Lab gateway")
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := a.DB.BeginRouterEpoch(ctx, router.ID, "192.0.2.41")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.DB.ReplaceRouterSnapshot(ctx, router.ID, epoch, 1, []store.RouteExport{
		{ID: 1, Generation: 1, Kind: "CP", NetID: "SOLNET", Name: "SNAB"},
		{ID: 2, Generation: 1, Kind: "LU", NetID: "SOLNET", Name: "PAYROLL", HostingCPNetID: "SOLNET", HostingCPName: "SNAB", LUTypes: []string{"LU 2"}},
	}); err != nil {
		t.Fatal(err)
	}

	if page := uiGet(t, a, "/directory/CP/SOLNET/SNAB", ownerCookie).Body.String(); !strings.Contains(page, `action="/directory/guest"`) {
		t.Fatalf("owner sees no guest sign-on form: %s", page)
	}
	other := uiGet(t, a, "/directory/CP/SOLNET/SNAB", otherCookie).Body.String()
	if strings.Contains(other, `action="/directory/guest"`) || strings.Contains(other, "Guest sign-on</h2>") {
		t.Fatal("another user sees the guest form, or a guest sign-on before one is set")
	}

	form := url.Values{"netid": {"solnet"}, "name": {"snab"}, "back": {"/directory/LU/SOLNET/PAYROLL"}, "guest_user": {" guest "}, "guest_password": {"<visit>"}}
	form.Set("csrf", otherSession.CSRF)
	if w := postForm(a, "/directory/guest", form, otherCookie); w.Code != 403 {
		t.Fatalf("other user's guest sign-on: %d %s", w.Code, w.Body.String())
	}
	form.Set("csrf", ownerSession.CSRF)
	if w := postForm(a, "/directory/guest", form, ownerCookie); w.Code != 303 || w.Header().Get("Location") != "/directory/LU/SOLNET/PAYROLL" {
		t.Fatalf("guest sign-on: %d %q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}

	page := joinTags(uiGet(t, a, "/directory/CP/SOLNET/SNAB", otherCookie).Body.String())
	if !strings.Contains(page, "Guest sign-on</h2>") || !strings.Contains(page, "<code>GUEST</code>") || !strings.Contains(page, "<code>&lt;visit&gt;</code>") {
		t.Fatalf("the CP should show the escaped guest sign-on: %s", page)
	}
	if page := uiGet(t, a, "/directory/LU/SOLNET/PAYROLL", otherCookie).Body.String(); strings.Contains(page, "Guest sign-on</h2>") {
		t.Fatal("LU PAYROLL shows its hosting CP's guest sign-on")
	}
	if dir := uiGet(t, a, "/directory", otherCookie).Body.String(); strings.Count(dir, "guest sign-on</span>") != 1 {
		t.Fatalf("directory should badge the CP only: %s", dir)
	}

	for _, bad := range []url.Values{
		{"guest_user": {"1GUEST"}},
		{"guest_user": {"GUESTPROFILE"}},
		{"guest_user": {"GUEST"}, "guest_password": {"two words"}},
		{"guest_user": {""}, "guest_password": {"orphan"}},
		{"guest_user": {"GUEST"}, "guest_password": {strings.Repeat("x", store.GuestPasswordMax+1)}},
	} {
		bad.Set("netid", "SOLNET")
		bad.Set("name", "SNAB")
		bad.Set("csrf", ownerSession.CSRF)
		if w := postForm(a, "/directory/guest", bad, ownerCookie); w.Code != 400 {
			t.Fatalf("invalid guest sign-on %v: %d", bad, w.Code)
		}
	}

	clear := url.Values{"netid": {"SOLNET"}, "name": {"SNAB"}, "guest_user": {""}, "guest_password": {""}, "csrf": {ownerSession.CSRF}}
	if w := postForm(a, "/directory/guest", clear, ownerCookie); w.Code != 303 {
		t.Fatalf("clear guest sign-on: %d", w.Code)
	}
	if page := uiGet(t, a, "/directory/CP/SOLNET/SNAB", otherCookie).Body.String(); strings.Contains(page, "Guest sign-on</h2>") {
		t.Fatal("guest sign-on still shown after an empty user profile")
	}
}
