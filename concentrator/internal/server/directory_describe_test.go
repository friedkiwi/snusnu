package server

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// TestDirectoryDescription checks that an owner can describe a system their
// router advertises, that the directory and its LUs show it, and that others
// cannot change it.
func TestDirectoryDescription(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, ownerCookie, ownerSession := uiUser(t, a, "describe-owner@example.com", "user", "owner-password-123")
	_, otherCookie, otherSession := uiUser(t, a, "describe-other@example.com", "user", "other-password-123")
	if err := a.DB.UpdateProfile(ctx, owner, "describer", "", "", "SOLNET", false); err != nil {
		t.Fatal(err)
	}
	router, _, err := a.DB.CreateRouter(ctx, owner, "Lab gateway")
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := a.DB.BeginRouterEpoch(ctx, router.ID, "192.0.2.40")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.DB.ReplaceRouterSnapshot(ctx, router.ID, epoch, 1, []store.RouteExport{
		{ID: 1, Generation: 1, Kind: "CP", NetID: "SOLNET", Name: "SNAB"},
		{ID: 2, Generation: 1, Kind: "LU", NetID: "SOLNET", Name: "PAYROLL", HostingCPNetID: "SOLNET", HostingCPName: "SNAB", LUTypes: []string{"LU 6.2", "LU 2"}},
	}); err != nil {
		t.Fatal(err)
	}

	page := uiGet(t, a, "/directory/LU/SOLNET/PAYROLL", ownerCookie).Body.String()
	if !strings.Contains(page, `action="/directory/describe"`) {
		t.Fatalf("owner sees no description form: %s", page)
	}
	if other := uiGet(t, a, "/directory/CP/SOLNET/SNAB", otherCookie).Body.String(); strings.Contains(other, `action="/directory/describe"`) {
		t.Fatal("another user sees the description form")
	}

	form := url.Values{"netid": {"solnet"}, "cp": {"snab"}, "back": {"/directory/LU/SOLNET/PAYROLL"}, "description": {"  9406-170 at V5R4\r\n<b>payroll</b> test box  "}}
	form.Set("csrf", otherSession.CSRF)
	if w := postForm(a, "/directory/describe", form, otherCookie); w.Code != 403 {
		t.Fatalf("other user's description: %d %s", w.Code, w.Body.String())
	}
	form.Set("csrf", ownerSession.CSRF)
	w := postForm(a, "/directory/describe", form, ownerCookie)
	if w.Code != 303 || w.Header().Get("Location") != "/directory/LU/SOLNET/PAYROLL" {
		t.Fatalf("describe: %d %q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	got, err := a.DB.NodeDescriptions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if text := got[store.NodeKey{OwnerID: owner, NetID: "SOLNET", CPName: "SNAB"}]; text != "9406-170 at V5R4\n<b>payroll</b> test box" {
		t.Fatalf("stored description %q", text)
	}

	dir := joinTags(uiGet(t, a, "/directory", otherCookie).Body.String())
	if strings.Count(dir, "&lt;b&gt;payroll&lt;/b&gt; test box") < 2 || strings.Contains(dir, "<b>payroll</b>") {
		t.Fatalf("directory should show the escaped description for the CP and its LU: %s", dir)
	}
	if !strings.Contains(dir, "LU 6.2, LU 2") {
		t.Fatalf("LU types are not listed as \"LU 6.2, LU 2\": %s", dir)
	}
	if !strings.Contains(dir, `id="directory-filter"`) || !strings.Contains(dir, "/assets/directory.js") {
		t.Fatal("directory lacks its filter and sort script")
	}

	tooLong := url.Values{"netid": {"SOLNET"}, "cp": {"SNAB"}, "description": {strings.Repeat("é", store.NodeDescriptionMax+1)}, "csrf": {ownerSession.CSRF}}
	if w := postForm(a, "/directory/describe", tooLong, ownerCookie); w.Code != 400 {
		t.Fatalf("over-long description: %d", w.Code)
	}
	if w := postForm(a, "/directory/describe", url.Values{"netid": {"SOLNET"}, "cp": {"SNAB"}, "back": {"//evil.example/"}, "description": {""}, "csrf": {ownerSession.CSRF}}, ownerCookie); w.Code != 303 || w.Header().Get("Location") != "/directory/CP/SOLNET/SNAB" {
		t.Fatalf("clear with foreign back link: %d %q", w.Code, w.Header().Get("Location"))
	}
	if got, _ = a.DB.NodeDescriptions(ctx); len(got) != 0 {
		t.Fatalf("empty description should remove it: %v", got)
	}
}
