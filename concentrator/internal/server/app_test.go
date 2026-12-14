package server

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

func testApp(t *testing.T) *App {
	t.Helper()
	driver, dsn := testdb.Target(t)
	db, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.DB.Close() })
	a, err := NewApp(db, Config{Origin: "http://localhost:8080", Development: true, MFAKey: bytes.Repeat([]byte{1}, 32), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func postForm(a *App, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

func TestMetricsAreDisabledOrBearerProtected(t *testing.T) {
	a := testApp(t)
	request := func(key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}
	if got := request("").Code; got != http.StatusNotFound {
		t.Fatalf("metrics without configured key: %d", got)
	}
	a.Config.MetricsKey = "test-metrics-key"
	if got := request("").Code; got != http.StatusUnauthorized {
		t.Fatalf("metrics without bearer key: %d", got)
	}
	if got := request("wrong-key").Code; got != http.StatusUnauthorized {
		t.Fatalf("metrics with wrong bearer key: %d", got)
	}
	w := request("test-metrics-key")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "snusnu_connected_routers") {
		t.Fatalf("metrics with valid key: %d %s", w.Code, w.Body.String())
	}
}

func TestRegistrationVerificationAndSignInWithoutMFA(t *testing.T) {
	a := testApp(t)
	var logs bytes.Buffer
	original := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(original)
	w := postForm(a, "/register", url.Values{"email": {"bad@example.com"}, "netid": {"1BAD"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid registration NETID: %d", w.Code)
	}
	w = postForm(a, "/register", url.Values{"email": {"alice@example.com"}, "netid": {"alice"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}, nil)
	if w.Code != 303 {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	registered, err := a.DB.UserByEmail(context.Background(), "alice@example.com")
	if err != nil || registered.NetID != "ALICE" {
		t.Fatalf("registered NETID: %+v %v", registered, err)
	}
	w = postForm(a, "/register", url.Values{"email": {"other@example.com"}, "netid": {"ALICE"}, "password": {"a-long-test-password"}, "password_confirm": {"a-long-test-password"}}, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate registration NETID: %d", w.Code)
	}
	code := regexp.MustCompile(`code for alice@example.com: ([0-9]{6})`).FindStringSubmatch(logs.String())
	if len(code) != 2 {
		t.Fatalf("verification code missing from development log: %q", logs.String())
	}
	w = postForm(a, "/login", url.Values{"email": {"alice@example.com"}, "password": {"a-long-test-password"}}, nil)
	if w.Code != 403 {
		t.Fatalf("unverified login: %d", w.Code)
	}
	w = postForm(a, "/verify", url.Values{"email": {"alice@example.com"}, "code": {code[1]}}, nil)
	if w.Code != 303 {
		t.Fatalf("verify: %d %s", w.Code, w.Body.String())
	}
	// Without a second factor, sign-in opens a full session straight away;
	// users are never prompted to enrol one.
	w = postForm(a, "/login", url.Values{"email": {"alice@example.com"}, "password": {"a-long-test-password"}}, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/directory" {
		t.Fatalf("login: %d %s", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	s, err := a.DB.Session(context.Background(), cookie.Value)
	if err != nil || s.State != "full" {
		t.Fatalf("session after login: %+v %v", s, err)
	}
	if page := uiGet(t, a, "/directory", cookie); page.Code != 200 {
		t.Fatalf("directory after login: %d", page.Code)
	}
	if w = postForm(a, "/mfa/remind", url.Values{"csrf": {s.CSRF}, "remind": {"1"}}, cookie); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("MFA reminder route still served: %d", w.Code)
	}
	w = postForm(a, "/logout", url.Values{"csrf": {s.CSRF}}, cookie)
	if w.Code != 303 {
		t.Fatalf("logout: %d", w.Code)
	}
	w = postForm(a, "/login", url.Values{"email": {"alice@example.com"}, "password": {"a-long-test-password"}}, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/directory" {
		t.Fatalf("second login: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// A session left in the retired enrolment-reminder state is signed out
// cleanly instead of failing.
func TestLegacyEnrollSessionIsSignedOut(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	id, _, _ := uiUser(t, a, "legacy@example.com", "user", "legacy-session-password")
	token, _, err := a.DB.NewSession(ctx, id, "enroll")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	for _, path := range []string{"/directory", "/mfa"} {
		w := uiGet(t, a, path, cookie)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Fatalf("%s with an enroll session: %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
	if _, err = a.DB.Session(ctx, token); err == nil {
		t.Fatal("enroll session survived")
	}
}
func TestAssetsAreEmbedded(t *testing.T) {
	a := testApp(t)
	for _, path := range []string{"/assets/bootstrap.min.css", "/assets/bootstrap.bundle.min.js", "/assets/passkeys.js", "/assets/print.css"} {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Body.Len() < 100 {
			t.Fatalf("asset %s: %d %d bytes", path, w.Code, w.Body.Len())
		}
	}
}

func TestPagesRender(t *testing.T) {
	a := testApp(t)
	for _, path := range []string{"/register", "/verify", "/login"} {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "/assets/bootstrap.min.css") || !strings.Contains(w.Body.String(), "bg-primary") || strings.Contains(w.Body.String(), "bg-dark") {
			t.Fatalf("page %s: %d %s", path, w.Code, w.Body.String())
		}
	}
}

func TestAdminOperationsRunsAndReportsMaintenance(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	adminID := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'admin',?)", adminID, "ops@example.com", "unused", store.Now()); err != nil {
		t.Fatal(err)
	}
	token, session, err := a.DB.NewSession(ctx, adminID, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}

	page := uiGet(t, a, "/admin/operations", cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "/admin/tasks") || strings.Contains(page.Body.String(), "No routers are connected to this concentrator instance") {
		t.Fatalf("operations page: %d %s", page.Code, page.Body.String())
	}
	page = uiGet(t, a, "/admin/router-sessions", cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "No connected routers match this search") || !strings.Contains(page.Body.String(), "name=\"page_size\"") {
		t.Fatalf("router sessions page: %d %s", page.Code, page.Body.String())
	}
	page = uiGet(t, a, "/admin/tasks", cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Task scheduler") || !strings.Contains(page.Body.String(), "Never run") {
		t.Fatalf("task scheduler page: %d %s", page.Code, page.Body.String())
	}
	w := postForm(a, "/admin/tasks/expired-records/run", url.Values{"csrf": {session.CSRF}}, cookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/tasks" {
		t.Fatalf("manual maintenance: %d %s", w.Code, w.Body.String())
	}
	a.workersWG.Wait()
	page = uiGet(t, a, "/admin/tasks", cookie)
	for _, want := range []string{"Success", "manual by ops@example.com", "Deleted 0 expired records and 0 unverified accounts."} {
		if !strings.Contains(page.Body.String(), want) {
			t.Fatalf("operations result missing %q: %s", want, page.Body.String())
		}
	}

	userID := store.RandomUUID()
	if _, err = a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',?)", userID, "not-ops@example.com", "unused", store.Now()); err != nil {
		t.Fatal(err)
	}
	userToken, userSession, err := a.DB.NewSession(ctx, userID, "full")
	if err != nil {
		t.Fatal(err)
	}
	userCookie := &http.Cookie{Name: "snusnu_session", Value: userToken}
	if got := uiGet(t, a, "/admin/operations", userCookie).Code; got != http.StatusForbidden {
		t.Fatalf("non-admin operations read: %d", got)
	}
	if got := uiGet(t, a, "/admin/router-sessions", userCookie).Code; got != http.StatusForbidden {
		t.Fatalf("non-admin router sessions read: %d", got)
	}
	if got := uiGet(t, a, "/admin/tasks", userCookie).Code; got != http.StatusForbidden {
		t.Fatalf("non-admin task scheduler read: %d", got)
	}
	if got := postForm(a, "/admin/tasks/router-log-retention/run", url.Values{"csrf": {userSession.CSRF}}, userCookie).Code; got != http.StatusForbidden {
		t.Fatalf("non-admin maintenance run: %d", got)
	}
	if got := postForm(a, "/admin/tasks/router-log-retention/cancel", url.Values{"csrf": {userSession.CSRF}}, userCookie).Code; got != http.StatusForbidden {
		t.Fatalf("non-admin maintenance cancel: %d", got)
	}
}

func TestSNACircuitVisibilityResetAndHistory(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.startCircuitHistoryWriter(ctx)

	ownerID, peerID, outsiderID := store.RandomUUID(), store.RandomUUID(), store.RandomUUID()
	for _, x := range []struct{ id, email string }{{ownerID, "circuit-owner@example.com"}, {peerID, "circuit-peer@example.com"}, {outsiderID, "circuit-outsider@example.com"}} {
		if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,username) VALUES(?,?,?,'user',?,?)", x.id, x.email, "unused", store.Now(), strings.TrimSuffix(x.email, "@example.com")); err != nil {
			t.Fatal(err)
		}
	}
	token, session, err := a.DB.NewSession(ctx, ownerID, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	makeRouterSession := func(id, owner, name string) *routerSession {
		return &routerSession{router: store.Router{ID: id, OwnerID: owner, DisplayName: name}, out: newDynamicQueue[outboundMessage](4096, 32<<20, func(x outboundMessage) int { return len(x.data) }), queued: map[string]int{}}
	}
	ownedSource := makeRouterSession(store.RandomUUID(), ownerID, "Owned router")
	ownedTarget := makeRouterSession(store.RandomUUID(), peerID, "Peer router")
	otherSource := makeRouterSession(store.RandomUUID(), peerID, "Other source")
	otherTarget := makeRouterSession(store.RandomUUID(), outsiderID, "Other target")
	ownedID, otherID := store.RandomUUID(), store.RandomUUID()
	now := time.Now()
	for _, router := range []*routerSession{ownedSource, ownedTarget, otherSource, otherTarget} {
		a.hub.clients.Store(router.router.ID, router)
	}
	a.hub.circuits.Store(ownedID, &wsCircuit{source: ownedSource, target: ownedTarget, allowance: [2]uint64{4096, 8192}, sent: [2]uint64{100, 200}, events: [2]uint64{2, 3}, openedAt: now, activatedAt: now, lastActivityAt: now})
	a.hub.circuits.Store(otherID, &wsCircuit{source: otherSource, target: otherTarget, openedAt: now, activatedAt: now, lastActivityAt: now})

	page := uiGet(t, a, "/circuits", cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), ownedID) || strings.Contains(page.Body.String(), otherID) || !strings.Contains(page.Body.String(), "Transport credit") {
		t.Fatalf("user SNA circuits page: %d %s", page.Code, page.Body.String())
	}
	w := postForm(a, "/circuits/"+otherID+"/reset", url.Values{"csrf": {session.CSRF}}, cookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("reset unrelated circuit: %d", w.Code)
	}
	w = postForm(a, "/circuits/"+ownedID+"/reset", url.Values{"csrf": {session.CSRF}}, cookie)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("reset owned circuit: %d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var count int
		err = a.DB.Row(ctx, "SELECT COUNT(*) FROM sna_circuit_history WHERE id=? AND actor_id=?", ownedID, ownerID).Scan(&count)
		if err == nil && count == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("circuit history not persisted: count=%d err=%v", count, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Both owners see who reset the circuit by username, never by email.
	page = uiGet(t, a, "/circuits", cookie)
	if !strings.Contains(page.Body.String(), ownedID) || !strings.Contains(page.Body.String(), "user: circuit-owner<") {
		t.Fatalf("circuit history page: %s", page.Body.String())
	}
	peerToken, _, err := a.DB.NewSession(ctx, peerID, "full")
	if err != nil {
		t.Fatal(err)
	}
	page = uiGet(t, a, "/circuits", &http.Cookie{Name: "snusnu_session", Value: peerToken})
	if !strings.Contains(page.Body.String(), ownedID) || !strings.Contains(page.Body.String(), "user: circuit-owner") || strings.Contains(page.Body.String(), "circuit-owner@example.com") {
		t.Fatalf("peer circuit history page shows an email address: %s", page.Body.String())
	}
}

func TestRoleAndClientVisibility(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	adminID, _ := store.Random()
	userID, _ := store.Random()
	otherID, _ := store.Random()
	for _, x := range []struct{ id, email, role string }{{adminID, "admin@example.com", "admin"}, {userID, "user@example.com", "user"}, {otherID, "other@example.com", "user"}} {
		if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,?,?)", x.id, x.email, "unused", x.role, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	adminToken, _, err := a.DB.NewSession(ctx, adminID, "full")
	if err != nil {
		t.Fatal(err)
	}
	userToken, userSession, err := a.DB.NewSession(ctx, userID, "full")
	if err != nil {
		t.Fatal(err)
	}
	userCookie := &http.Cookie{Name: "snusnu_session", Value: userToken}
	adminCookie := &http.Cookie{Name: "snusnu_session", Value: adminToken}
	w := postForm(a, "/admin/users/role", url.Values{"csrf": {userSession.CSRF}, "id": {userID}, "role": {"admin"}}, userCookie)
	if w.Code != 403 {
		t.Fatalf("normal user admin write: %d", w.Code)
	}
	for _, path := range []string{"/connections", "/planning-directory"} {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(adminCookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code == 200 || strings.Contains(w.Body.String(), "Planned connection") || strings.Contains(w.Body.String(), "Planning records") {
			t.Fatalf("removed page %s still served: %d", path, w.Code)
		}
	}
	otherRouter, _, err := a.DB.CreateRouter(ctx, otherID, "Other user's router")
	if err != nil {
		t.Fatal(err)
	}
	userRouter, _, err := a.DB.CreateRouter(ctx, userID, "User router")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []store.LogEntry{
		{RouterID: userRouter.ID, PeerUserID: otherID, Direction: "inbound", Level: "info", EventType: "PIU", Summary: "USER_API_FLOW"},
		{RouterID: otherRouter.ID, PeerUserID: userID, Direction: "outbound", Level: "info", EventType: "PIU", Summary: "OTHER_API_FLOW"},
	} {
		if err := a.DB.AppendRouterLog(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		path   string
		cookie *http.Cookie
		status int
	}{{"/admin/routers", userCookie, 403}, {"/routers/" + otherRouter.ID, userCookie, 403}, {"/admin/routers", adminCookie, 200}, {"/routers/" + otherRouter.ID, adminCookie, 200}} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.AddCookie(tc.cookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("router access %s: got %d want %d", tc.path, w.Code, tc.status)
		}
	}
	w = postForm(a, "/clients", url.Values{"csrf": {userSession.CSRF}, "name": {"test client"}}, userCookie)
	if w.Code != 200 {
		t.Fatalf("create client: %d %s", w.Code, w.Body.String())
	}
	token := regexp.MustCompile(`<code>([0-9a-f]{64})</code>`).FindStringSubmatch(w.Body.String())
	if len(token) != 2 {
		t.Fatalf("client token missing: %s", w.Body.String())
	}
	r := httptest.NewRequest("GET", "/api/v1/flows?q=API_FLOW", nil)
	r.Header.Set("Authorization", "Bearer "+token[1])
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "USER_API_FLOW") || strings.Contains(w.Body.String(), "OTHER_API_FLOW") {
		t.Fatalf("user API flow visibility: %d %s", w.Code, w.Body.String())
	}
	adminSecret := "admin-api-key-for-tests"
	if _, err := a.DB.Exec(ctx, "INSERT INTO api_clients(id,user_id,name,secret_hash,created_at) VALUES(?,?,?,?,?)", store.RandomUUID(), adminID, "admin test", store.Hash(adminSecret), store.Now()); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("GET", "/api/v1/flows", nil)
	r.Header.Set("Authorization", "Bearer "+adminSecret)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "USER_API_FLOW") || !strings.Contains(w.Body.String(), "OTHER_API_FLOW") {
		t.Fatalf("admin API flow visibility: %d %s", w.Code, w.Body.String())
	}
	spec := httptest.NewRecorder()
	a.Handler().ServeHTTP(spec, httptest.NewRequest("GET", "/openapi.json", nil))
	for _, want := range []string{`"openapi":"3.1.0"`, `"/api/v1/directory"`, `"/api/v1/flows"`, `"bearerAuth"`} {
		if spec.Code != 200 || !strings.Contains(spec.Body.String(), want) {
			t.Fatalf("OpenAPI spec missing %q: %d %s", want, spec.Code, spec.Body.String())
		}
	}
	if strings.Contains(spec.Body.String(), "/api/v1/connections") {
		t.Fatalf("OpenAPI spec still lists planned connections")
	}
	clientsPage := uiGet(t, a, "/clients", userCookie).Body.String()
	if !strings.Contains(clientsPage, `href="/openapi.json"`) || !strings.Contains(clientsPage, "API keys") {
		t.Fatalf("API key page lacks OpenAPI link: %s", clientsPage)
	}
	dashboardPage := uiGet(t, a, "/dashboard", userCookie).Body.String()
	if strings.Contains(dashboardPage, `class="nav-link" href="/clients"`) || !strings.Contains(dashboardPage, `<a class="dropdown-item" href="/clients">API keys</a>`) {
		t.Fatalf("API key navigation placement: %s", dashboardPage)
	}
	// The global directory is the first navigation item and the brand's target.
	directoryLink := strings.Index(dashboardPage, `<a class="nav-link" href="/directory">Global directory</a>`)
	gatewaysLink := strings.Index(dashboardPage, `<a class="nav-link" href="/dashboard">My gateways</a>`)
	if directoryLink < 0 || gatewaysLink < 0 || directoryLink > gatewaysLink || !strings.Contains(dashboardPage, `<a class="navbar-brand" href="/directory">`) {
		t.Fatalf("navigation order: %s", dashboardPage)
	}
	if first := strings.Index(dashboardPage, `class="nav-link"`); first != directoryLink+len(`<a `) {
		t.Fatalf("global directory is not the first navigation item: %s", dashboardPage)
	}
}

func TestTOTPEnrollmentAndLogin(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	id, _ := store.Random()
	password := "a-long-test-password"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',?)", id, "totp@example.com", string(hash), store.Now()); err != nil {
		t.Fatal(err)
	}
	token, s, err := a.DB.NewSession(ctx, id, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	w := postForm(a, "/settings/totp/begin", url.Values{"csrf": {s.CSRF}, "current_password": {password}}, cookie)
	if w.Code != 200 {
		t.Fatalf("start TOTP: %d %s", w.Code, w.Body.String())
	}
	secret := regexp.MustCompile(`<code>([A-Z2-7]+)</code>`).FindStringSubmatch(w.Body.String())
	if len(secret) != 2 {
		t.Fatalf("secret missing: %s", w.Body.String())
	}
	code, err := totp.GenerateCode(secret[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w = postForm(a, "/settings/totp/finish", url.Values{"csrf": {s.CSRF}, "code": {code}}, cookie)
	if w.Code != 303 {
		t.Fatalf("finish TOTP: %d %s", w.Code, w.Body.String())
	}
	w = postForm(a, "/login", url.Values{"email": {"totp@example.com"}, "password": {password}}, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/mfa" {
		t.Fatalf("TOTP login: %d %s", w.Code, w.Header().Get("Location"))
	}
	mfaCookie := w.Result().Cookies()[0]
	mfaSession, err := a.DB.Session(ctx, mfaCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	// The enrollment code's time step is used; it cannot also sign in.
	w = postForm(a, "/mfa/totp", url.Values{"csrf": {mfaSession.CSRF}, "code": {code}}, mfaCookie)
	if w.Code != 401 {
		t.Fatalf("TOTP enrollment code reused: %d %s", w.Code, w.Body.String())
	}
	next, err := totp.GenerateCode(secret[1], time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	w = postForm(a, "/mfa/totp", url.Values{"csrf": {mfaSession.CSRF}, "code": {next}}, mfaCookie)
	if w.Code != 303 || w.Header().Get("Location") != "/directory" {
		t.Fatalf("TOTP auth: %d %s", w.Code, w.Body.String())
	}
}

func TestPasskeyCeremonyIsBoundToSession(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	id, _ := store.Random()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',?)", id, "passkey@example.com", "unused", store.Now()); err != nil {
		t.Fatal(err)
	}
	token, s, err := a.DB.NewSession(ctx, id, "full")
	if err != nil {
		t.Fatal(err)
	}
	a.markRecentAuth(s.ID) // as if just signed in
	r := httptest.NewRequest("POST", "/settings/passkey/begin", nil)
	r.AddCookie(&http.Cookie{Name: "snusnu_session", Value: token})
	r.Header.Set("X-CSRF-Token", s.CSRF)
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "publicKey") {
		t.Fatalf("begin passkey: %d %s", w.Code, w.Body.String())
	}
	var count int
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM ceremonies WHERE session_id=?", s.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("ceremony storage: %d %v", count, err)
	}
	r = httptest.NewRequest("POST", "/settings/passkey/finish", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", s.CSRF)
	r.AddCookie(&http.Cookie{Name: "snusnu_session", Value: token})
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("invalid finish: %d", w.Code)
	}
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM ceremonies WHERE session_id=?", s.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("ceremony not consumed: %d %v", count, err)
	}
}

func TestRouterOnboardingProfileAndDirectory(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner := store.RandomUUID()
	viewer := store.RandomUUID()
	for _, x := range []struct{ id, email, netid string }{{owner, "owner@example.com", "SOLNET"}, {viewer, "viewer@example.com", "VIEWNET"}} {
		if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", x.id, x.email, "unused", store.Now(), x.netid); err != nil {
			t.Fatal(err)
		}
	}
	token, s, err := a.DB.NewSession(ctx, owner, "full")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "snusnu_session", Value: token}
	w := postForm(a, "/routers", url.Values{"csrf": {s.CSRF}, "name": {"Basement gateway"}}, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/router/v1/ws") || !strings.Contains(w.Body.String(), "SOLNET") {
		t.Fatalf("onboard: %d %s", w.Code, w.Body.String())
	}
	for _, link := range []string{
		"https://github.com/friedkiwi/snusnu/releases/download/v" + latestSnaRouterVersion + "/snusnu-router-v" + latestSnaRouterVersion + "-linux-amd64.tar.gz",
		"https://github.com/friedkiwi/snusnu/releases/download/v" + latestSnaRouterVersion + "/snusnu-router-v" + latestSnaRouterVersion + "-linux-arm64.tar.gz",
		"https://github.com/friedkiwi/snusnu/releases/download/v" + latestSnaRouterVersion + "/SHA256SUMS",
		"https://github.com/friedkiwi/snusnu/releases/tag/v" + latestSnaRouterVersion,
	} {
		if !strings.Contains(w.Body.String(), `href="`+link+`"`) {
			t.Fatalf("onboarding page lacks download link %s", link)
		}
	}
	onboarded := w.Body.String()
	if !strings.Contains(onboarded, "Download the gateway software") {
		t.Fatal("onboarding page lacks the gateway software heading")
	}
	if !strings.Contains(onboarded, `download="snusnu-router.toml" href="data:application/toml;charset=utf-8,`) || !strings.Contains(onboarded, "guest_mac = &#34;00:00:00:00:00:00&#34;") {
		t.Fatalf("onboarding page lacks the router configuration and its download link")
	}
	var routerID string
	if err = a.DB.Row(ctx, "SELECT id FROM routers WHERE owner_id=?", owner).Scan(&routerID); err != nil {
		t.Fatal(err)
	}
	var secret string
	if parts := regexp.MustCompile(`<code>([0-9a-f]{64})</code>`).FindStringSubmatch(w.Body.String()); len(parts) == 2 {
		secret = parts[1]
	} else {
		t.Fatal("router token missing")
	}
	if _, err = a.DB.RouterByToken(ctx, secret); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/dashboard", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Basement gateway") || !strings.Contains(w.Body.String(), "Offline") {
		t.Fatalf("dashboard: %d %s", w.Code, w.Body.String())
	}
	details := uiGet(t, a, "/routers/"+routerID, cookie).Body.String()
	if !strings.Contains(details, ">Remove gateway</a>") || !strings.Contains(details, "Download the gateway software") || strings.Contains(details, "Remove router") {
		t.Fatalf("gateway page labels: %s", details)
	}
	w = postForm(a, "/routers/"+routerID+"/pause", url.Values{"csrf": {s.CSRF}, "paused": {"1"}}, cookie)
	if w.Code != 303 {
		t.Fatalf("pause: %d", w.Code)
	}
	if _, err = a.DB.RouterByToken(ctx, secret); !errors.Is(err, store.ErrPaused) {
		t.Fatalf("paused credential accepted: %v", err)
	}
	w = postForm(a, "/routers/"+routerID+"/rotate", url.Values{"csrf": {s.CSRF}}, cookie)
	if w.Code != 200 {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	if _, err = a.DB.RouterByToken(ctx, secret); err == nil {
		t.Fatal("old router token accepted")
	}
	w = postForm(a, "/profile/edit", url.Values{"csrf": {s.CSRF}, "username": {"basement-user"}, "first_name": {"Alice"}, "netid": {"SOLNET"}}, cookie)
	if w.Code != 303 {
		t.Fatalf("profile edit: %d %s", w.Code, w.Body.String())
	}
	viewerToken, viewerSession, err := a.DB.NewSession(ctx, viewer, "full")
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie := &http.Cookie{Name: "snusnu_session", Value: viewerToken}
	r = httptest.NewRequest("GET", "/profiles/"+owner, nil)
	r.AddCookie(viewerCookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "basement-user") || strings.Contains(w.Body.String(), "owner@example.com") {
		t.Fatalf("private profile: %d %s", w.Code, w.Body.String())
	}
	w = postForm(a, "/profiles/"+owner+"/block", url.Values{"csrf": {viewerSession.CSRF}, "blocked": {"1"}}, viewerCookie)
	if w.Code != 303 {
		t.Fatalf("block: %d", w.Code)
	}
	blocked, err := a.DB.IsBlocked(ctx, viewer, owner)
	if err != nil || !blocked {
		t.Fatalf("block state: %t %v", blocked, err)
	}
	w = postForm(a, "/routers/"+routerID+"/pause", url.Values{"csrf": {s.CSRF}, "paused": {"0"}}, cookie)
	if w.Code != 303 {
		t.Fatalf("resume: %d", w.Code)
	}
	epoch, err := a.DB.BeginRouterEpoch(ctx, routerID, "192.0.2.20")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.DB.ReplaceRouterSnapshot(ctx, routerID, epoch, 1, []store.RouteExport{{ID: 1, Generation: 1, Kind: "CP", NetID: "SOLNET", Name: "SNAB"}}); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("GET", "/directory", nil)
	r.AddCookie(viewerCookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "SOLNET.SNAB") || !strings.Contains(w.Body.String(), "basement-user") {
		t.Fatalf("directory: %d %s", w.Code, w.Body.String())
	}
	w = postForm(a, "/profile/edit", url.Values{"csrf": {s.CSRF}, "username": {"basement-user"}, "public_email": {"1"}, "netid": {"SOLNET"}}, cookie)
	if w.Code != 303 {
		t.Fatalf("public email edit: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/profiles/"+owner, nil)
	r.AddCookie(viewerCookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "owner@example.com") {
		t.Fatalf("public email absent: %d %s", w.Code, w.Body.String())
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", s.CSRF)
	part, err := mw.CreateFormFile("picture", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	if err = png.Encode(part, img); err != nil {
		t.Fatal(err)
	}
	if err = mw.Close(); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("POST", "/profile/picture", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("picture upload: %d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("GET", "/profiles/"+owner+"/picture", nil)
	r.AddCookie(viewerCookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("picture view: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
}

func TestManagedCPAllocationAndDirectoryAreServerOwned(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, ownerCookie, _ := uiUser(t, a, "mac-owner@example.com", "user", "owner-password-123")
	admin, adminCookie, _ := uiUser(t, a, "mac-admin@example.com", "admin", "admin-password-123")
	if err := a.DB.UpdateProfile(ctx, owner, "mac-owner", "", "", "SOLNET", false); err != nil {
		t.Fatal(err)
	}
	origin, _, err := a.DB.CreateRouter(ctx, owner, "CP source")
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := a.DB.BeginRouterEpoch(ctx, origin.ID, "192.0.2.31")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.DB.ReplaceRouterSnapshot(ctx, origin.ID, epoch, 1, []store.RouteExport{{ID: 1, Generation: 1, Kind: "CP", NetID: "SOLNET", Name: "SNAB"}, {ID: 2, Generation: 1, Kind: "LU", NetID: "SOLNET", Name: "PAYROLL", HostingCPNetID: "SOLNET", HostingCPName: "SNAB", LUTypes: []string{"LU 6.2"}}}); err != nil {
		t.Fatal(err)
	}
	items, err := a.DB.ListManagedCP(ctx, owner)
	if err != nil || len(items) != 1 {
		t.Fatalf("automatic address: %+v %v", items, err)
	}
	cp := items[0]
	if w := uiGet(t, a, "/llc-macs", ownerCookie); w.Code != http.StatusNotFound {
		t.Fatalf("user MAC manager still exposed: %d", w.Code)
	}
	if w := postForm(a, "/llc-macs/"+cp.ID+"/retire", url.Values{}, ownerCookie); w.Code != http.StatusNotFound {
		t.Fatalf("user retirement still exposed: %d", w.Code)
	}
	ownerPage := uiGet(t, a, "/dashboard", ownerCookie).Body.String()
	if strings.Contains(ownerPage, `href="/llc-macs"`) {
		t.Fatal("user navigation still links MAC manager")
	}
	adminPage := uiGet(t, a, "/admin/llc-macs", adminCookie)
	if adminPage.Code != http.StatusOK || !strings.Contains(adminPage.Body.String(), "Read-only operational view") || !strings.Contains(adminPage.Body.String(), cp.MACColon()) || strings.Contains(adminPage.Body.String(), "Retire") {
		t.Fatalf("admin allocation view: %d %s", adminPage.Code, adminPage.Body.String())
	}
	w := uiGet(t, a, "/directory", ownerCookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), cp.MACColon()) || !strings.Contains(w.Body.String(), cp.ADPTADR()) || !strings.Contains(w.Body.String(), "Hosted by") || !strings.Contains(w.Body.String(), "LU 6.2") {
		t.Fatalf("directory MAC/host CP: %d %s", w.Code, w.Body.String())
	}
	if got := strings.Count(w.Body.String(), cp.MACColon()); got != 2 {
		t.Fatalf("CP and hosted LU should both show assigned MAC, got %d", got)
	}
	_ = admin
}
