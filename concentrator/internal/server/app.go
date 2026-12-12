package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
)

type Config struct {
	Origin, SMTPAddr, SMTPFrom, SMTPUser, SMTPPassword string
	MetricsKey                                         string
	CaptchaSiteKey, CaptchaSecret                      string
	// CaptchaProject and CaptchaAPIKey select verification through the
	// Google Cloud reCAPTCHA API (projects.assessments.create) instead of
	// the legacy siteverify secret.
	CaptchaProject, CaptchaAPIKey string
	DataDir                       string
	MFAKey                        []byte
	Development                   bool
	SNADebug                      bool
	// PrintRetentionDays and PrintRetentionMaxDays are the default and the
	// largest per-user print retention in days; -1 means keep and unlimited
	// respectively (see ParsePrintRetention). Zero selects the default.
	PrintRetentionDays, PrintRetentionMaxDays int
	// PrintQuota limits stored print data per account and keeps free space
	// on the data volume (see ParsePrintQuota). Zero values select defaults.
	PrintQuota PrintQuota
	// RouterCredentialGraceDays is how long revoked or expired router
	// credentials are kept (see ParseRouterCredentialGrace). Zero selects
	// the default.
	RouterCredentialGraceDays int
	// Tasks overrides scheduled task settings by task name (see
	// TaskSettingsFromEnv); tasks not named keep their defaults.
	Tasks map[string]TaskSettings
	// TrustedProxies lists reverse proxies whose X-Forwarded-For header
	// supplies the client IP (see ParseTrustedProxies). Empty trusts none.
	TrustedProxies TrustedProxies
	// ReleaseBaseURL is the repository base for router download links (see
	// ParseReleaseBaseURL). Empty selects DefaultReleaseBaseURL.
	ReleaseBaseURL string
	// RouterLimits bounds router circuits and managed CP allocation (see
	// RouterLimitsFromEnv). Zero fields select their defaults.
	RouterLimits RouterLimits
}
type App struct {
	captchaAPIOrigin  string // tests override the reCAPTCHA Cloud API origin
	DB                *store.Store
	Config            Config
	webauthn          *webauthn.WebAuthn
	client            *http.Client
	hub               *routerHub
	printerProbe      *localPrinterProbe
	printerService    *localPrinterService
	gateway           *tn5250Gateway
	maintenance       *maintenanceManager
	circuitHistory    *dynamicQueue[circuitHistoryRecord]
	routerLogs        *dynamicQueue[store.LogEntry]
	workersOnce       sync.Once
	workersWG         sync.WaitGroup
	workerCancel      context.CancelFunc
	schedulerCancel   context.CancelFunc
	workersRunning    atomic.Bool
	writeFailures     atomic.Uint64
	routerLogStale    atomic.Uint64
	leaseHealthy      atomic.Bool
	heartbeatFailures atomic.Uint64
	lastHeartbeat     atomic.Int64
	fatal             chan error
	printDir          string
	printPending      printPendingUsage
	historyMu         sync.Mutex
	historyPending    map[string]pendingCircuitHistory
	historyArchived   atomic.Uint64
	historyPersisted  atomic.Uint64
	historyRetries    atomic.Uint64
	historyFailed     atomic.Uint64
	recentAuth        recentAuth
	printNoticeOnce   sync.Once
	printNotices      chan store.PrintJob
	printNoticeQueue  int // tests shrink the notice queue; 0 selects the default
	// mailHook replaces SMTP delivery in tests.
	mailHook func(email, subject, body string) error
}

func NewApp(db *store.Store, cfg Config) (*App, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("data directory is required")
	}
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	printDir := filepath.Join(dataDir, "prints")
	if err := os.MkdirAll(printDir, 0700); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && !(cfg.Development && u.Scheme == "http")) {
		return nil, errors.New("origin must be an HTTPS URL (HTTP only in development)")
	}
	if !cfg.Development && (cfg.SMTPAddr == "" || cfg.SMTPFrom == "") {
		return nil, errors.New("SMTP address and sender are required outside development mode")
	}
	if cfg.SMTPAddr != "" {
		if host, port, err := net.SplitHostPort(cfg.SMTPAddr); err != nil || host == "" || port == "" {
			return nil, errors.New("SNUSNU_SMTP_ADDR must be host:port, for example smtp.example.net:587")
		}
	}
	if err := validateCaptchaConfig(cfg); err != nil {
		return nil, err
	}
	if len(cfg.MFAKey) != 32 {
		return nil, errors.New("MFA encryption key must be 32 bytes")
	}
	if cfg.PrintRetentionDays == 0 {
		cfg.PrintRetentionDays = DefaultPrintRetentionDays
	}
	if cfg.PrintRetentionMaxDays == 0 {
		cfg.PrintRetentionMaxDays = DefaultPrintRetentionMaxDays
	}
	if err := validatePrintRetention(cfg.PrintRetentionDays, cfg.PrintRetentionMaxDays); err != nil {
		return nil, err
	}
	if cfg.RouterCredentialGraceDays == 0 {
		cfg.RouterCredentialGraceDays = DefaultRouterCredentialGraceDays
	}
	if cfg.RouterCredentialGraceDays < 1 {
		return nil, errors.New("router credential grace period must be at least one day")
	}
	w, err := webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: "snusnu", RPOrigins: []string{cfg.Origin}})
	if err != nil {
		return nil, err
	}
	a := &App{DB: db, Config: cfg, webauthn: w, client: &http.Client{Timeout: 5 * time.Second}, circuitHistory: newDynamicQueue[circuitHistoryRecord](4096, 0, nil), routerLogs: newDynamicQueue[store.LogEntry](65536, 64<<20, func(x store.LogEntry) int { return len(x.Summary) + len(x.DetailsJSON) + 256 }), fatal: make(chan error, 1), historyPending: make(map[string]pendingCircuitHistory), printDir: printDir}
	a.hub = newRouterHub(a)
	if a.maintenance, err = newMaintenanceManager(a, cfg.Tasks); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *App) Handler() http.Handler {
	m := http.NewServeMux()
	m.Handle("GET /assets/", http.StripPrefix("/", assetHandler()))
	m.HandleFunc("GET /livez", a.liveness)
	m.HandleFunc("GET /readyz", a.readiness)
	m.HandleFunc("GET /healthz", a.readiness)
	if a.Config.MetricsKey != "" {
		m.HandleFunc("GET /metrics", a.metricsAuthenticated)
	} else {
		m.HandleFunc("GET /metrics", http.NotFound)
	}
	m.HandleFunc("GET /openapi.json", a.openAPISpec)
	m.HandleFunc("GET /router/v1/ws", a.routerWebSocket)
	m.HandleFunc("GET /", a.home)
	m.HandleFunc("GET /help", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/help/setup", 303) })
	m.HandleFunc("GET /help/setup", a.helpPage("help_setup"))
	m.HandleFunc("GET /help/printing", a.helpPage("help_printing"))
	m.HandleFunc("GET /help/tn5250", a.helpPage("help_tn5250"))
	m.HandleFunc("GET /help/faq", a.helpPage("help_faq"))
	m.HandleFunc("GET /register", a.registerPage)
	m.HandleFunc("POST /register", a.register)
	m.HandleFunc("GET /verify", a.verifyPage)
	m.HandleFunc("POST /verify", a.verify)
	m.HandleFunc("POST /verify/resend", a.resendVerification)
	m.HandleFunc("GET /password-reset", a.passwordResetPage)
	m.HandleFunc("POST /password-reset/request", a.passwordResetRequest)
	m.HandleFunc("POST /password-reset", a.passwordResetComplete)
	m.HandleFunc("GET /login", a.loginPage)
	m.HandleFunc("POST /login", a.login)
	m.HandleFunc("POST /logout", a.anySession(a.logout))
	m.HandleFunc("GET /mfa", a.pending(a.mfaPage))
	m.HandleFunc("POST /mfa/totp", a.pending(a.mfaTOTP))
	m.HandleFunc("POST /mfa/passkey/begin", a.pending(a.passkeyLoginBegin))
	m.HandleFunc("POST /mfa/passkey/finish", a.pending(a.passkeyLoginFinish))
	m.HandleFunc("GET /dashboard", a.full(a.dashboard))
	m.HandleFunc("GET /routers/new", a.full(a.routerNewPage))
	m.HandleFunc("POST /routers", a.full(a.routerCreate))
	m.HandleFunc("GET /routers/{id}", a.full(a.routerDetails))
	m.HandleFunc("POST /routers/{id}/rename", a.full(a.routerRename))
	m.HandleFunc("POST /routers/{id}/pause", a.full(a.routerPause))
	m.HandleFunc("POST /routers/{id}/rotate", a.full(a.routerRotate))
	m.HandleFunc("GET /routers/{id}/remove", a.full(a.routerRemovePage))
	m.HandleFunc("POST /routers/{id}/delete", a.full(a.routerDelete))
	m.HandleFunc("GET /llc-macs", http.NotFound)
	m.HandleFunc("POST /llc-macs", http.NotFound)
	m.HandleFunc("POST /llc-macs/{id}/enabled", http.NotFound)
	m.HandleFunc("POST /llc-macs/{id}/retire", http.NotFound)
	m.HandleFunc("GET /admin/llc-macs", a.admin(a.adminManagedCPPage))
	m.HandleFunc("GET /flows", a.full(a.flows))
	m.HandleFunc("GET /prints", a.full(a.printJobs))
	m.HandleFunc("GET /prints/{id}", a.full(a.printJob))
	m.HandleFunc("GET /prints/{id}/pdf", a.full(a.printJobPDF))
	m.HandleFunc("GET /prints/{id}/scs", a.full(a.printJobSCS))
	m.HandleFunc("POST /prints/mark", a.full(a.printJobsMark))
	m.HandleFunc("POST /prints/delete", a.full(a.printJobsDelete))
	m.HandleFunc("GET /prints/delete-read", a.full(a.printJobsDeleteReadPage))
	m.HandleFunc("POST /prints/delete-read", a.full(a.printJobsDeleteRead))
	m.HandleFunc("GET /circuits", a.full(a.snaCircuits))
	m.HandleFunc("POST /circuits/{id}/reset", a.full(a.resetSNACircuit))
	m.HandleFunc("GET /blocks", a.full(a.blocks))
	m.HandleFunc("POST /blocks/{id}/remove", a.full(a.removeBlock))
	m.HandleFunc("GET /admin/blocks", a.admin(a.adminBlocks))
	m.HandleFunc("GET /profile/edit", a.full(a.profileEditPage))
	m.HandleFunc("POST /profile/edit", a.full(a.profileEdit))
	m.HandleFunc("POST /profile/picture", a.full(a.profilePictureUpload))
	m.HandleFunc("POST /profile/picture/delete", a.full(a.profilePictureDelete))
	m.HandleFunc("GET /profiles/{id}", a.full(a.profileView))
	m.HandleFunc("GET /profiles/{id}/picture", a.full(a.profilePicture))
	m.HandleFunc("POST /profiles/{id}/block", a.full(a.profileBlock))
	m.HandleFunc("GET /settings", a.full(a.settings))
	m.HandleFunc("GET /settings/delete", a.full(a.deleteOwnAccountPage))
	m.HandleFunc("POST /settings/delete", a.full(a.deleteOwnAccount))
	m.HandleFunc("POST /settings/password", a.full(a.changePassword))
	m.HandleFunc("POST /settings/print-retention", a.full(a.setPrintRetention))
	m.HandleFunc("POST /settings/print-notify", a.full(a.setPrintNotify))
	m.HandleFunc("POST /settings/totp/begin", a.full(a.totpBegin))
	m.HandleFunc("POST /settings/totp/finish", a.full(a.totpFinish))
	m.HandleFunc("POST /settings/totp/remove", a.full(a.totpRemove))
	m.HandleFunc("POST /settings/passkey/begin", a.full(a.passkeyRegisterBegin))
	m.HandleFunc("POST /settings/passkey/finish", a.full(a.passkeyRegisterFinish))
	m.HandleFunc("POST /settings/passkey/remove", a.full(a.passkeyRemove))
	m.HandleFunc("POST /settings/telnet-password", a.full(a.telnetPasswordSet))
	m.HandleFunc("POST /settings/telnet-password/remove", a.full(a.telnetPasswordRemove))
	m.HandleFunc("GET /clients", a.full(a.clients))
	m.HandleFunc("POST /clients", a.full(a.createClient))
	m.HandleFunc("POST /clients/revoke", a.full(a.revokeClient))
	m.HandleFunc("GET /directory", a.full(a.globalDirectory))
	m.HandleFunc("GET /directory/{kind}/{netid}/{name}", a.full(a.directoryNode))
	m.HandleFunc("GET /admin/users", a.admin(a.users))
	m.HandleFunc("GET /admin/users/{id}/delete", a.admin(a.adminDeleteUserPage))
	m.HandleFunc("POST /admin/users/{id}/delete", a.admin(a.adminDeleteUser))
	m.HandleFunc("GET /admin/routers", a.admin(a.adminRouters))
	m.HandleFunc("GET /admin/operations", a.admin(a.adminOperations))
	m.HandleFunc("GET /admin/router-sessions", a.admin(a.adminRouterSessionsPage))
	m.HandleFunc("GET /admin/circuits", a.admin(a.adminSNACircuits))
	m.HandleFunc("POST /admin/circuits/{id}/reset", a.admin(a.adminResetSNACircuit))
	m.HandleFunc("POST /admin/operations/{task}/run", a.admin(a.runMaintenanceTask))
	m.HandleFunc("POST /admin/users/role", a.admin(a.setRole))
	m.HandleFunc("POST /admin/users/verify", a.admin(a.adminVerifyUser))
	m.HandleFunc("POST /admin/users/reset-password", a.admin(a.adminResetPassword))
	for _, endpoint := range a.apiEndpoints() {
		m.HandleFunc(endpoint.Method+" "+endpoint.Path, a.api(endpoint.Handler))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		m.ServeHTTP(w, r)
	})
}

type handler func(http.ResponseWriter, *http.Request, store.User, store.Session)

func (a *App) auth(w http.ResponseWriter, r *http.Request) (store.User, store.Session, bool) {
	c, err := r.Cookie("snusnu_session")
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return store.User{}, store.Session{}, false
	}
	s, err := a.DB.Session(r.Context(), c.Value)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return store.User{}, store.Session{}, false
	}
	if s.State == "enroll" {
		// Sessions from the retired MFA enrolment reminder: sign them out,
		// and the next sign-in opens a normal session.
		a.forgetRecentAuth(s.ID)
		a.DB.Exec(r.Context(), "DELETE FROM sessions WHERE id=?", s.ID)
		a.clearSession(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return store.User{}, store.Session{}, false
	}
	u, err := a.DB.UserByID(r.Context(), s.UserID)
	if err != nil {
		http.Error(w, "session user missing", 500)
		return store.User{}, store.Session{}, false
	}
	if r.Method == http.MethodPost {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			err = r.ParseMultipartForm(1 << 20)
		} else {
			err = r.ParseForm()
		}
		if err != nil {
			http.Error(w, "bad form", 400)
			return store.User{}, store.Session{}, false
		}
		csrf := r.FormValue("csrf")
		if csrf == "" {
			csrf = r.Header.Get("X-CSRF-Token")
		}
		if subtle.ConstantTimeCompare([]byte(csrf), []byte(s.CSRF)) != 1 {
			http.Error(w, "invalid CSRF token", 403)
			return store.User{}, store.Session{}, false
		}
	}
	return u, s, true
}
func (a *App) full(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, s, ok := a.auth(w, r)
		if !ok {
			return
		}
		if s.State != "full" {
			http.Redirect(w, r, "/mfa", 303)
			return
		}
		h(w, r, u, s)
	}
}

// anySession admits a session in any state, including one still waiting for
// its second factor. It still checks the CSRF token on POST.
func (a *App) anySession(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, s, ok := a.auth(w, r)
		if !ok {
			return
		}
		h(w, r, u, s)
	}
}
func (a *App) pending(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, s, ok := a.auth(w, r)
		if !ok {
			return
		}
		if s.State == "full" {
			http.Redirect(w, r, "/directory", 303)
			return
		}
		h(w, r, u, s)
	}
}
func (a *App) admin(h handler) http.HandlerFunc {
	return a.full(func(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
		if u.Role != "admin" {
			http.Error(w, "forbidden", 403)
			return
		}
		h(w, r, u, s)
	})
}
func (a *App) setSession(w http.ResponseWriter, token string, remember bool) {
	cookie := &http.Cookie{Name: "snusnu_session", Value: token, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(a.Config.Origin, "https://"), SameSite: http.SameSiteLaxMode}
	if remember {
		cookie.MaxAge = 30 * 24 * 3600
	}
	http.SetCookie(w, cookie)
}
func (a *App) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "snusnu_session", Path: "/", MaxAge: -1, HttpOnly: true})
}
func (a *App) home(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/directory", 303) }

// logout ends the session whatever its state, so a sign-in waiting for its
// second factor can be abandoned and the pending session revoked.
func (a *App) logout(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	a.forgetRecentAuth(s.ID)
	if _, err := a.DB.Exec(r.Context(), "DELETE FROM sessions WHERE id=?", s.ID); err != nil {
		dbError(w, err)
		return
	}
	a.clearSession(w)
	http.Redirect(w, r, "/login", 303)
}

func (a *App) registerPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, "register", map[string]any{"CaptchaKey": a.Config.CaptchaSiteKey})
}
func (a *App) register(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	if !a.captcha(w, r, "REGISTER") {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if _, err := mail.ParseAddress(email); err != nil || len(email) > 254 || strings.ContainsAny(email, "<> ") {
		http.Error(w, "invalid email", 400)
		return
	}
	netid := strings.ToUpper(strings.TrimSpace(r.FormValue("netid")))
	if !store.ValidNetID(netid) {
		http.Error(w, "NETID must be 1-8 valid SNA characters", http.StatusBadRequest)
		return
	}
	password := r.FormValue("password")
	if len(password) < 12 || len(password) > 72 {
		http.Error(w, "password must be 12-72 characters", 400)
		return
	}
	if r.FormValue("password_confirm") != password {
		http.Error(w, "passwords do not match", 400)
		return
	}
	ctx := r.Context()
	if _, over := a.overLimit(ctx, store.Hash("register-ip:"+a.clientIP(r)), registerIPLimit, registerIPWindow); over {
		http.Error(w, "too many registrations; try later", 429)
		return
	}
	if _, over := a.overLimit(ctx, store.Hash("register-global"), registerGlobalLimit, registerGlobalWindow); over {
		http.Error(w, "too many registrations; try later", 429)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	// NETIDs are public in the directory, so a taken NETID is reported. A
	// registered email address is not: that gets the same response as a
	// new account, and the address's owner is told.
	netidTaken, emailTaken, err := a.registrationConflicts(ctx, email, netid)
	if err != nil {
		dbError(w, err)
		return
	}
	if netidTaken {
		http.Error(w, "NETID already registered", http.StatusConflict)
		return
	}
	if emailTaken {
		a.duplicateRegistration(w, r, email)
		return
	}
	id, err := store.Random()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	code, err := verificationCode()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	tx, err := a.DB.DB.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, a.DB.Q("INSERT INTO users(id,email,password_hash,role,netid,created_at) VALUES(?,?,?,'user',?,?)"), id, email, string(hash), netid, store.Now())
	if err != nil {
		tx.Rollback()
		// A concurrent registration took the address or NETID.
		netidTaken, emailTaken, cerr := a.registrationConflicts(ctx, email, netid)
		switch {
		case cerr != nil:
			dbError(w, cerr)
		case netidTaken:
			http.Error(w, "NETID already registered", http.StatusConflict)
		case emailTaken:
			a.duplicateRegistration(w, r, email)
		default:
			dbError(w, err)
		}
		return
	}
	_, err = tx.ExecContext(ctx, a.DB.Q("INSERT INTO email_tokens(user_id,code_hash,expires_at) VALUES(?,?,?)"), id, store.Hash(id+code), store.Now()+600)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if err = tx.Commit(); err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if err = a.sendVerification(email, code); err != nil {
		log.Printf("verification email delivery failed for user %s: %v", id, err)
		http.Error(w, "email delivery failed", 500)
		return
	}
	http.Redirect(w, r, "/verify?email="+url.QueryEscape(email), 303)
}

// registrationConflicts reports whether the NETID and the email address
// already belong to an account.
func (a *App) registrationConflicts(ctx context.Context, email, netid string) (netidTaken, emailTaken bool, err error) {
	var n int
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM users WHERE netid=?", netid).Scan(&n); err != nil {
		return
	}
	netidTaken = n > 0
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM users WHERE email=?", email).Scan(&n); err != nil {
		return
	}
	emailTaken = n > 0
	return
}

// duplicateRegistration answers a registration for an address that already
// has an account exactly as a successful registration is answered, and tells
// the address's owner, at most once a day.
func (a *App) duplicateRegistration(w http.ResponseWriter, r *http.Request, email string) {
	if n, over := a.overLimit(r.Context(), store.Hash("register-duplicate:"+email), duplicateNoticeLimit, duplicateNoticeWindow); !over && n == 1 {
		a.notifyDuplicateRegistration(email)
	}
	http.Redirect(w, r, "/verify?email="+url.QueryEscape(email), 303)
}
func verificationCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}
func (a *App) sendVerification(email, code string) error {
	return a.sendEmailCode(email, code, "email verification")
}
func (a *App) sendEmailCode(email, code, purpose string) error {
	if a.Config.Development {
		log.Printf("development %s code for %s: %s", purpose, email, code)
		return nil
	}
	return a.sendMail(email, "snusnu "+purpose, "Your "+purpose+" code is "+code+". It expires in 10 minutes.")
}

// sendMail sends a plain text message over SMTP with STARTTLS. In
// development mode it writes the message to the log instead.
func (a *App) sendMail(email, subject, body string) error {
	subject = mailSubject(subject)
	if a.mailHook != nil {
		return a.mailHook(email, subject, body)
	}
	if a.Config.Development {
		log.Printf("development email to %s: %s: %s", email, subject, body)
		return nil
	}
	from := a.Config.SMTPFrom
	if from == "" {
		return errors.New("SMTP_FROM missing")
	}
	msg := []byte("From: " + from + "\r\nTo: " + email + "\r\nSubject: " + mime.QEncoding.Encode("utf-8", subject) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body + "\r\n")
	host, _, err := net.SplitHostPort(a.Config.SMTPAddr)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", a.Config.SMTPAddr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return errors.New("SMTP server does not offer STARTTLS")
	}
	if err = c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
		return err
	}
	if a.Config.SMTPUser != "" {
		if err = c.Auth(smtp.PlainAuth("", a.Config.SMTPUser, a.Config.SMTPPassword, host)); err != nil {
			return err
		}
	}
	if err = c.Mail(from); err != nil {
		return err
	}
	if err = c.Rcpt(email); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(msg); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// mailSubject keeps a subject, which may carry text printed by a remote
// host, to one line of printable characters.
func mailSubject(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > 150 {
		s = string(runes[:150])
	}
	return s
}
func (a *App) verifyPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, "verify", map[string]any{"Email": r.URL.Query().Get("email")})
}
func (a *App) resendVerification(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	ctx := r.Context()
	for _, limit := range []struct {
		key    string
		limit  int
		window int64
	}{
		{store.Hash("verify-resend-ip:" + a.clientIP(r)), resendIPLimit, resendIPWindow},
		{store.Hash("verify-resend-global"), resendGlobalLimit, resendGlobalWindow},
		// Counted for every address, registered or not, so that the
		// limit does not reveal which addresses have accounts.
		{store.Hash("verify-resend:" + email), 3, 900},
	} {
		if _, over := a.overLimit(ctx, limit.key, limit.limit, limit.window); over {
			http.Error(w, "too many requests; try later", 429)
			return
		}
	}
	// Every outcome below gets the same response, so that it does not
	// reveal whether the address has an unverified account.
	done := func() { http.Redirect(w, r, "/verify?email="+url.QueryEscape(email), 303) }
	u, err := a.DB.UserByEmail(ctx, email)
	if err != nil || u.VerifiedAt != 0 {
		done()
		return
	}
	// After too many wrong codes, no new code until the window ends.
	if n, err := a.attemptCount(ctx, verifyCodeKey(u.ID)); err != nil || n >= codeDailyLimit {
		done()
		return
	}
	var expires int64
	err = a.DB.Row(ctx, "SELECT expires_at FROM email_tokens WHERE user_id=?", u.ID).Scan(&expires)
	if err != nil && err != sql.ErrNoRows {
		dbError(w, err)
		return
	}
	if expires > store.Now()+540 {
		done() // the last code was sent less than a minute ago
		return
	}
	code, err := verificationCode()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if _, err = a.DB.Exec(ctx, "INSERT INTO email_tokens(user_id,code_hash,expires_at,attempts) VALUES(?,?,?,0) ON CONFLICT(user_id) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0", u.ID, store.Hash(u.ID+code), store.Now()+600); err != nil {
		dbError(w, err)
		return
	}
	if err = a.sendVerification(email, code); err != nil {
		log.Printf("verification email delivery failed for user %s: %v", u.ID, err)
	}
	done()
}
func (a *App) verify(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	ctx := r.Context()
	if _, over := a.overLimit(ctx, a.codeIPKey(r), codeIPLimit, codeIPWindow); over {
		http.Error(w, "too many attempts; try later", 429)
		return
	}
	invalid := func() { http.Error(w, "invalid or expired code", 400) }
	u, err := a.DB.UserByEmail(ctx, strings.ToLower(strings.TrimSpace(r.FormValue("email"))))
	if err != nil || u.VerifiedAt != 0 || len(r.FormValue("code")) != 6 {
		invalid()
		return
	}
	var hash string
	var expires int64
	var attempts int
	err = a.DB.Row(ctx, "SELECT code_hash,expires_at,attempts FROM email_tokens WHERE user_id=?", u.ID).Scan(&hash, &expires, &attempts)
	if err != nil || expires < store.Now() || attempts >= 5 {
		invalid()
		return
	}
	// Each code allows five attempts, and each account ten a day however
	// many codes are requested. Reaching the daily limit discards the code.
	day, over := a.overLimit(ctx, verifyCodeKey(u.ID), codeDailyLimit, codeDailyWindow)
	if over {
		a.DB.Exec(ctx, "DELETE FROM email_tokens WHERE user_id=?", u.ID)
		invalid()
		return
	}
	res, err := a.DB.Exec(ctx, "UPDATE email_tokens SET attempts=attempts+1 WHERE user_id=? AND attempts<5 AND expires_at>?", u.ID, store.Now())
	if err != nil {
		dbError(w, err)
		return
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		invalid()
		return
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(store.Hash(u.ID+r.FormValue("code")))) != 1 {
		if day >= codeDailyLimit {
			a.DB.Exec(ctx, "DELETE FROM email_tokens WHERE user_id=?", u.ID)
		}
		invalid()
		return
	}
	tx, err := a.DB.DB.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, a.DB.Q("UPDATE users SET verified_at=? WHERE id=?"), store.Now(), u.ID); err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if _, err = tx.ExecContext(ctx, a.DB.Q("DELETE FROM email_tokens WHERE user_id=?"), u.ID); err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if err = tx.Commit(); err != nil {
		http.Error(w, "server error", 500)
		return
	}
	http.Redirect(w, r, "/login", 303)
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, "login", map[string]any{"CaptchaKey": a.loginCaptchaKey(r, "")})
}

// loginCaptchaKey is the site key when this sign-in needs reCAPTCHA: after a
// failed attempt from the client's address or against the given address in
// the current window. A first attempt goes without one.
func (a *App) loginCaptchaKey(r *http.Request, email string) string {
	if a.Config.CaptchaSiteKey == "" {
		return ""
	}
	ipKey, emailKey := a.loginKeys(r, email)
	keys := []string{ipKey}
	if email != "" {
		keys = append(keys, emailKey)
	}
	for _, key := range keys {
		if n, err := a.attemptCount(r.Context(), key); err != nil || n > 0 {
			return a.Config.CaptchaSiteKey
		}
	}
	return ""
}
func (a *App) loginError(w http.ResponseWriter, r *http.Request, status int, message, email string, remember bool) {
	w.WriteHeader(status)
	a.render(w, "login", map[string]any{
		"CaptchaKey": a.loginCaptchaKey(r, email),
		"Error":      message,
		"Email":      email,
		"Remember":   remember,
	})
}
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	remember := r.FormValue("remember") == "1"
	if a.loginCaptchaKey(r, email) != "" {
		if status, message := a.checkCaptcha(r, "LOGIN"); status != 0 {
			a.loginError(w, r, status, message, email, remember)
			return
		}
	}
	// Each attempt is counted against the client IP and then the address
	// before the password is checked, in one statement per key, so parallel
	// guesses cannot exceed either limit. An attempt refused by the IP limit
	// is not counted against the address.
	ipKey, emailKey := a.loginKeys(r, email)
	for _, key := range []string{ipKey, emailKey} {
		if _, over := a.overLimit(r.Context(), key, loginLimit, loginWindow); over {
			a.loginError(w, r, http.StatusTooManyRequests, "Too many attempts; try again later.", email, remember)
			return
		}
	}
	u, err := a.DB.UserByEmail(r.Context(), email)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(r.FormValue("password"))) != nil {
		a.loginError(w, r, http.StatusUnauthorized, "The email address or password is incorrect.", email, remember)
		return
	}
	// A correct password clears only the address's counter. The client IP
	// keeps its failures, so signing in to an account of one's own does not
	// reset the budget for guessing passwords of other accounts from the
	// same address; the successful attempt itself is taken back.
	a.clearFailures(r, []string{emailKey})
	a.refundAttempt(r.Context(), ipKey)
	if u.VerifiedAt == 0 {
		a.loginError(w, r, http.StatusForbidden, "Verify your email address before signing in.", email, remember)
		return
	}
	var count int
	if err = a.DB.Row(r.Context(), "SELECT COUNT(*) FROM passkeys WHERE user_id=?", u.ID).Scan(&count); err != nil {
		http.Error(w, "server error", 500)
		return
	}
	state := "full"
	if u.TOTPSecret != "" || count > 0 {
		state = "mfa"
	}
	token, session, err := a.DB.NewSessionWithRemember(r.Context(), u.ID, state, remember)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	a.setSession(w, token, remember)
	a.markRecentAuth(session.ID)
	if state == "full" {
		http.Redirect(w, r, "/directory", 303)
	} else {
		http.Redirect(w, r, "/mfa", 303)
	}
}

func mustHost(origin string) string { u, _ := url.Parse(origin); return u.Hostname() }

func (a *App) api(h func(http.ResponseWriter, *http.Request, store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			http.Error(w, "unauthorized", 401)
			return
		}
		var id string
		err := a.DB.Row(r.Context(), "SELECT user_id FROM api_clients WHERE secret_hash=? AND revoked_at=0", store.Hash(parts[1])).Scan(&id)
		if err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		u, err := a.DB.UserByID(r.Context(), id)
		if err != nil || u.VerifiedAt == 0 {
			http.Error(w, "unauthorized", 401)
			return
		}
		h(w, r, u)
	}
}
func jsonResponse(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Print(err)
	}
}
func dbError(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, nil)
	} else {
		log.Print(err)
		http.Error(w, "database error", 500)
	}
}
func (a *App) render(w http.ResponseWriter, name string, data map[string]any) {
	pageLayout := strings.Replace(layout, `<a class="nav-link" href="/llc-macs">LLC MACs</a>`, "", 1)
	pageLayout = strings.Replace(pageLayout, `<a class="nav-link" href="/clients">API clients</a>`, "", 1)
	pageLayout = strings.Replace(pageLayout, `<a class="nav-link" href="/flows">Flows</a>`, `<a class="nav-link" href="/flows">Flows</a><a class="nav-link" href="/circuits">SNA circuits</a><a class="nav-link" href="/prints">Prints{{if .PrintUnread}} <span class="badge rounded-pill text-bg-light">{{.PrintUnread}}<span class="visually-hidden"> unread</span></span>{{end}}</a>`, 1)
	pageLayout = strings.Replace(pageLayout, `>All MACs</a>`, `>LLC allocations</a>`, 1)
	pageLayout = strings.Replace(pageLayout, `<a class="dropdown-item" href="/admin/routers">All routers</a>`, `<a class="dropdown-item" href="/admin/routers">All routers</a><a class="dropdown-item" href="/admin/router-sessions">Router sessions</a><a class="dropdown-item" href="/admin/circuits">All SNA circuits</a><a class="dropdown-item" href="/admin/operations">Operations</a>`, 1)
	pageLayout = strings.Replace(pageLayout, `<a class="dropdown-item" href="/settings">Settings</a>`, `<a class="dropdown-item" href="/settings">Settings</a><a class="dropdown-item" href="/clients">API keys</a>`, 1)
	t, err := template.New("page").Funcs(template.FuncMap{"date": func(unix int64) string {
		if unix == 0 {
			return "Never"
		}
		return time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}, "prettyJSON": prettyJSON, "add": func(a, b int) int { return a + b }, "avatar": avatarImg, "captchaScript": a.captchaScript, "buildVersion": BuildVersion}).Parse(pageLayout + nodeAddressTemplate + printRetentionTemplate + printUsageTemplate + printMetadataTemplate + pages[name])
	if err != nil {
		log.Print(err)
		http.Error(w, "template error", 500)
		return
	}
	if u, ok := data["User"].(store.User); ok && u.ID != "" {
		if _, set := data["PrintUnread"]; !set {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if n, err := a.DB.CountUnreadPrintJobs(ctx, u.ID); err == nil {
				data["PrintUnread"] = n
			}
			cancel()
		}
		if _, set := data["UserHasPicture"]; !set {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			var picture int
			if err := a.DB.Row(ctx, "SELECT CASE WHEN picture IS NULL THEN 0 ELSE 1 END FROM users WHERE id=?", u.ID).Scan(&picture); err == nil {
				data["UserHasPicture"] = picture != 0
			}
			cancel()
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err = t.Execute(w, data); err != nil {
		log.Print(err)
	}
}

func prettyJSON(raw string) string {
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(raw), "", "  "); err != nil {
		return raw
	}
	return out.String()
}
