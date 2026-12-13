package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/server"
	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/webtls"
)

func main() {
	if err := run(); err != nil {
		log.Printf("fatal: %v", err)
		os.Exit(1)
	}
}

func run() (runErr error) {
	addr := flag.String("listen", env("SNUSNU_LISTEN", ":8080"), "HTTP listen address (host:port or :port for all interfaces); serves HTTPS when TLS is configured")
	redirectAddr := flag.String("redirect-listen", os.Getenv("SNUSNU_REDIRECT_LISTEN"), "optional HTTP listen address (for example :80) that redirects to the HTTPS origin and answers ACME HTTP-01 challenges")
	promote := flag.String("promote-email", "", "promote a verified user to admin and exit")
	resetMFA := flag.String("reset-mfa-email", "", "clear a user's MFA factors and sessions, then exit")
	showVersion := flag.Bool("version", false, "print the build version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("snusnu-concentrator " + server.BuildVersion())
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	driver := env("SNUSNU_DB_DRIVER", "sqlite")
	dsn := env("SNUSNU_DB_DSN", "snusnu.db")
	if *promote != "" || *resetMFA != "" {
		return runAdmin(ctx, driver, dsn, *promote, *resetMFA)
	}
	log.Printf("snusnu concentrator %s starting", server.BuildVersion())
	// The lease comes before any migration, so a second process started
	// against a served database exits without touching its schema.
	instanceID := store.RandomUUID()
	db, err := store.OpenInstance(ctx, driver, dsn, instanceID)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.DB.Close(); err != nil && runErr == nil {
			runErr = fmt.Errorf("close database: %w", err)
		}
	}()
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := db.ReleaseInstance(releaseCtx, instanceID); err != nil {
			if runErr == nil {
				runErr = fmt.Errorf("release instance lease: %w", err)
			} else {
				log.Printf("release instance lease: %v", err)
			}
		}
	}()
	if err := db.ResetLiveState(ctx); err != nil {
		return err
	}
	// With the lease held and the scheduler not yet started, a run still
	// marked as running was interrupted by an earlier process.
	if n, err := db.FailInterruptedMaintenanceRuns(ctx); err != nil {
		return err
	} else if n > 0 {
		log.Printf("marked %d interrupted maintenance runs as failed", n)
	}
	key, err := hex.DecodeString(os.Getenv("SNUSNU_MFA_KEY"))
	if err != nil || len(key) != 32 {
		return errors.New("SNUSNU_MFA_KEY must be 64 hex characters")
	}
	printRetention, printRetentionMax, err := server.ParsePrintRetention(os.Getenv("SNUSNU_PRINT_RETENTION_DAYS"), os.Getenv("SNUSNU_PRINT_RETENTION_MAX_DAYS"))
	if err != nil {
		return err
	}
	printQuota, err := server.ParsePrintQuota(os.Getenv("SNUSNU_PRINT_QUOTA_BYTES"), os.Getenv("SNUSNU_PRINT_QUOTA_JOBS"), os.Getenv("SNUSNU_PRINT_MIN_FREE_BYTES"))
	if err != nil {
		return err
	}
	tasks, err := server.TaskSettingsFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	credentialGrace, err := server.ParseRouterCredentialGrace(os.Getenv("SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS"))
	if err != nil {
		return err
	}
	releaseBaseURL, err := server.ParseReleaseBaseURL(os.Getenv("SNUSNU_RELEASE_BASE_URL"))
	if err != nil {
		return err
	}
	trustedProxies, err := server.ParseTrustedProxies(os.Getenv("SNUSNU_TRUSTED_PROXIES"))
	if err != nil {
		return err
	}
	routerLimits, err := server.RouterLimitsFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	origin := env("SNUSNU_ORIGIN", "http://localhost:8080")
	tlsSettings, err := webtls.FromEnv(os.Getenv, env("SNUSNU_DATA_DIR", "snusnu-data"), *redirectAddr)
	if err != nil {
		return err
	}
	srv := server.New(*addr)
	web, err := webtls.New(tlsSettings, srv, origin)
	if err != nil {
		return err
	}
	app, err := server.NewApp(db, server.Config{RouterLimits: routerLimits, PrintRetentionDays: printRetention, PrintRetentionMaxDays: printRetentionMax, PrintQuota: printQuota, RouterCredentialGraceDays: credentialGrace, Tasks: tasks, Origin: origin, TrustedProxies: trustedProxies, Development: os.Getenv("SNUSNU_DEV") == "1", SNADebug: os.Getenv("SNUSNU_SNA_DEBUG") == "1", MFAKey: key, MetricsKey: os.Getenv("SNUSNU_METRICS_KEY"), SMTPAddr: os.Getenv("SNUSNU_SMTP_ADDR"), SMTPFrom: os.Getenv("SNUSNU_SMTP_FROM"), SMTPUser: os.Getenv("SNUSNU_SMTP_USER"), SMTPPassword: os.Getenv("SNUSNU_SMTP_PASSWORD"), CaptchaSiteKey: os.Getenv("SNUSNU_RECAPTCHA_SITE_KEY"), CaptchaSecret: os.Getenv("SNUSNU_RECAPTCHA_SECRET"), CaptchaProject: os.Getenv("SNUSNU_RECAPTCHA_PROJECT"), CaptchaAPIKey: os.Getenv("SNUSNU_RECAPTCHA_API_KEY"), DataDir: env("SNUSNU_DATA_DIR", "snusnu-data"), ReleaseBaseURL: releaseBaseURL, TemplateDir: os.Getenv("SNUSNU_TEMPLATE_DIR")})
	if err != nil {
		return err
	}
	if err := app.InitializeRouterPolicy(ctx); err != nil {
		return err
	}
	if err := app.StartLocalSNA(ctx); err != nil {
		return err
	}
	tn5250Idle, err := server.ParseGatewayIdle(os.Getenv("SNUSNU_TN5250_IDLE_MINUTES"))
	if err != nil {
		return err
	}
	if err := app.StartTN5250(ctx, server.GatewayConfig{Listen: os.Getenv("SNUSNU_TN5250_LISTEN"), ListenTLS: os.Getenv("SNUSNU_TN5250S_LISTEN"), TLS: web.ServiceTLSConfig(), Idle: tn5250Idle}); err != nil {
		return err
	}
	app.StartMaintenance(ctx)
	app.StartInstanceHeartbeat(ctx, instanceID)
	srv.Handler = app.Handler()
	logListeners(*addr, tlsSettings, web, trustedProxies)
	done := make(chan error, 1)
	go func() { done <- web.ListenAndServe() }()
	var cause error
	serverDone := false
	select {
	case err := <-done:
		serverDone = true
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			cause = fmt.Errorf("serve HTTP: %w", err)
		}
	case <-ctx.Done():
	case err := <-app.Fatal():
		cause = err
		log.Printf("fatal concentrator condition: %v", err)
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 15*time.Second)
	gatewayCtx, gatewayCancel := context.WithTimeout(drainCtx, 5*time.Second)
	app.ShutdownTN5250(gatewayCtx)
	gatewayCancel()
	if clean := app.BeginDrain(drainCtx); !clean {
		log.Printf("router drain deadline exceeded; forcing process shutdown")
	}
	drainCancel()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := web.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP shutdown: %v", err)
		if cause == nil {
			cause = fmt.Errorf("HTTP shutdown: %w", err)
		}
	}
	cancel()
	backgroundCtx, backgroundCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := app.ShutdownBackground(backgroundCtx); err != nil {
		log.Printf("background shutdown: %v; pending records discarded", err)
		if cause == nil {
			cause = fmt.Errorf("background shutdown: %w", err)
		}
	}
	backgroundCancel()
	if !serverDone {
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) && cause == nil {
			cause = fmt.Errorf("serve HTTP: %w", err)
		}
	}
	return cause
}

// runAdmin runs -promote-email or -reset-mfa-email. These may run while a
// concentrator serves the database, so they take no instance lease and
// migrate only when the lease is free (see store.OpenAdmin).
func runAdmin(ctx context.Context, driver, dsn, promote, resetMFA string) (runErr error) {
	if promote != "" && resetMFA != "" {
		return errors.New("use one of -promote-email and -reset-mfa-email at a time")
	}
	db, err := store.OpenAdmin(ctx, driver, dsn)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.DB.Close(); err != nil && runErr == nil {
			runErr = fmt.Errorf("close database: %w", err)
		}
	}()
	if promote != "" {
		email := normalizeEmail(promote)
		res, err := db.Exec(ctx, "UPDATE users SET role='admin' WHERE email=? AND verified_at>0", email)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("verified user not found")
		}
		log.Printf("promoted %s to admin", email)
		return nil
	}
	email := normalizeEmail(resetMFA)
	if err := db.ResetMFA(ctx, email); err != nil {
		return err
	}
	log.Printf("reset MFA and sessions for %s", email)
	return nil
}

// normalizeEmail matches the form registration stores addresses in.
func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func logListeners(addr string, tlsSettings webtls.Settings, web *webtls.Server, trustedProxies server.TrustedProxies) {
	switch web.Mode() {
	case webtls.ModeACME:
		log.Printf("serving HTTPS on %s with ACME certificates for %v from %s", addr, web.Domains(), tlsSettings.ACMEURL)
	case webtls.ModeFiles:
		log.Printf("serving HTTPS on %s with certificate %s", addr, tlsSettings.CertFile)
	default:
		log.Printf("serving HTTP on %s", addr)
	}
	if tlsSettings.RedirectListen != "" {
		log.Printf("redirecting HTTP on %s to HTTPS", tlsSettings.RedirectListen)
	}
	if trustedProxies.Enabled() {
		log.Printf("trusting X-Forwarded-For from %s", trustedProxies)
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
