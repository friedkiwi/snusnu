// Package webtls serves the concentrator's HTTP handler as plain HTTP, with
// static certificate files, or with certificates obtained and renewed from
// an ACME certificate authority, in the manner of Gitea's [server] ACME
// settings. It also runs the optional HTTP listener that redirects to the
// HTTPS origin and answers ACME HTTP-01 challenges.
package webtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
)

// ACME directory URLs of Let's Encrypt.
const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Mode selects how the main listener is served.
type Mode string

const (
	ModeOff   Mode = "off"   // plain HTTP; TLS is terminated elsewhere
	ModeFiles Mode = "files" // static certificate and key files
	ModeACME  Mode = "acme"  // certificates from an ACME CA
)

// Settings is the listener and TLS configuration.
type Settings struct {
	Mode Mode
	// CertFile and KeyFile are PEM files for ModeFiles.
	CertFile, KeyFile string
	// ACMEURL is the ACME directory URL; it defaults to LetsEncryptProduction.
	ACMEURL string
	// ACMEEmail is the optional account contact address.
	ACMEEmail string
	// ACMEAcceptTOS records explicit acceptance of the CA's terms of service.
	ACMEAcceptTOS bool
	// ACMEDirectory stores the ACME account, certificates and keys.
	ACMEDirectory string
	// ACMECARoot is an optional PEM file of roots trusted for the ACME
	// server's own HTTPS endpoint (for private CAs and Pebble).
	ACMECARoot string
	// Domains are the certificate names. Empty means the origin's host.
	Domains []string
	// RedirectListen is the address of the HTTP listener that redirects to
	// the origin and answers HTTP-01 challenges. Empty disables it.
	RedirectListen string

	disableHTTPChallenge    bool // tests
	disableTLSALPNChallenge bool // tests
}

// FromEnv reads the SNUSNU_TLS_* and SNUSNU_ACME_* variables. dataDir is
// SNUSNU_DATA_DIR, under which ACME state is kept by default; redirectListen
// is the -redirect-listen flag value (SNUSNU_REDIRECT_LISTEN by default).
func FromEnv(getenv func(string) string, dataDir, redirectListen string) (Settings, error) {
	s := Settings{Mode: ModeOff, CertFile: strings.TrimSpace(getenv("SNUSNU_TLS_CERT_FILE")), KeyFile: strings.TrimSpace(getenv("SNUSNU_TLS_KEY_FILE")), RedirectListen: strings.TrimSpace(redirectListen)}
	acme, err := parseBool(getenv, "SNUSNU_ACME_ENABLE")
	if err != nil {
		return Settings{}, err
	}
	if s.CertFile != "" || s.KeyFile != "" {
		if s.CertFile == "" || s.KeyFile == "" {
			return Settings{}, errors.New("SNUSNU_TLS_CERT_FILE and SNUSNU_TLS_KEY_FILE must be set together")
		}
		if acme {
			return Settings{}, errors.New("SNUSNU_ACME_ENABLE cannot be combined with SNUSNU_TLS_CERT_FILE and SNUSNU_TLS_KEY_FILE")
		}
		s.Mode = ModeFiles
	}
	if acme {
		s.Mode = ModeACME
		s.ACMEURL = strings.TrimSpace(getenv("SNUSNU_ACME_URL"))
		if s.ACMEURL == "" {
			s.ACMEURL = LetsEncryptProduction
		}
		s.ACMEEmail = strings.TrimSpace(getenv("SNUSNU_ACME_EMAIL"))
		if s.ACMEAcceptTOS, err = parseBool(getenv, "SNUSNU_ACME_ACCEPT_TOS"); err != nil {
			return Settings{}, err
		}
		s.ACMEDirectory = strings.TrimSpace(getenv("SNUSNU_ACME_DIRECTORY"))
		if s.ACMEDirectory == "" {
			s.ACMEDirectory = filepath.Join(dataDir, "acme")
		}
		s.ACMECARoot = strings.TrimSpace(getenv("SNUSNU_ACME_CA_ROOT"))
		for _, d := range strings.Split(getenv("SNUSNU_ACME_DOMAINS"), ",") {
			if d = strings.TrimSpace(d); d != "" {
				s.Domains = append(s.Domains, d)
			}
		}
	}
	return s, nil
}

func parseBool(getenv func(string) string, name string) (bool, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false, got %q", name, v)
	}
	return b, nil
}

// Server runs the main listener and the optional redirect listener.
type Server struct {
	settings Settings
	main     *http.Server
	redirect *http.Server
	domains  []string
	acme     *acmeSetup
	magic    *certmagic.Config
	cache    *certmagic.Cache
	cancel   context.CancelFunc

	mu      sync.Mutex
	stopped bool
	// host is the origin's host name: the certificate name other TLS
	// services ask for when their clients send no SNI.
	host string

	// certChanged is closed and replaced whenever certmagic reports a
	// certificate event (obtained, renewed, loaded): service listeners
	// waiting for the web certificate retry then. Own lock: certmagic
	// calls back from its goroutines and must never wait on mu.
	certMu      sync.Mutex
	certChanged chan struct{}
}

// New validates settings against the public origin and prepares srv, whose
// Addr and Handler must be set, to be served. It loads static certificates
// and configures ACME but does not bind sockets or contact the CA.
func New(s Settings, srv *http.Server, origin string) (*Server, error) {
	if s.Mode == "" {
		s.Mode = ModeOff
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid origin %q", origin)
	}
	host := strings.ToLower(u.Hostname())
	w := &Server{settings: s, main: srv, host: host, certChanged: make(chan struct{})}
	switch s.Mode {
	case ModeOff:
		if s.RedirectListen != "" {
			return nil, errors.New("SNUSNU_REDIRECT_LISTEN requires TLS (SNUSNU_ACME_ENABLE or SNUSNU_TLS_CERT_FILE)")
		}
		return w, nil
	case ModeFiles, ModeACME:
	default:
		return nil, fmt.Errorf("unknown TLS mode %q", s.Mode)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("SNUSNU_ORIGIN must be an https:// URL when the concentrator serves TLS, got %q", origin)
	}
	if s.RedirectListen != "" {
		if _, _, err := net.SplitHostPort(s.RedirectListen); err != nil {
			return nil, fmt.Errorf("invalid redirect listen address %q: %v", s.RedirectListen, err)
		}
		target := "https://" + u.Host
		var handler http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			code := http.StatusMovedPermanently
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				code = http.StatusPermanentRedirect
			}
			http.Redirect(rw, r, target+r.URL.RequestURI(), code)
		})
		w.redirect = &http.Server{Addr: s.RedirectListen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	}
	if s.Mode == ModeFiles {
		cert, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS certificate: %w", err)
		}
		if err := cert.Leaf.VerifyHostname(host); err != nil {
			return nil, fmt.Errorf("TLS certificate %s does not cover the SNUSNU_ORIGIN host: %w", s.CertFile, err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		return w, nil
	}
	return w, w.configureACME(host)
}

func (w *Server) configureACME(originHost string) error {
	s := w.settings
	if !s.ACMEAcceptTOS {
		return errors.New("ACME requires SNUSNU_ACME_ACCEPT_TOS=true to accept the certificate authority's terms of service")
	}
	ca, err := url.Parse(s.ACMEURL)
	if err != nil || ca.Scheme != "https" || ca.Host == "" {
		return fmt.Errorf("SNUSNU_ACME_URL must be an https:// ACME directory URL, got %q", s.ACMEURL)
	}
	if net.ParseIP(originHost) != nil {
		return fmt.Errorf("ACME needs a DNS name in SNUSNU_ORIGIN, not the IP address %s", originHost)
	}
	domains := s.Domains
	if len(domains) == 0 {
		domains = []string{originHost}
	}
	covered := false
	for i, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if d == "" || strings.ContainsAny(d, "*/: ") || net.ParseIP(d) != nil {
			return fmt.Errorf("SNUSNU_ACME_DOMAINS: %q is not a DNS name usable with HTTP-01 or TLS-ALPN-01", domains[i])
		}
		domains[i] = d
		covered = covered || d == originHost
	}
	if !covered {
		return fmt.Errorf("SNUSNU_ACME_DOMAINS must include the SNUSNU_ORIGIN host %s", originHost)
	}
	w.domains = domains
	var roots *x509.CertPool
	if s.ACMECARoot != "" {
		pem, err := os.ReadFile(s.ACMECARoot)
		if err != nil {
			return fmt.Errorf("read SNUSNU_ACME_CA_ROOT: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("SNUSNU_ACME_CA_ROOT %s contains no PEM certificates", s.ACMECARoot)
		}
	}
	if err := os.MkdirAll(s.ACMEDirectory, 0700); err != nil {
		return fmt.Errorf("create ACME directory: %w", err)
	}
	listenHost, tlsPort, err := splitPort(w.main.Addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %v", w.main.Addr, err)
	}
	httpPort := 0
	if w.redirect != nil {
		if _, httpPort, err = splitPort(w.redirect.Addr); err != nil {
			return fmt.Errorf("invalid redirect listen address %q: %v", w.redirect.Addr, err)
		}
	}
	w.acme = &acmeSetup{roots: roots, listenHost: listenHost, httpPort: httpPort, tlsPort: tlsPort}
	return nil
}

func splitPort(addr string) (string, int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", port)
	}
	return host, n, nil
}

type acmeSetup struct {
	roots             *x509.CertPool
	listenHost        string
	httpPort, tlsPort int
}

// startACME creates the certificate cache and ACME issuer. It runs only when
// serving, because the cache starts background maintenance. Serve calls it
// with w.mu held; it must not lock w.mu itself.
func (w *Server) startACME() {
	s, a := w.settings, w.acme
	var magic *certmagic.Config
	w.cache = certmagic.NewCache(certmagic.CacheOptions{GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil }})
	magic = certmagic.New(w.cache, certmagic.Config{Storage: &certmagic.FileStorage{Path: s.ACMEDirectory},
		OnEvent: func(context.Context, string, map[string]any) error {
			w.certEvent()
			return nil
		}})
	issuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA:           s.ACMEURL,
		Email:        s.ACMEEmail,
		Agreed:       true,
		TrustedRoots: a.roots,
		// HTTP-01 needs a listener on port 80, which is the redirect
		// listener; without one only TLS-ALPN-01 is used, on the main
		// listener. The solvers find these ports already bound by us
		// and rely on our handlers, as Gitea does.
		DisableHTTPChallenge:    w.redirect == nil || s.disableHTTPChallenge,
		DisableTLSALPNChallenge: s.disableTLSALPNChallenge,
		ListenHost:              a.listenHost,
		AltHTTPPort:             a.httpPort,
		AltTLSALPNPort:          a.tlsPort,
	})
	magic.Issuers = []certmagic.Issuer{issuer}
	w.magic = magic
	tlsConfig := magic.TLSConfig()
	tlsConfig.MinVersion = tls.VersionTLS12
	w.main.TLSConfig = tlsConfig // under w.mu, held by Serve
	if w.redirect != nil {
		w.redirect.Handler = issuer.HTTPChallengeHandler(w.redirect.Handler)
	}
}

// certEvent wakes the service listeners waiting for a certificate.
func (w *Server) certEvent() {
	w.certMu.Lock()
	close(w.certChanged)
	w.certChanged = make(chan struct{})
	w.certMu.Unlock()
}

func (w *Server) certWait() <-chan struct{} {
	w.certMu.Lock()
	defer w.certMu.Unlock()
	return w.certChanged
}

// serviceCertRetry bounds a wait between certificate events, in case one
// is missed (a certificate certmagic loads without an event).
const serviceCertRetry = time.Second

// ServiceTLSConfig returns a server TLS configuration for another TCP
// service of this host (the TN5250 TLS listener). It serves the web
// listener's current certificate, static or from ACME, on every handshake,
// so a renewed certificate reaches every endpoint at once; the origin host
// is assumed when a client sends no server name. The service takes no part
// in ACME: ALPN is not offered, so a TLS-ALPN-01 challenge is answered only
// on the web listener, and nothing is obtained on demand. Until the web
// listener holds a certificate (the first one, or a certificate being
// obtained again), a handshake waits for it within its own deadline. It is
// nil when TLS is off.
func (w *Server) ServiceTLSConfig() *tls.Config {
	if w.settings.Mode == ModeOff {
		return nil
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		h := *hello
		if h.ServerName == "" {
			h.ServerName = w.host
		}
		h.SupportedProtos = nil
		for {
			wake := w.certWait()
			cert, err := w.webCertificate(&h)
			if err == nil {
				return cert, nil
			}
			select {
			case <-hello.Context().Done():
				return nil, err
			case <-wake:
			case <-time.After(serviceCertRetry):
			}
		}
	}}
}

// webCertificate is the certificate the web listener serves for hello.
func (w *Server) webCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	w.mu.Lock()
	cfg := w.main.TLSConfig
	w.mu.Unlock()
	switch {
	case cfg == nil:
		return nil, errors.New("TLS certificate not ready")
	case cfg.GetCertificate != nil:
		return cfg.GetCertificate(hello)
	case len(cfg.Certificates) == 0:
		return nil, errors.New("no TLS certificate")
	}
	return &cfg.Certificates[0], nil
}

// Mode returns the serving mode.
func (w *Server) Mode() Mode { return w.settings.Mode }

// Domains returns the ACME certificate names (nil unless ModeACME).
func (w *Server) Domains() []string { return append([]string(nil), w.domains...) }

// ListenAndServe binds the listeners, starts ACME certificate management and
// serves until Shutdown or a listener fails. It returns http.ErrServerClosed
// after Shutdown, or the first listener error.
func (w *Server) ListenAndServe() error {
	mainLn, err := net.Listen("tcp", w.main.Addr)
	if err != nil {
		return err
	}
	var redirectLn net.Listener
	if w.redirect != nil {
		if redirectLn, err = net.Listen("tcp", w.redirect.Addr); err != nil {
			mainLn.Close()
			return err
		}
	}
	return w.Serve(mainLn, redirectLn)
}

// Serve is ListenAndServe on existing listeners; redirectLn must be nil
// exactly when no redirect listener is configured.
func (w *Server) Serve(mainLn, redirectLn net.Listener) error {
	if (redirectLn == nil) != (w.redirect == nil) {
		mainLn.Close()
		if redirectLn != nil {
			redirectLn.Close()
		}
		return errors.New("redirect listener does not match configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		cancel()
		mainLn.Close()
		if redirectLn != nil {
			redirectLn.Close()
		}
		return http.ErrServerClosed
	}
	w.cancel = cancel
	if w.acme != nil && w.magic == nil {
		w.startACME()
	}
	w.mu.Unlock()
	if w.magic != nil {
		// Asynchronous, like Gitea: the listeners must already accept
		// connections for the CA to validate challenges, and failures
		// are logged and retried with backoff by certmagic.
		if err := w.magic.ManageAsync(ctx, w.domains); err != nil {
			cancel()
			mainLn.Close()
			if redirectLn != nil {
				redirectLn.Close()
			}
			return fmt.Errorf("start ACME certificate management: %w", err)
		}
	}
	errc := make(chan error, 2)
	running := 1
	if w.redirect != nil {
		running++
		go func() { errc <- w.redirect.Serve(redirectLn) }()
	}
	go func() {
		if w.settings.Mode == ModeOff {
			errc <- w.main.Serve(mainLn)
		} else {
			errc <- w.main.ServeTLS(mainLn, "", "")
		}
	}()
	var first error
	for ; running > 0; running-- {
		err := <-errc
		if first == nil && err != nil && !errors.Is(err, http.ErrServerClosed) {
			first = err
			// One listener failed: stop the other so we return.
			w.main.Close()
			if w.redirect != nil {
				w.redirect.Close()
			}
		}
	}
	if first != nil {
		return first
	}
	return http.ErrServerClosed
}

// Shutdown gracefully stops every listener, then certificate management.
func (w *Server) Shutdown(ctx context.Context) error {
	w.mu.Lock()
	w.stopped = true
	cancel := w.cancel
	w.mu.Unlock()
	var wg sync.WaitGroup
	var redirectErr error
	if w.redirect != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			redirectErr = w.redirect.Shutdown(ctx)
		}()
	}
	err := w.main.Shutdown(ctx)
	wg.Wait()
	if err != nil || redirectErr != nil {
		// Deadline reached: drop the remaining connections.
		w.main.Close()
		if w.redirect != nil {
			w.redirect.Close()
		}
	}
	if cancel != nil {
		cancel()
	}
	if w.cache != nil {
		w.cache.Stop()
	}
	return errors.Join(err, redirectErr)
}
