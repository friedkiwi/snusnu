package webtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/server"
	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
)

func envFunc(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestFromEnv(t *testing.T) {
	s, err := FromEnv(envFunc(nil), "data", "")
	if err != nil || s.Mode != ModeOff {
		t.Fatalf("default: %+v %v", s, err)
	}
	s, err = FromEnv(envFunc(map[string]string{"SNUSNU_ACME_ENABLE": "true", "SNUSNU_ACME_ACCEPT_TOS": "1", "SNUSNU_ACME_DOMAINS": " a.example , ,b.example"}), "data", ":80")
	if err != nil {
		t.Fatal(err)
	}
	if s.Mode != ModeACME || s.ACMEURL != LetsEncryptProduction || !s.ACMEAcceptTOS || s.ACMEDirectory != filepath.Join("data", "acme") || strings.Join(s.Domains, ",") != "a.example,b.example" || s.RedirectListen != ":80" {
		t.Fatalf("ACME defaults: %+v", s)
	}
	s, err = FromEnv(envFunc(map[string]string{"SNUSNU_ACME_ENABLE": "1", "SNUSNU_ACME_URL": LetsEncryptStaging, "SNUSNU_ACME_DIRECTORY": "/var/lib/acme"}), "data", "")
	if err != nil || s.ACMEURL != LetsEncryptStaging || s.ACMEDirectory != "/var/lib/acme" || s.ACMEAcceptTOS {
		t.Fatalf("ACME overrides: %+v %v", s, err)
	}
	s, err = FromEnv(envFunc(map[string]string{"SNUSNU_TLS_CERT_FILE": "c.pem", "SNUSNU_TLS_KEY_FILE": "k.pem"}), "data", "")
	if err != nil || s.Mode != ModeFiles {
		t.Fatalf("files: %+v %v", s, err)
	}
	for name, env := range map[string]map[string]string{
		"bad bool":       {"SNUSNU_ACME_ENABLE": "yes please"},
		"bad tos bool":   {"SNUSNU_ACME_ENABLE": "true", "SNUSNU_ACME_ACCEPT_TOS": "sure"},
		"cert only":      {"SNUSNU_TLS_CERT_FILE": "c.pem"},
		"key only":       {"SNUSNU_TLS_KEY_FILE": "k.pem"},
		"files and ACME": {"SNUSNU_TLS_CERT_FILE": "c.pem", "SNUSNU_TLS_KEY_FILE": "k.pem", "SNUSNU_ACME_ENABLE": "true"},
	} {
		if _, err := FromEnv(envFunc(env), "data", ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNewValidatesACMEConfiguration(t *testing.T) {
	base := func() Settings {
		return Settings{Mode: ModeACME, ACMEURL: LetsEncryptStaging, ACMEAcceptTOS: true, ACMEDirectory: t.TempDir()}
	}
	srv := func() *http.Server { return &http.Server{Addr: ":8443"} }
	if w, err := New(base(), srv(), "https://snusnu.example"); err != nil || strings.Join(w.Domains(), ",") != "snusnu.example" {
		t.Fatalf("valid: %v", err)
	}
	ok := base()
	ok.Domains = []string{"SNUSNU.example.", "www.snusnu.example"}
	if w, err := New(ok, srv(), "https://snusnu.example:8443"); err != nil || strings.Join(w.Domains(), ",") != "snusnu.example,www.snusnu.example" {
		t.Fatalf("explicit domains: %v", err)
	}
	cases := map[string]struct {
		mutate func(*Settings)
		origin string
	}{
		"no ToS":                {func(s *Settings) { s.ACMEAcceptTOS = false }, "https://snusnu.example"},
		"http origin":           {func(*Settings) {}, "http://snusnu.example"},
		"IP origin":             {func(*Settings) {}, "https://192.0.2.1"},
		"domains miss origin":   {func(s *Settings) { s.Domains = []string{"other.example"} }, "https://snusnu.example"},
		"wildcard":              {func(s *Settings) { s.Domains = []string{"snusnu.example", "*.snusnu.example"} }, "https://snusnu.example"},
		"http ACME URL":         {func(s *Settings) { s.ACMEURL = "http://acme.example/dir" }, "https://snusnu.example"},
		"missing CA root":       {func(s *Settings) { s.ACMECARoot = filepath.Join(t.TempDir(), "missing.pem") }, "https://snusnu.example"},
		"bad redirect listen":   {func(s *Settings) { s.RedirectListen = "80" }, "https://snusnu.example"},
		"CA root without certs": {func(s *Settings) { s.ACMECARoot = writeFile(t, "junk.pem", []byte("junk")) }, "https://snusnu.example"},
	}
	for name, c := range cases {
		s := base()
		c.mutate(&s)
		if _, err := New(s, srv(), c.origin); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(Settings{RedirectListen: ":80"}, srv(), "http://localhost:8080"); err == nil {
		t.Error("redirect listener accepted without TLS")
	}
	if _, err := New(Settings{}, srv(), "http://localhost:8080"); err != nil {
		t.Errorf("plain HTTP rejected: %v", err)
	}
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// selfSigned writes a certificate for names and returns its paths and pool.
func selfSigned(t *testing.T, names ...string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return writeFile(t, "cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), writeFile(t, "key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), pool
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// testConcentrator returns the real concentrator handler for origin and a
// router bearer token accepted by its /router/v1/ws endpoint.
func testConcentrator(t *testing.T, origin string) (http.Handler, string) {
	t.Helper()
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	db, err := store.Open(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.DB.Close() })
	app, err := server.NewApp(db, server.Config{Origin: origin, Development: true, MFAKey: bytes.Repeat([]byte{1}, 32), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ownerID := store.RandomUUID()
	if _, err := db.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", ownerID, "tls@example.com", "unused", store.Now(), "TLSTEST"); err != nil {
		t.Fatal(err)
	}
	_, token, err := db.CreateRouter(ctx, ownerID, "TLS test")
	if err != nil {
		t.Fatal(err)
	}
	return app.Handler(), token
}

// checkConcentratorOverTLS requests the sign-in page and opens a router
// WebSocket through the TLS listener at host:port.
func checkConcentratorOverTLS(t *testing.T, host string, port int, roots *x509.CertPool, token string) {
	t.Helper()
	tlsConfig := &tls.Config{RootCAs: roots, ServerName: host}
	base := "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(base + "/login")
	if err != nil {
		t.Fatalf("web UI over TLS: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<form")) {
		t.Fatalf("web UI over TLS: %s (%s) %.200s", resp.Status, resp.Proto, body)
	}
	t.Logf("web UI: %s over %s", resp.Status, resp.Proto)
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host}, HandshakeTimeout: 10 * time.Second}
	conn, resp, err := dialer.Dial("wss://"+net.JoinHostPort(host, strconv.Itoa(port))+"/router/v1/ws", http.Header{"Authorization": {"Bearer " + token}, "Sec-WebSocket-Protocol": {"snusnu.v1"}})
	if err != nil {
		status := ""
		if resp != nil {
			status = resp.Status
		}
		t.Fatalf("router WebSocket over TLS: %v %s", err, status)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	kind, data, err := conn.ReadMessage()
	if err != nil || kind != websocket.BinaryMessage {
		t.Fatalf("router WebSocket read: %v kind %d", err, kind)
	}
	var envelope wire.WsEnvelope
	if err := proto.Unmarshal(data, &envelope); err != nil || envelope.GetWelcome() == nil || envelope.GetWelcome().DisplayName != "TLS test" {
		t.Fatalf("router WebSocket welcome: %v %+v", err, &envelope)
	}
	t.Logf("router WebSocket: welcome received (TLS ALPN %q)", conn.UnderlyingConn().(*tls.Conn).ConnectionState().NegotiatedProtocol)
}

func checkRedirect(t *testing.T, redirectPort int, wantPrefix string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://127.0.0.1:" + strconv.Itoa(redirectPort) + "/login?next=%2Fprints")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != wantPrefix+"/login?next=%2Fprints" {
		t.Fatalf("redirect: %s Location %q", resp.Status, resp.Header.Get("Location"))
	}
	req, _ := http.NewRequest("POST", "http://127.0.0.1:"+strconv.Itoa(redirectPort)+"/login", nil)
	req.Host = "evil.example"
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusPermanentRedirect || !strings.HasPrefix(resp.Header.Get("Location"), wantPrefix+"/") {
		t.Fatalf("POST redirect: %s Location %q", resp.Status, resp.Header.Get("Location"))
	}
}

func startServer(t *testing.T, w *Server) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- w.ListenAndServe() }()
	return done
}

func stopServer(t *testing.T, w *Server, done <-chan error) {
	t.Helper()
	// Shutdown treats a connection that never sent a request as idle only
	// after five seconds, so allow longer than that.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := w.Shutdown(ctx); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ListenAndServe returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("ListenAndServe did not return after Shutdown")
	}
}

func waitForTCP(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("port %d never accepted connections", port)
}

func TestStaticCertificateServesConcentratorAndRedirect(t *testing.T) {
	certFile, keyFile, pool := selfSigned(t, "localhost")
	tlsPort, redirectPort := freePort(t), freePort(t)
	origin := "https://localhost:" + strconv.Itoa(tlsPort)
	if _, err := New(Settings{Mode: ModeFiles, CertFile: certFile, KeyFile: keyFile}, &http.Server{Addr: ":1"}, "https://other.example"); err == nil {
		t.Fatal("certificate for the wrong host accepted")
	}
	handler, token := testConcentrator(t, origin)
	srv := &http.Server{Addr: ":" + strconv.Itoa(tlsPort), Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	w, err := New(Settings{Mode: ModeFiles, CertFile: certFile, KeyFile: keyFile, RedirectListen: ":" + strconv.Itoa(redirectPort)}, srv, origin)
	if err != nil {
		t.Fatal(err)
	}
	done := startServer(t, w)
	waitForTCP(t, tlsPort)
	waitForTCP(t, redirectPort)
	checkConcentratorOverTLS(t, "localhost", tlsPort, pool, token)
	checkRedirect(t, redirectPort, origin)
	stopServer(t, w, done)
	if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(redirectPort)); err == nil {
		c.Close()
		t.Fatal("redirect listener still open after shutdown")
	}
}

func TestPlainHTTPUnchanged(t *testing.T) {
	port := freePort(t)
	srv := &http.Server{Addr: "127.0.0.1:" + strconv.Itoa(port), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "plain") })}
	w, err := New(Settings{}, srv, "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	done := startServer(t, w)
	waitForTCP(t, port)
	resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain" || resp.TLS != nil {
		t.Fatalf("plain HTTP: %q", body)
	}
	stopServer(t, w, done)
}

func TestListenFailureIsReported(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	certFile, keyFile, _ := selfSigned(t, "localhost")
	srv := &http.Server{Addr: "127.0.0.1:" + strconv.Itoa(freePort(t)), Handler: http.NotFoundHandler()}
	w, err := New(Settings{Mode: ModeFiles, CertFile: certFile, KeyFile: keyFile, RedirectListen: busy.Addr().String()}, srv, "https://localhost")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ListenAndServe(); err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("busy redirect port: %v", err)
	}
}

// ACME mode serves TLS while no certificate can be obtained yet: a web
// handshake is answered (and fails for want of a certificate) instead of
// hanging. Serve held w.mu while startACME locked it again (v0.3.0), so
// the listener accepted connections but never ran a handshake. Runs
// without Pebble, unlike TestPebbleACME.
func TestACMEServesHandshakesBeforeACertificate(t *testing.T) {
	tlsPort := freePort(t)
	origin := "https://snusnu.example:" + strconv.Itoa(tlsPort)
	srv := &http.Server{Addr: "127.0.0.1:" + strconv.Itoa(tlsPort), Handler: http.NotFoundHandler(), ReadHeaderTimeout: 5 * time.Second}
	// The CA is unreachable: no certificate arrives during the test.
	w, err := New(Settings{Mode: ModeACME, ACMEURL: "https://127.0.0.1:9/directory", ACMEAcceptTOS: true, ACMEDirectory: t.TempDir()}, srv, origin)
	if err != nil {
		t.Fatal(err)
	}
	done := startServer(t, w)
	waitForTCP(t, tlsPort)
	c, err := net.DialTimeout("tcp", srv.Addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	err = tls.Client(c, &tls.Config{ServerName: "snusnu.example", InsecureSkipVerify: true}).Handshake()
	c.Close()
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("web handshake without a certificate: %v, want a prompt TLS alert", err)
	}
	stopServer(t, w, done)
}

// The service listener (TN5250 over TLS) follows the web listener: it
// waits for the first certificate, is woken by a certificate event, serves
// a renewed certificate on the next handshake, never passes ALPN on (so it
// cannot answer a TLS-ALPN-01 challenge), and gives up at its own
// handshake deadline.
func TestServiceTLSFollowsTheWebCertificate(t *testing.T) {
	load := func() tls.Certificate {
		certFile, keyFile, _ := selfSigned(t, "snusnu.example")
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	first, renewed := load(), load()
	w := &Server{settings: Settings{Mode: ModeACME}, main: &http.Server{}, host: "snusnu.example", certChanged: make(chan struct{})}
	var mu sync.Mutex
	var current *tls.Certificate
	var protos [][]string
	webTLS := &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		protos = append(protos, h.SupportedProtos)
		if current == nil {
			return nil, errors.New("no certificate yet")
		}
		return current, nil
	}}
	w.main.TLSConfig = webTLS
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	deadline := make(chan time.Duration, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			limit := <-deadline
			go func() {
				defer c.Close()
				ctx, cancel := context.WithTimeout(context.Background(), limit)
				defer cancel()
				if tls.Server(c, w.ServiceTLSConfig()).HandshakeContext(ctx) == nil {
					c.Write([]byte{1})
				}
			}()
		}
	}()
	handshake := func(limit time.Duration) (*x509.Certificate, error) {
		deadline <- limit
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(limit + 2*time.Second))
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"acme-tls/1"}})
		if err := tc.Handshake(); err != nil {
			return nil, err
		}
		if p := tc.ConnectionState().NegotiatedProtocol; p != "" {
			t.Fatalf("negotiated %q", p)
		}
		return tc.ConnectionState().PeerCertificates[0], nil
	}
	// No certificate within the deadline: the handshake fails.
	if _, err := handshake(300 * time.Millisecond); err == nil {
		t.Fatal("handshake succeeded without a certificate")
	}
	// The first certificate arrives while a handshake waits.
	result := make(chan *x509.Certificate, 1)
	go func() {
		cert, err := handshake(5 * time.Second)
		if err != nil {
			t.Error(err)
		}
		result <- cert
	}()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	current = &first
	mu.Unlock()
	start := time.Now()
	w.certEvent()
	cert := <-result
	if cert == nil || !bytes.Equal(cert.Raw, first.Certificate[0]) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("waiting handshake: %v after %s", cert != nil, time.Since(start))
	}
	// Renewal: the next handshake serves the new certificate.
	mu.Lock()
	current = &renewed
	mu.Unlock()
	if cert, err := handshake(time.Second); err != nil || !bytes.Equal(cert.Raw, renewed.Certificate[0]) {
		t.Fatalf("after renewal: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range protos {
		if len(p) != 0 {
			t.Fatalf("ALPN %v passed to the web certificate source", p)
		}
	}
}
