package webtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestPebbleACME obtains certificates from a local Pebble ACME server
// (github.com/letsencrypt/pebble) through HTTP-01 and TLS-ALPN-01 and then
// serves the concentrator's web UI and router WebSocket with them. It is
// skipped unless SNUSNU_PEBBLE names the pebble binary and
// SNUSNU_PEBBLE_CERTS names a directory holding Pebble's test/certs files
// (pebble.minica.pem and localhost/cert.pem, localhost/key.pem). Pebble
// really validates each challenge against this process on localhost unless
// SNUSNU_PEBBLE_ALWAYS_VALID=1. See README.md, "Testing ACME".
func TestPebbleACME(t *testing.T) {
	bin, certs := os.Getenv("SNUSNU_PEBBLE"), os.Getenv("SNUSNU_PEBBLE_CERTS")
	if bin == "" || certs == "" {
		t.Skip("set SNUSNU_PEBBLE and SNUSNU_PEBBLE_CERTS to run the Pebble ACME integration test")
	}
	for _, challenge := range []string{"http-01", "tls-alpn-01"} {
		t.Run(challenge, func(t *testing.T) { runPebble(t, bin, certs, challenge) })
	}
}

func runPebble(t *testing.T, bin, certs, challenge string) {
	tlsPort, redirectPort, acmePort, mgmtPort := freePort(t), freePort(t), freePort(t), freePort(t)
	config := map[string]any{"pebble": map[string]any{
		"listenAddress":           "127.0.0.1:" + strconv.Itoa(acmePort),
		"managementListenAddress": "127.0.0.1:" + strconv.Itoa(mgmtPort),
		"certificate":             filepath.Join(certs, "localhost", "cert.pem"),
		"privateKey":              filepath.Join(certs, "localhost", "key.pem"),
		// Pebble's validation authority connects to these ports, which
		// stand in for 80 and 443.
		"httpPort":                       redirectPort,
		"tlsPort":                        tlsPort,
		"ocspResponderURL":               "",
		"externalAccountBindingRequired": false,
		"retryAfter":                     map[string]int{"authz": 1, "order": 1},
		"keyAlgorithm":                   "ecdsa",
		"profiles":                       map[string]any{"default": map[string]any{"description": "default", "validityPeriod": 7776000}},
	}}
	data, _ := json.Marshal(config)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "pebble-config.json")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cmd := exec.Command(bin, "-config", configPath)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
	if os.Getenv("SNUSNU_PEBBLE_ALWAYS_VALID") == "1" {
		cmd.Env = append(cmd.Env, "PEBBLE_VA_ALWAYS_VALID=1")
	}
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopPebble := func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}
	t.Cleanup(func() {
		stopPebble()
		if t.Failed() {
			t.Logf("pebble output:\n%s", logs.String())
		}
	})
	waitForTCP(t, acmePort)
	waitForTCP(t, mgmtPort)

	origin := "https://localhost:" + strconv.Itoa(tlsPort)
	handler, token := testConcentrator(t, origin)
	settings := Settings{
		Mode:          ModeACME,
		ACMEURL:       "https://localhost:" + strconv.Itoa(acmePort) + "/dir",
		ACMEEmail:     "acme-test@example.com",
		ACMEAcceptTOS: true,
		ACMEDirectory: filepath.Join(dir, "acme"),
		// Pebble's HTTPS endpoint is signed by its test minica root.
		ACMECARoot:              filepath.Join(certs, "pebble.minica.pem"),
		disableTLSALPNChallenge: challenge == "http-01",
	}
	if challenge == "http-01" {
		settings.RedirectListen = ":" + strconv.Itoa(redirectPort)
	}
	srv := &http.Server{Addr: ":" + strconv.Itoa(tlsPort), Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	w, err := New(settings, srv, origin)
	if err != nil {
		t.Fatal(err)
	}
	done := startServer(t, w)
	// Stop Pebble first: its validation client may hold connections
	// that never sent a request, which delay a graceful shutdown.
	defer func() {
		stopPebble()
		stopServer(t, w, done)
	}()

	roots := pebbleRoots(t, mgmtPort, certs)
	deadline := time.Now().Add(90 * time.Second)
	for {
		conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(tlsPort), &tls.Config{RootCAs: roots, ServerName: "localhost"})
		if err == nil {
			leaf := conn.ConnectionState().PeerCertificates[0]
			conn.Close()
			t.Logf("%s: certificate issued by %q for %v, valid until %s", challenge, leaf.Issuer.CommonName, leaf.DNSNames, leaf.NotAfter.Format(time.RFC3339))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no ACME certificate served within 90s: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	checkConcentratorOverTLS(t, "localhost", tlsPort, roots, token)
	if challenge == "http-01" {
		checkRedirect(t, redirectPort, origin)
	}
	matches, _ := filepath.Glob(filepath.Join(settings.ACMEDirectory, "certificates", "*", "localhost", "localhost.crt"))
	if len(matches) != 1 {
		t.Fatalf("certificate not stored under %s: %v", settings.ACMEDirectory, matches)
	}
}

// pebbleRoots fetches the root that signs Pebble-issued certificates; it is
// generated afresh each time Pebble starts.
func pebbleRoots(t *testing.T, mgmtPort int, certs string) *x509.CertPool {
	t.Helper()
	minica, err := os.ReadFile(filepath.Join(certs, "pebble.minica.pem"))
	if err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(minica)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust}}, Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://localhost:%d/roots/0", mgmtPort), nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	pem, _ := io.ReadAll(resp.Body)
	roots := x509.NewCertPool()
	if resp.StatusCode != http.StatusOK || !roots.AppendCertsFromPEM(pem) {
		t.Fatalf("pebble root: %s %.200s", resp.Status, pem)
	}
	return roots
}
