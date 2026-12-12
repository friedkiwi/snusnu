package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func TestCompiledRouterVersionMatchesCargoManifest(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join("..", "..", "..", "sna_router", "Cargo.toml"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^version = "([^"]+)"$`).FindStringSubmatch(string(manifest))
	if len(match) != 2 || match[1] != latestSnaRouterVersion {
		t.Fatalf("compiled router version %q differs from Cargo manifest %q", latestSnaRouterVersion, match)
	}
}

func TestClientSoftwarePolicy(t *testing.T) {
	policy := softwarePolicy{minimumVersion: "1.2.0", blockedVersions: map[string]bool{"1.3.0": true}}
	for _, tc := range []struct {
		name, version, latest, update, errorContains string
	}{
		{"sna_router", "1.2.0", "1.4.0", "1.4.0", ""},
		{"sna_router", "1.4.0", "1.4.0", "", ""},
		{"sna_router", "2.0.0", "1.4.0", "", ""},
		{"sna_router", "1.1.9", "1.4.0", "", "blocked"},
		{"sna_router", "1.3.0", "1.4.0", "", "blocked"},
		{"sna_router", "unknown", "1.4.0", "", "invalid"},
	} {
		got, err := evaluateSnaRouter(clientSoftware{name: tc.name, version: tc.version}, policy, tc.latest)
		if tc.errorContains != "" {
			if err == nil || !strings.Contains(err.Error(), tc.errorContains) {
				t.Fatalf("version %q: expected %s, got %v", tc.version, tc.errorContains, err)
			}
		} else if err != nil || got.updateVersion != tc.update {
			t.Fatalf("version %q: update %q, error %v", tc.version, got.updateVersion, err)
		}
	}
	req := httptest.NewRequest("GET", "/router/v1/ws", nil)
	req.Header.Set(softwareNameHeader, "another-router")
	req.Header.Set(softwareVersionHeader, "0.0.1+custom")
	got, err := inspectClientSoftware(req)
	if err != nil || got.name != "another-router" || got.version != "0.0.1+custom" || got.updateVersion != "" {
		t.Fatalf("third-party client: %+v, %v", got, err)
	}
}

func TestOutdatedRoutersFlagsOnlyOldConnectedSnaRouters(t *testing.T) {
	h := &routerHub{}
	add := func(id, name, version string) {
		h.clients.Store(id, &routerSession{router: store.Router{ID: id}, softwareName: name, softwareVersion: version})
	}
	add("old", "sna_router", "0.0.1")
	add("current", "sna_router", latestSnaRouterVersion)
	add("other", "solstice-meridian", "0.0.1")
	got := h.outdatedRouters([]string{"old", "current", "other", "offline"})
	if len(got) != 1 || got["old"] == nil || *got["old"] != (routerUpdate{Running: "0.0.1", Latest: latestSnaRouterVersion}) {
		t.Fatalf("outdatedRouters = %+v", got)
	}
}
