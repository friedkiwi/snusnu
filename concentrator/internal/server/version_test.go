package server

import (
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersionFallbacks(t *testing.T) {
	info := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "8048556aabbccdd"}, {Key: "vcs.modified", Value: "false"}}}
	if got := versionFromBuildInfo(info, true); got != "dev-8048556" {
		t.Errorf("clean checkout: %q", got)
	}
	info.Settings[1].Value = "true"
	if got := versionFromBuildInfo(info, true); got != "dev-8048556-dirty" {
		t.Errorf("modified checkout: %q", got)
	}
	if got := versionFromBuildInfo(&debug.BuildInfo{}, true); got != "dev" {
		t.Errorf("no VCS stamp: %q", got)
	}
	if got := versionFromBuildInfo(nil, false); got != "dev" {
		t.Errorf("no build info: %q", got)
	}
}

func TestFooterShowsVersion(t *testing.T) {
	old := Version
	Version = "v0.1.0-8048556"
	t.Cleanup(func() { Version = old })
	a := testApp(t)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if !strings.Contains(rec.Body.String(), "<footer") || !strings.Contains(rec.Body.String(), "snusnu v0.1.0-8048556") {
		t.Fatal("page footer does not show the build version")
	}
}
