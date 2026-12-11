package server

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestReleaseURLs(t *testing.T) {
	links := componentReleaseLinks("", routerReleaseComponent, "1.2.3")
	if links.Tag != "v1.2.3" || links.Page != "https://github.com/friedkiwi/snusnu/releases/tag/v1.2.3" || links.Checksums != "https://github.com/friedkiwi/snusnu/releases/download/v1.2.3/SHA256SUMS" {
		t.Fatalf("default links: %+v", links)
	}
	want := []releaseDownload{
		{Label: "Linux x86-64 (amd64)", Asset: "snusnu-router-v1.2.3-linux-amd64.tar.gz", URL: "https://github.com/friedkiwi/snusnu/releases/download/v1.2.3/snusnu-router-v1.2.3-linux-amd64.tar.gz"},
		{Label: "Linux ARM64 (aarch64)", Asset: "snusnu-router-v1.2.3-linux-arm64.tar.gz", URL: "https://github.com/friedkiwi/snusnu/releases/download/v1.2.3/snusnu-router-v1.2.3-linux-arm64.tar.gz"},
		{Label: "Linux ARMv7 (32-bit Raspberry Pi 2/3/4/5 OS)", Asset: "snusnu-router-v1.2.3-linux-armv7.tar.gz", URL: "https://github.com/friedkiwi/snusnu/releases/download/v1.2.3/snusnu-router-v1.2.3-linux-armv7.tar.gz"},
		{Label: "Linux ARMv6 (Raspberry Pi Zero/1)", Asset: "snusnu-router-v1.2.3-linux-armv6.tar.gz", URL: "https://github.com/friedkiwi/snusnu/releases/download/v1.2.3/snusnu-router-v1.2.3-linux-armv6.tar.gz"},
	}
	if !slices.Equal(links.Downloads, want) {
		t.Fatalf("downloads: %+v", links.Downloads)
	}
	mirror := componentReleaseLinks("https://mirror.example/snusnu/", routerReleaseComponent, "0.4.0")
	if mirror.Page != "https://mirror.example/snusnu/releases/tag/v0.4.0" || mirror.Downloads[1].URL != "https://mirror.example/snusnu/releases/download/v0.4.0/snusnu-router-v0.4.0-linux-arm64.tar.gz" {
		t.Fatalf("mirror links: %+v", mirror)
	}
}

func TestParseReleaseBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 DefaultReleaseBaseURL,
		"https://github.com/someone/fork/": "https://github.com/someone/fork",
		"http://mirror.lan/snusnu":         "http://mirror.lan/snusnu",
	} {
		if got, err := ParseReleaseBaseURL(in); err != nil || got != want {
			t.Fatalf("%q: got %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"github.com/friedkiwi/snusnu", "ftp://mirror/snusnu", "https://mirror/x?y=1", "https://u:p@mirror/x", "https://mirror/x#f"} {
		if _, err := ParseReleaseBaseURL(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
}

// The release workflow builds the archives the onboarding page links to. Parse
// its build matrix and the archive name in the build script it runs, so a
// renamed asset or a dropped platform fails here instead of as a dead link.
func TestReleaseWorkflowMatchesDownloadLinks(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	workflow, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "scripts", "release-build.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(workflow), "scripts/release-build.sh ") {
		t.Fatal("release workflow no longer runs scripts/release-build.sh")
	}
	for _, name := range []string{releaseChecksumAsset, "*.tar.gz", "tags: ['v*']"} {
		if !strings.Contains(string(workflow), name) {
			t.Fatalf("release workflow does not mention %q", name)
		}
	}
	nameLine := regexp.MustCompile(`(?m)^asset="([^"]+)"$`).FindStringSubmatch(string(script))
	if nameLine == nil {
		t.Fatal(`scripts/release-build.sh has no asset="..." line`)
	}
	built := map[string][]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*- \{ component: ([a-z-]+), platform: ([a-z0-9-]+) \}$`).FindAllStringSubmatch(string(workflow), -1) {
		built[m[1]] = append(built[m[1]], m[2])
	}
	var platforms []string
	for _, p := range releasePlatforms {
		platforms = append(platforms, p.ID)
	}
	for _, component := range []string{routerReleaseComponent} {
		if !slices.Equal(built[component], platforms) {
			t.Fatalf("workflow builds %s for %v, Go links %v", component, built[component], platforms)
		}
		for _, platform := range platforms {
			fromScript := strings.NewReplacer("${component}", component, "${tag}", releaseTag(latestSnaRouterVersion), "${platform}", platform).Replace(nameLine[1])
			if goName := releaseAssetName(component, latestSnaRouterVersion, platform); fromScript != goName {
				t.Fatalf("script names %q, Go links %q", fromScript, goName)
			}
		}
	}
	if len(built) != 1 {
		t.Fatalf("unexpected workflow components: %v", built)
	}
}
