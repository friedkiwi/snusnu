package server

import (
	"errors"
	"net/url"
	"strings"
)

// DefaultReleaseBaseURL is the repository whose GitHub Releases host the
// router and concentrator binaries. SNUSNU_RELEASE_BASE_URL overrides it for
// forks and mirrors that keep GitHub's /releases/download/<tag>/<asset> layout.
const DefaultReleaseBaseURL = "https://github.com/friedkiwi/snusnu"

// releaseChecksumAsset is the sha256sum(1) manifest attached to every release.
const releaseChecksumAsset = "SHA256SUMS"

// Release components and platforms. .github/workflows/release.yml builds the
// same set and names the archives with the same pattern; a test parses the
// workflow so the two cannot drift.
const (
	routerReleaseComponent       = "snusnu-router"
	concentratorReleaseComponent = "snusnu-concentrator"
)

type releasePlatform struct {
	ID    string // asset name suffix, <os>-<arch>
	Label string // shown on the onboarding page
}

var releasePlatforms = []releasePlatform{
	{ID: "linux-amd64", Label: "Linux x86-64 (amd64)"},
	{ID: "linux-arm64", Label: "Linux ARM64 (aarch64)"},
}

// releaseTag is the repository tag for a version: one vX.Y.Z tag covers the
// router and the concentrator built from the same commit.
func releaseTag(version string) string { return "v" + version }

// releaseAssetName is the deterministic archive name for one component,
// version and platform, for example snusnu-router-v0.1.0-linux-amd64.tar.gz.
func releaseAssetName(component, version, platform string) string {
	return component + "-" + releaseTag(version) + "-" + platform + ".tar.gz"
}

// releaseAssetURL is <base>/releases/download/v<version>/<asset>.
func releaseAssetURL(base, version, asset string) string {
	return strings.TrimRight(base, "/") + "/releases/download/" + url.PathEscape(releaseTag(version)) + "/" + url.PathEscape(asset)
}

// releasePageURL is <base>/releases/tag/v<version>.
func releasePageURL(base, version string) string {
	return strings.TrimRight(base, "/") + "/releases/tag/" + url.PathEscape(releaseTag(version))
}

type releaseDownload struct {
	Label, Asset, URL string
}

type releaseLinks struct {
	Version, Tag, Page, Checksums string
	Downloads                     []releaseDownload
}

func componentReleaseLinks(base, component, version string) releaseLinks {
	if base == "" {
		base = DefaultReleaseBaseURL
	}
	links := releaseLinks{Version: version, Tag: releaseTag(version), Page: releasePageURL(base, version), Checksums: releaseAssetURL(base, version, releaseChecksumAsset)}
	for _, p := range releasePlatforms {
		asset := releaseAssetName(component, version, p.ID)
		links.Downloads = append(links.Downloads, releaseDownload{Label: p.Label, Asset: asset, URL: releaseAssetURL(base, version, asset)})
	}
	return links
}

// routerRelease links the onboarding pages to the sna_router release this
// concentrator was compiled to recommend.
func (a *App) routerRelease() releaseLinks {
	return componentReleaseLinks(a.Config.ReleaseBaseURL, routerReleaseComponent, latestSnaRouterVersion)
}

// ParseReleaseBaseURL validates SNUSNU_RELEASE_BASE_URL. Empty selects
// DefaultReleaseBaseURL; otherwise an absolute HTTP(S) URL without query or
// fragment is required, and a trailing slash is dropped.
func ParseReleaseBaseURL(value string) (string, error) {
	if value == "" {
		return DefaultReleaseBaseURL, nil
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("SNUSNU_RELEASE_BASE_URL must be an http(s) URL without credentials, query or fragment, such as " + DefaultReleaseBaseURL)
	}
	return strings.TrimRight(value, "/"), nil
}

// routerDownloadsTemplate renders releaseLinks; the router onboarding and
// detail pages include it.
const routerDownloadsTemplate = `{{define "router_downloads"}}<p class="small text-muted">sna_router {{.Version}}, static Linux binaries. Verify a download with <code>sha256sum -c --ignore-missing SHA256SUMS</code>.</p><div class="d-flex flex-wrap gap-2">{{range .Downloads}}<a class="btn btn-outline-primary btn-sm" href="{{.URL}}" title="{{.Asset}}">{{.Label}}</a>{{end}}<a class="btn btn-outline-secondary btn-sm" href="{{.Checksums}}">SHA256SUMS</a><a class="btn btn-link btn-sm" href="{{.Page}}">Release {{.Tag}}</a></div>{{end}}`
