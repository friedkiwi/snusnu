package server

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// TrustedProxies lists the reverse proxies whose X-Forwarded-For header the
// concentrator believes. The zero value trusts nothing, so the client IP is
// always the address of the TCP peer.
type TrustedProxies struct {
	prefixes []netip.Prefix
}

// ParseTrustedProxies parses a comma-separated list of IP addresses and CIDR
// prefixes, as in SNUSNU_TRUSTED_PROXIES. An empty string trusts nothing.
func ParseTrustedProxies(s string) (TrustedProxies, error) {
	var t TrustedProxies
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return TrustedProxies{}, fmt.Errorf("SNUSNU_TRUSTED_PROXIES: invalid CIDR %q: %v", item, err)
			}
			if p.Addr().Is4In6() {
				return TrustedProxies{}, fmt.Errorf("SNUSNU_TRUSTED_PROXIES: use the IPv4 form of %q", item)
			}
			t.prefixes = append(t.prefixes, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return TrustedProxies{}, fmt.Errorf("SNUSNU_TRUSTED_PROXIES: invalid IP address %q: %v", item, err)
		}
		if a.Zone() != "" {
			return TrustedProxies{}, fmt.Errorf("SNUSNU_TRUSTED_PROXIES: zoned address %q is not supported", item)
		}
		a = a.Unmap()
		t.prefixes = append(t.prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return t, nil
}

// Enabled reports whether any proxy is trusted.
func (t TrustedProxies) Enabled() bool { return len(t.prefixes) > 0 }

func (t TrustedProxies) trusts(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range t.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// String returns the configured list in canonical form.
func (t TrustedProxies) String() string {
	parts := make([]string, len(t.prefixes))
	for i, p := range t.prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// ClientIP returns the IP address of the client that sent r. Without trusted
// proxies, or when the TCP peer is not a trusted proxy, it is the peer address
// and any X-Forwarded-For header is ignored. When the peer is trusted, the
// X-Forwarded-For chain is walked from right to left, skipping trusted
// proxies; the first untrusted address is the client. A malformed entry stops
// the walk and the last trusted hop is returned, so a client can never choose
// its own address by prepending values to the header.
func (t TrustedProxies) ClientIP(r *http.Request) string {
	peer := remoteHost(r.RemoteAddr)
	addr, err := netip.ParseAddr(peer)
	if err != nil || !t.Enabled() || !t.trusts(addr) {
		return peer
	}
	client := addr.Unmap().WithZone("")
	hops := forwardedFor(r.Header.Values("X-Forwarded-For"))
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := parseForwardedHop(hops[i])
		if err != nil {
			break
		}
		client = hop
		if !t.trusts(hop) {
			break
		}
	}
	return client.String()
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return strings.TrimSpace(host)
}

// forwardedFor joins every X-Forwarded-For header line in order; proxies may
// append a separate line rather than extend the existing one.
func forwardedFor(lines []string) []string {
	var hops []string
	for _, line := range lines {
		for _, hop := range strings.Split(line, ",") {
			hops = append(hops, strings.TrimSpace(hop))
		}
	}
	return hops
}

func parseForwardedHop(s string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone(""), nil
	}
	// Some proxies include a port: "192.0.2.1:1234" or "[2001:db8::1]:1234".
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), nil
	}
	return netip.Addr{}, fmt.Errorf("invalid X-Forwarded-For entry %q", s)
}

// clientIP is the single place request handlers obtain the client address.
func (a *App) clientIP(r *http.Request) string {
	return a.Config.TrustedProxies.ClientIP(r)
}
