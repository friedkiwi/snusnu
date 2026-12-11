package server

import (
	"net/http/httptest"
	"testing"
)

func TestParseTrustedProxies(t *testing.T) {
	for _, s := range []string{"", " ", ",", "10.0.0.1", "10.0.0.0/8, 192.168.1.10 ,::1", "fd00::/8", "::ffff:10.0.0.1"} {
		if _, err := ParseTrustedProxies(s); err != nil {
			t.Errorf("ParseTrustedProxies(%q): %v", s, err)
		}
	}
	for _, s := range []string{"10.0.0.300", "10.0.0.0/33", "proxy.example", "10.0.0.1:80", "fe80::1%eth0", "*", "::ffff:10.0.0.0/104"} {
		if _, err := ParseTrustedProxies(s); err == nil {
			t.Errorf("ParseTrustedProxies(%q) accepted invalid input", s)
		}
	}
	p, _ := ParseTrustedProxies("10.1.2.3/8, 127.0.0.1")
	if got := p.String(); got != "10.0.0.0/8,127.0.0.1/32" {
		t.Errorf("canonical form %q", got)
	}
	if empty, _ := ParseTrustedProxies(""); empty.Enabled() {
		t.Error("empty list must trust nothing")
	}
}

func TestClientIP(t *testing.T) {
	trusted, err := ParseTrustedProxies("10.0.0.0/8,2001:db8:ffff::/48")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		proxies TrustedProxies
		remote  string
		xff     []string
		want    string
	}{
		{"no config uses peer", TrustedProxies{}, "203.0.113.7:5555", nil, "203.0.113.7"},
		{"no config ignores XFF", TrustedProxies{}, "10.0.0.2:5555", []string{"198.51.100.1"}, "10.0.0.2"},
		{"spoofed XFF from untrusted peer", trusted, "203.0.113.7:5555", []string{"198.51.100.1"}, "203.0.113.7"},
		{"spoofed XFF chain from untrusted peer", trusted, "203.0.113.7:5555", []string{"10.0.0.5, 198.51.100.1"}, "203.0.113.7"},
		{"trusted peer without XFF", trusted, "10.0.0.2:5555", nil, "10.0.0.2"},
		{"trusted peer single hop", trusted, "10.0.0.2:5555", []string{"198.51.100.1"}, "198.51.100.1"},
		{"client-prepended value is not trusted", trusted, "10.0.0.2:5555", []string{"1.2.3.4, 198.51.100.1"}, "198.51.100.1"},
		{"skips trusted hops right to left", trusted, "10.0.0.2:5555", []string{"1.2.3.4, 198.51.100.1, 10.9.9.9, 10.0.0.3"}, "198.51.100.1"},
		{"multiple header lines", trusted, "10.0.0.2:5555", []string{"1.2.3.4", "198.51.100.1", "10.0.0.3"}, "198.51.100.1"},
		{"all hops trusted uses leftmost", trusted, "10.0.0.2:5555", []string{"10.0.0.9, 10.0.0.3"}, "10.0.0.9"},
		{"garbage stops at last trusted hop", trusted, "10.0.0.2:5555", []string{"198.51.100.1, garbage"}, "10.0.0.2"},
		{"garbage left of the client is ignored", trusted, "10.0.0.2:5555", []string{"garbage, 198.51.100.1"}, "198.51.100.1"},
		{"empty entry stops walk", trusted, "10.0.0.2:5555", []string{"198.51.100.1,"}, "10.0.0.2"},
		{"hop with port", trusted, "10.0.0.2:5555", []string{"198.51.100.1:4711"}, "198.51.100.1"},
		{"IPv6 client and proxy", trusted, "[2001:db8:ffff::1]:443", []string{"2001:db8::42"}, "2001:db8::42"},
		{"bracketed IPv6 hop with port", trusted, "[2001:db8:ffff::1]:443", []string{"[2001:db8::42]:1234"}, "2001:db8::42"},
		{"IPv4-mapped peer is trusted", trusted, "[::ffff:10.0.0.2]:5555", []string{"198.51.100.1"}, "198.51.100.1"},
		{"IPv4-mapped hop is normalised", trusted, "10.0.0.2:5555", []string{"::ffff:198.51.100.1"}, "198.51.100.1"},
		{"remote address without port", trusted, "203.0.113.7", []string{"198.51.100.1"}, "203.0.113.7"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		r.Header.Set("X-Real-IP", "192.0.2.99")
		if got := c.proxies.ClientIP(r); got != c.want {
			t.Errorf("%s: ClientIP = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLoginKeysUseForwardedClientOnlyFromTrustedProxy(t *testing.T) {
	a := testApp(t)
	request := func(remote, xff string) []string {
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return a.loginKeys(r, "user@example.com")
	}
	// Default: behind a proxy every user shares the proxy's address.
	if request("10.0.0.2:1", "198.51.100.1")[0] != request("10.0.0.2:2", "198.51.100.2")[0] {
		t.Fatal("untrusted XFF changed the rate-limit key")
	}
	a.Config.TrustedProxies, _ = ParseTrustedProxies("10.0.0.2")
	if request("10.0.0.2:1", "198.51.100.1")[0] == request("10.0.0.2:2", "198.51.100.2")[0] {
		t.Fatal("clients behind a trusted proxy share a rate-limit key")
	}
	if request("10.0.0.2:1", "198.51.100.1")[0] != request("198.51.100.1:7", "")[0] {
		t.Fatal("a forwarded client and the same client connecting directly have different keys")
	}
	if request("203.0.113.9:1", "198.51.100.1")[0] != request("203.0.113.9:2", "198.51.100.2")[0] {
		t.Fatal("untrusted peer chose its own rate-limit key")
	}
}
