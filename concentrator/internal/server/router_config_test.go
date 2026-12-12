package server

import (
	"net/url"
	"strings"
	"testing"
)

func TestRouterConfigTemplate(t *testing.T) {
	cfg := routerConfigTemplate("Lab \"gw\"\nx", "tok-123", defaultRouterWebSocketURL)
	for _, want := range []string{
		`token = "tok-123"`,
		"[[llc]]",
		`guest_mac = "00:00:00:00:00:00"`,
		"FILL IN",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config lacks %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "lus") || strings.Contains(cfg, "local_cp") {
		t.Errorf("config should leave CP and LU discovery to the router:\n%s", cfg)
	}
	if strings.Contains(cfg, "\nx") || strings.Contains(cfg, "\nurl =") {
		t.Errorf("display name broke a comment line or url was set for the default gateway:\n%s", cfg)
	}
	other := routerConfigTemplate("gw", "tok", "wss://snusnu.example/router/v1/ws")
	if !strings.Contains(other, `url = "wss://snusnu.example/router/v1/ws"`) {
		t.Errorf("another concentrator needs an explicit url:\n%s", other)
	}
	if got := tomlString("a\"b\\c\n"); got != `"a\"b\\c\u000A"` {
		t.Errorf("tomlString: %s", got)
	}
	link := string(routerConfigDataURL(cfg))
	decoded, err := url.PathUnescape(strings.TrimPrefix(link, "data:application/toml;charset=utf-8,"))
	if !strings.HasPrefix(link, "data:application/toml;charset=utf-8,") || err != nil || decoded != cfg {
		t.Fatalf("download link does not round-trip the config: %v", err)
	}
}
