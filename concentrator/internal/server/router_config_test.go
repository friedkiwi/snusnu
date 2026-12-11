package server

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRouterConfigTemplate(t *testing.T) {
	now := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	cfg := routerConfigTemplate("https://snusnu.crusty.computer", "Lab \"gw\"\nx", "MYNET", "tok-123", defaultRouterWebSocketURL, now)
	for _, want := range []string{
		`token = "tok-123"`,
		`local_cp = "MYNET.CPNAME"`,
		`lus = ["MYNET.LUNAME"]`,
		`lu_types = { "MYNET.LUNAME" = ["lu_6_2"] }`,
		"# url defaults to " + defaultRouterWebSocketURL,
		"FILL IN",
		"2026-12-11",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config lacks %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "\nx") || strings.Contains(cfg, "\nurl =") {
		t.Errorf("display name broke a comment line or url was set for the default gateway:\n%s", cfg)
	}
	other := routerConfigTemplate("https://snusnu.example", "gw", "MYNET", "tok", "wss://snusnu.example/router/v1/ws", now)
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
