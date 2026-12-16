package server

import (
	"fmt"
	"html/template"
	"net/url"
	"strings"
)

// defaultRouterWebSocketURL is the gateway snusnu-router connects to when
// its configuration names no url.
const defaultRouterWebSocketURL = "wss://snusnu.crusty.computer/router/v1/ws"

// routerConfigTemplate renders the smallest working snusnu-router
// configuration for a newly onboarded or rotated gateway: one LLC guest and
// the concentrator. The router discovers the guest's CP and LUs itself.
func routerConfigTemplate(displayName, token, wsURL string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# snusnu-router configuration for %q. It holds the token: keep it private.\n\n", oneLine(displayName))
	b.WriteString(`[[llc]]
id = "ibmi"
interface = "eth0"               # FILL IN: Ethernet interface on the OS/400 LAN
guest_mac = "00:00:00:00:00:00"  # FILL IN: the line's local adapter address (DSPLIND), with colons

[[concentrator]]
id = "upstream"
`)
	if wsURL != defaultRouterWebSocketURL {
		fmt.Fprintf(&b, "url = %s\n", tomlString(wsURL))
	}
	fmt.Fprintf(&b, "token = %s\n", tomlString(token))
	return b.String()
}

// routerConfigDataURL wraps the configuration as a download link built in the
// page, so the token never needs to be stored or served again.
func routerConfigDataURL(config string) template.URL {
	return template.URL("data:application/toml;charset=utf-8," + url.PathEscape(config))
}

// tomlString quotes s as a TOML basic string.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// oneLine keeps a display name on one comment line.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
