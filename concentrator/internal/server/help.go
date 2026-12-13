package server

import (
	"net/http"
	"net/url"
)

// helpPage renders a Help page for anyone, with the navigation of a signed-in
// user when there is one.
func (a *App) helpPage(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data := map[string]any{}
		if c, err := r.Cookie("snusnu_session"); err == nil {
			if s, err := a.DB.Session(r.Context(), c.Value); err == nil && s.State == "full" {
				if u, err := a.DB.UserByID(r.Context(), s.UserID); err == nil {
					data["User"] = u
					data["CSRF"] = s.CSRF
				}
			}
		}
		if name == "help_tn5250" {
			a.tn5250HelpData(data)
		}
		a.render(w, name, data)
	}
}

// tn5250HelpData adds the host and ports TN5250 clients connect to.
func (a *App) tn5250HelpData(data map[string]any) {
	if a.gateway == nil {
		return
	}
	plain, secure := a.gateway.Ports()
	host := "localhost"
	if u, err := url.Parse(a.Config.Origin); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	data["TN5250Host"] = host
	if plain != 0 {
		data["TN5250Port"] = plain
	}
	if secure != 0 {
		data["TN5250SPort"] = secure
	}
}
