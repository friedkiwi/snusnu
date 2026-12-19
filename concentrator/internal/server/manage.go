package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

type Client struct {
	ID, Name             string
	CreatedAt, RevokedAt int64
}
type Account struct {
	ID, Email, Username, Role string
	VerifiedAt                int64
	HasPicture                bool
}

func (a *App) dashboard(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	routers, err := a.DB.ListRouters(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	exports, err := a.DB.ListExports(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	ids := make([]string, 0, len(routers))
	for _, router := range routers {
		ids = append(ids, router.ID)
	}
	a.render(w, "portal_dashboard", map[string]any{"User": u, "CSRF": s.CSRF, "Routers": routers, "Exports": exports, "Updates": a.hub.outdatedRouters(ids)})
}
func (a *App) clients(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	rows, err := a.DB.Query(r.Context(), "SELECT id,name,created_at,revoked_at FROM api_clients WHERE user_id=? ORDER BY created_at DESC", u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	var items []Client
	for rows.Next() {
		var c Client
		if err = rows.Scan(&c.ID, &c.Name, &c.CreatedAt, &c.RevokedAt); err != nil {
			dbError(w, err)
			return
		}
		items = append(items, c)
	}
	if err = rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	a.render(w, "clients", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items})
}
func (a *App) createClient(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" || len(name) > 80 {
		http.Error(w, "name must be 1-80 characters", 400)
		return
	}
	id, err := store.Random()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	secret, err := store.Random()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if _, err = a.DB.Exec(r.Context(), "INSERT INTO api_clients(id,user_id,name,secret_hash,created_at) VALUES(?,?,?,?,?)", id, u.ID, name, store.Hash(secret), store.Now()); err != nil {
		dbError(w, err)
		return
	}
	a.render(w, "client_created", map[string]any{"User": u, "CSRF": s.CSRF, "Name": name, "Secret": secret})
}
func (a *App) revokeClient(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	if _, err := a.DB.Exec(r.Context(), "UPDATE api_clients SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at=0", store.Now(), r.FormValue("id"), u.ID); err != nil {
		dbError(w, err)
		return
	}
	http.Redirect(w, r, "/clients", 303)
}
func (a *App) users(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 100 {
		q = q[:100]
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	if page > 10000 {
		page = 10000
	}
	filter := store.LikeContains(strings.ToLower(q))
	rows, err := a.DB.Query(r.Context(), "SELECT id,email,username,role,verified_at,CASE WHEN picture IS NULL THEN 0 ELSE 1 END FROM users WHERE LOWER(email) LIKE ?"+store.LikeEscape+" OR LOWER(username) LIKE ?"+store.LikeEscape+" ORDER BY email,id LIMIT 26 OFFSET ?", filter, filter, (page-1)*25)
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	var items []Account
	for rows.Next() {
		var x Account
		var picture int
		if err = rows.Scan(&x.ID, &x.Email, &x.Username, &x.Role, &x.VerifiedAt, &picture); err != nil {
			dbError(w, err)
			return
		}
		x.HasPicture = picture != 0
		items = append(items, x)
	}
	if err = rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	hasNext := len(items) > 25
	if hasNext {
		items = items[:25]
	}
	a.render(w, "users", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items, "Search": q, "Page": page, "PrevPage": page - 1, "NextPage": page + 1, "HasPrev": page > 1, "HasNext": hasNext})
}
func (a *App) setRole(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	id := r.FormValue("id")
	role := r.FormValue("role")
	if role != "admin" && role != "user" {
		http.Error(w, "invalid role", 400)
		return
	}
	if id == u.ID && role != "admin" {
		http.Error(w, "cannot demote yourself", 400)
		return
	}
	if err := a.DB.SetUserRole(r.Context(), u.ID, id, role); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			http.Error(w, "cannot demote the last admin account", http.StatusConflict)
			return
		}
		if errors.Is(err, store.ErrNotAdmin) {
			http.Error(w, "admin role required", http.StatusForbidden)
			return
		}
		dbError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", 303)
}
func (a *App) adminVerifyUser(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	if err := a.DB.AdminVerifyUser(r.Context(), u.ID, r.FormValue("id")); err != nil {
		if errors.Is(err, store.ErrNotAdmin) {
			http.Error(w, "admin role required", http.StatusForbidden)
			return
		}
		dbError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}
func (a *App) apiDirectory(w http.ResponseWriter, r *http.Request, u store.User) {
	items, err := a.liveDirectoryExports(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	jsonResponse(w, items)
}
