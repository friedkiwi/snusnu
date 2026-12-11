package server

import (
	"net/http"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func (a *App) adminManagedCPPage(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	items, err := a.DB.ListManagedCP(r.Context(), "")
	if err != nil {
		dbError(w, err)
		return
	}
	a.render(w, "managed_cp", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items})
}
