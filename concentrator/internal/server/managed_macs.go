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
	ids := make([]string, 0, len(items))
	for _, x := range items {
		ids = append(ids, x.OwnerID)
	}
	names, err := a.DB.UserLabels(r.Context(), ids)
	if err != nil {
		dbError(w, err)
		return
	}
	a.render(w, "managed_cp", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items, "OwnerNames": names})
}
