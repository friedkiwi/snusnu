package server

import (
	"net/http"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// directoryNodeView is what the node page needs: the node, the CP that
// carries it, and the OS/400 names to use for it.
type directoryNodeView struct {
	Node     store.Export
	Routers  []string
	CP       store.Export // the node itself for a CP, its hosting CP for an LU
	HasCP    bool
	CPNetID  string
	CPName   string
	ADPTADR  string
	CTLD     string
	Location string
	Service  bool // the concentrator's own SNUSNU.SVC
	Ping     bool // SNUSNU.PING answers VFYAPPCCNN
	Printer  bool // the 5494 controller LU
	// CanDescribe is set when the viewer owns the node and may describe
	// its CP.
	CanDescribe      bool
	DescriptionMax   int
	GuestPasswordMax int
}

// directoryNode shows one directory entry and the OS/400 configuration that
// reaches it.
func (a *App) directoryNode(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	kind := strings.ToUpper(r.PathValue("kind"))
	netID := strings.ToUpper(r.PathValue("netid"))
	name := strings.ToUpper(r.PathValue("name"))
	if kind != "CP" && kind != "LU" {
		http.NotFound(w, r)
		return
	}
	exports, err := a.liveDirectoryExports(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	var v directoryNodeView
	found := false
	for _, e := range exports {
		if e.Kind == kind && e.NetID == netID && e.Name == name {
			if !found {
				v.Node, found = e, true
			}
			v.Routers = append(v.Routers, e.RouterName)
		}
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	v.CPNetID, v.CPName = v.Node.NetID, v.Node.Name
	if kind == "LU" {
		v.CPNetID, v.CPName = v.Node.HostingCPNetID, v.Node.HostingCPName
	}
	if v.CPName != "" {
		for _, e := range exports {
			if e.Kind == "CP" && e.NetID == v.CPNetID && e.Name == v.CPName {
				v.CP, v.HasCP = e, true
				break
			}
		}
	}
	v.ADPTADR = v.CP.ADPTADR
	if v.ADPTADR == "" && kind == "LU" {
		v.ADPTADR = v.Node.ADPTADR
	}
	v.Service = v.CPNetID == "SNUSNU" && v.CPName == "SVC"
	v.CTLD = v.CPName
	if v.Service {
		v.CTLD = "SNUSVC"
	}
	v.Location = v.Node.Name
	v.Ping = v.Node.NetID == "SNUSNU" && v.Node.Name == "PING"
	v.Printer = v.Node.NetID == "SNUSNU" && (v.Node.Name == "SVC" || v.Node.Name == "PRINTER") && kind == "LU"
	v.CanDescribe = v.CPName != "" && v.Node.OwnerID == u.ID && v.Node.OwnerID != serviceOwnerID
	v.DescriptionMax = store.NodeDescriptionMax
	v.GuestPasswordMax = store.GuestPasswordMax
	a.render(w, "directory_node", map[string]any{"User": u, "CSRF": s.CSRF, "V": v, "ServiceOwnerID": serviceOwnerID})
}

// directoryDescribe stores the owner's description of one of their CPs. The
// owner must have a router advertising that CP, or an LU it hosts, now.
func (a *App) directoryDescribe(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	key, ok := a.ownedNodeKey(w, r, u)
	if !ok {
		return
	}
	text, err := store.NormalizeNodeDescription(r.FormValue("description"))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := a.DB.SetNodeDescription(r.Context(), key, text); err != nil {
		dbError(w, err)
		return
	}
	redirectToNode(w, r, key)
}

// directoryGuest stores the owner's guest sign-on for one of their CPs,
// shown to other participants on its directory page (#11). An empty user
// profile removes it.
func (a *App) directoryGuest(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	key, ok := a.ownedNodeKey(w, r, u)
	if !ok {
		return
	}
	account, err := store.NormalizeGuestAccount(r.FormValue("guest_user"), r.FormValue("guest_password"))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := a.DB.SetGuestAccount(r.Context(), key, account); err != nil {
		dbError(w, err)
		return
	}
	redirectToNode(w, r, key)
}

// ownedNodeKey reads the form's CP and checks that one of the viewer's
// routers advertises it, or an LU it hosts, now.
func (a *App) ownedNodeKey(w http.ResponseWriter, r *http.Request, u store.User) (store.NodeKey, bool) {
	key := store.NodeKey{OwnerID: u.ID, NetID: strings.ToUpper(r.FormValue("netid")), CPName: strings.ToUpper(r.FormValue("cp"))}
	exports, err := a.DB.ListExports(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return key, false
	}
	for _, e := range exports {
		cpNetID, cpName := e.NetID, e.Name
		if e.Kind == "LU" {
			cpNetID, cpName = e.HostingCPNetID, e.HostingCPName
		}
		if key.CPName != "" && cpNetID == key.NetID && cpName == key.CPName {
			return key, true
		}
	}
	http.Error(w, "you can describe only a system your routers advertise now", 403)
	return key, false
}

// redirectToNode returns to the directory page the form came from, or to
// the CP's own page.
func redirectToNode(w http.ResponseWriter, r *http.Request, key store.NodeKey) {
	back := r.FormValue("back")
	if !strings.HasPrefix(back, "/directory/") || strings.HasPrefix(back, "//") || strings.ContainsAny(back, "\\\r\n") {
		back = "/directory/CP/" + key.NetID + "/" + key.CPName
	}
	http.Redirect(w, r, back, 303)
}
