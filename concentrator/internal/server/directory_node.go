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
	exports, err := a.liveDirectoryExports(r.Context())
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
	a.render(w, "directory_node", map[string]any{"User": u, "CSRF": s.CSRF, "V": v, "ServiceOwnerID": serviceOwnerID})
}
