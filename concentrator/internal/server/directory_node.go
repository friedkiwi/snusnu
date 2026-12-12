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

func init() {
	pages["directory_node"] = `{{define "content"}}{{with .V}}<div class="col-lg-9">
<a href="/directory">← Global directory</a>
<h1><code>{{.Node.NetID}}.{{.Node.Name}}</code></h1>
<table class="table w-auto"><tbody>
<tr><th scope="row">Kind</th><td>{{if eq .Node.Kind "CP"}}Control point{{else}}Logical unit{{end}}</td></tr>
{{if eq .Node.Kind "LU"}}<tr><th scope="row">LU type</th><td>{{range $i, $t := .Node.LUTypes}}{{if $i}}, {{end}}{{$t}}{{else}}Unknown{{end}}</td></tr>
<tr><th scope="row">Hosting CP</th><td>{{if .CPName}}{{if .HasCP}}<a href="/directory/CP/{{.CPNetID}}/{{.CPName}}"><code>{{.CPNetID}}.{{.CPName}}</code></a>{{else}}<code>{{.CPNetID}}.{{.CPName}}</code>{{end}}{{else}}Unknown{{end}}</td></tr>{{end}}
<tr><th scope="row">LLC address</th><td>{{if .ADPTADR}}<code>{{.ADPTADR}}</code>, SAP <code>04</code>{{else}}None yet{{end}}</td></tr>
<tr><th scope="row">Router</th><td>{{range $i, $r := .Routers}}{{if $i}}, {{end}}{{$r}}{{end}}</td></tr>
<tr><th scope="row">Owner</th><td>{{if eq .Node.OwnerID $.ServiceOwnerID}}snusnu service{{else}}<a href="/profiles/{{.Node.OwnerID}}">{{if .Node.OwnerUsername}}{{.Node.OwnerUsername}}{{else}}{{.Node.NetID}}{{end}}</a>{{end}}</td></tr>
</tbody></table>

<h2 class="h4 mt-4">Reach it from OS/400</h2>
{{if not .CPName}}<p>The directory does not know which CP hosts this LU yet, so it cannot be configured. Try again once its CP is listed.</p>
{{else if not .ADPTADR}}<p><code>{{.CPNetID}}.{{.CPName}}</code> has no LLC address yet, so it cannot be reached over LLC. Try again later.</p>
{{else}}{{if not .Service}}<p>If <code>SNUSNU.SVC</code> is your network node server (see <a href="/help/setup">setup</a> step 6), skip steps 1 and 2.</p>
{{end}}<p>Replace <code>ETHLINE</code> with your Ethernet line description. Use the names exactly as shown: <code>RMTNETID</code> must be <code>{{.CPNetID}}</code>.</p>

<h3 class="h5 mt-3">1. Controller for <code>{{.CPNetID}}.{{.CPName}}</code></h3>
{{if .Service}}<p>This is the <code>SNUSVC</code> controller from <a href="/help/setup">initial setup</a>. Skip this step if you already have it.</p>{{else}}<p>Skip this step if <code>WRKCTLD</code> already shows a controller for address <code>{{.ADPTADR}}</code>. OS/400 creates one by itself when this system calls you first.</p>{{end}}
<pre class="bg-light border rounded p-2"><code>CRTCTLAPPC CTLD({{.CTLD}}) LINKTYPE(*LAN) SWTLINLST(ETHLINE)
           RMTNETID({{.CPNetID}}) RMTCPNAME({{.CPName}}) ADPTADR({{.ADPTADR}})
VRYCFG CFGOBJ({{.CTLD}}) CFGTYPE(*CTL) STATUS(*ON)</code></pre>

<h3 class="h5 mt-3">2. Remote location entry</h3>
<pre class="bg-light border rounded p-2"><code>ADDCFGLE TYPE(*APPNRMT)
         APPNRMTE(({{.Location}} {{.Node.NetID}} *NETATR {{.CPName}} {{.CPNetID}} *NONE *NO))</code></pre>
<p>If <code>ADDCFGLE</code> says the list does not exist, create it first with <code>CRTCFGL TYPE(*APPNRMT)</code>.</p>

<h3 class="h5 mt-3">3. Connect</h3>
{{if .Ping}}<pre class="bg-light border rounded p-2"><code>VFYAPPCCNN RMTLOCNAME({{.Node.NetID}}.{{.Location}}) PKTLEN(16) NBRITER(1)</code></pre>
<p>A successful test means your system can reach the network.</p>
{{else if .Printer}}<p>This is the concentrator's 5494 printer controller. Follow <a href="/help/printing">Printing from OS/400</a> from step 1.</p>
{{else if and .Service (eq .Node.Kind "CP")}}<p>Varying the controller on links you to the concentrator. Test the link with <a href="/directory/LU/SNUSNU/PING"><code>SNUSNU.PING</code></a>.</p>
{{else}}<pre class="bg-light border rounded p-2"><code>STRPASTHR RMTLOCNAME({{.Location}}) RMTNETID({{.Node.NetID}})</code></pre>
<p>The other system must accept passthrough. If you get <em>Route to specified location not found</em>, check that the controller is varied on and that its <code>RMTNETID</code> and <code>RMTCPNAME</code> match step 1. With <code>SNUSNU.SVC</code> as network node server, see the <a href="/help/faq">FAQ</a>.</p>
<p>No OS/400 system of your own? Pick <code>{{.Node.NetID}}.{{.Location}}</code> from any TN5250 client: see <a href="/help/tn5250">Connect with TN5250</a>.</p>{{end}}
{{end}}
</div>{{end}}{{end}}`
}
