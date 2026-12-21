package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
)

// The gateway's menu is a set of "Work with" panels in the style of
// IBM i list displays: Work with SNA Locations for every network
// (Network *ALL, the first panel by default), Work with SNA Networks (one
// row per NETID; F15 switches between the two, and the user's choice is
// kept), and Work with SNA Locations for one NETID.
// Each list takes options typed beside its rows, a command line, and the
// usual function keys (F3=Exit, F12=Cancel, F5=Refresh, F1=Help).

// nav is how a panel was left.
type nav int

const (
	navBack   nav = iota // F12 or done: back to the panel below
	navExit              // F3, or log out: leave the menu, back to sign-on
	navGone              // the client went away
	navSwitch            // F15 on a first panel: show the other first panel
)

// allNetworks is the Network value of the flat list of every location.
const allNetworks = "*ALL"

const (
	panelListTop   = 7  // first list row
	panelListRows  = 12 // list rows per page
	panelCmdLen    = gatewayMaxHostNameSize
	gatewayHelpTop = 7
	// On-demand APING limits (option 7, F10).
	apingPerLocation = 30 * time.Second
	apingPerUser     = 5 * time.Second
)

// ---------------------------------------------------------------------------
// Shared list helpers

// wwList is the state of one list: options typed beside rows, kept by row
// key so they survive refresh, re-sorting and paging; the page; and the
// row whose option is in error.
type wwList struct {
	opts map[string]string
	page int
	bad  string
}

func newList() *wwList { return &wwList{opts: map[string]string{}} }

// draw adds one page of rows. line writes row n's text at screen row r;
// noOpt, when set, marks rows without an option field.
func (l *wwList) draw(s *tn5250.Screen, keys []string, line func(n, r int), noOpt func(n int) bool) {
	pages := max(1, (len(keys)+panelListRows-1)/panelListRows)
	l.page = min(max(l.page, 0), pages-1)
	for i := 0; i < panelListRows; i++ {
		n := l.page*panelListRows + i
		if n >= len(keys) {
			break
		}
		r := panelListTop + i
		if noOpt == nil || !noOpt(n) {
			k := keys[n]
			s.AddField(tn5250.Field{Name: "opt:" + k, Row: r, Col: 3, Len: 1, Value: l.opts[k], Reverse: k == l.bad})
			if k == l.bad {
				s.CursorRow, s.CursorCol = r, 3
			}
		}
		line(n, r)
	}
	if len(keys) == 0 {
		s.AddText(panelListTop, 7, "(No records to display.)", tn5250.AttrNormal)
	}
	more := "Bottom"
	if l.page < pages-1 {
		more = "More..."
	}
	s.AddText(panelListTop+panelListRows, s.Cols-len(more), more, tn5250.AttrHigh)
}

// harvest keeps the options the user typed and returns the command line.
func (l *wwList) harvest(s *tn5250.Screen, in tn5250.Input) string {
	cmd := ""
	for name, v := range s.Values(in) {
		v = strings.ToUpper(strings.TrimSpace(v))
		switch {
		case strings.HasPrefix(name, "opt:"):
			k := strings.TrimPrefix(name, "opt:")
			if v == "" {
				delete(l.opts, k)
			} else {
				l.opts[k] = v
			}
		case name == "cmd":
			cmd = v
		}
	}
	return cmd
}

// scroll handles Page Up and Page Down; it returns the message to show.
func (l *wwList) scroll(aid tn5250.AID, n int) string {
	pages := max(1, (n+panelListRows-1)/panelListRows)
	switch aid {
	case tn5250.AIDPageDown:
		if l.page >= pages-1 {
			return "Already at the bottom of the list."
		}
		l.page++
	case tn5250.AIDPageUp:
		if l.page <= 0 {
			return "Already at the top of the list."
		}
		l.page--
	}
	return ""
}

// typed returns the row keys with an option, in list order, or the first
// one whose option is not in allowed (bad != "").
func (l *wwList) typed(keys []string, allowed string) (todo []string, bad string) {
	for _, k := range keys {
		v, ok := l.opts[k]
		if !ok {
			continue
		}
		if len(v) != 1 || !strings.Contains(allowed, v) {
			return nil, k
		}
		todo = append(todo, k)
	}
	return todo, ""
}

// prune drops options of rows that are gone.
func (l *wwList) prune(keys []string) {
	live := make(map[string]bool, len(keys))
	for _, k := range keys {
		live[k] = true
	}
	for k := range l.opts {
		if !live[k] {
			delete(l.opts, k)
		}
	}
	if !live[l.bad] {
		l.bad = ""
	}
}

// panelHeader adds the title, the gateway's name and the time.
func panelHeader(s *tn5250.Screen, title string) {
	s.AddTitle(1, title)
	s.AddText(1, s.Cols-7, "SNUSNU", tn5250.AttrHigh)
	s.AddText(2, s.Cols-18, time.Now().Format("01/02/06  15:04:05"), tn5250.AttrHigh)
}

// panelCommand adds the command line with its prompt.
func panelCommand(s *tn5250.Screen, prompt string) {
	s.AddText(s.Rows-4, 2, prompt, tn5250.AttrNormal)
	s.AddText(s.Rows-3, 2, "===>", tn5250.AttrNormal)
	s.AddField(tn5250.Field{Name: "cmd", Row: s.Rows - 3, Col: 7, Len: panelCmdLen, Monocase: true})
}

func panelKeys(s *tn5250.Screen, keys string) { s.AddText(s.Rows-1, 2, keys, tn5250.AttrBlue) }

func cut(text string, n int) string {
	text = tn5250.Sanitize(text)
	if len(text) > n {
		return text[:n]
	}
	return text
}

func isHelp(aid tn5250.AID) bool { return aid == tn5250.AIDF1 || aid == tn5250.AIDHelp }

// show sends s and waits for the next input.
func (c *gatewayConn) show(ctx context.Context, s *tn5250.Screen) (tn5250.Input, bool) {
	if c.tc.ShowScreen(s) != nil {
		return tn5250.Input{}, false
	}
	return c.next(ctx, gatewayMenuIdle)
}

// ---------------------------------------------------------------------------
// Location status

// locInfo is what the panels show about one location beyond its route.
type locInfo struct {
	status string
	attr   tn5250.Attr
	lu, cp store.NodeStatus
	desc   string
}

// locStatus turns the stored probe results into one word for the list.
func locStatus(h gatewayHost, lu, cp store.NodeStatus) (string, tn5250.Attr) {
	switch {
	case h.Node != nil:
		return "Native", tn5250.AttrNormal
	case lu.APINGCheckedAt > 0 && lu.APINGOK && lu.APINGOKAt >= lu.APINGCheckedAt:
		return "Active", tn5250.AttrHigh
	case cp.Reach == store.ReachNoAnswer:
		return "Unreachable", tn5250.AttrRed
	case lu.APINGCheckedAt > 0 && !lu.APINGOK && lu.APINGReachedAt >= lu.APINGCheckedAt:
		return "No APINGD", tn5250.AttrPink
	case lu.APINGCheckedAt > 0 && !lu.APINGOK:
		return "APING failed", tn5250.AttrRed
	case cp.Up():
		return "Reachable", tn5250.AttrNormal
	}
	return "Not checked", tn5250.AttrBlue
}

// infos looks up the status and description of each host.
func (c *gatewayConn) infos(ctx context.Context, hosts []gatewayHost) []locInfo {
	db := c.g.a.DB
	descs, _ := db.NodeDescriptions(ctx)
	out := make([]locInfo, len(hosts))
	for i, h := range hosts {
		netid, lu, _ := strings.Cut(h.Name, ".")
		var li locInfo
		li.lu, _ = db.NodeStatus(ctx, store.NodeName{OwnerID: h.OwnerID, NetID: netid, Name: lu})
		li.cp, _ = db.NodeStatus(ctx, store.NodeName{OwnerID: h.OwnerID, NetID: netid, Name: h.CP})
		li.status, li.attr = locStatus(h, li.lu, li.cp)
		li.desc = descs[store.NodeKey{OwnerID: h.OwnerID, NetID: netid, Name: lu}]
		out[i] = li
	}
	return out
}

func hostKey(h gatewayHost) string { return h.Name + "|" + h.RouterID }

func luName(h gatewayHost) string {
	_, lu, _ := strings.Cut(h.Name, ".")
	return lu
}

func netOf(h gatewayHost) string {
	netid, _, _ := strings.Cut(h.Name, ".")
	return netid
}

// ---------------------------------------------------------------------------
// Panel 1: Work with SNA Networks

// menu runs the gateway's panels. It returns true when the user logs out,
// and false when the connection ends.
// menu runs the user's first panel: the flat list of every location (the
// default) or Work with SNA Networks. F15 on either switches to the other
// and keeps the choice for the next sign-on.
func (c *gatewayConn) menu(ctx context.Context) bool {
	view, _ := c.g.a.DB.TN5250View(ctx, c.user.ID)
	for {
		var r nav
		if view == store.TN5250ViewNetworks {
			r = c.networksPanel(ctx)
		} else {
			r = c.locationsList(ctx, allNetworks, true)
		}
		if r != navSwitch {
			return r == navExit
		}
		if view == store.TN5250ViewNetworks {
			view = store.TN5250ViewFlat
		} else {
			view = store.TN5250ViewNetworks
		}
		if err := c.g.a.DB.SetTN5250View(ctx, c.user.ID, view); err != nil {
			log.Printf("tn5250: keep the first panel for %s: %v", c.user.ID, err)
		}
	}
}

// panelKeys2 adds two lines of function keys.
func panelKeys2(s *tn5250.Screen, first, second string) {
	s.AddText(s.Rows-2, 2, first, tn5250.AttrBlue)
	s.AddText(s.Rows-1, 2, second, tn5250.AttrBlue)
}

type netRow struct {
	netid   string
	hosts   []gatewayHost
	active  int
	routers []string
}

func groupNetworks(hosts []gatewayHost, infos []locInfo) []netRow {
	idx := map[string]int{}
	var rows []netRow
	for i, h := range hosts {
		n := netOf(h)
		j, ok := idx[n]
		if !ok {
			j = len(rows)
			idx[n] = j
			rows = append(rows, netRow{netid: n})
		}
		r := &rows[j]
		r.hosts = append(r.hosts, h)
		if infos[i].status == "Active" {
			r.active++
		}
		name := tn5250.Sanitize(h.RouterName)
		seen := false
		for _, x := range r.routers {
			seen = seen || x == name
		}
		if !seen {
			r.routers = append(r.routers, name)
		}
	}
	return rows
}

func (c *gatewayConn) networksPanel(ctx context.Context) nav {
	l := newList()
	byCount, message := false, ""
	for ctx.Err() == nil {
		hosts := c.g.hosts(c.user.ID)
		infos := c.infos(ctx, hosts)
		nets := groupNetworks(hosts, infos)
		if byCount {
			sort.SliceStable(nets, func(i, j int) bool { return len(nets[i].hosts) > len(nets[j].hosts) })
		}
		keys := make([]string, len(nets))
		for i, n := range nets {
			keys[i] = n.netid
		}
		l.prune(keys)
		build := func() *tn5250.Screen {
			s := tn5250.NewScreen(c.tc.Terminal())
			panelHeader(s, "Work with SNA Networks")
			sorted := "Network"
			if byCount {
				sorted = "Locations"
			}
			s.AddText(2, 2, "Sorted by:  "+sorted, tn5250.AttrNormal)
			s.AddText(3, 2, "Type options, press Enter.", tn5250.AttrBlue)
			s.AddText(4, 4, "5=Work with locations   8=Display network", tn5250.AttrBlue)
			s.AddText(6, 2, "Opt  Network   Locations  Active  Routers", tn5250.AttrHigh)
			l.draw(s, keys, func(n, r int) {
				row := nets[n]
				s.AddText(r, 7, fmt.Sprintf("%-8s  %9d  %6d  %s", row.netid, len(row.hosts), row.active,
					cut(strings.Join(row.routers, ", "), s.Cols-37)), tn5250.AttrNormal)
			}, nil)
			panelCommand(s, "Type a network, or a location to start pass-through.")
			panelKeys2(s, "F1=Help   F3=Exit   F5=Refresh   F12=Logout   F14=My passes", "F15=All locations   F16=Sort")
			return s
		}
		s := build()
		s.Message, message = message, ""
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		cmd := l.harvest(s, in)
		l.bad = ""
		switch {
		case isHelp(in.AID):
			if c.help(ctx, build(), helpNetworks, in) == navGone {
				return navGone
			}
			continue
		case in.AID == tn5250.AIDF1+2, in.AID == tn5250.AIDF12: // F3, F12
			return navExit
		case in.AID == tn5250.AIDF1+4: // F5
			continue
		case in.AID == tn5250.AIDF13+1: // F14
			if r := c.passesPanel(ctx, ""); r != navBack {
				return r
			}
			continue
		case in.AID == tn5250.AIDF13+2: // F15
			return navSwitch
		case in.AID == tn5250.AIDF13+3: // F16
			byCount = !byCount
			continue
		case in.AID == tn5250.AIDPageUp, in.AID == tn5250.AIDPageDown:
			message = l.scroll(in.AID, len(keys))
			continue
		case in.AID != tn5250.AIDEnter:
			message = "Function key not allowed."
			continue
		}
		if cmd != "" {
			r, msg := c.command(ctx, cmd, hosts, "", build)
			if r != navBack {
				return r
			}
			message = msg
			continue
		}
		todo, bad := l.typed(keys, "58")
		if bad != "" {
			l.bad = bad
			message = "Option " + l.opts[bad] + " not valid."
			continue
		}
		if len(todo) == 0 {
			message = "Type an option, or a network or location on the command line."
			continue
		}
		for _, k := range todo {
			var r nav
			switch l.opts[k] {
			case "5":
				r = c.locationsPanel(ctx, k)
			case "8":
				r = c.displayNetwork(ctx, k)
			}
			delete(l.opts, k)
			if r != navBack {
				return r
			}
		}
	}
	return navGone
}

// command runs what the command line names: a NETID opens that network's
// locations, a location (NETID.LU, or an LU unique in netid or in all)
// starts a pass-through. base redraws the panel for a failure window.
func (c *gatewayConn) command(ctx context.Context, cmd string, hosts []gatewayHost, netid string, base func() *tn5250.Screen) (nav, string) {
	if cmd == allNetworks {
		return c.locationsPanel(ctx, allNetworks), ""
	}
	if netid == allNetworks {
		netid = ""
	}
	if !strings.Contains(cmd, ".") {
		for _, h := range hosts {
			if netOf(h) == cmd {
				return c.locationsPanel(ctx, cmd), ""
			}
		}
		if netid != "" {
			cmd = netid + "." + cmd
		}
	}
	host, problem := pickHost(hosts, cmd)
	if host == nil {
		return navBack, problem
	}
	return c.runPass(ctx, *host, base)
}

// runPass runs a pass-through to host, offering the failure window over
// base when it cannot start.
func (c *gatewayConn) runPass(ctx context.Context, host gatewayHost, base func() *tn5250.Screen) (nav, string) {
	for {
		out := c.passThrough(ctx, host)
		if c.readErr != nil || ctx.Err() != nil {
			return navGone, ""
		}
		if c.logout {
			c.logout = false
			return navExit, ""
		}
		if !out.failed {
			return navBack, out.message
		}
		retry, ok := c.passFailed(ctx, base(), host.Name, out.message)
		if !ok {
			return navGone, ""
		}
		if !retry {
			return navBack, ""
		}
	}
}

// ---------------------------------------------------------------------------
// Panel 2: Work with SNA Locations

func (c *gatewayConn) locationsPanel(ctx context.Context, netid string) nav {
	return c.locationsList(ctx, netid, false)
}

// locationsList is Work with SNA Locations for one network, or with netid
// allNetworks for every location, named in full (NETID.LU). top is the
// flat list as the first panel: F12 logs out and F15 switches to the
// networks.
func (c *gatewayConn) locationsList(ctx context.Context, netid string, top bool) nav {
	l := newList()
	view2, byStatus, message := false, false, ""
	rank := map[string]int{"Active": 0, "Reachable": 1, "Native": 1, "No APINGD": 2, "Not checked": 3, "APING failed": 4, "Unreachable": 5}
	for ctx.Err() == nil {
		all := c.g.hosts(c.user.ID)
		var hosts []gatewayHost
		flat := netid == allNetworks
		for _, h := range all {
			if flat || netOf(h) == netid {
				hosts = append(hosts, h)
			}
		}
		infos := c.infos(ctx, hosts)
		order := make([]int, len(hosts))
		for i := range order {
			order[i] = i
		}
		if byStatus {
			sort.SliceStable(order, func(a, b int) bool { return rank[infos[order[a]].status] < rank[infos[order[b]].status] })
		}
		dup := map[string]int{}
		for _, h := range hosts {
			dup[h.Name]++
		}
		keys := make([]string, len(order))
		for i, n := range order {
			keys[i] = hostKey(hosts[n])
		}
		l.prune(keys)
		owners := c.ownerLabels(ctx, hosts)
		build := func() *tn5250.Screen {
			s := tn5250.NewScreen(c.tc.Terminal())
			panelHeader(s, "Work with SNA Locations")
			s.AddText(2, 2, "Network  . . . . . :", tn5250.AttrNormal)
			s.AddText(2, 24, netid, tn5250.AttrHigh)
			s.AddText(3, 2, "Type options, press Enter.", tn5250.AttrBlue)
			s.AddText(4, 4, "1=Start pass-through   5=Display   7=APING   8=Work with my passes", tn5250.AttrBlue)
			sorted := "Location"
			if byStatus {
				sorted = "Status"
			}
			s.AddText(5, s.Cols-30, "Sorted by:  "+sorted, tn5250.AttrNormal)
			// Columns: status (or control point) and the rest move right
			// for the full names of the flat list.
			cStat, cType, cDesc := 17, 31, 48
			if flat {
				cStat, cType, cDesc = 26, 40, 55
			}
			if !view2 {
				s.AddText(6, 2, fmt.Sprintf("%-*s%-*s%-*s%s", cStat-2, "Opt  Location", cType-cStat, "Status", cDesc-cType, "System type", "Description"), tn5250.AttrHigh)
			} else {
				s.AddText(6, 2, fmt.Sprintf("%-*s%-12s%-18s%-11s%s", cStat-2, "Opt  Location", "Control pt", "Router", "Owner", "Type"), tn5250.AttrHigh)
			}
			l.draw(s, keys, func(n, r int) {
				h, li := hosts[order[n]], infos[order[n]]
				name := luName(h)
				if flat {
					name = h.Name
				}
				s.AddText(r, 7, name, tn5250.AttrNormal)
				if !view2 {
					s.AddText(r, cStat, li.status, li.attr)
					s.AddText(r, cType, cut(li.lu.SystemType, cDesc-cType-1), tn5250.AttrNormal)
					desc := li.desc
					if dup[h.Name] > 1 {
						desc = strings.TrimSpace(desc + " (" + h.RouterName + ")")
					}
					s.AddText(r, cDesc, cut(desc, s.Cols-cDesc), tn5250.AttrNormal)
				} else {
					kind := "SessionV1"
					if h.Node != nil {
						kind = "Native"
					}
					s.AddText(r, cStat, fmt.Sprintf("%-10s  %-16s  %-9s  %s", cut(h.CP, 10), cut(h.RouterName, 16), cut(owners[h.OwnerID], 9), kind), tn5250.AttrNormal)
				}
			}, nil)
			v := "2"
			if view2 {
				v = "1"
			}
			if top {
				panelCommand(s, "Type a location to start pass-through, or a network.")
				panelKeys2(s, "F1=Help   F3=Exit   F5=Refresh   F11=View "+v+"   F12=Logout   F14=My passes", "F15=By network   F16=Sort")
			} else {
				panelCommand(s, "Type a location to start pass-through, or another network.")
				panelKeys(s, "F1=Help   F3=Exit   F5=Refresh   F11=View "+v+"   F12=Cancel   F16=Sort")
			}
			return s
		}
		s := build()
		s.Message, message = message, ""
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		cmd := l.harvest(s, in)
		l.bad = ""
		switch {
		case isHelp(in.AID):
			hp := helpLocations
			if flat {
				hp = helpAllLocations
			}
			if c.help(ctx, build(), hp, in) == navGone {
				return navGone
			}
			continue
		case in.AID == tn5250.AIDF1+2: // F3
			return navExit
		case in.AID == tn5250.AIDF12:
			if top {
				return navExit
			}
			return navBack
		case top && in.AID == tn5250.AIDF13+1: // F14
			if r := c.passesPanel(ctx, ""); r != navBack {
				return r
			}
			continue
		case top && in.AID == tn5250.AIDF13+2: // F15
			return navSwitch
		case in.AID == tn5250.AIDF1+4: // F5
			continue
		case in.AID == tn5250.AIDF1+10: // F11
			view2 = !view2
			continue
		case in.AID == tn5250.AIDF13+3: // F16
			byStatus = !byStatus
			continue
		case in.AID == tn5250.AIDPageUp, in.AID == tn5250.AIDPageDown:
			message = l.scroll(in.AID, len(keys))
			continue
		case in.AID != tn5250.AIDEnter:
			message = "Function key not allowed."
			continue
		}
		if cmd != "" {
			switched := false
			if flat && cmd == allNetworks {
				continue
			}
			if !top && cmd == allNetworks && !flat {
				netid, l, switched = allNetworks, newList(), true
			}
			if !flat && !switched && !strings.Contains(cmd, ".") && cmd != netid {
				// Another network by name switches this panel to it.
				for _, h := range all {
					if netOf(h) == cmd {
						netid, l, switched = cmd, newList(), true
						break
					}
				}
			}
			if switched {
				continue
			}
			r, msg := c.command(ctx, cmd, all, netid, build)
			if r != navBack {
				return r
			}
			message = msg
			continue
		}
		{
			todo, bad := l.typed(keys, "1578")
			if bad != "" {
				l.bad = bad
				message = "Option " + l.opts[bad] + " not valid."
				continue
			}
			if len(todo) == 0 {
				message = "Type an option, or a location on the command line."
				continue
			}
			byKey := map[string]int{}
			for i, n := range order {
				byKey[keys[i]] = n
			}
			for _, k := range todo {
				n := byKey[k]
				h, li := hosts[n], infos[n]
				opt := l.opts[k]
				delete(l.opts, k)
				var r nav
				switch opt {
				case "1":
					var msg string
					r, msg = c.runPass(ctx, h, build)
					message = msg
				case "5":
					r = c.displayLocation(ctx, h, li, owners[h.OwnerID])
				case "7":
					r = c.apingWindow(ctx, h, build)
				case "8":
					r = c.passesPanel(ctx, h.Name)
				}
				if r != navBack {
					return r
				}
				if opt == "1" {
					break // the other options stay typed for when the user comes back
				}
			}
		}
	}
	return navGone
}

func (c *gatewayConn) ownerLabels(ctx context.Context, hosts []gatewayHost) map[string]string {
	var ids []string
	seen := map[string]bool{}
	for _, h := range hosts {
		if !seen[h.OwnerID] {
			seen[h.OwnerID] = true
			ids = append(ids, h.OwnerID)
		}
	}
	m, err := c.g.a.DB.UserLabels(ctx, ids)
	if err != nil || m == nil {
		m = map[string]string{}
	}
	return m
}

// ---------------------------------------------------------------------------
// Panel 3: Display SNA Location

func when(unix int64) string {
	if unix == 0 {
		return ""
	}
	return time.Unix(unix, 0).Format("01/02/06  15:04:05")
}

func (c *gatewayConn) displayLocation(ctx context.Context, h gatewayHost, li locInfo, owner string) nav {
	for ctx.Err() == nil {
		build := func() *tn5250.Screen {
			s := tn5250.NewScreen(c.tc.Terminal())
			panelHeader(s, "Display SNA Location")
			netid := netOf(h)
			kind := "SessionV1"
			if h.Node != nil {
				kind = "Native, over the node's link"
			}
			field := func(r int, label, value string) {
				s.AddText(r, 2, label, tn5250.AttrNormal)
				s.AddText(r, 31, cut(value, s.Cols-31), tn5250.AttrHigh)
			}
			field(4, "Location . . . . . . . . :", h.Name)
			field(5, "Control point  . . . . . :", netid+"."+h.CP)
			field(6, "Description  . . . . . . :", li.desc)
			field(7, "Session type . . . . . . :", kind)
			field(8, "Router . . . . . . . . . :", h.RouterName)
			field(9, "Owner  . . . . . . . . . :", owner)
			field(11, "Status . . . . . . . . . :", li.status)
			reach := when(li.cp.ReachCheckedAt)
			if reach != "" && li.cp.ReachRTTMicros > 0 {
				reach += fmt.Sprintf("   RTT %.1f ms", float64(li.cp.ReachRTTMicros)/1000)
			}
			field(12, "  Last reach check . . . :", reach)
			aping := when(li.lu.APINGCheckedAt)
			if li.lu.APINGOK {
				aping += fmt.Sprintf("   %d ms", li.lu.APINGMillis)
			}
			field(13, "  Last APING . . . . . . :", aping)
			field(14, "  System type  . . . . . :", li.lu.SystemType)
			field(15, "  APING error  . . . . . :", li.lu.APINGError)
			s.AddText(17, 2, "Your pass-through sessions to it . :", tn5250.AttrNormal)
			s.AddText(17, 39, fmt.Sprint(len(c.g.myPasses(c.user.ID, h.Name))), tn5250.AttrHigh)
			panelKeys(s, "F1=Help   F3=Exit   F7=APING   F8=My passes   F12=Cancel")
			return s
		}
		s := build()
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		switch {
		case isHelp(in.AID):
			if c.help(ctx, build(), helpDisplayLocation, in) == navGone {
				return navGone
			}
		case in.AID == tn5250.AIDF1+2:
			return navExit
		case in.AID == tn5250.AIDF1+6: // F7
			if r := c.apingWindow(ctx, h, build); r != navBack {
				return r
			}
			li = c.infos(ctx, []gatewayHost{h})[0]
		case in.AID == tn5250.AIDF1+7: // F8
			if r := c.passesPanel(ctx, h.Name); r != navBack {
				return r
			}
		case in.AID == tn5250.AIDF12, in.AID == tn5250.AIDEnter:
			return navBack
		}
	}
	return navGone
}

// ---------------------------------------------------------------------------
// Panel 4: the APING window

func (c *gatewayConn) apingWindow(ctx context.Context, h gatewayHost, base func() *tn5250.Screen) nav {
	message := ""
	for ctx.Err() == nil {
		li := c.infos(ctx, []gatewayHost{h})[0]
		s := c.apingScreen(base(), h, li, "")
		s.Message, message = message, ""
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		switch {
		case in.AID == tn5250.AIDF1+2:
			return navExit
		case in.AID == tn5250.AIDF12, in.AID == tn5250.AIDEnter:
			return navBack
		case in.AID == tn5250.AIDF1+9: // F10
			if h.Node != nil {
				message = "APING does not apply to a native-only location."
				continue
			}
			if wait := c.g.apingAllowed(c.user.ID, h.Name); wait > 0 {
				message = fmt.Sprintf("APING to %s was run just now; try again in %d s.", h.Name, int(wait.Seconds()+0.999))
				continue
			}
			if c.tc.ShowScreen(c.apingScreen(base(), h, li, "APING running...")) != nil {
				return navGone
			}
			message = c.g.apingNow(ctx, h)
		}
	}
	return navGone
}

func (c *gatewayConn) apingScreen(s *tn5250.Screen, h gatewayHost, li locInfo, running string) *tn5250.Screen {
	w := tn5250.Window{Row: 8, Col: 11, Width: 60, Height: 11, Title: "APING " + h.Name}
	overlay(s, s, w)
	row, col, _ := w.Inside()
	line := func(r int, label, value string) {
		s.AddText(r, col+1, label, tn5250.AttrNormal)
		s.AddText(r, col+23, cut(value, 32), tn5250.AttrHigh)
	}
	switch {
	case running != "":
		s.AddText(row+2, col+1, running, tn5250.AttrHigh)
	case h.Node != nil:
		s.AddText(row+2, col+1, "APING does not apply to a native-only location.", tn5250.AttrNormal)
	case li.lu.APINGCheckedAt == 0:
		s.AddText(row+2, col+1, "No APING result is stored for this location.", tn5250.AttrNormal)
	default:
		result := "Answered"
		if !li.lu.APINGOK {
			result = "Not answered"
			if li.lu.APINGReachedAt >= li.lu.APINGCheckedAt {
				result = "Reached, no APINGD"
			}
		}
		line(row+2, "Last result  . . . :", result)
		line(row+3, "Taken  . . . . . . :", when(li.lu.APINGCheckedAt)+"  ("+agoText(li.lu.APINGCheckedAt)+")")
		if li.lu.APINGOK {
			line(row+4, "Time . . . . . . . :", fmt.Sprintf("%d ms", li.lu.APINGMillis))
			line(row+5, "System type  . . . :", li.lu.SystemType)
		} else {
			s.AddText(row+4, col+1, "Error  . . . . . . :", tn5250.AttrNormal)
			for i, ln := range tn5250.Wrap(li.lu.APINGError, 32) {
				if i == 4 {
					break
				}
				s.AddText(row+4+i, col+23, ln, tn5250.AttrHigh)
			}
		}
	}
	keys := "F10=APING now   F12=Cancel"
	if running != "" {
		keys = ""
	}
	s.AddText(w.Row+w.Height-2, col+1, keys, tn5250.AttrBlue)
	s.CursorRow, s.CursorCol = w.Row+w.Height-2, col
	return s
}

// agoText says how long ago unix was, roughly.
func agoText(unix int64) string {
	d := time.Since(time.Unix(unix, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

// apingAllowed returns how long to wait before the next on-demand APING to
// location by user, or 0 and records it as run now.
func (g *tn5250Gateway) apingAllowed(userID, location string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	wait := max(apingPerLocation-now.Sub(g.apingAt[location]), apingPerUser-now.Sub(g.apingAt["user:"+userID]))
	if wait > 0 {
		return wait
	}
	g.apingAt[location], g.apingAt["user:"+userID] = now, now
	for k, t := range g.apingAt {
		if now.Sub(t) > apingPerLocation {
			delete(g.apingAt, k)
		}
	}
	return 0
}

// apingNow runs one APING from SNUSNU.PING to h, stores the result as the
// scheduled task does, and returns a one-line message.
func (g *tn5250Gateway) apingNow(ctx context.Context, h gatewayHost) string {
	if g.a.prober == nil || h.session == nil {
		return "APING is not available now."
	}
	netid := netOf(h)
	t := nodeTarget{session: h.session, ref: h.Ref, kind: "LU", routerName: h.RouterName, hostingCP: h.CP,
		name: store.NodeName{OwnerID: h.OwnerID, NetID: netid, Name: luName(h)}}
	r := g.a.prober.aping(ctx, t)
	if ctx.Err() != nil {
		return ""
	}
	errText := ""
	if r.Err != nil {
		errText = r.Err.Error()
	}
	if err := g.a.DB.RecordNodeAPING(ctx, t.name, r.Err == nil, r.Reached, r.SystemType, (r.Allocate + r.Echo).Milliseconds(), errText); err != nil {
		log.Printf("tn5250: storing APING to %s: %v", h.Name, err)
	}
	if r.Err != nil {
		return h.Name + " did not answer."
	}
	return cut(fmt.Sprintf("%s answered in %d ms (%s).", h.Name, (r.Allocate+r.Echo).Milliseconds(), r.SystemType), 78)
}

// ---------------------------------------------------------------------------
// Panel 5: Display SNA Network

func (c *gatewayConn) displayNetwork(ctx context.Context, netid string) nav {
	for ctx.Err() == nil {
		var hosts []gatewayHost
		for _, h := range c.g.hosts(c.user.ID) {
			if netOf(h) == netid {
				hosts = append(hosts, h)
			}
		}
		infos := c.infos(ctx, hosts)
		owners := c.ownerLabels(ctx, hosts)
		type rt struct {
			name, owner string
			at          time.Time
			n           int
		}
		var routers []*rt
		byID := map[string]*rt{}
		active := 0
		for i, h := range hosts {
			if infos[i].status == "Active" {
				active++
			}
			r := byID[h.RouterID]
			if r == nil {
				r = &rt{name: h.RouterName, owner: owners[h.OwnerID]}
				if h.session != nil {
					h.session.mu.Lock()
					r.at = h.session.connectedAt
					h.session.mu.Unlock()
				}
				byID[h.RouterID] = r
				routers = append(routers, r)
			}
			r.n++
		}
		build := func() *tn5250.Screen {
			s := tn5250.NewScreen(c.tc.Terminal())
			panelHeader(s, "Display SNA Network")
			s.AddText(3, 2, "Network  . . . . . . . . :", tn5250.AttrNormal)
			s.AddText(3, 31, netid, tn5250.AttrHigh)
			s.AddText(4, 2, "Locations  . . . . . . . :", tn5250.AttrNormal)
			s.AddText(4, 31, fmt.Sprint(len(hosts)), tn5250.AttrHigh)
			s.AddText(4, 41, "Active . . . :", tn5250.AttrNormal)
			s.AddText(4, 56, fmt.Sprint(active), tn5250.AttrHigh)
			s.AddText(6, 2, "Router                    Owner          Connected            Locations", tn5250.AttrHigh)
			for i, r := range routers {
				if i >= panelListRows {
					break
				}
				at := ""
				if !r.at.IsZero() {
					at = r.at.Format("01/02/06  15:04:05")
				}
				s.AddText(panelListTop+i, 2, fmt.Sprintf("%-24s  %-13s  %-18s  %9d", cut(r.name, 24), cut(r.owner, 13), at, r.n), tn5250.AttrNormal)
			}
			if len(routers) == 0 {
				s.AddText(panelListTop, 7, "(No records to display.)", tn5250.AttrNormal)
			}
			s.AddText(panelListTop+panelListRows, s.Cols-6, "Bottom", tn5250.AttrHigh)
			panelKeys(s, "F1=Help   F3=Exit   F5=Work with locations   F12=Cancel")
			return s
		}
		s := build()
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		switch {
		case isHelp(in.AID):
			if c.help(ctx, build(), helpDisplayNetwork, in) == navGone {
				return navGone
			}
		case in.AID == tn5250.AIDF1+2:
			return navExit
		case in.AID == tn5250.AIDF1+4:
			return c.locationsPanel(ctx, netid)
		case in.AID == tn5250.AIDF12, in.AID == tn5250.AIDEnter:
			return navBack
		}
	}
	return navGone
}

// ---------------------------------------------------------------------------
// Panel 6: Work with My Pass-Through Sessions

// myPasses lists userID's passes, to location only when it is set, oldest
// first.
func (g *tn5250Gateway) myPasses(userID, location string) []*gatewayPass {
	g.mu.Lock()
	var out []*gatewayPass
	for p := range g.passes {
		if p.userID == userID && (location == "" || p.host.Name == location) && p.conn != nil && !p.stopping() {
			out = append(out, p)
		}
	}
	g.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].started.Before(out[j].started) })
	return out
}

func passKey(p *gatewayPass) string { return fmt.Sprintf("%p", p) }

func idleText(p *gatewayPass) string {
	d := time.Since(time.Unix(p.lastInput.Load(), 0))
	return fmt.Sprintf("%d:%02d", int(d.Hours()), int(d.Minutes())%60)
}

func (c *gatewayConn) passesPanel(ctx context.Context, location string) nav {
	l := newList()
	message := ""
	for ctx.Err() == nil {
		passes := c.g.myPasses(c.user.ID, location)
		keys := make([]string, len(passes))
		for i, p := range passes {
			keys[i] = passKey(p)
		}
		l.prune(keys)
		build := func() *tn5250.Screen {
			s := tn5250.NewScreen(c.tc.Terminal())
			panelHeader(s, "Work with My Pass-Through Sessions")
			showing := "All networks"
			if location != "" {
				showing = location
			}
			s.AddText(2, 2, "Showing  . . . . . :", tn5250.AttrNormal)
			s.AddText(2, 24, showing, tn5250.AttrHigh)
			s.AddText(3, 2, "Type options, press Enter.", tn5250.AttrBlue)
			s.AddText(4, 4, "4=End   5=Display", tn5250.AttrBlue)
			s.AddText(6, 2, "Opt  Location           Device      From              Started    Idle", tn5250.AttrHigh)
			l.draw(s, keys, func(n, r int) {
				p := passes[n]
				s.AddText(r, 7, fmt.Sprintf("%-17s  %-10s  %-16s  %-9s  %s", cut(p.host.Name, 17), cut(p.device, 10),
					cut(p.conn.ip.String(), 16), p.started.Format("15:04:05"), idleText(p)), tn5250.AttrNormal)
				if p.conn == c {
					s.AddText(r, 72, "*", tn5250.AttrHigh)
				}
			}, func(n int) bool { return passes[n].conn == c })
			s.AddText(s.Rows-3, 2, "* = this connection", tn5250.AttrNormal)
			panelKeys(s, "F1=Help   F3=Exit   F5=Refresh   F12=Cancel")
			return s
		}
		s := build()
		s.Message, message = message, ""
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		l.harvest(s, in)
		l.bad = ""
		switch {
		case isHelp(in.AID):
			if c.help(ctx, build(), helpPasses, in) == navGone {
				return navGone
			}
			continue
		case in.AID == tn5250.AIDF1+2:
			return navExit
		case in.AID == tn5250.AIDF12:
			return navBack
		case in.AID == tn5250.AIDF1+4:
			continue
		case in.AID == tn5250.AIDPageUp, in.AID == tn5250.AIDPageDown:
			message = l.scroll(in.AID, len(keys))
			continue
		case in.AID != tn5250.AIDEnter:
			message = "Function key not allowed."
			continue
		}
		todo, bad := l.typed(keys, "45")
		if bad != "" {
			l.bad = bad
			message = "Option " + l.opts[bad] + " not valid."
			continue
		}
		byKey := map[string]*gatewayPass{}
		for _, p := range passes {
			byKey[passKey(p)] = p
		}
		var ending []*gatewayPass
		for _, k := range todo {
			switch l.opts[k] {
			case "4":
				ending = append(ending, byKey[k])
			case "5":
				delete(l.opts, k)
				if r := c.displayPass(ctx, byKey[k]); r != navBack {
					return r
				}
			}
		}
		if len(ending) > 0 {
			r, ended := c.confirmEnd(ctx, ending)
			if r != navBack {
				return r
			}
			if ended {
				for _, p := range ending {
					delete(l.opts, passKey(p))
				}
				message = fmt.Sprintf("%d pass-through sessions ended.", len(ending))
				if len(ending) == 1 {
					message = "Pass-through to " + ending[0].host.Name + " ended."
				}
			}
		}
	}
	return navGone
}

func (c *gatewayConn) confirmEnd(ctx context.Context, ending []*gatewayPass) (nav, bool) {
	s := tn5250.NewScreen(c.tc.Terminal())
	panelHeader(s, "Confirm End of Pass-Through")
	s.AddText(3, 2, "Press Enter to confirm your choices for 4=End.", tn5250.AttrBlue)
	s.AddText(4, 2, "Press F12 to return to change your choices.", tn5250.AttrBlue)
	s.AddText(6, 2, "Opt  Location           Device      From              Started", tn5250.AttrHigh)
	for i, p := range ending {
		if i >= panelListRows {
			break
		}
		s.AddText(panelListTop+i, 3, "4", tn5250.AttrNormal)
		s.AddText(panelListTop+i, 7, fmt.Sprintf("%-17s  %-10s  %-16s  %s", cut(p.host.Name, 17), cut(p.device, 10),
			cut(p.conn.ip.String(), 16), p.started.Format("15:04:05")), tn5250.AttrNormal)
	}
	s.AddText(panelListTop+panelListRows, s.Cols-6, "Bottom", tn5250.AttrHigh)
	panelKeys(s, "F12=Cancel")
	s.CursorRow, s.CursorCol = panelListTop, 3
	for {
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone, false
		}
		switch in.AID {
		case tn5250.AIDEnter:
			for _, p := range ending {
				p.stop()
			}
			return navBack, true
		case tn5250.AIDF12:
			return navBack, false
		}
	}
}

func (c *gatewayConn) displayPass(ctx context.Context, p *gatewayPass) nav {
	s := tn5250.NewScreen(c.tc.Terminal())
	panelHeader(s, "Display Pass-Through Session")
	field := func(r int, label, value string) {
		s.AddText(r, 2, label, tn5250.AttrNormal)
		s.AddText(r, 31, cut(value, s.Cols-31), tn5250.AttrHigh)
	}
	field(4, "Location . . . . . . . . :", p.host.Name)
	field(5, "Router . . . . . . . . . :", p.host.RouterName)
	field(6, "Device . . . . . . . . . :", p.device)
	field(7, "From . . . . . . . . . . :", p.conn.ip.String())
	field(8, "Started  . . . . . . . . :", p.started.Format("01/02/06  15:04:05"))
	field(9, "Idle . . . . . . . . . . :", idleText(p))
	panelKeys(s, "F3=Exit   F12=Cancel")
	for {
		in, ok := c.show(ctx, s)
		if !ok {
			return navGone
		}
		switch in.AID {
		case tn5250.AIDF1 + 2:
			return navExit
		case tn5250.AIDF12, tn5250.AIDEnter:
			return navBack
		}
	}
}

// ---------------------------------------------------------------------------
// Cursor-sensitive help

// overlay puts window w over base's text into s: text the window would
// cover, or touch with its attribute bytes, is left out, and so are the
// panel's input fields.
func overlay(s, base *tn5250.Screen, w tn5250.Window) {
	// A window covers only its own box, as on a 5494: the panel's text and
	// fields stay visible around it. The fields become protected text
	// (underlined, as they look), so that only the window takes input.
	under := append([]tn5250.Text(nil), base.Text...)
	for _, f := range base.Fields {
		attr := tn5250.AttrUnderline
		switch {
		case f.NonDisplay:
			attr = tn5250.AttrNonDisplay
		case f.Reverse:
			attr = tn5250.AttrReverse | tn5250.AttrUnderline
		case f.Highlight:
			attr = tn5250.AttrHighUnder
		}
		v := []rune(f.Value)
		if len(v) > f.Len {
			v = v[:f.Len]
		}
		under = append(under, tn5250.Text{Row: f.Row, Col: f.Col, Attr: attr,
			Text: string(v) + strings.Repeat(" ", f.Len-len(v))})
	}
	var text []tn5250.Text
	for _, t := range under {
		if t.Row < w.Row || t.Row >= w.Row+w.Height {
			text = append(text, t)
			continue
		}
		text = append(text, clipToWindow(t, w)...)
	}
	s.Text, s.Fields = text, nil
	s.AddWindow(w)
}

// clipToWindow returns the parts of t, on one of w's rows, that lie
// outside w and the attribute bytes beside it (columns w.Col-1 through
// w.Col+w.Width): each part keeps its own attribute byte before it and the
// one after it clear of the window.
func clipToWindow(t tn5250.Text, w tn5250.Window) []tn5250.Text {
	r := []rune(t.Text)
	var out []tn5250.Text
	// Left part: its ending attribute byte at w.Col-2 at the latest.
	if n := w.Col - 2 - t.Col; n > 0 {
		if n > len(r) {
			n = len(r)
		}
		out = append(out, tn5250.Text{Row: t.Row, Col: t.Col, Text: string(r[:n]), Attr: t.Attr})
	}
	// Right part: its leading attribute byte at w.Col+w.Width+1 at the earliest.
	if first := w.Col + w.Width + 2; t.Col+len(r) > first {
		skip := first - t.Col
		if skip < 0 {
			skip = 0
		}
		out = append(out, tn5250.Text{Row: t.Row, Col: t.Col + skip, Text: string(r[skip:]), Attr: t.Attr})
	}
	return out
}

// helpArea is help for a region of a panel: rows r1..r2, columns c1..c2.
type helpArea struct {
	r1, r2, c1, c2 int
	title, text    string
}

// helpPanel is a panel's help: its areas, and the text shown elsewhere.
type helpPanel struct {
	title, text string
	areas       []helpArea
}

var helpListKeys = helpArea{23, 23, 1, 80, "Function keys",
	"F1=Help shows help for the item under the cursor. F3=Exit leaves the menu and signs off. F5=Refresh shows the list again. " +
		"F12=Cancel goes back to the previous panel. Page Down and Page Up move through a long list."}

var helpCmd = helpArea{20, 21, 1, 80, "Command line",
	"Type a location as NETID.LU, or a location name used by only one network, and press Enter to start a pass-through to it. " +
		"Type a NETID to work with the locations in that network."}

var helpNetworks = helpPanel{"Work with SNA Networks - Help",
	"This panel lists the SNA networks (NETIDs) with an IBM i you can pass through to now. Type 5 beside a network to work with its locations.",
	[]helpArea{
		{3, 4, 1, 80, "Options", "5=Work with locations shows the locations in the network. 8=Display network shows the routers that serve it. You can type options beside several networks; they are run one after another."},
		{6, 6, 2, 4, "Opt", "Type an option number beside a network and press Enter."},
		{6, 6, 7, 15, "Network", "The network identifier (NETID): the first part of each location's name."},
		{6, 6, 17, 26, "Locations", "How many locations in the network you can pass through to now."},
		{6, 6, 28, 34, "Active", "How many of the network's locations answered their last APING."},
		{6, 6, 36, 80, "Routers", "The routers that publish the network's locations."},
		helpCmd,
		{22, 23, 1, 80, "Function keys", "F14=My passes lists your pass-through sessions in every network. F15=All locations lists the locations of every network instead, and is kept as your first panel. " +
			"F16=Sort sorts by network or by number of locations. " + helpListKeys.text},
	}}

var helpLocations = helpPanel{"Work with SNA Locations - Help",
	"This panel lists the locations in one network that you can pass through to now.",
	[]helpArea{
		{3, 4, 1, 80, "Options", "1=Start pass-through signs you on to the location's display. 5=Display shows its details. 7=APING shows the last APING result and can run a new one. 8=Work with my passes lists your sessions to it. " +
			"Options beside several locations run top to bottom; after a pass-through ends, the options still typed are kept for the next Enter."},
		{6, 6, 2, 4, "Opt", "Type an option number beside a location and press Enter."},
		{6, 6, 7, 15, "Location", "The location's LU name. Its full name is the network's NETID, a period, and this name."},
		{6, 6, 17, 29, "Status", "How the concentrator last saw this location:\n" +
			"  Active        the last APING answered\n" +
			"  Reachable     the control point answered; no APING yet\n" +
			"  No APINGD     it answered but runs no APING responder\n" +
			"  APING failed  the last APING was not answered\n" +
			"  Unreachable   the control point did not answer\n" +
			"  Not checked   nothing recorded yet\n" +
			"  Native        a System/36 on its own link"},
		{6, 6, 31, 46, "System type", "The operating system the location's APING responder reported."},
		{6, 6, 48, 80, "Description", "The description its owner gave the control point on the snusnu site."},
		helpCmd,
		{23, 23, 1, 80, "Function keys", "F11 switches between the two views of the list. F16=Sort sorts by location or by status. " + helpListKeys.text},
	}}

var helpAllLocations = helpPanel{"Work with SNA Locations - Help",
	"This panel lists the locations in every network that you can pass through to now. Type a NETID on the command line to list one network's locations.",
	[]helpArea{
		helpLocations.areas[0],
		helpLocations.areas[1],
		{6, 6, 7, 24, "Location", "The location's full name: its network's NETID, a period, and its LU name."},
		{6, 6, 26, 38, "Status", helpLocations.areas[3].text},
		{6, 6, 40, 53, "System type", helpLocations.areas[4].text},
		{6, 6, 55, 80, "Description", helpLocations.areas[5].text},
		helpCmd,
		{22, 23, 1, 80, "Function keys", "F11 switches between the two views of the list. F14=My passes lists your pass-through sessions. " +
			"F15=By network shows Work with SNA Networks instead, and is kept as your first panel. F16=Sort sorts by location or by status. " + helpListKeys.text},
	}}

var helpDisplayLocation = helpPanel{"Display SNA Location - Help",
	"This panel shows one location: its route, its owner, and the concentrator's last checks of it. F7 shows its APING window; F8 lists your sessions to it.", nil}

var helpDisplayNetwork = helpPanel{"Display SNA Network - Help",
	"This panel shows the routers that publish the network's locations, who owns them and when they connected. F5 works with the network's locations.", nil}

var helpPasses = helpPanel{"Work with My Pass-Through Sessions - Help",
	"This panel lists your pass-through sessions. 4=End ends a session after you confirm it; its display returns to the gateway. 5=Display shows its details. " +
		"The row marked * is this connection, which cannot be ended from here.", nil}

// help shows the help window for the area under the cursor over base.
func (c *gatewayConn) help(ctx context.Context, base *tn5250.Screen, hp helpPanel, in tn5250.Input) nav {
	title, text := hp.title, hp.text
	for _, a := range hp.areas {
		if in.Row >= a.r1 && in.Row <= a.r2 && in.Col >= a.c1 && in.Col <= a.c2 {
			title, text = a.title+" - Help", a.text
			break
		}
	}
	width := min(66, base.Cols-10)
	var lines []string
	for _, para := range strings.Split(text, "\n") {
		if strings.HasPrefix(para, "  ") {
			lines = append(lines, cut(para, width-6)) // a list line: keep its layout
			continue
		}
		lines = append(lines, tn5250.Wrap(para, width-6)...)
	}
	page := 0
	per := 9
	for {
		s := *base
		s.Message = ""
		w := tn5250.Window{Row: gatewayHelpTop, Col: (s.Cols-width)/2 + 1, Width: width, Height: per + 5, Title: title}
		overlay(&s, base, w)
		row, col, _ := w.Inside()
		for i := 0; i < per && page*per+i < len(lines); i++ {
			s.AddText(row+2+i, col+1, lines[page*per+i], tn5250.AttrNormal)
		}
		more := "Bottom"
		if (page+1)*per < len(lines) {
			more = "More..."
		}
		s.AddText(w.Row+w.Height-3, w.Col+w.Width-2-len(more), more, tn5250.AttrHigh)
		s.AddText(w.Row+w.Height-2, col+1, "F12=Cancel", tn5250.AttrBlue)
		s.CursorRow, s.CursorCol = w.Row+w.Height-2, col+1
		in, ok := c.show(ctx, &s)
		if !ok {
			return navGone
		}
		switch in.AID {
		case tn5250.AIDPageDown:
			if (page+1)*per < len(lines) {
				page++
			}
		case tn5250.AIDPageUp:
			if page > 0 {
				page--
			}
		default:
			return navBack
		}
	}
}
