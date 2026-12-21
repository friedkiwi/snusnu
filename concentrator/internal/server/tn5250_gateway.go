package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/passthrough"
)

// The TN5250 gateway: a 5250 client connects over Telnet (RFC 1205,
// RFC 4777) and signs on with a snusnu username and Telnet password, picks
// an IBM i from the directory, and the gateway starts 5250 display station
// pass-through to it as LU SNUSNU.TN5250, relaying 5250 records both ways
// (sna/services/passthrough). Each pass-through is opened on behalf of the
// signed-on user, so that user's blocks apply to it as to their own router
// (localServiceRegistry.openAs). The gateway never signs on to the target
// for the user: the target shows its own sign-on display.
const (
	gatewayServiceLU = "TN5250"
	gatewayLocalLU   = "SNUSNU." + gatewayServiceLU
)

// Limits and timeouts. They bound what one client, address or user can
// hold, not the traffic of a working session.
const (
	maxGatewayConns        = 256
	maxGatewayConnsPerIP   = 8
	maxGatewayPassPerUser  = 4
	gatewaySignOnAttempts  = 3
	gatewaySignOnIdle      = 3 * time.Minute
	gatewayMenuIdle        = 15 * time.Minute
	defaultGatewayIdle     = 2 * time.Hour
	gatewayTLSHandshake    = 15 * time.Second
	gatewayCNOSValid       = 30 * time.Minute
	gatewayEventQueue      = 1024
	gatewayHostsPerPage    = 12
	gatewayFailureLines    = 8 // reason lines in the failure window
	gatewayPassDrain       = 5 * time.Second
	gatewayAcceptBackoff   = 100 * time.Millisecond
	gatewayInputQueue      = 64
	gatewayMaxHostNameSize = 17
)

// GatewayConfig configures the TN5250 listeners.
type GatewayConfig struct {
	// Listen is the plain Telnet address (5250 traffic unencrypted), and
	// ListenTLS the address that speaks TLS from the first byte; empty
	// disables a listener.
	Listen, ListenTLS string
	TLS               *tls.Config
	// Idle ends a pass-through without client input for this long.
	Idle time.Duration
}

type tn5250Gateway struct {
	a        *App
	h        *routerHub
	idle     time.Duration
	mu       sync.Mutex
	conns    map[*gatewayConn]struct{}
	perIP    map[netip.Addr]int
	passes   map[*gatewayPass]struct{}
	partners map[string]*gatewayPartner
	circuits map[string]*gatewayOwner
	opens    map[uint64]*gatewayOwner
	cnos     map[string]time.Time
	lns      []net.Listener
	ports    [2]int // listening ports, plain and TLS; 0 when off (under mu)
	wg       sync.WaitGroup
	draining atomic.Bool
	nextDev  atomic.Uint32
}

func newTN5250Gateway(a *App) *tn5250Gateway {
	return &tn5250Gateway{a: a, h: a.hub, idle: defaultGatewayIdle, conns: make(map[*gatewayConn]struct{}), perIP: make(map[netip.Addr]int),
		passes: make(map[*gatewayPass]struct{}), partners: make(map[string]*gatewayPartner),
		circuits: make(map[string]*gatewayOwner), opens: make(map[uint64]*gatewayOwner), cnos: make(map[string]time.Time)}
}

// gatewayOwner is one LU 6.2 machine and its circuits; mu serializes it.
// The gateway's mu may be taken while holding it, never the reverse.
type gatewayOwner struct {
	mu    sync.Mutex
	k     *circuitCarrier
	after func() // runs under mu after every carrier call
}

// linkReceive and linkEnded take the units and the loss of the owner's
// sessions on a LEN node's native link (see localSNAService.linkFor).
func (o *gatewayOwner) linkReceive(c *carrierCircuit, u lu62.Unit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.k.linkUnit(c, u)
	o.after()
}

func (o *gatewayOwner) linkEnded(c *carrierCircuit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.k.linkLost(c)
	o.after()
}

func (g *tn5250Gateway) newOwner(m sessionMachine, label string) *gatewayOwner {
	o := &gatewayOwner{after: func() {}}
	k := newCircuitCarrier(g.h, m, label)
	k.track = func(c *carrierCircuit) {
		g.mu.Lock()
		if c.id != "" {
			g.circuits[c.id] = o
		} else if c.requestID != 0 {
			g.opens[c.requestID] = o
		}
		g.mu.Unlock()
	}
	k.untrack = func(c *carrierCircuit) {
		g.mu.Lock()
		if c.id != "" && g.circuits[c.id] == o {
			delete(g.circuits, c.id)
		}
		if c.requestID != 0 && g.opens[c.requestID] == o {
			delete(g.opens, c.requestID)
		}
		g.mu.Unlock()
	}
	k.fail = func(why string) { log.Printf("%s: ended: %s", label, why) }
	o.k = k
	return o
}

// acceptSource admits the target's own sessions to SNUSNU.TN5250 (see
// passthrough.Partner).
func (g *tn5250Gateway) acceptSource(route *wire.RouteExport, profile wire.CircuitProfile) bool {
	return profile == wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 && sourceLUSupports62(route)
}

// handle receives the hub's messages for SNUSNU.TN5250 circuits.
func (g *tn5250Gateway) handle(envelope *wire.WsEnvelope, peer LocalPeer) {
	if result := envelope.GetOpenResult(); result != nil {
		g.mu.Lock()
		o := g.opens[result.RequestId]
		delete(g.opens, result.RequestId)
		g.mu.Unlock()
		if o == nil {
			if id, ok := uuidString(result.CircuitId); ok && result.Accepted {
				g.h.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
			}
			return
		}
		o.mu.Lock()
		o.k.openResult(result)
		o.after()
		o.mu.Unlock()
		return
	}
	if open := envelope.GetIncomingOpen(); open != nil {
		g.partnerOpen(open, peer)
		return
	}
	var idBytes []byte
	switch body := envelope.Body.(type) {
	case *wire.WsEnvelope_OpenReady:
		return
	case *wire.WsEnvelope_CircuitEvent:
		idBytes = body.CircuitEvent.CircuitId
	case *wire.WsEnvelope_CircuitCredit:
		idBytes = body.CircuitCredit.CircuitId
	case *wire.WsEnvelope_CircuitClose:
		idBytes = body.CircuitClose.CircuitId
	case *wire.WsEnvelope_CircuitReset:
		idBytes = body.CircuitReset.CircuitId
	default:
		return
	}
	if id, ok := uuidString(idBytes); ok {
		g.circuitEnvelope(id, envelope)
	}
}

// circuitEnvelope passes envelope to the owner of circuit id; false when
// the gateway has no such circuit.
func (g *tn5250Gateway) circuitEnvelope(id string, envelope *wire.WsEnvelope) bool {
	g.mu.Lock()
	o := g.circuits[id]
	g.mu.Unlock()
	if o == nil {
		return false
	}
	o.mu.Lock()
	if c := o.k.circuit(id); c != nil {
		o.k.envelope(c, envelope)
		o.after()
	}
	o.mu.Unlock()
	return true
}

// gatewayPartner answers one target's own sessions to the gateway LU.
type gatewayPartner struct {
	*gatewayOwner
	key     string
	partner *passthrough.Partner
}

// partnerOpen accepts a session the target binds to SNUSNU.TN5250, only
// while a pass-through to that LU is running.
func (g *tn5250Gateway) partnerOpen(open *wire.IncomingOpen, peer LocalPeer) {
	id, ok := uuidString(open.CircuitId)
	var gp *gatewayPartner
	if ok {
		gp = g.partnerFor(peer)
	}
	if gp == nil {
		_ = g.h.decision(g.h.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_FORBIDDEN})
		return
	}
	gp.mu.Lock()
	gp.k.acceptPartner(open, id)
	gp.mu.Unlock()
}

// adoptPartner takes a session to SNUSNU.TN5250 that reached SVC instead
// (a partner that binds it by its unqualified name on its circuit to SVC):
// SVC's dispatcher already accepted circuit id, whose first event, the
// BIND, is envelope. It reports false, leaving the circuit to the caller,
// when no pass-through to the partner is running.
func (g *tn5250Gateway) adoptPartner(id string, open *wire.IncomingOpen, peer LocalPeer, envelope *wire.WsEnvelope) bool {
	gp := g.partnerFor(peer)
	if gp == nil {
		return false
	}
	gp.mu.Lock()
	defer gp.mu.Unlock()
	if gp.k.adoptPartner(open, id) {
		if c := gp.k.circuit(id); c != nil {
			gp.k.envelope(c, envelope)
		}
	}
	gp.after()
	return true
}

// linkPartner takes a session to SNUSNU.TN5250 that the partner binds on
// its native link to SVC with the BIND u at key; false when no
// pass-through to the partner is running.
func (g *tn5250Gateway) linkPartner(link *nativeLink, key linkKey, u lu62.Unit, peer LocalPeer) bool {
	gp := g.partnerFor(peer)
	if gp == nil {
		return false
	}
	gp.mu.Lock()
	defer gp.mu.Unlock()
	gp.k.adoptLink(link, key, u)
	gp.after()
	return true
}

// partnerFor returns the machine for peer's own sessions to the gateway
// LU, making it when a pass-through to peer is running; nil otherwise.
func (g *tn5250Gateway) partnerFor(peer LocalPeer) *gatewayPartner {
	if !peer.SNAPeer().Valid() || peer.RouterID == "" {
		return nil
	}
	host := peer.NetID + "." + peer.LU
	key := peer.RouterID + "/" + host
	g.mu.Lock()
	defer g.mu.Unlock()
	active := false
	for p := range g.passes {
		if p.host.RouterID == peer.RouterID && p.host.Name == host {
			active = true
		}
	}
	gp := g.partners[key]
	if active && gp == nil && len(g.partners) < maxGatewayConns {
		label := "tn5250 partner " + host
		pt := passthrough.NewPartner(gatewayLocalLU, peer.NetID, func(format string, args ...any) { log.Printf(label+": "+format, args...) })
		gp = &gatewayPartner{gatewayOwner: g.newOwner(pt, label), key: key, partner: pt}
		gp.k.owner = gp.gatewayOwner
		g.partners[key] = gp
	}
	return gp
}

// gatewayHost is one IBM i LU a user may pass through to.
type gatewayHost struct {
	Name       string // NETID.LU
	RouterID   string
	RouterName string
	OwnerID    string
	Ref        *wire.RouteReference
	// Node, for a native-only route (a System/36), is its LEN node: the
	// gateway reaches it on the node's own native circuit to PING.
	Node *LocalPeer
}

// hosts lists the LU 6.2 routes userID may reach: every live router LU
// route outside that user's blocks, sorted by name.
func (g *tn5250Gateway) hosts(userID string) []gatewayHost {
	var out []gatewayHost
	for _, s := range g.h.sessions() {
		if s.local || s.closed.Load() || !g.h.current(s) || !g.h.actorAllowed(userID, s) {
			continue
		}
		s.mu.Lock()
		if s.snapshot != nil {
			for _, route := range s.snapshot.Routes {
				unit := route.GetLogicalUnit()
				if unit.GetLu() == nil || unit.GetHostingCp() == nil || !sourceLUValid(s, route) || !sourceLUSupports62(route) {
					continue
				}
				host := gatewayHost{Name: unit.Lu.Netid + "." + unit.Lu.Name, RouterID: s.router.ID, RouterName: s.router.DisplayName, OwnerID: s.router.OwnerID,
					Ref: &wire.RouteReference{RouterId: uuidBytes(s.router.ID), Epoch: uuidBytes(s.epoch), RouteId: route.Id, RouteGeneration: route.Generation}}
				if route.GetNativeOnly() {
					// A native-only route (a System/36 on SIM/36) takes no
					// SessionV1 circuit: the gateway's sessions ride the
					// node's own native circuit to PING, while it is up.
					node := LocalPeer{RouterID: s.router.ID, OwnerID: s.router.OwnerID, NetID: unit.Lu.Netid, CP: unit.HostingCp.Name}
					if g.a.peerLinks == nil || g.a.peerLinks.linkFor(node) == nil {
						continue
					}
					host.Node = &node
				}
				out = append(out, host)
			}
		}
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].RouterName < out[j].RouterName
	})
	return out
}

// Start opens the listeners and runs the gateway until ctx ends.
func (g *tn5250Gateway) Start(ctx context.Context, cfg GatewayConfig) error {
	if cfg.Idle > 0 {
		g.idle = cfg.Idle
	}
	type listener struct {
		addr   string
		secure bool
	}
	var want []listener
	if cfg.Listen != "" {
		want = append(want, listener{cfg.Listen, false})
	}
	if cfg.ListenTLS != "" {
		if cfg.TLS == nil {
			return errors.New("SNUSNU_TN5250S_LISTEN needs TLS (SNUSNU_ACME_ENABLE or SNUSNU_TLS_CERT_FILE)")
		}
		want = append(want, listener{cfg.ListenTLS, true})
	}
	for _, l := range want {
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			g.closeListeners()
			return fmt.Errorf("TN5250 listen %s: %w", l.addr, err)
		}
		g.lns = append(g.lns, ln)
		secure := l.secure
		if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
			g.mu.Lock()
			g.ports[map[bool]int{false: 0, true: 1}[secure]] = tcp.Port
			g.mu.Unlock()
		}
		g.wg.Add(1)
		go g.serve(ctx, ln, secure, cfg.TLS)
		log.Printf("TN5250 gateway listening on %s (%s)", ln.Addr(), map[bool]string{false: "plain Telnet", true: "TLS"}[secure])
	}
	if len(want) != 0 {
		g.wg.Add(1)
		go g.run(ctx)
	}
	return nil
}

// Ports returns the plain and TLS ports the gateway listens on; 0 means
// that listener is off.
func (g *tn5250Gateway) Ports() (plain, tls int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ports[0], g.ports[1]
}

func (g *tn5250Gateway) closeListeners() {
	for _, ln := range g.lns {
		ln.Close()
	}
}

// Shutdown stops accepting, ends every pass-through (the targets end
// their jobs) and waits for the connections, at most until ctx ends.
func (g *tn5250Gateway) Shutdown(ctx context.Context) {
	g.draining.Store(true)
	g.closeListeners()
	g.mu.Lock()
	conns := make([]*gatewayConn, 0, len(g.conns))
	for c := range g.conns {
		conns = append(conns, c)
	}
	g.mu.Unlock()
	for _, c := range conns {
		c.cancel()
	}
	done := make(chan struct{})
	go func() { g.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (g *tn5250Gateway) serve(ctx context.Context, ln net.Listener, secure bool, cfg *tls.Config) {
	defer g.wg.Done()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if g.draining.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(gatewayAcceptBackoff)
			continue
		}
		ip := clientAddr(nc)
		if !g.admit(ip) {
			nc.Close()
			continue
		}
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			defer g.release(ip)
			if secure {
				tc := tls.Server(nc, cfg)
				hctx, cancel := context.WithTimeout(ctx, gatewayTLSHandshake)
				err := tc.HandshakeContext(hctx)
				cancel()
				if err != nil {
					log.Printf("tn5250: TLS handshake from %s failed: %v", ip, err)
					nc.Close()
					return
				}
				nc = tc
			}
			g.connection(ctx, nc, ip, secure)
		}()
	}
}

func clientAddr(nc net.Conn) netip.Addr {
	if ap, err := netip.ParseAddrPort(nc.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func (g *tn5250Gateway) admit(ip netip.Addr) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	total := 0
	for _, n := range g.perIP {
		total += n
	}
	if g.draining.Load() || total >= maxGatewayConns || g.perIP[ip] >= maxGatewayConnsPerIP {
		return false
	}
	g.perIP[ip]++
	return true
}

func (g *tn5250Gateway) release(ip netip.Addr) {
	g.mu.Lock()
	if g.perIP[ip]--; g.perIP[ip] <= 0 {
		delete(g.perIP, ip)
	}
	g.mu.Unlock()
}

// run ticks the pass-throughs' and partners' timers and forgets those
// whose sessions have all ended.
func (g *tn5250Gateway) run(ctx context.Context) {
	defer g.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if g.draining.Load() {
				g.tick()
				return
			}
			return
		case <-t.C:
			g.tick()
			if g.draining.Load() && g.quiet() {
				return // Shutdown waits for this loop
			}
		}
	}
}

// quiet reports whether no connection or pass-through is left.
func (g *tn5250Gateway) quiet() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.conns) == 0 && len(g.passes) == 0
}

func (g *tn5250Gateway) tick() {
	g.mu.Lock()
	passes := make([]*gatewayPass, 0, len(g.passes))
	for p := range g.passes {
		passes = append(passes, p)
	}
	partners := make([]*gatewayPartner, 0, len(g.partners))
	for _, p := range g.partners {
		partners = append(partners, p)
	}
	g.mu.Unlock()
	for _, p := range passes {
		p.mu.Lock()
		p.k.tick()
		p.after()
		done := p.k.ended || p.src.Done() && p.k.idle()
		if done && !p.k.idle() {
			p.k.closeAll()
		}
		p.mu.Unlock()
		if done {
			g.mu.Lock()
			delete(g.passes, p)
			g.mu.Unlock()
		}
	}
	for _, p := range partners {
		p.mu.Lock()
		p.k.tick()
		idle := p.k.idle() && p.partner.Sessions() == 0 || p.k.ended
		p.mu.Unlock()
		if idle {
			g.mu.Lock()
			if g.partners[p.key] == p {
				delete(g.partners, p.key)
			}
			g.mu.Unlock()
		}
	}
}

// gatewayConn is one TN5250 client.
type gatewayConn struct {
	g       *tn5250Gateway
	tc      *tn5250.Conn
	ip      netip.Addr
	secure  bool
	user    store.User
	cancel  context.CancelFunc
	input   chan tn5250.Record
	readErr error
	logout  bool // the user chose Log out on the System Request menu
}

func (g *tn5250Gateway) connection(parent context.Context, nc net.Conn, ip netip.Addr, secure bool) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer nc.Close()
	tc, err := tn5250.Accept(ctx, nc, tn5250.Options{})
	if err != nil {
		return
	}
	c := &gatewayConn{g: g, tc: tc, ip: ip, secure: secure, cancel: cancel, input: make(chan tn5250.Record, gatewayInputQueue)}
	g.mu.Lock()
	g.conns[c] = struct{}{}
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.conns, c)
		g.mu.Unlock()
	}()
	go c.read(ctx)
	for c.signOn(ctx) {
		if !c.menu(ctx) {
			log.Printf("tn5250: user %s from %s disconnected", c.user.ID, ip)
			return
		}
		log.Printf("tn5250: user %s from %s logged out", c.user.ID, ip)
		c.user = store.User{}
	}
}

// read is the connection's only reader.
func (c *gatewayConn) read(ctx context.Context) {
	defer close(c.input)
	for {
		r, err := c.tc.ReadRecord(ctx)
		if errors.Is(err, tn5250.ErrBadRecord) {
			continue
		}
		if err != nil {
			c.readErr = err
			c.cancel()
			return
		}
		select {
		case c.input <- r:
		case <-ctx.Done():
			return
		}
	}
}

// next waits for client input until idle passes; ok is false when the
// client is gone or idle.
func (c *gatewayConn) next(ctx context.Context, idle time.Duration) (tn5250.Input, bool) {
	t := time.NewTimer(idle)
	defer t.Stop()
	for {
		select {
		case r, ok := <-c.input:
			if !ok {
				return tn5250.Input{}, false
			}
			in, err := tn5250.ParseInput(r)
			if err != nil {
				continue
			}
			return in, true
		case <-t.C:
			return tn5250.Input{}, false
		case <-ctx.Done():
			return tn5250.Input{}, false
		}
	}
}

func (c *gatewayConn) originHost() string {
	host := c.g.a.Config.Origin
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	return strings.TrimRight(host, "/")
}

// signOn shows the gateway's sign-on display until the user signs on.
func (c *gatewayConn) signOn(ctx context.Context) bool {
	term := c.tc.Terminal()
	user := strings.ToLower(term.EnvUser)
	message := ""
	for attempt := 0; attempt < gatewaySignOnAttempts; {
		s := tn5250.NewScreen(term)
		s.AddTitle(1, "SNUSNU TN5250 Gateway")
		s.AddText(3, 2, "Sign on with your snusnu username and Telnet password.", tn5250.AttrNormal)
		s.AddText(6, 7, "User  . . . . . . . . . .", tn5250.AttrNormal)
		s.AddField(tn5250.Field{Name: "user", Row: 6, Col: 35, Len: 32, Value: user, Highlight: true})
		s.AddText(7, 7, "Telnet password . . . . .", tn5250.AttrNormal)
		s.AddField(tn5250.Field{Name: "password", Row: 7, Col: 35, Len: 20, NonDisplay: true})
		s.AddText(10, 2, "Set your Telnet password on the Account security page:", tn5250.AttrNormal)
		s.AddText(11, 4, c.originHost()+"/settings", tn5250.AttrTurquoise)
		if !c.secure {
			s.AddText(s.Rows-4, 2, "This connection is not encrypted. Your password and screens can be read", tn5250.AttrRed)
			advice := "on the network."
			if _, port := c.g.Ports(); port != 0 {
				advice += " Use TLS on port " + strconv.Itoa(port) + " instead."
			}
			s.AddText(s.Rows-3, 2, advice, tn5250.AttrRed)
		}
		s.Message = message
		if c.tc.ShowScreen(s) != nil {
			return false
		}
		in, ok := c.next(ctx, gatewaySignOnIdle)
		if !ok {
			return false
		}
		if in.AID != tn5250.AIDEnter {
			message = ""
			continue
		}
		values := s.Values(in)
		user = strings.TrimSpace(values["user"])
		password := strings.TrimSpace(values["password"])
		clear(values)
		if user == "" || password == "" {
			message = "Type your username and Telnet password."
			continue
		}
		attempt++
		u, err := c.g.a.TelnetSignOn(ctx, user, password, c.ip)
		password = ""
		switch {
		case err == nil:
			c.user = u
			log.Printf("tn5250: user %s signed on from %s (%s)", u.ID, c.ip, map[bool]string{false: "plain", true: "TLS"}[c.secure])
			return true
		case errors.Is(err, ErrTelnetSignOnFailed):
			message = "User or Telnet password not correct."
		case errors.Is(err, ErrTelnetSignOnLimited):
			message = "Too many sign-on attempts. Try again later."
			attempt = gatewaySignOnAttempts
		default:
			log.Printf("tn5250: sign-on from %s: %v", c.ip, err)
			message = "Sign-on is not available now. Try again later."
		}
	}
	if message != "" {
		_ = c.tc.ShowError(message)
	}
	return false
}

// menu shows the host list and runs pass-throughs. It returns true when the
// user logs out with F12, and false when the connection ends.
func (c *gatewayConn) menu(ctx context.Context) bool {
	page, message := 0, ""
	for ctx.Err() == nil {
		hosts := c.g.hosts(c.user.ID)
		pages := max(1, (len(hosts)+gatewayHostsPerPage-1)/gatewayHostsPerPage)
		page = min(page, pages-1)
		s := c.hostList(hosts, page)
		s.Message = message
		message = ""
		if c.tc.ShowScreen(s) != nil {
			return false
		}
		in, ok := c.next(ctx, gatewayMenuIdle)
		if !ok {
			return false
		}
		switch in.AID {
		case tn5250.AIDF12:
			return true
		case tn5250.AIDF1 + 4:
			continue
		case tn5250.AIDPageDown:
			if page < pages-1 {
				page++
			} else {
				message = "Already at the bottom of the list."
			}
			continue
		case tn5250.AIDPageUp:
			if page > 0 {
				page--
			} else {
				message = "Already at the top of the list."
			}
			continue
		case tn5250.AIDEnter:
		default:
			continue
		}
		choice := strings.ToUpper(strings.TrimSpace(s.Values(in)["target"]))
		if choice == "" {
			message = "Type a number or a location."
			continue
		}
		host, problem := pickHost(hosts, choice)
		if host == nil {
			message = problem
			continue
		}
		for {
			out := c.passThrough(ctx, *host)
			if c.readErr != nil || ctx.Err() != nil {
				return false
			}
			if c.logout {
				c.logout = false
				return true
			}
			if !out.failed {
				message = out.message
				break
			}
			retry, ok := c.passFailed(ctx, hosts, page, host.Name, out.message)
			if !ok {
				return false
			}
			if !retry {
				break
			}
		}
	}
	return false
}

// hostList builds the Start Pass-Through display for one page of hosts.
func (c *gatewayConn) hostList(hosts []gatewayHost, page int) *tn5250.Screen {
	pages := max(1, (len(hosts)+gatewayHostsPerPage-1)/gatewayHostsPerPage)
	s := tn5250.NewScreen(c.tc.Terminal())
	{
		s.AddTitle(1, "Start Pass-Through")
		s.AddText(3, 2, "Type a number or an IBM i location (NETID.LU), press Enter.", tn5250.AttrNormal)
		s.AddText(5, 3, "Opt  Location           Router", tn5250.AttrHigh)
		for i := 0; i < gatewayHostsPerPage; i++ {
			n := page*gatewayHostsPerPage + i
			if n >= len(hosts) {
				break
			}
			router := hosts[n].RouterName
			if len(router) > 40 {
				router = router[:40]
			}
			s.AddText(6+i, 3, fmt.Sprintf("%3d  %-17s  %s", n+1, hosts[n].Name, tn5250.Sanitize(router)), tn5250.AttrNormal)
		}
		if len(hosts) == 0 {
			s.AddText(6, 3, "No IBM i is reachable now.", tn5250.AttrNormal)
		}
		s.AddText(19, 2, "Selection or location  . .", tn5250.AttrNormal)
		s.AddField(tn5250.Field{Name: "target", Row: 19, Col: 30, Len: gatewayMaxHostNameSize, Monocase: true, Highlight: true})
		more := "Bottom"
		if page < pages-1 {
			more = "More..."
		}
		s.AddText(18, s.Cols-10, more, tn5250.AttrNormal)
		s.AddText(s.Rows-1, 2, "F5=Refresh   F12=Logout", tn5250.AttrBlue)
	}
	return s
}

// pickHost finds the host a selection names: its number on the list, its
// location, or a unique LU name. problem says why none matched.
func pickHost(hosts []gatewayHost, choice string) (*gatewayHost, string) {
	message := ""
	var host *gatewayHost
	if n, err := strconv.Atoi(choice); err == nil {
		if n >= 1 && n <= len(hosts) {
			host = &hosts[n-1]
		}
	} else {
		for i := range hosts {
			if hosts[i].Name == choice || strings.HasSuffix(hosts[i].Name, "."+choice) {
				if host != nil && host.Name != hosts[i].Name {
					host = nil
					message = "More than one location matches " + choice + ". Type NETID.LU."
					break
				}
				if host == nil {
					host = &hosts[i]
				}
			}
		}
	}
	if host == nil {
		if message == "" {
			message = "Location " + tn5250.Sanitize(choice) + " is not reachable."
		}
		return nil, message
	}
	return host, ""
}

// passFailed shows why a pass-through to host failed in a window over the
// host list. retry is true for Enter, false for F12; ok is false when the
// client is gone.
func (c *gatewayConn) passFailed(ctx context.Context, hosts []gatewayHost, page int, host, reason string) (retry, ok bool) {
	s := c.hostList(hosts, page)
	width := min(70, s.Cols-10)
	w := tn5250.Window{Col: (s.Cols - width) / 2, Width: width, Title: "Pass-Through Failed"}
	row, col, inside := w.Inside()
	if reason != "" {
		reason = strings.ToUpper(reason[:1]) + reason[1:]
	}
	lines := tn5250.Wrap(reason, inside)
	if len(lines) > gatewayFailureLines {
		lines = lines[:gatewayFailureLines]
	}
	w.Height = 7 + len(lines)
	w.Row = max(3, (s.Rows-w.Height)/2)
	row, col, inside = w.Inside()
	s.AddWindow(w)
	s.AddText(row+2, col, "The pass-through to "+host+" failed:", tn5250.AttrNormal)
	for i, line := range lines {
		s.AddText(row+3+i, col+2, line, tn5250.AttrNormal)
	}
	keys := row + w.Height - 3
	s.AddText(keys, col, "Enter=Retry   F12=Cancel", tn5250.AttrBlue)
	s.Fields = nil
	s.CursorRow, s.CursorCol = keys, col
	for {
		if c.tc.ShowScreen(s) != nil {
			return false, false
		}
		in, ok := c.next(ctx, gatewayMenuIdle)
		if !ok {
			return false, false
		}
		switch in.AID {
		case tn5250.AIDEnter:
			return true, true
		case tn5250.AIDF12:
			return false, true
		}
	}
}

// gatewayPass is one pass-through: a passthrough.Source and its circuits.
type gatewayPass struct {
	*gatewayOwner
	src    *passthrough.Source
	host   gatewayHost
	userID string
	events chan passthrough.Event // nil once the client stopped listening
	lost   atomic.Bool            // the client could not keep up
}

func (g *tn5250Gateway) userPasses(userID string) int {
	n := 0
	for p := range g.passes {
		if p.userID == userID {
			n++
		}
	}
	return n
}

func (c *gatewayConn) deviceName() string {
	if name := c.tc.Terminal().EnvDevName; name != "" {
		return name
	}
	return fmt.Sprintf("TN%04d", c.g.nextDev.Add(1)%10000)
}

func (g *tn5250Gateway) cnosKey(h gatewayHost) string {
	return h.RouterID + "/" + string(h.Ref.Epoch) + "/" + h.Name
}

// passOutcome is how a pass-through ended: a note for the host list, or
// with failed set, why it could not run.
type passOutcome struct {
	message string
	failed  bool
}

// passThrough runs one pass-through to host.
func (c *gatewayConn) passThrough(ctx context.Context, host gatewayHost) passOutcome {
	g := c.g
	term := c.tc.Terminal()
	g.mu.Lock()
	if g.userPasses(c.user.ID) >= maxGatewayPassPerUser {
		g.mu.Unlock()
		return passOutcome{fmt.Sprintf("you already have %d pass-throughs running.", maxGatewayPassPerUser), true}
	}
	skip := time.Since(g.cnos[g.cnosKey(host)]) < gatewayCNOSValid
	g.mu.Unlock()
	device := c.deviceName()
	for {
		p, err := c.startPass(host, device, term, skip)
		if err != nil {
			return passOutcome{tn5250.Sanitize(err.Error()), true}
		}
		out, started := c.bridge(ctx, p)
		if started || !skip || ctx.Err() != nil || c.readErr != nil {
			return out
		}
		// The mode's limits may have been reset since: set them again.
		g.mu.Lock()
		delete(g.cnos, g.cnosKey(host))
		g.mu.Unlock()
		skip = false
	}
}

func (c *gatewayConn) startPass(host gatewayHost, device string, term tn5250.Terminal, skipCNOS bool) (*gatewayPass, error) {
	g := c.g
	label := fmt.Sprintf("tn5250 pass-through user=%s target=%s", c.user.ID, host.Name)
	src, err := passthrough.NewSource(passthrough.Config{LocalLU: gatewayLocalLU, PartnerLU: host.Name, BackLevel: host.Node != nil,
		Device: device, Type: term.DeviceType, Model: strings.TrimSpace(term.DeviceModel), SkipCNOS: skipCNOS,
		Logf: func(format string, args ...any) { log.Printf(label+": "+format, args...) }})
	if err != nil {
		return nil, errors.New("this display type is not supported")
	}
	p := &gatewayPass{gatewayOwner: g.newOwner(src, label), src: src, host: host, userID: c.user.ID,
		events: make(chan passthrough.Event, gatewayEventQueue)}
	routeID := g.h.localServices.routeIDFor(gatewayServiceLU)
	p.k.openCircuit = func(lu62.Output) (uint64, error) {
		return g.h.localServices.openAs(routeID, host.Ref, c.user.ID, printerSessionAllowance)
	}
	if host.Node != nil {
		node := *host.Node
		p.k.owner = p.gatewayOwner
		p.k.linkOpen = func(lu62.Output) *nativeLink { return g.a.peerLinks.linkFor(node) }
		p.k.openCircuit = func(lu62.Output) (uint64, error) {
			return 0, errors.New("the System/36 is not connected")
		}
	}
	p.after = func() {
		for _, e := range src.Events() {
			if p.events == nil {
				continue
			}
			select {
			case p.events <- e:
			default:
				p.lost.Store(true)
			}
		}
	}
	g.mu.Lock()
	g.passes[p] = struct{}{}
	g.mu.Unlock()
	p.mu.Lock()
	outs, err := src.Start()
	if err == nil {
		p.k.dispatch(outs)
		p.after()
	}
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	log.Printf("%s: starting from %s (device %s, %s-%s)", label, c.ip, device, term.DeviceType, strings.TrimSpace(term.DeviceModel))
	return p, nil
}

// bridge relays between the client and the pass-through until it ends,
// and returns how it ended and whether the target accepted the
// pass-through. During an accepted pass-through the System Request key
// shows the gateway's System Request menu, as a source IBM i would.
func (c *gatewayConn) bridge(ctx context.Context, p *gatewayPass) (passOutcome, bool) {
	g := c.g
	started := false
	idle := time.NewTimer(g.idle)
	defer idle.Stop()
	var pending []passthrough.Event // target events held while the menu shows
	closeSource := func() {
		p.mu.Lock()
		p.k.dispatch(p.src.Close())
		p.events = nil
		p.mu.Unlock()
	}
	toTarget := func(r tn5250.Record) {
		p.mu.Lock()
		outs, err := p.src.Client(passthrough.ClientRecord{Flags: r.Flags1, Opcode: r.Opcode, Data: r.Data})
		if err == nil {
			p.k.dispatch(outs)
			p.after()
		}
		p.mu.Unlock()
		if err != nil {
			// A record the target cannot take (for example input too
			// short to hold the cursor and AID): drop it, keep going.
			log.Printf("tn5250: user %s: dropped a client record for %s: %v", p.userID, p.host.Name, err)
		}
	}
	// event handles one target event; done reports the pass-through ended.
	event := func(e passthrough.Event) (out passOutcome, done bool) {
		switch e.Kind {
		case passthrough.EventStarted:
			started = true
			g.mu.Lock()
			g.cnos[g.cnosKey(p.host)] = time.Now()
			g.mu.Unlock()
			log.Printf("tn5250: user %s passed through to %s, device %s (%s)", p.userID, p.host.Name, e.Startup.VirtualDevice, e.Startup.Code)
		case passthrough.EventRecord:
			r := tn5250.Record{Flags1: e.Record.Flags, Opcode: e.Record.Opcode, Data: e.Record.Data}
			if err := c.tc.WriteRecord(r); err != nil {
				closeSource()
				return passOutcome{}, true
			}
		case passthrough.EventEnded:
			p.mu.Lock()
			p.events = nil
			p.mu.Unlock()
			if e.Err == nil {
				log.Printf("tn5250: user %s pass-through to %s ended by the target", p.userID, p.host.Name)
				return passOutcome{message: "Pass-through to " + p.host.Name + " ended."}, true
			}
			log.Printf("tn5250: user %s pass-through to %s ended: %v", p.userID, p.host.Name, e.Err)
			return passOutcome{message: passThroughReason(e.Err), failed: true}, true
		}
		return passOutcome{}, false
	}
	for {
		if p.lost.Load() {
			log.Printf("tn5250: user %s pass-through to %s ended: the client fell too far behind", p.userID, p.host.Name)
			closeSource()
			c.cancel()
			return passOutcome{}, started
		}
		if len(pending) != 0 {
			e := pending[0]
			pending = pending[1:]
			if out, done := event(e); done {
				return out, started
			}
			continue
		}
		select {
		case e := <-p.events:
			if out, done := event(e); done {
				return out, started
			}
		case r, ok := <-c.input:
			if !ok {
				closeSource()
				return passOutcome{}, started
			}
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(g.idle)
			if r.Flags1&tn5250.FlagSRQ == 0 || !started {
				toTarget(r)
				continue
			}
			switch c.systemRequest(ctx, p, &pending) {
			case srqForward:
				toTarget(r)
			case srqEnd:
				closeSource()
				log.Printf("tn5250: user %s ended the pass-through to %s", p.userID, p.host.Name)
				return passOutcome{message: "Pass-through to " + p.host.Name + " ended."}, started
			case srqLogout:
				closeSource()
				c.logout = true
				return passOutcome{}, started
			case srqGone:
				closeSource()
				return passOutcome{}, started
			}
		case <-idle.C:
			closeSource()
			_ = c.tc.ShowError("Pass-through ended: no input for " + g.idle.String() + ".")
			return passOutcome{message: "Pass-through to " + p.host.Name + " ended after no input for " + g.idle.String() + "."}, started
		case <-ctx.Done():
			closeSource()
			return passOutcome{}, started
		}
	}
}

// srqAction is the choice made on the System Request menu.
type srqAction int

const (
	srqResume  srqAction = iota // back to the target's display
	srqForward                  // the target shows its own System Request line
	srqEnd                      // end the pass-through, back to the host list
	srqLogout                   // end the pass-through and log out
	srqGone                     // the client went away
)

// gatewaySaveWait bounds the wait for the client's saved screen.
const gatewaySaveWait = 5 * time.Second

// systemRequest saves the client's display, shows the System Request menu
// and restores the display unless the pass-through ends. Target events that
// arrive meanwhile go to pending. A client that does not save its screen
// gets the target's own System Request line instead.
func (c *gatewayConn) systemRequest(ctx context.Context, p *gatewayPass, pending *[]passthrough.Event) srqAction {
	hold := func(e passthrough.Event) { *pending = append(*pending, e) }
	if c.tc.WriteRecord(tn5250.Record{Opcode: tn5250.OpSaveScreen, Data: tn5250.SaveScreenCommand()}) != nil {
		return srqGone
	}
	var saved []byte
	wait := time.NewTimer(gatewaySaveWait)
	defer wait.Stop()
	for saved == nil {
		select {
		case e := <-p.events:
			hold(e)
		case r, ok := <-c.input:
			if !ok {
				return srqGone
			}
			if r.Opcode == tn5250.OpSaveScreen {
				saved = append([]byte{}, r.Data...)
			}
		case <-wait.C:
			log.Printf("tn5250: user %s: the client did not save its screen; System Request goes to %s", p.userID, p.host.Name)
			return srqForward
		case <-ctx.Done():
			return srqGone
		}
	}
	restore := func() bool {
		return c.tc.WriteRecord(tn5250.Record{Opcode: tn5250.OpRestoreScreen, Data: saved}) == nil
	}
	message := ""
	for {
		s := systemRequestScreen(c.tc.Terminal(), p.host.Name)
		s.Message = message
		message = ""
		if c.tc.ShowScreen(s) != nil {
			return srqGone
		}
		var in tn5250.Input
	read:
		for {
			select {
			case e := <-p.events:
				hold(e)
			case r, ok := <-c.input:
				if !ok {
					return srqGone
				}
				parsed, err := tn5250.ParseInput(r)
				if err != nil {
					continue
				}
				in = parsed
				break read
			case <-ctx.Done():
				return srqGone
			}
		}
		switch in.AID {
		case tn5250.AIDF12:
			if !restore() {
				return srqGone
			}
			return srqResume
		case tn5250.AIDEnter:
		default:
			continue
		}
		switch option := strings.TrimSpace(s.Values(in)["option"]); option {
		case "1":
			if !restore() {
				return srqGone
			}
			return srqForward
		case "2":
			return srqEnd
		case "90":
			return srqLogout
		case "":
			message = "Type an option number, or press F12 to return."
		default:
			message = "Option " + tn5250.Sanitize(option) + " is not valid."
		}
	}
}

// systemRequestScreen is the gateway's System Request menu.
func systemRequestScreen(term tn5250.Terminal, host string) *tn5250.Screen {
	s := tn5250.NewScreen(term)
	s.AddTitle(1, "System Request")
	s.AddText(3, 2, "Select one of the following:", tn5250.AttrNormal)
	s.AddText(5, 6, " 1. Display System Request menu on "+host, tn5250.AttrNormal)
	s.AddText(6, 6, " 2. End pass-through to "+host, tn5250.AttrNormal)
	s.AddText(8, 6, "90. Log out of the snusnu gateway", tn5250.AttrNormal)
	s.AddText(s.Rows-5, 2, "Selection", tn5250.AttrNormal)
	s.AddField(tn5250.Field{Name: "option", Row: s.Rows - 4, Col: 7, Len: 2, Highlight: true})
	s.AddText(s.Rows-1, 2, "F12=Cancel", tn5250.AttrBlue)
	return s
}

// passThroughReason turns a pass-through error into text for the user.
func passThroughReason(err error) string {
	return tn5250.Sanitize(strings.TrimPrefix(err.Error(), passthrough.ErrSource.Error()+": "))
}

// ParseGatewayIdle reads SNUSNU_TN5250_IDLE_MINUTES: minutes without
// client input after which a pass-through ends (default 120, 5 to 1440).
func ParseGatewayIdle(value string) (time.Duration, error) {
	if value == "" {
		return defaultGatewayIdle, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 5 || n > 1440 {
		return 0, fmt.Errorf("SNUSNU_TN5250_IDLE_MINUTES must be 5 to 1440 minutes, got %q", value)
	}
	return time.Duration(n) * time.Minute, nil
}
