// Package rws emulates the IBM 5494 remote workstation controller exchange
// that lets IBM i print to one LU 4 printer.
//
// SessionController is the carrier-independent state machine. It sees only
// LU-LU sessions: each input is a session handle (whose Initiator says who
// bound it) and one reduced SNA unit (SNF, RH, RU); each output is a unit
// for a session handle, and the first unit of a session the controller
// starts carries an Open naming the partner LU and mode, with the BIND as
// its unit. It never looks at link or session addresses, and it keeps no
// assumption about the order in which units of different sessions arrive.
//
// Controller adapts SessionController to a native FID2 PIU stream (LLC):
// it maps FID2 addresses (DAF, OAF, ODAI) to session handles and back.
//
// The controller follows the exchange that delivered complete V5R4 spool
// files over LLC on 2026-11-30; records outside that exchange are ignored
// (and reported through Config.Logf) rather than guessed at. It takes part
// in four sessions:
//
//  1. Host SNASVCMG (partner-initiated): BIND, CNOS (mode QRMTWSC), BIS
//     and UNBIND. IBM i starts it for STRMOD ... MODE(QRMTWSC), and again
//     with a CNOS reset for ENDMOD.
//  2. Controller SNASVCMG (local): the controller's own source BIND,
//     QRMTWSC CNOS, BIS and UNBIND, as a 5494 does at power on. It starts
//     when the host SNASVCMG session ends.
//  3. Controller QRMTWSC (local): the controller BIND and the 30F0F6F6
//     Attach with its PIP, then D824 records: the address-56 LU 7 setup
//     exchange, the host Request PSID on address 00 (answered with a node
//     and a printer Reply PSID), REQMS and SIGNAL.
//  4. Device QRMTWSC (partner-initiated): the host's device BIND and its
//     30F0F6F3 Attach, answered with D822 status zero, then D824 records
//     for the printer address: ACTLU, LU 4 BIND, SCS chains, UNBIND and
//     DACTLU.
package rws

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/printer"
	"golang.org/x/text/encoding/charmap"
)

// ErrProtocol means the host sent a record that is invalid in the current
// state. The caller should end the circuit; Close discards any partial file.
var ErrProtocol = errors.New("5494 controller protocol error")

// ErrFileRefused, wrapped by a Spool error, refuses the current printer
// file without ending the sessions.
var ErrFileRefused = errors.New("printer file refused")

// SenseFileRefused is the sense data of the negative response that refuses
// a printer file: X'0812' Insufficient Resource ("receiver cannot act on
// the request because of a temporary lack of resources", SNA Formats), no
// specific code. The 5494 Functions Reference (SC30-3533, "SNA LU 4 and
// LU 7 Negative Responses") lists no printer sense code for a full store;
// its codes report device malfunctions, the Cancel key or data stream
// errors, none of which describes this condition.
const SenseFileRefused uint32 = 0x08120000

// PrinterAddress is the single printer station this controller announces.
const PrinterAddress = 1

// displayAddress is the LU 7 station IBM i configures during controller setup.
const displayAddress = 56

// maxRUBytes bounds one inbound RU: 1536 bytes, the largest RU any of the
// controller's BINDs accepts.
const maxRUBytes = 1536

// Spool receives the raw SCS of one printer file. Append must make data
// durable before it returns, because the controller acknowledges it next.
// Commit publishes the appended data as one complete file. Discard drops any
// uncommitted data and may be called at any time, including repeatedly.
//
// An error from Append or Commit that wraps ErrFileRefused refuses only the
// current file (print storage full): the controller discards it, answers
// IBM i with a negative response carrying SenseFileRefused, and keeps every
// session. Any other error ends the controller.
type Spool interface {
	Append(scs []byte) error
	Commit() error
	Discard()
}

type Config struct {
	// ControllerLU is the fully qualified LU and CP name of the controller
	// (the IBM i remote location of the 5494 controller), e.g. SNUSNU.SVC.
	ControllerLU string
	// ManagementLUs lists further local LU names IBM i may address its
	// SNASVCMG BIND to. ControllerLU is always accepted.
	ManagementLUs []string
	// HostLU is the authenticated fully qualified IBM i LU on this link.
	HostLU string
	Spool  Spool
	// MaxFileBytes bounds one printer file; zero selects printer.MaxJobBytes.
	MaxFileBytes int
	Rand         io.Reader        // nil selects crypto/rand
	Now          func() time.Time // nil selects time.Now
	Logf         func(format string, args ...any)
	// Notef reports events an operator should see: refused controller
	// attempts, retries and stops. Nil selects Logf.
	Notef func(format string, args ...any)
	// CarrierPaced: the sessions arrive on SessionV1 circuits, whose
	// carriers deliver the host's pacing indicator as sent (none on TCP62).
	// The host's SNASVCMG session then owes a pacing response only for a
	// request that carries the indicator (lu62.FixedPacing).
	CarrierPaced bool
	// OnEvent, if set, is called synchronously, from within the call that
	// caused it, for each Event.
	OnEvent func(Event)
}

// Event reports a change in the controller's relation with IBM i that an
// embedding service may want to remember across a lost link or a restart.
type Event uint8

const (
	// EventModeStarted: IBM i started mode QRMTWSC toward the controller
	// (a CNOS with session limits on its SNASVCMG session: STRMOD).
	EventModeStarted Event = iota + 1
	// EventModeReset: IBM i reset the mode (a CNOS reset: ENDMOD). The
	// host has deliberately stopped the controller.
	EventModeReset
	// EventEstablished: IBM i accepted the controller conversation and
	// the printer PSID reply; it binds the device session next.
	EventEstablished
	// EventStopped: IBM i refused maxRefusals controller attempts in a row
	// (the 5494 controller description is varied off). The controller
	// waits for a new host BIND.
	EventStopped
	// EventRefused: IBM i refused one controller attempt (a negative BIND
	// response, a nonzero D822 status or an FMH-7).
	EventRefused
)

func (e Event) String() string {
	switch e {
	case EventModeStarted:
		return "mode-started"
	case EventModeReset:
		return "mode-reset"
	case EventEstablished:
		return "established"
	case EventStopped:
		return "stopped"
	case EventRefused:
		return "refused"
	}
	return fmt.Sprintf("event-%d", e)
}

type Phase uint8

const (
	AwaitHostManagement Phase = iota // host SNASVCMG session with a QRMTWSC CNOS
	AwaitSourceBindResponse
	AwaitCNOSReply
	AwaitBISReply
	AwaitSourceUnbindResponse
	AwaitControllerBindResponse
	ControllerActive // controller conversation and device session
	Failed
	// AwaitControllerRetry: the controller conversation ended or was
	// refused while the mode stays started (VRYCFG of the 5494 controller
	// description). Tick retries it after a backoff, as a 5494 does.
	AwaitControllerRetry
	// ControllerStopped: IBM i refused maxRefusals attempts in a row. The
	// controller waits for a host management or device BIND (STRMOD, or a
	// new device session) before it tries again.
	ControllerStopped
)

// Controller retry policy.
const (
	// Retry delays start at firstRetryDelay and double up to
	// maxRetryDelay. The cap stays below the ~30 s IBM i APPC controllers
	// wait (CRTCTLAPPC DSCTMR(170 30) default) before dropping an LLC link
	// with no sessions, so a re-BIND after a session ended still finds
	// the link up.
	firstRetryDelay = 5 * time.Second
	maxRetryDelay   = 20 * time.Second
	// maxRefusals bounds consecutive refused attempts. Each refused Attach
	// starts a QND5MAIN job on IBM i that ends with CPF9357, a QSYSOPR
	// message and a job log, so endless retries would flood the host.
	maxRefusals = 6
	// fmh7Wait is how long a nonzero D822 status may go without the FMH-7
	// that ends the refused conversation before the controller gives up
	// on that session and UNBINDs it.
	fmh7Wait = 10 * time.Second
)

func (p Phase) String() string {
	names := [...]string{"await-host-management", "await-source-bind-response",
		"await-cnos-reply", "await-bis-reply", "await-source-unbind-response",
		"await-controller-bind-response", "controller-active", "failed", "await-controller-retry",
		"controller-stopped"}
	if int(p) < len(names) {
		return names[p]
	}
	return fmt.Sprintf("phase-%d", p)
}

type psidStep uint8

const (
	psidIdle psidStep = iota
	psidAwaitNodeAck
	psidAwaitPrinterAck
	psidDone
)

// SessionController is the 5494 controller state machine over LU-LU
// sessions. It is not safe for concurrent use.
type SessionController struct {
	cfg       Config
	phase     Phase
	out       []Output
	nextLocal uint32 // last LocalInitiated session number assigned

	management       *lu62.ManagementSession // host-initiated SNASVCMG session
	managementHandle Session
	sourceHandle     Session // the controller's source SNASVCMG session
	fqpcid           []byte  // of the source SNASVCMG BIND
	peerIPR          bool
	controllerHandle Session // the controller QRMTWSC session
	controllerID     []byte  // FQPCID of the controller BIND

	controllerSequence uint16 // controller-session send sequence
	controllerTurn     bool   // the controller holds the controller-session turn
	controllerBound    bool   // the controller session is bound
	retryAt            time.Time
	retryDelay         time.Duration
	refusals           int       // consecutive refused attempts
	refusalPending     bool      // a nonzero D822 awaits its FMH-7
	refusalDeadline    time.Time // when to stop waiting for that FMH-7
	refusalReason      string
	psid               psidStep
	psidProcedure      uint16
	displayWSFBytes    int

	deviceBound    bool
	deviceHandle   Session // the host-initiated QRMTWSC device session
	deviceAttached bool
	device         *printer.LU4Device
	// Host GDS records continued from earlier RUs of an outer chain.
	controllerPartial, devicePartial []byte
	inChain                          bool
	owedIPR                          *printer.LU4PIU // inner IPR owed until the host passes the outer turn
	fileBytes                        int
	// refusing discards the rest of a refused file: until its last chain,
	// a CANCEL or session control. negativeOwed says the negative
	// response waits for the outer turn; refusedRequest is the request
	// that was refused.
	refusing, negativeOwed bool
	refusedRequest         printer.LU4PIU
	files                  int
}

// NewSessionController validates cfg and returns a controller waiting for
// the host's SNASVCMG session.
func NewSessionController(cfg Config) (*SessionController, error) {
	if cfg.Spool == nil || cfg.ControllerLU == "" || cfg.HostLU == "" || cfg.ControllerLU == cfg.HostLU {
		return nil, ErrProtocol
	}
	if cfg.MaxFileBytes <= 0 || cfg.MaxFileBytes > printer.MaxJobBytes {
		cfg.MaxFileBytes = printer.MaxJobBytes
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Notef == nil {
		cfg.Notef = cfg.Logf
	}
	return &SessionController{cfg: cfg}, nil
}

func (c *SessionController) Phase() Phase { return c.phase }

// DeviceName names the printer for spool metadata. IBM i's device
// description name is not carried on the wire.
func (c *SessionController) DeviceName() string {
	return fmt.Sprintf("%s/%02d", c.cfg.ControllerLU, PrinterAddress)
}

// Files reports how many printer files have been committed.
func (c *SessionController) Files() int { return c.files }

// Close discards a partial file. Call it when the carrier ends.
func (c *SessionController) Close() {
	c.discardFile()
	c.phase = Failed
}

// Receive handles one complete inbound unit on session s and returns the
// units to send, in order. A partner-initiated session starts with its
// BIND; a local one is a session an earlier Output opened. A non-nil error
// leaves the controller Failed with no partial file.
func (c *SessionController) Receive(s Session, u Unit) ([]Output, error) {
	if c.phase == Failed {
		return nil, ErrProtocol
	}
	c.out = nil
	var err error
	switch {
	case !s.Valid() || len(u.RU) > maxRUBytes:
		err = ErrProtocol
	case s.Initiator == LocalInitiated && (s.Number == 0 || s.Number > c.nextLocal):
		err = fmt.Errorf("%w: unit on unopened session %s", ErrProtocol, s)
	case c.managementRecord(s, u):
		err = c.hostManagement(s, u)
	case u.IsUnbindRequest():
		err = c.unbind(s, u)
	case u.IsBindRequest() && s.Initiator == PartnerInitiated:
		// IBM i binds the device session only after the printer PSID
		// reply, but other sessions' units may overtake that BIND (an
		// UNBIND of the controller session after a vary-off, say), so it
		// is served in any phase.
		err = c.deviceBind(s, u)
	case c.phase == ControllerActive || c.isDevice(s):
		// The host's device session outlives a CNOS reset and the
		// controller session, so its records are served in any phase.
		err = c.controllerActive(s, u)
	case c.phase == AwaitHostManagement:
		c.ignore("record outside a session", s, u)
	default:
		err = c.sourceSetup(s, u)
	}
	return c.finish(err)
}

// SessionEnded reports that the carrier lost session s without an UNBIND
// exchange (a session circuit reset), or could not open a session an
// Output asked for. The controller forgets it as if it had been unbound; a
// lost controller session is retried, and a controller session that never
// got its BIND response counts as a refusal. Native FID2 links end all
// sessions at once and use Close instead.
func (c *SessionController) SessionEnded(s Session) ([]Output, error) {
	if c.phase == Failed {
		return nil, ErrProtocol
	}
	c.out = nil
	var err error
	switch {
	case c.management != nil && s == c.managementHandle:
		c.management = nil
	case c.isDevice(s):
		c.resetDevice()
	case s == c.controllerHandle && c.phase == AwaitControllerBindResponse:
		// The open failed or the session ended before IBM i answered the
		// BIND: count it like a refused BIND, so retries back off and stop.
		c.refused("controller session ended before its BIND response")
	case s == c.controllerHandle && c.controllerBound && (c.phase == ControllerActive || c.phase == AwaitControllerRetry):
		// Only a session still bound: one already unbound or refused has
		// scheduled its retry, and its circuit closing adds nothing.
		c.controllerBound = false
		c.endController()
	case s == c.sourceHandle && c.phase == AwaitSourceUnbindResponse:
		err = c.bindController()
	case s == c.sourceHandle && c.phase >= AwaitSourceBindResponse && c.phase < AwaitSourceUnbindResponse:
		// The mode was started by the host; a controller BIND without the
		// source CNOS is what the vary-on retry sends too.
		c.scheduleRetry()
	}
	return c.finish(err)
}

// OpenFailed reports that the carrier could not open session s, which an
// Output asked for: the route to IBM i is gone, or policy or a limit
// refused the circuit. IBM i never saw the BIND, so unlike SessionEnded a
// failed controller session is not counted as a refusal; it is retried
// after the backoff.
func (c *SessionController) OpenFailed(s Session) ([]Output, error) {
	if c.phase == Failed {
		return nil, ErrProtocol
	}
	if s == c.controllerHandle && c.phase == AwaitControllerBindResponse {
		c.out = nil
		c.cfg.Notef("5494 controller session could not be opened toward IBM i (not refused by IBM i)")
		c.scheduleRetry()
		return c.finish(nil)
	}
	return c.SessionEnded(s)
}

func (c *SessionController) finish(err error) ([]Output, error) {
	out := c.out
	c.out = nil
	if err != nil {
		c.Close()
		return nil, err
	}
	return out, nil
}

func (c *SessionController) emit(s Session, u Unit) {
	c.out = append(c.out, Output{Session: s, Unit: u})
}

// emitPIU sends a unit an lu62 helper built as a PIU on the private envelope.
func (c *SessionController) emitPIU(s Session, data []byte) error {
	u, err := unwrap(data)
	if err != nil {
		return err
	}
	c.emit(s, u)
	return nil
}

// emitGrantAndReply sends a management reply after the pacing response its
// request asked for; a carrier-paced session has none for a request without
// the pacing indicator.
func (c *SessionController) emitGrantAndReply(s Session, grant, reply []byte) error {
	if len(grant) != 0 {
		if err := c.emitPIU(s, grant); err != nil {
			return err
		}
	}
	return c.emitPIU(s, reply)
}

// open starts a new local session whose first unit is the BIND PIU an lu62
// helper built.
func (c *SessionController) open(mode string, bind []byte) (Session, error) {
	u, err := unwrap(bind)
	if err != nil {
		return Session{}, err
	}
	c.nextLocal++
	s := Session{Initiator: LocalInitiated, Number: c.nextLocal}
	c.out = append(c.out, Output{Session: s, Open: &Open{LocalLU: c.cfg.ControllerLU, PartnerLU: c.cfg.HostLU, Mode: mode}, Unit: u})
	return s, nil
}

func (c *SessionController) ignore(what string, s Session, u Unit) {
	c.cfg.Logf("5494 controller ignored %s on session %s in %s: %s", what, s, c.phase, u)
}

func (c *SessionController) ignoreBytes(what string, data []byte) {
	if len(data) > 32 {
		data = data[:32]
	}
	c.cfg.Logf("5494 controller ignored %s in %s: %x", what, c.phase, data)
}

func (c *SessionController) acceptsManagementLU(name string) bool {
	if name == c.cfg.ControllerLU {
		return true
	}
	for _, lu := range c.cfg.ManagementLUs {
		if name == lu {
			return true
		}
	}
	return false
}

// managementRecord selects the host's SNASVCMG BIND and the records of the
// management session it starts.
func (c *SessionController) managementRecord(s Session, u Unit) bool {
	if c.management != nil {
		return s == c.managementHandle
	}
	if s.Initiator != PartnerInitiated || !u.IsBindRequest() {
		return false
	}
	bind, err := lu62.ParseBind(envelope(u))
	return err == nil && bind != nil && bind.Management
}

// hostManagement answers the SNASVCMG session that IBM i starts for STRMOD
// (a QRMTWSC CNOS) and ENDMOD (a CNOS reset), in any phase.
func (c *SessionController) hostManagement(s Session, u Unit) error {
	data := envelope(u)
	if c.management == nil {
		bind, err := lu62.ParseBind(data)
		if err != nil {
			return err
		}
		if bind.PLU != c.cfg.HostLU || !c.acceptsManagementLU(bind.SLU) {
			return fmt.Errorf("%w: management BIND from %s to %s", ErrProtocol, bind.PLU, bind.SLU)
		}
		management, err := lu62.NewManagementSessionWithMode(bind.PLU, bind.SLU, "QRMTWSC", 57)
		if err != nil {
			return err
		}
		if c.cfg.CarrierPaced {
			management.SetCarrierPaced()
		}
		response, err := management.PrepareBind(data)
		if err != nil {
			return err
		}
		if err := c.emitPIU(s, response); err != nil {
			return err
		}
		if err := management.MarkBindSent(response); err != nil {
			return err
		}
		if err := management.AckBind(); err != nil {
			return err
		}
		c.management, c.managementHandle = management, s
		c.resume() // a stopped controller retries after a new STRMOD
		return nil
	}
	if u.IsPacingResponse() {
		return c.management.ReceiveIPR(data)
	}
	switch c.management.Phase() {
	case lu62.ManagementAwaitCNOS:
		if len(u.RU) < 1 || u.RH[0] != 0x0b {
			c.ignore("record before CNOS", s, u)
			return nil
		}
		ipr, reply, err := c.management.PrepareCNOS(data)
		if err != nil {
			return err
		}
		if err := c.emitGrantAndReply(s, ipr, reply); err != nil {
			return err
		}
		if err := c.management.MarkCNOSSent(ipr, reply); err != nil {
			return err
		}
		for range 1 + len(ipr)/9 {
			if err := c.management.AckCNOS(); err != nil {
				return err
			}
		}
		if c.management.CNOSReset() {
			c.endMode()
			c.event(EventModeReset)
		} else {
			c.event(EventModeStarted)
		}
		return nil
	case lu62.ManagementCNOSComplete:
		if len(u.RU) != 1 || u.RH[0] != 0x4b {
			c.ignore("record before BIS", s, u)
			return nil
		}
		ipr, reply, err := c.management.PrepareBIS(data, 2, true)
		if err != nil {
			return err
		}
		if err := c.emitGrantAndReply(s, ipr, reply); err != nil {
			return err
		}
		if err := c.management.MarkBISSent(ipr, reply); err != nil {
			return err
		}
		for range 1 + len(ipr)/9 {
			if err := c.management.AckBIS(); err != nil {
				return err
			}
		}
		return nil
	case lu62.ManagementBISComplete:
		if len(u.RU) < 1 || u.RH[0] != 0x6b || u.RU[0] != 0x32 {
			c.ignore("record before management UNBIND", s, u)
			return nil
		}
		reply, err := c.management.PrepareUnbind(data)
		if err != nil {
			return err
		}
		if err := c.emitPIU(s, reply); err != nil {
			return err
		}
		if err := c.management.MarkUnbindSent(reply); err != nil {
			return err
		}
		if err := c.management.AckUnbind(); err != nil {
			return err
		}
		reset := c.management.CNOSReset()
		c.management = nil
		if reset || c.phase != AwaitHostManagement {
			return nil
		}
		return c.beginSource()
	}
	c.ignore("management record", s, u)
	return nil
}

// Initiate starts the controller's sessions toward IBM i without a host
// trigger, as a 5494 does at power on: its source SNASVCMG session with the
// QRMTWSC CNOS, then the controller session. A carrier uses it to resume a
// controller whose sessions were lost while the mode was started. Only a
// new controller, still waiting for the host's management session, can be
// initiated.
func (c *SessionController) Initiate() ([]Output, error) {
	if !c.CanInitiate() {
		return nil, fmt.Errorf("%w: initiate in %s", ErrProtocol, c.phase)
	}
	c.out = nil
	return c.finish(c.beginSource())
}

// CanInitiate reports whether Initiate would start the controller's
// sessions: it is new and no host management session is in progress. A
// bound host device session does not count: after a lost link IBM i binds
// the device session again by itself while its mode QRMTWSC stays started,
// with no new SNASVCMG session or CNOS, and nothing on it starts the
// controller's own sessions.
func (c *SessionController) CanInitiate() bool {
	return c.phase == AwaitHostManagement && c.management == nil && c.nextLocal == 0
}

func (c *SessionController) event(e Event) {
	if c.cfg.OnEvent != nil {
		c.cfg.OnEvent(e)
	}
}

func (c *SessionController) beginSource() error {
	var random [12]byte
	if _, err := io.ReadFull(c.cfg.Rand, random[:]); err != nil {
		return err
	}
	var instance [8]byte
	copy(instance[:], random[:8])
	if instance == [8]byte{} {
		instance[7] = 1
	}
	token := [7]byte{0x23, random[8], random[9], random[10], random[11] | 1, 0x80, 0}
	bind, err := lu62.CandidateManagementBind(c.cfg.ControllerLU, c.cfg.HostLU, envelopeDAF, envelopeOAF, instance, token)
	if err != nil {
		return err
	}
	if c.fqpcid, err = lu62.RequestFQPCID(bind); err != nil {
		return err
	}
	if c.sourceHandle, err = c.open("SNASVCMG", bind); err != nil {
		return err
	}
	c.phase = AwaitSourceBindResponse
	return nil
}

// sourceSetup runs the controller's source CNOS and its controller BIND.
// Each step only accepts units of the session it waits on.
func (c *SessionController) sourceSetup(s Session, u Unit) error {
	switch c.phase {
	case AwaitSourceBindResponse:
		if s != c.sourceHandle || len(u.RU) < 28 || u.RH[0] != 0xeb || u.RU[0] != 0x31 {
			c.ignore("record before source BIND response", s, u)
			return nil
		}
		cnos, err := lu62.New5494ControllerCNOS(56)
		if err != nil {
			return err
		}
		gds, err := lu62.EncodeCNOS(cnos)
		if err != nil {
			return err
		}
		// The 12-byte control-operator Attach accepted by V5R4.
		attach := []byte{12, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 2, 6, 0xf1}
		c.emit(s, Unit{SNF: 1, RH: [3]byte{0x0b, 0x91, 0x20}, RU: append(attach, gds...)})
		c.phase = AwaitCNOSReply
	case AwaitCNOSReply:
		if s != c.sourceHandle || len(u.RU) < 4 || u.RH[0] != 3 || u.RH[1]&0xfe != 0x90 || u.RH[2] != 1 {
			c.ignore("record before CNOS reply", s, u)
			return nil
		}
		if _, err := lu62.ParseCNOS(u.RU); err != nil {
			return err
		}
		c.emit(s, Unit{RH: [3]byte{0x83, 1, 0}})
		c.emit(s, Unit{SNF: 2, RH: [3]byte{0x4b, 0x91, 0}, RU: []byte{0x70}})
		c.phase = AwaitBISReply
	case AwaitBISReply:
		if s == c.sourceHandle && len(u.RU) == 0 && u.RH[0] == 0x83 {
			c.peerIPR = true
			return nil
		}
		if s != c.sourceHandle || len(u.RU) != 1 || u.RH[0] != 0x4b || u.RU[0] != 0x70 || !c.peerIPR {
			c.ignore("record before BIS reply", s, u)
			return nil
		}
		c.emit(s, unbindRequest(c.fqpcid))
		c.phase = AwaitSourceUnbindResponse
	case AwaitSourceUnbindResponse:
		// Any response ends the session; V5R4 answered the earlier,
		// one-byte-short UNBIND negatively (sense 10020000).
		if s != c.sourceHandle || len(u.RU) < 1 || u.RH[0] != 0xeb || u.RH[1]&0xef != 0x80 ||
			(u.RU[0] != 0x32 && u.RU[len(u.RU)-1] != 0x32) {
			c.ignore("record before source UNBIND response", s, u)
			return nil
		}
		return c.bindController()
	case AwaitControllerBindResponse:
		if s == c.controllerHandle && len(u.RU) >= 1 && u.RH[0] == 0xeb && u.RH[1]&0x10 != 0 {
			// IBM i refuses the controller session while the 5494
			// controller description is varied off.
			c.refused(fmt.Sprintf("BIND negative response %x", u.RU))
			return nil
		}
		if s != c.controllerHandle || len(u.RU) < 27 || u.RH[0] != 0xeb || u.RU[0] != 0x31 {
			c.ignore("record before controller BIND response", s, u)
			return nil
		}
		c.controllerBound, c.controllerSequence = true, 0
		return c.attachController()
	}
	return nil
}

// attachController starts the controller conversation on the bound
// controller session. A re-Attach after a refusal continues the session's
// send sequence numbers.
func (c *SessionController) attachController() error {
	// VG10's controller Attach: fixed QND5MAIN TPN and one PIP GDS.
	ru, err := lu62.Candidate5494ControllerAttachRU(lu62.Encode5494ControllerPIP(0))
	if err != nil {
		return err
	}
	c.controllerTurn, c.controllerPartial = false, nil
	c.psid, c.psidProcedure, c.displayWSFBytes = psidIdle, 0, 0
	c.sendController([3]byte{0x0b, 0x91, 0x20}, ru)
	c.phase = ControllerActive
	return nil
}

// bindController sends the 5494 controller BIND with a fresh PCID on a new
// session.
func (c *SessionController) bindController() error {
	var pcid [8]byte
	if _, err := io.ReadFull(c.cfg.Rand, pcid[:]); err != nil {
		return err
	}
	if pcid == [8]byte{} {
		pcid[7] = 1
	}
	bind, err := lu62.Candidate5494ControllerBind(c.cfg.ControllerLU, c.cfg.HostLU, c.cfg.ControllerLU, envelopeDAF, envelopeOAF, 0x86, pcid)
	if err != nil {
		return err
	}
	if c.controllerID, err = lu62.RequestFQPCID(bind); err != nil {
		return err
	}
	if c.controllerHandle, err = c.open("QRMTWSC", bind); err != nil {
		return err
	}
	c.phase = AwaitControllerBindResponse
	return nil
}

// endController forgets the ended controller session and schedules its
// re-BIND. The host's device session is unaffected.
func (c *SessionController) endController() {
	c.controllerBound, c.controllerSequence, c.controllerTurn, c.controllerPartial = false, 0, false, nil
	c.psid, c.psidProcedure, c.displayWSFBytes, c.refusalPending = psidIdle, 0, 0, false
	if c.phase != ControllerStopped {
		c.scheduleRetry()
	}
}

// refused records one refused attempt and schedules the next, or stops
// after maxRefusals. While the controller session stays bound, the next
// attempt is a new Attach on it: IBM i ends a refused conversation with an
// FMH-7 and a conditional end bracket, which ends the bracket, not the
// session, and a bound session also keeps the LLC link from idling out.
func (c *SessionController) refused(reason string) {
	c.refusalPending = false
	c.refusals++
	c.refusalReason = reason
	c.cfg.Notef("5494 controller refused by IBM i (%d of %d): %s", c.refusals, maxRefusals, reason)
	c.event(EventRefused)
	if c.refusals < maxRefusals {
		c.scheduleRetry()
		return
	}
	c.cfg.Notef("5494 controller stopped after %d refusals (last: %s); vary the 5494 controller on, then ENDMOD and STRMOD QRMTWSC to retry", c.refusals, reason)
	if c.controllerBound {
		c.emit(c.controllerHandle, unbindRequest(c.controllerID))
	}
	c.phase = ControllerStopped
	c.endController()
	c.event(EventStopped)
}

// conversationEnded follows a host end of bracket on the controller
// session while the controller conversation was active: IBM i ended it
// (VRYCFG *ON after a vary-off that left the session bound). That is a
// fresh host trigger, so the refusal count restarts, and the new Attach on
// the still-bound session follows after the first retry delay.
func (c *SessionController) conversationEnded() {
	if c.phase != ControllerActive || c.refusalPending || !c.controllerBound {
		return
	}
	c.cfg.Notef("5494 controller conversation ended by IBM i; starting a new one")
	c.refusals, c.retryDelay = 0, 0
	c.controllerTurn, c.controllerPartial = false, nil
	c.scheduleRetry()
}

// resume restarts a stopped controller on a fresh host trigger.
func (c *SessionController) resume() {
	if c.phase != ControllerStopped {
		return
	}
	c.cfg.Notef("5494 controller retrying after a new host BIND")
	c.refusals, c.retryDelay = 0, 0
	c.phase, c.retryAt = AwaitControllerRetry, c.cfg.Now()
}

func (c *SessionController) scheduleRetry() {
	switch {
	case c.retryDelay == 0:
		c.retryDelay = firstRetryDelay
	case c.retryDelay < maxRetryDelay:
		c.retryDelay = min(2*c.retryDelay, maxRetryDelay)
	}
	c.retryAt = c.cfg.Now().Add(c.retryDelay)
	c.phase = AwaitControllerRetry
	c.cfg.Notef("5494 controller session retry in %s", c.retryDelay)
}

// Tick runs timers; the caller invokes it periodically (about once a
// second) and sends the returned units like those from Receive. It retries
// the controller conversation once its delay has passed: a new Attach on a
// bound controller session, otherwise a new controller session.
func (c *SessionController) Tick() ([]Output, error) {
	if c.phase == Failed {
		return nil, nil
	}
	now := c.cfg.Now()
	c.out = nil
	var err error
	switch {
	case c.refusalPending && !now.Before(c.refusalDeadline):
		// The FMH-7 never came: end the session and re-BIND later.
		c.emit(c.controllerHandle, unbindRequest(c.controllerID))
		c.controllerBound = false
		c.refused(c.refusalReason + ", no FMH-7")
	case c.phase == AwaitControllerRetry && !now.Before(c.retryAt) && c.controllerBound:
		err = c.attachController()
	case c.phase == AwaitControllerRetry && !now.Before(c.retryAt):
		err = c.bindController()
	}
	return c.finish(err)
}

// isController selects the current controller session, bound or not.
func (c *SessionController) isController(s Session) bool {
	return s.Initiator == LocalInitiated && s == c.controllerHandle
}

// isDevice selects the bound host-initiated device session.
func (c *SessionController) isDevice(s Session) bool {
	return c.deviceBound && s == c.deviceHandle
}

// sendController sends one normal-flow request on the controller session
// with the controller's own send sequence number.
func (c *SessionController) sendController(rh [3]byte, ru []byte) {
	if rh[2]&0x20 != 0 {
		c.controllerTurn = false
	}
	c.controllerSequence++
	c.emit(c.controllerHandle, Unit{SNF: c.controllerSequence, RH: rh, RU: ru})
}

func (c *SessionController) sendControllerGDS(rh [3]byte, inner printer.LU4PIU) error {
	gds, err := printer.EncodeControllerDeviceGDS(inner)
	if err != nil {
		return err
	}
	c.sendController(rh, gds)
	return nil
}

// sendDevice answers a device-session request; V5R4 accepted replies that
// reuse the request's sequence number on this session.
func (c *SessionController) sendDevice(s Session, request Unit, rh [3]byte, ru []byte) {
	c.emit(s, Unit{Expedited: request.Expedited, SNF: request.SNF, RH: rh, RU: ru})
}

func (c *SessionController) sendDeviceGDS(s Session, request Unit, inner printer.LU4PIU) error {
	gds, err := printer.EncodeControllerDeviceGDS(inner)
	if err != nil {
		return err
	}
	c.sendDevice(s, request, [3]byte{0x03, 0x91, 0x20}, gds)
	return nil
}

// outerIPR grants the host's next LU 6.2 pacing window on its session.
func (c *SessionController) outerIPR(s Session, request Unit) {
	c.emit(s, Unit{Expedited: request.Expedited, RH: [3]byte{0x83, 1, 0}})
}

// respond sends a response that echoes the request's flow and sequence
// number.
func (c *SessionController) respond(s Session, request Unit, rh [3]byte, ru []byte) {
	c.emit(s, Unit{Expedited: request.Expedited, SNF: request.SNF, RH: rh, RU: ru})
}

func (c *SessionController) controllerActive(s Session, u Unit) error {
	request := u.IsRequest()
	if request && u.RH[1]&0x01 != 0 && (c.isController(s) || c.isDevice(s)) {
		c.outerIPR(s, u)
	}
	switch {
	case u.IsPacingResponse():
		return nil
	case c.isController(s) && c.phase != ControllerActive:
		c.ignore("controller-session record", s, u)
		return nil
	case u.Expedited && u.RH == [3]byte{0x4b, 0x80, 0} && len(u.RU) == 5 && u.RU[0] == 0xc9:
		// SIGNAL C9 0001 0001 asks for the turn: positive response, and on
		// the controller session (vary-off) the controller then gives the
		// turn it holds with an empty change-direction request.
		c.respond(s, u, [3]byte{0xcb, 0x80, 0}, nil)
		if c.isController(s) && c.controllerTurn {
			c.sendController([3]byte{0x03, 0x90, 0x20}, nil)
		}
		return nil
	case u.IsBindRequest():
		return c.deviceBind(s, u)
	case c.isDevice(s) && !c.deviceAttached && u.RH == [3]byte{0x0b, 0x91, 0x20}:
		return c.deviceAttach(s, u)
	case !request && c.isController(s) && c.phase == ControllerActive && u.RH[1]&0x10 != 0:
		c.refused(fmt.Sprintf("negative response %x", u.RU))
		return nil
	case !request:
		c.ignore("response", s, u)
		return nil
	}
	if !c.isController(s) && !c.isDevice(s) {
		c.ignore("request", s, u)
		return nil
	}
	if c.isController(s) && u.RH[2]&0x01 != 0 {
		// A conditional end bracket ends the controller conversation; one
		// carried by an FMH-7 is a refusal (below), handled there. IBM i sends it on
		// VRYCFG *ON when the controller session stayed bound across
		// the vary-off: SIGNAL for the turn, then DFC LUSTAT 0006 with CEB
		// (RH 4B 90 01). The 5494 then starts a new conversation.
		defer c.conversationEnded()
	}
	if u.RH[0]&0x60 != 0 {
		return c.outerControlRequest(s, u)
	}
	if c.isController(s) && u.RH[2]&0x20 != 0 {
		c.controllerTurn = true
	}
	ru := u.RU
	if u.RH[0]&0x08 != 0 && len(ru) >= 2 {
		// A function management header precedes the records. FMH-7
		// reports an error: on the controller session IBM i rejects the
		// controller conversation (sense 08640000 while the 5494 controller
		// description is not usable).
		n := int(ru[0])
		if n < 2 || n > len(ru) {
			return fmt.Errorf("%w: FMH length %d", ErrProtocol, n)
		}
		if ru[1]&0x7f == 7 && c.isController(s) {
			// IBM i ends the refused conversation (sense 08640000; RH
			// 09 80 01, conditional end bracket) and retries with a new
			// Attach. The FMH-7 asks for a definite response, but IBM i
			// answered every positive response to it with UNBIND FE,
			// sense 200E0000 (response correlation error; V4R4,
			// qa-final5.log 14:46-14:48), so none is sent.
			reason := fmt.Sprintf("FMH-7 %x", ru[2:n])
			if c.refusalPending {
				reason = c.refusalReason + ", " + reason
			}
			c.refused(reason)
			return nil
		}
		if ru[1]&0x7f != 7 {
			c.ignoreBytes("FMH", ru[:n])
		}
		ru = ru[n:]
		if len(ru) == 0 {
			return nil
		}
	}
	records, err := c.outerRecords(s, u.RH, ru)
	if err != nil {
		return err
	}
	for i, record := range records {
		// Only the RU's final record sees its change direction.
		q := u
		if i < len(records)-1 {
			q.RH[2] &^= 0x20
		}
		if err := c.record(s, q, record); err != nil {
			return err
		}
		if c.isController(s) && (c.phase != ControllerActive || c.refusalPending) {
			return nil // the conversation was refused; drop the rest
		}
	}
	return nil
}

// outerControlRequest handles a non-FMD request on the controller or device
// session that the cases above did not claim. It carries no GDS data. V5R4
// sends DFC LUSTAT 0006 (RH 4B 90 01) on the device session when the 5494
// controller is varied off; a definite-response DFC request gets a positive
// response naming its request code, and an exception-response one gets none.
func (c *SessionController) outerControlRequest(s Session, u Unit) error {
	if u.RH[0]&0x60 != 0x40 || len(u.RU) == 0 {
		c.ignore("session-control request", s, u)
		return nil
	}
	if u.RU[0] == 0x70 {
		// BIS: the host will start no more brackets and is about to end
		// the session. Agree with BIS of our own, in the form IBM i uses
		// (DR1, DR2, exception response), so it can send UNBIND.
		if c.isController(s) {
			c.sendController([3]byte{0x4b, 0xb0, 0}, []byte{0x70})
			return nil
		}
		c.sendDevice(s, u, [3]byte{0x4b, 0xb0, 0}, []byte{0x70})
		return nil
	}
	if u.RH[1]&0x80 == 0 || u.RH[1]&0x10 != 0 {
		return nil
	}
	c.respond(s, u, [3]byte{0xcb, u.RH[1] &^ 0x11, 0}, u.RU[:1])
	return nil
}

// maxRecordBytes bounds one host GDS record: a D824 around the largest
// inner PIU.
const maxRecordBytes = printer.MaxFID3PIUBytes + 4

// outerRecords returns the GDS records an outer request RU completes. As in
// any LU 6.2 conversation, a record's two-byte length includes itself and
// the record may continue in the following RUs of the same outer chain:
// with 1536-byte inner RUs (AnyNet) a 1545-byte D824 spans two outer RUs.
// One RU may also carry several records. A record cannot outlive its chain.
func (c *SessionController) outerRecords(s Session, rh [3]byte, ru []byte) ([][]byte, error) {
	pending := &c.controllerPartial
	if c.isDevice(s) {
		pending = &c.devicePartial
	}
	buffer := append(*pending, ru...)
	*pending = nil
	var records [][]byte
	for len(buffer) >= 2 {
		n := int(buffer[0])<<8 | int(buffer[1])
		if n < 4 || n > maxRecordBytes {
			return nil, fmt.Errorf("%w: GDS record length %d", ErrProtocol, n)
		}
		if len(buffer) < n {
			break
		}
		records = append(records, buffer[:n:n])
		buffer = buffer[n:]
	}
	if len(buffer) != 0 {
		if rh[0]&1 != 0 {
			return nil, fmt.Errorf("%w: GDS record continues past the end of its outer chain", ErrProtocol)
		}
		*pending = append([]byte(nil), buffer...)
	}
	return records, nil
}

// record handles one complete host GDS record from an outer request u on
// session s (the RU that completed it, whose turn and sequence number
// replies follow).
func (c *SessionController) record(s Session, u Unit, record []byte) error {
	if c.isController(s) && record[2] == 0xd8 && record[3] == 0x22 {
		// The host's D822 controller status record (date, time, system
		// name) opens an outer chain whose last element is the D824 that
		// follows. It needs no reply of its own. VG0F (image 0x1D2A)
		// requires its status word at offset 4 to be zero; otherwise
		// IBM i has refused the controller conversation.
		if len(record) >= 6 && (record[4] != 0 || record[5] != 0) {
			// The trailer names the failing QND5MAIN job. Wait for the
			// FMH-7 that ends the conversation before retrying.
			c.refusalPending, c.refusalDeadline = true, c.cfg.Now().Add(fmh7Wait)
			c.refusalReason = fmt.Sprintf("D822 status %x %q", record[4:6], ebcdicText(record[6:]))
			c.cfg.Notef("5494 controller conversation refused: %s", c.refusalReason)
			return nil
		}
		c.refusals, c.retryDelay = 0, 0
		return nil
	}
	inner, err := printer.ParseControllerDeviceGDS(record)
	if err != nil {
		c.ignoreBytes("non-D824 record", record)
		return nil
	}
	if inner.RH[0]&0xe0 == 0x40 {
		// Inner DFC requests: only CANCEL on the bound printer session
		// is served (printerData).
		if !c.isDevice(s) || !c.deviceAttached || inner.Address != PrinterAddress || inner.Expedited ||
			c.device.Phase() != printer.DeviceBound || len(inner.RU) != 1 || inner.RU[0] != 0x83 {
			c.ignoreBytes("inner DFC request", record)
			return nil
		}
	}
	switch {
	case c.isDevice(s) && c.deviceAttached:
		return c.printerRecord(s, u, inner)
	case c.isDevice(s):
		return fmt.Errorf("%w: device record before Attach", ErrProtocol)
	case c.isController(s) && inner.Address == 0 && !inner.Response && len(inner.RU) >= 8 &&
		bytes.Equal(inner.RU[:3], []byte{0x41, 3, 4}):
		return c.maintenanceStatistics(inner)
	case c.isController(s) && inner.Address == 0:
		return c.psidRecord(inner)
	case c.isController(s) && inner.Address == displayAddress:
		return c.displayRecord(inner)
	}
	c.ignoreBytes("D824 record", record)
	return nil
}

func (c *SessionController) deviceBind(s Session, u Unit) error {
	data := envelope(u)
	bind, err := lu62.ParseBind(data)
	if err != nil || bind == nil || s.Initiator != PartnerInitiated || bind.Mode != "QRMTWSC" ||
		bind.PLU != c.cfg.HostLU || bind.SLU != c.cfg.ControllerLU {
		c.ignore("BIND", s, u)
		return nil
	}
	response, err := lu62.Candidate5494DeviceResponse(data, bind.PLU, bind.SLU, 1)
	if err != nil {
		return err
	}
	// A new device session replaces any earlier one and its partial file.
	c.resetDevice()
	c.deviceBound, c.deviceHandle = true, s
	c.resume()
	return c.emitPIU(s, response)
}

// unbind positively answers a host UNBIND for any session other than the
// management session. Ending the device session drops its printer state;
// ending the controller session (VRYCFG of the 5494 controller) schedules
// its re-BIND and keeps the device session.
func (c *SessionController) unbind(s Session, u Unit) error {
	switch {
	case c.isDevice(s):
		c.resetDevice()
	case c.isController(s) && (c.phase == ControllerActive || c.phase == AwaitControllerBindResponse ||
		c.phase == AwaitControllerRetry || c.phase == ControllerStopped):
		// The mode is still started: retry the controller session.
		c.endController()
	default:
		c.ignore("UNBIND", s, u)
	}
	c.respond(s, u, [3]byte{0xeb, 0x80, 0}, []byte{0x32})
	return nil
}

// endMode follows an accepted CNOS reset (ENDMOD): this controller is the
// source of the QRMTWSC controller session, so it ends that session and
// its own source management session if one is still bound. A reset only
// drains the mode: V5R4 keeps the device session it bound and, after the
// next STRMOD and PSID exchange, sends a new LU 4 BIND on it. That session
// and its printer state therefore survive until the host UNBINDs it.
func (c *SessionController) endMode() {
	switch {
	case (c.phase == AwaitControllerBindResponse || c.phase == ControllerActive) && c.controllerID != nil:
		c.emit(c.controllerHandle, unbindRequest(c.controllerID))
	case c.phase >= AwaitSourceBindResponse && c.phase < AwaitSourceUnbindResponse:
		c.emit(c.sourceHandle, unbindRequest(c.fqpcid))
	}
	c.restart()
}

// ebcdicText returns the printable EBCDIC text of b, with runs of other
// bytes and blanks collapsed to single spaces.
func ebcdicText(b []byte) string {
	var text []rune
	for _, x := range b {
		r := charmap.CodePage037.DecodeByte(x)
		if r <= ' ' || r > '~' {
			r = ' '
		}
		if r == ' ' && (len(text) == 0 || text[len(text)-1] == ' ') {
			continue
		}
		text = append(text, r)
	}
	return strings.TrimSpace(string(text))
}

// unbindRequest builds a normal UNBIND (type 01) for a session this
// controller bound, in the form IBM i itself sends: four zero bytes, then
// the session's FQPCID.
func unbindRequest(fqpcid []byte) Unit {
	return Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: append([]byte{0x32, 1, 0, 0, 0, 0}, fqpcid...)}
}

// restart returns to AwaitHostManagement, keeping any host management
// session in progress, the host's device session with its printer state,
// the session numbering and the pending output.
func (c *SessionController) restart() {
	*c = SessionController{cfg: c.cfg, out: c.out, files: c.files, nextLocal: c.nextLocal,
		management: c.management, managementHandle: c.managementHandle,
		deviceBound: c.deviceBound, deviceHandle: c.deviceHandle, deviceAttached: c.deviceAttached, device: c.device, devicePartial: c.devicePartial,
		inChain: c.inChain, owedIPR: c.owedIPR, fileBytes: c.fileBytes,
		refusing: c.refusing, negativeOwed: c.negativeOwed, refusedRequest: c.refusedRequest}
}

func (c *SessionController) resetDevice() {
	c.discardFile()
	c.deviceBound, c.deviceAttached, c.device, c.devicePartial = false, false, nil, nil
}

func (c *SessionController) discardFile() {
	c.cfg.Spool.Discard()
	c.inChain, c.owedIPR, c.fileBytes = false, nil, 0
	c.refusing, c.negativeOwed, c.refusedRequest = false, false, printer.LU4PIU{}
}

// deviceAttach accepts the host's Attach to the 5494 device TP 30F0F6F3.
// Its PIP ends with the station address of the announced printer.
func (c *SessionController) deviceAttach(s Session, u Unit) error {
	if len(u.RU) < 15 || !bytes.Equal(u.RU[10:14], []byte{0x30, 0xf0, 0xf6, 0xf3}) {
		c.ignoreBytes("device-session request before Attach", u.RU)
		return nil
	}
	if u.RU[len(u.RU)-1] != PrinterAddress {
		return fmt.Errorf("%w: device Attach for station %d", ErrProtocol, u.RU[len(u.RU)-1])
	}
	device, err := printer.NewLU4Device(PrinterAddress, printer.MaxPrinterRUSize)
	if err != nil {
		return err
	}
	c.device, c.deviceAttached = device, true
	// VG0F 0x22ED: D822 with status zero accepts the device conversation.
	c.sendDevice(s, u, [3]byte{0x03, 0x91, 0x20}, []byte{0, 6, 0xd8, 0x22, 0, 0})
	return nil
}

// psidRecord answers the host Request PSID on the controller's SS-PU
// address with a node record and then, once that is accepted, a solicited
// printer record. Every record stays on an LU 6.2 session, so the exchange
// needs no SSCP-PU (non-session) NMVT.
func (c *SessionController) psidRecord(inner printer.LU4PIU) error {
	ack := inner.Response && inner.RH == [3]byte{0x8b, 0x80, 0} && bytes.Equal(inner.RU, []byte{0x41, 3, 0x8d})
	switch {
	case ack && c.psid == psidAwaitNodeAck:
		c.psid = psidAwaitPrinterAck
		psid := c.printerPSID(c.psidProcedure)
		ru, err := psid.EncodeNMVT()
		if err != nil {
			return err
		}
		return c.sendControllerGDS([3]byte{0x03, 0x90, 0x20}, printer.LU4PIU{Session: printer.LU4PhysicalSession, RH: [3]byte{0x0b, 0x80, 0}, RU: ru})
	case ack && c.psid == psidAwaitPrinterAck:
		// IBM i now binds the device session; nothing else is needed.
		c.psid = psidDone
		c.event(EventEstablished)
		return nil
	case inner.Response:
		c.ignoreBytes("SS-PU response", inner.RU)
		return nil
	}
	if inner.Session != printer.LU4PhysicalSession || len(inner.RU) != 17 ||
		!bytes.Equal(inner.RU[:5], []byte{0x41, 3, 0x8d, 0, 0}) ||
		!bytes.Equal(inner.RU[7:], []byte{0, 0, 9, 0x80, 0x90, 2, 0x83, 3, 0x85, 1}) {
		c.ignoreBytes("SS-PU request", inner.RU)
		return nil
	}
	c.psidProcedure = uint16(inner.RU[5])<<8 | uint16(inner.RU[6])
	response, err := printer.PositiveLU4Response(inner, []byte{0x41, 3, 0x8d})
	if err != nil {
		return err
	}
	// Keep the turn: the positive response opens an outer chain and the node
	// record closes it with change direction.
	if err := c.sendControllerGDS([3]byte{0x02, 0x91, 0}, response); err != nil {
		return err
	}
	ru := c.nodePSIDRU(c.psidProcedure)
	c.psid = psidAwaitNodeAck
	return c.sendControllerGDS([3]byte{0x01, 0x91, 0x20}, printer.LU4PIU{Session: printer.LU4PhysicalSession, RH: [3]byte{0x0b, 0x80, 0}, RU: ru})
}

// maintenanceStatistics answers REQMS (X'410304'), which IBM i sends on
// the controller's SS-PU address when the 5494 controller description is
// varied off. The 5494 Functions Reference (SC30-3533, "REQMS" and
// "RECFMS") documents the reply: a positive response, then RECFMS
// (X'410384') echoing the CNM header with the solicitation bit set, the 5494
// node identification (block number X'073') and, for type 4, X'FF'
// followed by the nonzero statistical counters and the error log. This
// controller has neither counters nor log entries. Type 1 (test frames)
// reports zero counts. Other types are not 5494 functions.
func (c *SessionController) maintenanceStatistics(inner printer.LU4PIU) error {
	kind := inner.RU[7] & 0x3f
	if inner.Session != printer.LU4PhysicalSession || (kind != 1 && kind != 4) {
		c.ignoreBytes("REQMS", inner.RU)
		return nil
	}
	response, err := printer.PositiveLU4Response(inner, inner.RU[:3])
	if err != nil {
		return err
	}
	recfms := append([]byte{0x41, 3, 0x84}, inner.RU[3:7]...)
	recfms = append(recfms, 0x80|kind, 0x07, 0x30, 0, 0, 0, 0)
	if kind == 4 {
		recfms = append(recfms, 0xff)
	} else {
		recfms = append(recfms, 0, 0, 0, 0)
	}
	// As with the PSID reply: the response opens an outer chain and the
	// RECFMS closes it, giving the turn back.
	if err := c.sendControllerGDS([3]byte{0x02, 0x91, 0}, response); err != nil {
		return err
	}
	return c.sendControllerGDS([3]byte{0x01, 0x91, 0x20}, printer.LU4PIU{Session: printer.LU4PhysicalSession, RH: [3]byte{0x0b, 0x80, 0}, RU: recfms})
}

func (c *SessionController) dateTime() [6]byte {
	now := c.cfg.Now()
	return [6]byte{byte(now.Year() % 100), byte(now.Month()), byte(now.Day()),
		byte(now.Hour()), byte(now.Minute()), byte(now.Second())}
}

// printerPSID describes an IBM 3812 model 001, which IBM i auto-configures
// as a *RMT 3812-1 printer at address 01 under the 5494 controller.
func (c *SessionController) printerPSID(procedure uint16) printer.ReplyPSID {
	return printer.ReplyPSID{
		ProcedureID: procedure, Solicited: procedure != 0,
		Address: PrinterAddress, Station: PrinterAddress % 7, Port: PrinterAddress / 7,
		VPD: printer.HardwarePSID{
			MachineType: [4]byte{0xf3, 0xf8, 0xf1, 0xf2},
			Model:       [3]byte{0xf0, 0xf0, 0xf1},
			Plant:       [2]byte{0xf0, 0xf0},
			Serial:      [7]byte{0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf1},
		},
		DateTime: c.dateTime(),
	}
}

// nodePSIDRU is the VG15 node Reply PSID: hardware 5494 model 002, the
// fixed 03 20 node status, and a ten-byte date/time subvector.
func (c *SessionController) nodePSIDRU(procedure uint16) []byte {
	ru := []byte{0x41, 3, 0x8d,
		0, 0, byte(procedure >> 8), byte(procedure), 0x80,
		0, 0x31, 0, 0x90, 0x23, 0x10, 0, 0x20, 0x11, 1, 0x13,
		0, 0x12, 0xf5, 0xf4, 0xf9, 0xf4,
		0xf0, 0xf0, 0xf2, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
		0xf0, 0xf0, 0xf0, 0xf1, 0x0a, 0x0b, 3, 0x20, 0, 0, 0xf0,
		0xf0, 0, 0,
		0x0a, 0x01, 0x08, 0x10}
	dt := c.dateTime()
	return append(ru, dt[:]...)
}

// LU 7 station 56 setup replies, copied from the 5494 VG03 templates.
var (
	displayQuery       = []byte{4, 0xf3, 0, 5, 0xd8, 0x20, 2}
	displayQueryReply  = []byte{0, 0, 0x88, 0, 0x17, 0xd8, 0x21, 2, 0, 0x12, 1, 1, 0, 0x0e, 2, 1, 0, 0x0a, 3, 3, 3, 0x10, 0, 4, 0x40, 0xff}
	displayState       = []byte{4, 0xf3, 0, 0x17, 0xd8, 0x21, 0x10, 0, 0x12, 1, 1, 0, 0x0e, 2, 1, 0, 0x0a, 3, 3, 3, 0x10, 0, 4, 0x40, 0xff}
	displayStateReply  = []byte{0, 0, 0x88, 0, 5, 0xd8, 0x20, 0x10}
	displayWSFPrefix   = []byte{4, 0xf3, 3, 0x18, 0xd8, 0x22, 2}
	displayWSFReply    = []byte{0, 0, 0x88, 0, 5, 0xd8, 0x22, 0x10}
	continuationNotice = []byte{0, 5, 0xd8, 0x23, 2}
)

// displayWSFChainBytes is the length of the chained D822/02 structured
// field V5R4 sends to station 56.
const displayWSFChainBytes = 794

func (c *SessionController) displayRecord(inner printer.LU4PIU) error {
	if inner.Response || len(inner.RU) == 0 {
		c.ignoreBytes("station 56 record", inner.RU)
		return nil
	}
	chain := inner.RH[0] & 3
	var ru []byte
	query := false
	switch {
	case inner.Session == printer.LU4PrintSession && c.displayWSFBytes != 0:
		if c.displayWSFBytes += len(inner.RU); c.displayWSFBytes > displayWSFChainBytes {
			return fmt.Errorf("%w: station 56 structured field exceeds %d bytes", ErrProtocol, displayWSFChainBytes)
		}
		if chain != 1 {
			return nil
		}
		if c.displayWSFBytes != displayWSFChainBytes {
			return fmt.Errorf("%w: station 56 structured field length %d", ErrProtocol, c.displayWSFBytes)
		}
		c.displayWSFBytes = 0
		ru, query = displayWSFReply, true
	case inner.Session == printer.LU4PrintSession && chain == 2 && bytes.HasPrefix(inner.RU, displayWSFPrefix):
		// VG0F notices the first fragment with a D823/02 record.
		c.displayWSFBytes = len(inner.RU)
		c.sendController([3]byte{0x03, 0x91, 0x20}, continuationNotice)
		return nil
	case inner.Session == printer.LU4PrintSession && chain == 3 && len(inner.RU) >= 7 &&
		bytes.Equal(inner.RU[4:7], []byte{0xd8, 0x22, 2}) && int(inner.RU[2])<<8|int(inner.RU[3]) == len(inner.RU)-2:
		ru, query = displayWSFReply, true
	case inner.Session == printer.LU4SystemSession && inner.RU[0] == 0x0d:
		var err error
		if ru, err = printer.ACTLUResponseRU(inner.RU); err != nil {
			return err
		}
		ru[5] = 0x80 // LU 7 display: type bits 10 in the ACTLU status byte
	case inner.Session == printer.LU4SystemSession && bytes.Equal(inner.RU, []byte{0x0e}):
		ru = []byte{0x0e}
	case inner.Session == printer.LU4PrintSession && inner.RU[0] == 0x31 && len(inner.RU) == 26 && inner.RU[14] == 7:
		ru = inner.RU
	case inner.Session == printer.LU4PrintSession && inner.RU[0] == 0x32 && len(inner.RU) == 2:
		ru = inner.RU
	case inner.Session == printer.LU4PrintSession && bytes.Equal(inner.RU, displayQuery):
		ru, query = displayQueryReply, true
	case inner.Session == printer.LU4PrintSession && bytes.Equal(inner.RU, displayState):
		ru, query = displayStateReply, true
	default:
		c.ignoreBytes("station 56 request", inner.RU)
		return nil
	}
	var reply printer.LU4PIU
	if query {
		// Query replies are new requests that return the turn to the host.
		reply = printer.LU4PIU{Address: inner.Address, Session: inner.Session, RH: [3]byte{0x03, 0x80, 0x20}, RU: ru}
	} else {
		var err error
		if reply, err = printer.PositiveLU4Response(inner, ru); err != nil {
			return err
		}
	}
	return c.sendControllerGDS([3]byte{0x03, 0x91, 0x20}, reply)
}

// printerRecord handles one inner FID3 PIU for the printer station.
func (c *SessionController) printerRecord(s Session, u Unit, inner printer.LU4PIU) error {
	if inner.Address != PrinterAddress || inner.Response {
		return fmt.Errorf("%w: printer record for station %d", ErrProtocol, inner.Address)
	}
	if c.device.Phase() != printer.DeviceBound || inner.Expedited {
		return c.printerControl(s, u, inner)
	}
	return c.printerData(s, u, inner)
}

// printerControl answers ACTLU, the LU 4 BIND, UNBIND and DACTLU.
func (c *SessionController) printerControl(s Session, u Unit, inner printer.LU4PIU) error {
	encoded, err := inner.Encode()
	if err != nil {
		return err
	}
	if c.inChain || c.fileBytes != 0 || c.refusing {
		// UNBIND or DACTLU ends the host's file; it is not complete.
		c.discardFile()
	}
	// Session control resets inner pacing: an IPR owed to the old LU 4
	// session must not be sent on its successor.
	c.owedIPR = nil
	responseBytes, err := c.device.Prepare(encoded)
	if err != nil {
		return err
	}
	response, err := printer.ParseLU4PIU(responseBytes)
	if err != nil {
		return err
	}
	if err := c.sendDeviceGDS(s, u, response); err != nil {
		return err
	}
	return c.device.MarkSent(responseBytes)
}

// printerData appends one SCS chain element to the current file. Each
// element is durable before any response, pacing response, or continuation
// can acknowledge it. The host closes a file with a last-in-chain request
// for definite response; its positive response follows the commit.
//
// A file the spool refuses (ErrFileRefused) is discarded and answered with
// a negative response (SenseFileRefused) as soon as the host passes the
// outer turn; the rest of that file is discarded as it arrives. IBM i, the
// chain sender, owns the recovery: it ends the chain with CANCEL and holds
// the spool file.
func (c *SessionController) printerData(s Session, u Unit, inner printer.LU4PIU) error {
	if inner.Session == printer.LU4PrintSession && inner.RH[0]&0xe0 == 0x40 && inner.RH[0]&3 == 3 &&
		len(inner.RU) == 1 && inner.RU[0] == 0x83 {
		return c.printerCancel(s, u, inner)
	}
	chain := inner.RH[0] & 3
	first, last := chain&2 != 0, chain&1 != 0
	if inner.Session != printer.LU4PrintSession || inner.RH[0]&0xe0 != 0 || len(inner.RU) == 0 ||
		first == c.inChain || (last && inner.RH[1]&0xa0 == 0) {
		return fmt.Errorf("%w: printer chain RH %x", ErrProtocol, inner.RH)
	}
	if !c.refusing {
		if len(inner.RU) > c.cfg.MaxFileBytes-c.fileBytes {
			return fmt.Errorf("%w: printer file exceeds %d bytes", ErrProtocol, c.cfg.MaxFileBytes)
		}
		if err := c.cfg.Spool.Append(inner.RU); err != nil {
			if !errors.Is(err, ErrFileRefused) {
				return err
			}
			c.refuseFile(inner, err)
		} else {
			c.fileBytes += len(inner.RU)
		}
	}
	c.inChain = !last
	// The host paces the inner LU 4 session separately from the outer
	// session. A definite response piggybacks the pacing indicator; any
	// other paced request needs a FID3 IPR, which waits for the host to
	// pass the outer turn (change direction).
	if printer.NeedsIsolatedPacingResponse(inner) {
		owed := inner
		c.owedIPR = &owed
	}
	turn := u.RH[2]&0x20 != 0
	if c.refusing {
		return c.refusingData(s, u, inner, turn, last)
	}
	if c.owedIPR != nil && turn && (!last || inner.RH[1]&0x10 != 0) {
		ipr, err := printer.IsolatedPacingResponse(*c.owedIPR)
		if err != nil {
			return err
		}
		c.owedIPR = nil
		if err := c.sendDeviceGDS(s, u, ipr); err != nil {
			return err
		}
		if !last {
			return nil
		}
	}
	if !last {
		if turn {
			// Hand the turn back mid-chain so the host keeps sending.
			c.sendDevice(s, u, [3]byte{0x03, 0x91, 0x20}, continuationNotice)
		}
		return nil
	}
	if printer.EndsPrintFile(inner) {
		if err := c.cfg.Spool.Commit(); err != nil {
			if !errors.Is(err, ErrFileRefused) {
				return err
			}
			c.refuseFile(inner, err)
			c.refusing = false
			return c.sendNegative(s, u, inner)
		}
		c.fileBytes = 0
		c.files++
	}
	if inner.RH[1]&0x10 != 0 {
		return nil // exception response only
	}
	response, err := printer.PositiveLU4Response(inner, nil)
	if err != nil {
		return err
	}
	return c.sendDeviceGDS(s, u, response)
}

// refuseFile drops the current file after the spool refused it.
func (c *SessionController) refuseFile(inner printer.LU4PIU, err error) {
	c.cfg.Notef("5494 controller refused printer file: %v; IBM i gets sense %08X", err, SenseFileRefused)
	owed := c.owedIPR
	c.discardFile()
	c.owedIPR = owed
	c.refusing, c.negativeOwed, c.refusedRequest = true, true, inner
}

// refusingData follows one element of a refused file. The negative
// response goes out with the first turn the host passes, or at the end of
// a chain; after it, the host still gets its pacing responses and turns,
// and a chain end that asks for a definite response is refused again.
func (c *SessionController) refusingData(s Session, u Unit, inner printer.LU4PIU, turn, last bool) error {
	if last && printer.EndsPrintFile(inner) {
		c.refusing = false
	}
	definite := last && inner.RH[1]&0x80 != 0 && inner.RH[1]&0x10 == 0
	if c.negativeOwed && (turn || last) || definite {
		return c.sendNegative(s, u, inner)
	}
	if c.owedIPR != nil && turn {
		ipr, err := printer.IsolatedPacingResponse(*c.owedIPR)
		if err != nil {
			return err
		}
		c.owedIPR = nil
		return c.sendDeviceGDS(s, u, ipr)
	}
	if turn && !last {
		c.sendDevice(s, u, [3]byte{0x03, 0x91, 0x20}, continuationNotice)
	}
	return nil
}

// sendNegative answers the refused file with SenseFileRefused, on the
// current request when it takes a response, otherwise on the refused one.
// An owed pacing response rides on it.
func (c *SessionController) sendNegative(s Session, u Unit, inner printer.LU4PIU) error {
	request := inner
	if request.RH[1]&0xa0 == 0 {
		request = c.refusedRequest
	}
	pacing := c.owedIPR != nil || request.RH[1]&0x01 != 0
	response, err := printer.NegativeLU4Response(request, SenseFileRefused, pacing)
	if err != nil {
		return err
	}
	c.owedIPR, c.negativeOwed = nil, false
	return c.sendDeviceGDS(s, u, response)
}

// printerCancel ends the host's current chain: IBM i sends CANCEL after a
// negative response to an element of an unfinished chain. The partial
// file is dropped; a definite-response CANCEL gets its positive response.
func (c *SessionController) printerCancel(s Session, u Unit, inner printer.LU4PIU) error {
	if c.inChain || c.fileBytes != 0 {
		c.cfg.Logf("5494 controller dropped a printer file the host cancelled")
	}
	c.discardFile()
	if inner.RH[1]&0x80 == 0 || inner.RH[1]&0x10 != 0 {
		return nil
	}
	response, err := printer.PositiveLU4Response(inner, inner.RU[:1])
	if err != nil {
		return err
	}
	return c.sendDeviceGDS(s, u, response)
}
