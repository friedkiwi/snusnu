package passthrough

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// ErrSource reports a failed pass-through.
var ErrSource = errors.New("pass-through failed")

// Phase is the progress of a Source.
type Phase uint8

const (
	PhaseCNOS     Phase = iota + 1 // SNASVCMG session and CNOS
	PhaseBind                      // blank-mode BIND sent
	PhaseStarting                  // Attach sent, awaiting the startup response
	PhaseActive                    // 5250 records flow
	PhaseEnding                    // conversation over: BIS and UNBIND
	PhaseDone                      // all sessions ended
)

func (p Phase) String() string {
	names := [...]string{"", "cnos", "bind", "starting", "active", "ending", "done"}
	if int(p) < len(names) {
		return names[p]
	}
	return fmt.Sprintf("phase-%d", p)
}

// EventKind names what a Source tells its client.
type EventKind uint8

const (
	// EventStarted: the target assigned a virtual device (Startup).
	EventStarted EventKind = iota + 1
	// EventRecord: one 5250 record for the client (Record).
	EventRecord
	// EventEnded: the pass-through is over (Code, Err). Code is empty for
	// a normal end (ENDPASTHR or sign-off at the target).
	EventEnded
)

// Event is something for the TN5250 side.
type Event struct {
	Kind    EventKind
	Startup StartupResponse
	Record  ClientRecord
	Code    string
	Err     error
}

// Config describes one pass-through.
type Config struct {
	// LocalLU and PartnerLU are fully qualified: the gateway LU and the
	// target IBM i's LU.
	LocalLU, PartnerLU string
	// CP names the gateway's node in FQPCIDs; it defaults to LocalLU.
	CP string
	// Device, Type and Model describe the client display (Startup).
	Device, Type, Model string
	// SkipCNOS starts with the blank-mode BIND: session limits for the
	// mode are already in place between the two LUs.
	SkipCNOS bool
	// BackLevel binds as a System/36 does (lu62.BuildBackLevelBind):
	// unqualified names, no FQPCID or class of service. A System/36
	// target (SSP) needs it.
	BackLevel bool
	Rand      io.Reader
	Now       func() time.Time
	Logf      func(format string, args ...any)
}

const (
	sessionSNASVCMG = 1
	sessionUser     = 2
	// startTimeout bounds the time from Start to the startup response.
	startTimeout = 90 * time.Second
	// endTimeout bounds BIS and UNBIND once the conversation is over.
	endTimeout = 30 * time.Second
)

// blankModeCOS is the class of service IBM i names for the blank mode.
const blankModeCOS = "#CONNECT"

// Source is the source side of one pass-through: a carrier-independent
// state machine over two locally initiated LU 6.2 sessions (SNASVCMG for
// CNOS, then one blank-mode session for the conversation). It implements
// lu62.Machine; the client side calls Client and Close and drains Events.
type Source struct {
	cfg       Config
	s36       *s36Fields // a System/36 target's input fields (BackLevel)
	phase     Phase
	cnos      *lu62.SourceCNOS
	cnosOpen  bool
	userBind  lu62.Unit
	hs        *lu62.HalfSession
	conv      *lu62.Conversation
	started   time.Time
	ending    time.Time
	startup   StartupResponse
	queue     [][]byte // client records waiting for the turn
	confirm   []bool
	ack       byte // opcode of a target record to answer when the turn comes
	signalled bool // RequestToSend sent, turn not yet received
	closing   bool // the client went away
	endCode   string
	endErr    error
	ended     bool // EventEnded queued
	erp       bool // sense X'0846' seen: the target's FMH-7 follows
	events    []Event

	out []lu62.Output
}

// NewSource checks cfg; Start begins the pass-through.
func NewSource(cfg Config) (*Source, error) {
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CP == "" {
		cfg.CP = cfg.LocalLU
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if _, err := StartupRecord(Startup{Device: cfg.Device, Type: cfg.Type, Model: cfg.Model, Location: location(cfg.LocalLU)}); err != nil {
		return nil, err
	}
	if _, err := FMH5(cfg.LocalLU, [8]byte{}); err != nil {
		return nil, err
	}
	if !strings.Contains(cfg.PartnerLU, ".") {
		return nil, ErrParams
	}
	s := &Source{cfg: cfg}
	if cfg.BackLevel {
		s.s36 = newS36Fields()
	}
	return s, nil
}

func location(lu string) string {
	if i := strings.IndexByte(lu, '.'); i >= 0 {
		return lu[i+1:]
	}
	return lu
}

func (s *Source) Phase() Phase { return s.phase }

// Startup returns the target's startup response once EventStarted is out.
func (s *Source) Startup() StartupResponse { return s.startup }

// Events returns and clears the client events.
func (s *Source) Events() []Event {
	e := s.events
	s.events = nil
	return e
}

func (s *Source) take() []lu62.Output {
	o := s.out
	s.out = nil
	return o
}

func (s *Source) emit(session uint32, open *lu62.Open, u lu62.Unit) {
	s.out = append(s.out, lu62.Output{Session: lu62.Session{Initiator: lu62.LocalInitiated, Number: session}, Open: open, Unit: u})
}

func (s *Source) random(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(s.cfg.Rand, b); err != nil {
		// crypto/rand does not fail; a test reader that runs dry gives zeros.
		clear(b)
	}
	return b
}

func (s *Source) instance() *[7]byte {
	var i [7]byte
	copy(i[:6], s.random(6))
	return &i
}

// Start opens the first session.
func (s *Source) Start() ([]lu62.Output, error) {
	if s.phase != 0 {
		return nil, ErrSource
	}
	s.started = s.cfg.Now()
	if s.cfg.SkipCNOS {
		return s.bindUser()
	}
	var pcid [8]byte
	copy(pcid[:], s.random(8))
	params := lu62.SourceCNOSParams{
		LocalLU: s.cfg.LocalLU, PartnerLU: s.cfg.PartnerLU, PCID: pcid, Instance: s.instance(),
		Profile: lu62.ProfileAS400, MaxRU: 0x86, Window: 7, PCIDCP: s.cfg.CP, COS: blankModeCOS, TPF: 4,
		CNOS: lu62.CNOS{Service: 2, SessionLimit: 8, SourceWinners: 4, TargetWinners: 4, ModeWidth: 8},
	}
	if s.cfg.BackLevel {
		bind, err := s.backLevelBind("SNASVCMG")
		if err != nil {
			return nil, err
		}
		params.Bind = &bind
	}
	cnos, bind, err := lu62.NewSourceCNOS(lu62.Session{Initiator: lu62.LocalInitiated, Number: sessionSNASVCMG}, params)
	if err != nil {
		return nil, err
	}
	s.cnos, s.cnosOpen, s.phase = cnos, true, PhaseCNOS
	s.emit(sessionSNASVCMG, &lu62.Open{LocalLU: s.cfg.LocalLU, PartnerLU: s.cfg.PartnerLU, Mode: "SNASVCMG"}, bind)
	return s.take(), nil
}

// backLevelBind is the System/36 form of the BIND for mode.
func (s *Source) backLevelBind(mode string) (lu62.Unit, error) {
	var in [2]byte
	copy(in[:], s.random(2))
	_, plu, _ := strings.Cut(s.cfg.LocalLU, ".")
	_, slu, _ := strings.Cut(s.cfg.PartnerLU, ".")
	return lu62.BuildBackLevelBind(lu62.BackLevelBindParams{PLU: plu, SLU: slu, Mode: mode, Instance: in})
}

func (s *Source) bindUser() ([]lu62.Output, error) {
	var pcid [8]byte
	copy(pcid[:], s.random(8))
	var bind lu62.Unit
	var err error
	if s.cfg.BackLevel {
		bind, err = s.backLevelBind("")
	} else {
		bind, _, err = lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileAS400, PLU: s.cfg.LocalLU, SLU: s.cfg.PartnerLU,
			MaxRU: 0xc7, Window: 3, Instance: s.instance(), PCID: pcid, PCIDCP: s.cfg.CP, COS: blankModeCOS})
	}
	if err != nil {
		return nil, err
	}
	s.userBind, s.phase = bind, PhaseBind
	s.emit(sessionUser, &lu62.Open{LocalLU: s.cfg.LocalLU, PartnerLU: s.cfg.PartnerLU, Mode: ""}, bind.Clone())
	return s.take(), nil
}

// Receive takes one unit of one of the source's sessions.
func (s *Source) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if session.Initiator != lu62.LocalInitiated {
		return nil, fmt.Errorf("%w: partner session %s", ErrSource, session)
	}
	switch session.Number {
	case sessionSNASVCMG:
		return s.receiveCNOS(u)
	case sessionUser:
		err := s.receiveUser(u)
		s.collect()
		return s.take(), err
	}
	return nil, fmt.Errorf("%w: unknown session %s", ErrSource, session)
}

func (s *Source) receiveCNOS(u lu62.Unit) ([]lu62.Output, error) {
	if s.cnos == nil {
		return nil, nil
	}
	err := s.cnos.Receive(u)
	for _, o := range s.cnos.Take() {
		s.emit(sessionSNASVCMG, nil, o)
	}
	switch {
	case err != nil:
		s.cnosOpen = s.cnos.Phase() != lu62.SourceFailed || !u.IsUnbindRequest()
		s.fail("", fmt.Errorf("%w: %v", ErrSource, err))
		return s.take(), nil
	case s.cnos.Phase() == lu62.SourceDone:
		s.cnosOpen = false
		s.cnos = nil
	}
	// As IBM i does, bind the conversation's session as soon as the
	// partner's BIS shows CNOS is complete, before the UNBIND response.
	if s.phase == PhaseCNOS && s.cnos == nil || s.phase == PhaseCNOS && s.cnos.Phase() == lu62.SourceAwaitUnbindResponse {
		outs := s.take()
		more, err := s.bindUser()
		return append(outs, more...), err
	}
	s.checkDone()
	return s.take(), nil
}

func (s *Source) receiveUser(u lu62.Unit) error {
	switch s.phase {
	case PhaseBind:
		if u.IsUnbindRequest() {
			// An extended BIND is refused with UNBIND (Peer Protocols
			// 3.5.11.2): answer it; the session never started.
			s.emit(sessionUser, nil, lu62.UnbindResponse(u))
			s.hs = nil
			s.fail("", fmt.Errorf("%w: the target refused the session with UNBIND, sense %08x", ErrSource, lu62.UnbindSense(u)))
			return nil
		}
		if !u.IsBindResponse() {
			return nil
		}
		if u.Negative() {
			s.hs = nil
			s.fail("", fmt.Errorf("%w: the target refused the session, sense %08x", ErrSource, sense(u.RU)))
			return nil
		}
		hs, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: sessionUser}, true, s.userBind, u)
		if err != nil {
			return err
		}
		s.hs, s.conv = hs, lu62.NewConversation(hs)
		startup, err := StartupRecord(Startup{Device: s.cfg.Device, Type: s.cfg.Type, Model: s.cfg.Model, Location: location(s.cfg.LocalLU)})
		if err != nil {
			return err
		}
		var luw [8]byte
		copy(luw[:6], s.random(6))
		luw[7] = 1
		fmh5, err := FMH5(s.cfg.LocalLU, luw)
		if err != nil {
			return err
		}
		if err := s.conv.Attach(fmh5); err != nil {
			return err
		}
		if err := s.conv.Send(PIP(startup)); err != nil {
			return err
		}
		if err := s.conv.Flush(lu62.FlushTurn, false); err != nil {
			return err
		}
		s.phase = PhaseStarting
		return nil
	case PhaseStarting, PhaseActive, PhaseEnding:
	default:
		return nil
	}
	if s.conv == nil {
		return nil
	}
	events, err := s.conv.Receive(u)
	if err != nil {
		s.abort(err)
		return nil
	}
	for _, e := range events {
		if err := s.conversationEvent(e); err != nil {
			s.abort(err)
			return nil
		}
	}
	return nil
}

func (s *Source) conversationEvent(e lu62.ConversationEvent) error {
	switch e.Kind {
	case lu62.EventRecord:
		// After a failure, or between an "ERP message forthcoming" and
		// its FMH-7, the target's records are not pass-through records;
		// neither is an Error Log GDS after an FMH-7.
		if s.ended || s.erp || lu62.IsErrorLog(e.Record) {
			return nil
		}
		return s.record(e.Record)
	case lu62.EventConfirm:
		s.conv.Confirmed(e.Request)
	case lu62.EventTurn:
		s.signalled = false
		if s.ack != 0 {
			s.queue = append([][]byte{dataRecord(0, 0, s.ack, nil, nil)}, s.queue...)
			s.confirm = append([]bool{false}, s.confirm...)
			s.ack = 0
		}
		return s.flushQueue()
	case lu62.EventSignal:
		// The target wants the turn: give it unless client input waits.
		if s.conv.HasTurn() && len(s.queue) == 0 {
			return s.conv.Flush(lu62.FlushTurn, false)
		}
	case lu62.EventEnd:
		if s.phase != PhaseEnding {
			s.fail(s.endCode, s.endErr)
		}
		s.conv.BIS()
	case lu62.EventBIS:
		if s.phase == PhaseEnding || !s.conv.Active() {
			s.phase = PhaseEnding
			s.conv.BIS()
			if s.conv.BISComplete() {
				s.hs.Unbind()
			}
		}
	case lu62.EventError, lu62.EventNegative:
		if lu62.ERPForthcoming(e.Sense) {
			s.erp = true // the reason follows in an FMH-7
			return nil
		}
		s.erp = false
		if s.phase == PhaseStarting {
			return fmt.Errorf("%w: the target refused pass-through, sense %08x", ErrSource, e.Sense)
		}
		s.cfg.Logf("pass-through: target reported sense %08x", e.Sense)
	case lu62.EventUnbound:
		s.hs, s.conv = nil, nil
		if s.phase != PhaseEnding {
			s.fail("", fmt.Errorf("%w: the target ended the session", ErrSource))
		}
		s.phase = PhaseEnding
		s.checkDone()
	}
	return nil
}

func (s *Source) record(r []byte) error {
	h, err := parseRecord(r)
	if err != nil {
		return err
	}
	switch h.kind {
	case TypeStartS36:
		if s.phase != PhaseStarting {
			return fmt.Errorf("%w: second startup response", ErrSource)
		}
		s.phase = PhaseActive
		s.events = append(s.events, Event{Kind: EventStarted, Startup: s.startup})
	case TypeStartOK:
		st, err := ParseStartupResponse(r)
		if err != nil {
			return err
		}
		if !st.OK() {
			s.endCode = st.Code
			s.endErr = fmt.Errorf("%w: the target refused pass-through: %s", ErrSource, describeCode(st.Code))
			return nil
		}
		if s.phase != PhaseStarting {
			return fmt.Errorf("%w: second startup response", ErrSource)
		}
		s.startup, s.phase = st, PhaseActive
		s.events = append(s.events, Event{Kind: EventStarted, Startup: st})
	case TypeEnd:
		_, code := EndRecord(r)
		s.endCode = code
		if code != "" && s.endErr == nil {
			s.endErr = fmt.Errorf("%w: %s", ErrSource, describeCode(code))
		}
	case TypeData:
		if s.phase == PhaseEnding {
			return nil // ending after an error: the rest is not shown
		}
		if s.phase != PhaseActive {
			return fmt.Errorf("%w: 5250 data before the startup response", ErrSource)
		}
		c, err := ToClient(r)
		if err != nil {
			return err
		}
		if s.s36 != nil {
			s.s36.observe(c.Data)
		}
		s.events = append(s.events, Event{Kind: EventRecord, Record: c})
		// A TN5250 client does not answer Output Only or Restore Screen
		// (RFC 4777), but the target waits for the turn: like an IBM i
		// source, answer each with an empty record of the same opcode,
		// which passes the turn back.
		// The answer goes out when the record hands over the turn.
		s.ack = 0
		if h.opcode == OpOutputOnly || h.opcode == OpRestoreScreen {
			s.ack = h.opcode
		}
	default:
		s.cfg.Logf("pass-through: ignored record type %04x", h.kind)
	}
	return nil
}

// describeCode explains the target's pass-through response codes.
func describeCode(code string) string {
	switch code {
	case "8940":
		return "8940 (no virtual device: QAUTOVRT is 0 or its limit is reached)"
	case "8907":
		return "8907 (the source ended the pass-through)"
	case "":
		return "no code"
	}
	return code
}

// Client sends one record from the TN5250 client.
func (s *Source) Client(c ClientRecord) ([]lu62.Output, error) {
	if s.phase != PhaseActive || s.closing {
		return nil, nil
	}
	r, confirm, err := FromClient(c)
	if err != nil {
		return nil, err
	}
	if s.s36 != nil && c.Flags&(FlagSRQ|FlagATN|FlagTRQ) == 0 && len(c.Data) >= 3 && c.Opcode != OpSaveScreen && c.Data[2] != 0x88 {
		r = s.s36.input(c)
	}
	s.queue = append(s.queue, r)
	s.confirm = append(s.confirm, confirm)
	if err := s.flushQueue(); err != nil {
		s.abort(err)
	}
	s.collect()
	return s.take(), nil
}

// flushQueue sends queued client records while this end has the turn: each
// passes the turn, except a System Request, which asks for a definite
// response and keeps it (the target then asks for it with SIGNAL). Without
// the turn it asks for it once.
func (s *Source) flushQueue() error {
	for len(s.queue) != 0 {
		if !s.conv.HasTurn() {
			if !s.signalled {
				s.conv.RequestToSend()
				s.signalled = true
			}
			return nil
		}
		r, confirm := s.queue[0], s.confirm[0]
		s.queue, s.confirm = s.queue[1:], s.confirm[1:]
		if err := s.conv.Send(r); err != nil {
			return err
		}
		mode := lu62.FlushTurn
		if confirm {
			mode = lu62.FlushKeep
		}
		if err := s.conv.Flush(mode, confirm); err != nil {
			return err
		}
	}
	return nil
}

// Close ends the pass-through because the client went away: with the end
// record when this end has the turn, otherwise by unbinding.
func (s *Source) Close() []lu62.Output {
	if s.closing || s.phase == PhaseDone {
		return nil
	}
	s.closing = true
	s.ended = true // the client is gone: no EventEnded
	switch {
	case s.conv != nil && s.conv.Active() && s.conv.HasTurn() && s.phase == PhaseActive:
		s.queue, s.confirm = nil, nil
		_ = s.conv.Send(sourceEndRecord(location(s.cfg.LocalLU), s.startup.VirtualDevice))
		_ = s.conv.Flush(lu62.FlushEnd, false)
		s.conv.BIS()
		s.phase = PhaseEnding
		s.ending = s.cfg.Now()
	default:
		s.unbindAll()
	}
	s.collect()
	s.checkDone()
	return s.take()
}

// abort ends the sessions after a protocol error.
func (s *Source) abort(err error) {
	s.cfg.Logf("pass-through to %s aborted: %v", s.cfg.PartnerLU, err)
	s.fail("", err)
	s.unbindAll()
}

func (s *Source) unbindAll() {
	if s.hs != nil && !s.hs.Closed() {
		s.hs.Unbind()
	}
	if s.cnos != nil && s.cnosOpen {
		s.cnosOpen = false
		if fq := s.cnosFQPCID(); fq != nil || s.cfg.BackLevel {
			s.emit(sessionSNASVCMG, nil, lu62.UnbindRequest(fq))
		}
	}
	s.phase = PhaseEnding
	if s.ending.IsZero() {
		s.ending = s.cfg.Now()
	}
}

func (s *Source) cnosFQPCID() []byte {
	if s.cnos == nil {
		return nil
	}
	return s.cnos.FQPCID()
}

// fail records why the pass-through ended and tells the client once.
func (s *Source) fail(code string, err error) {
	if s.phase != PhaseEnding && s.phase != PhaseDone {
		s.phase = PhaseEnding
		s.ending = s.cfg.Now()
	}
	if s.ended {
		return
	}
	s.ended = true
	s.events = append(s.events, Event{Kind: EventEnded, Code: code, Err: err})
}

// collect moves the half-session's queued units to the output.
func (s *Source) collect() {
	if s.hs == nil {
		return
	}
	for _, u := range s.hs.Take() {
		s.emit(sessionUser, nil, u)
	}
	if s.hs.Closed() && s.phase == PhaseEnding {
		// Wait for the UNBIND response (EventUnbound) or the timeout.
	}
}

func (s *Source) checkDone() {
	if s.phase == PhaseEnding && s.hs == nil && !s.cnosOpen && s.cnos == nil {
		s.phase = PhaseDone
	}
	if s.phase == PhaseEnding && s.hs == nil && !s.cnosOpen {
		s.phase = PhaseDone
	}
}

// SessionEnded reports that a session's carrier ended without UNBIND.
func (s *Source) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	switch session.Number {
	case sessionSNASVCMG:
		s.cnosOpen = false
		if s.phase == PhaseCNOS {
			s.fail("", fmt.Errorf("%w: the SNASVCMG session to %s ended", ErrSource, s.cfg.PartnerLU))
		}
		s.cnos = nil
	case sessionUser:
		s.hs, s.conv = nil, nil
		if s.phase != PhaseEnding && s.phase != PhaseDone {
			s.fail("", fmt.Errorf("%w: the session to %s ended", ErrSource, s.cfg.PartnerLU))
		}
		if s.cnosOpen {
			s.unbindAll()
		}
	}
	s.checkDone()
	return s.take(), nil
}

// OpenFailed reports that a session could not be opened at all.
func (s *Source) OpenFailed(session lu62.Session) ([]lu62.Output, error) {
	if session.Number == sessionSNASVCMG {
		s.cnosOpen, s.cnos = false, nil
	} else {
		s.hs, s.conv = nil, nil
	}
	s.fail("", fmt.Errorf("%w: %s cannot be reached", ErrSource, s.cfg.PartnerLU))
	s.unbindAll()
	s.checkDone()
	return s.take(), nil
}

// Tick enforces the start and end timeouts.
func (s *Source) Tick() ([]lu62.Output, error) {
	now := s.cfg.Now()
	switch {
	case s.phase >= PhaseCNOS && s.phase <= PhaseStarting && now.Sub(s.started) >= startTimeout:
		s.fail("", fmt.Errorf("%w: %s did not answer", ErrSource, s.cfg.PartnerLU))
		s.unbindAll()
		s.collect()
	case s.phase == PhaseEnding && !s.ending.IsZero() && now.Sub(s.ending) >= endTimeout:
		// The carrier closes whatever is still open.
		s.hs, s.conv, s.cnos, s.cnosOpen = nil, nil, nil, false
		s.phase = PhaseDone
	}
	return s.take(), nil
}

// Done reports that every session has ended.
func (s *Source) Done() bool { return s.phase == PhaseDone }

func sense(ru []byte) uint32 {
	if len(ru) < 4 {
		return 0
	}
	return uint32(ru[0])<<24 | uint32(ru[1])<<16 | uint32(ru[2])<<8 | uint32(ru[3])
}
