// Package aping is an APING requester: the source side of IBM's APPC echo
// test, as VFYAPPCCNN runs it. It allocates a conversation to the
// partner's APINGD transaction program, exchanges the version records
// (which name the partner's operating system), sends one echo record and
// ends the conversation. The package is a carrier-independent
// lu62.Machine; the caller supplies the sessions.
package aping

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/text/encoding/charmap"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// ErrAPING reports a failed APING.
var ErrAPING = errors.New("APING failed")

// Config describes one APING.
type Config struct {
	// LocalLU and PartnerLU are fully qualified (NETID.NAME).
	LocalLU, PartnerLU string
	// CP names the local node in FQPCIDs; it defaults to LocalLU.
	CP string
	// SystemType is the operating system name sent in the version
	// record, at most eight characters; it defaults to "SNUSNU".
	SystemType string
	// EchoBytes is the payload of the one echo record; zero sends none.
	EchoBytes int
	// SkipCNOS starts with the blank-mode BIND: session limits for the
	// mode are already in place between the two LUs.
	SkipCNOS bool
	// Timeout bounds the time from Start to the echo; it defaults to 60s.
	Timeout time.Duration
	Rand    io.Reader
	Now     func() time.Time
}

// Result is the outcome of an APING.
type Result struct {
	// Err is nil when APINGD answered the version record (and the echo,
	// when one was sent).
	Err error
	// Sense is the partner's sense data when it refused the session or
	// the conversation.
	Sense uint32
	// SystemType is the partner's operating system as its version record
	// names it, for example "OS/400"; empty when the record names none
	// (z/OS VTAM's APINGD).
	SystemType string
	// Version is the partner APINGD's version and release, for example
	// "2.43" (VTAM shows 2R33 as "PARTNER TP VERSION 2R33").
	Version string
	// Allocate is the time from Start to the version response; Echo the
	// round trip of the echo record.
	Allocate, Echo time.Duration
	// Reached reports that the partner answered at all, even if only to
	// refuse the session or the Attach: it is up, whether or not it runs
	// APINGD.
	Reached bool
}

type phase uint8

const (
	phaseCNOS    phase = iota + 1 // SNASVCMG session and CNOS
	phaseBind                     // blank-mode BIND sent
	phaseVersion                  // Attach and version record sent
	phaseEcho                     // echo record sent
	phaseEnding                   // conversation over: BIS and UNBIND
	phaseDone                     // all sessions ended
)

const (
	sessionSNASVCMG = 1
	sessionUser     = 2
	endTimeout      = 30 * time.Second
	blankModeCOS    = "#CONNECT"
)

// tpAPINGD is the transaction program name APINGD in EBCDIC.
var tpAPINGD = []byte{0xc1, 0xd7, 0xc9, 0xd5, 0xc7, 0xc4}

// Source runs one APING. It implements lu62.Machine.
type Source struct {
	cfg      Config
	phase    phase
	cnos     *lu62.SourceCNOS
	cnosOpen bool
	userBind lu62.Unit
	hs       *lu62.HalfSession
	conv     *lu62.Conversation
	started  time.Time
	echoSent time.Time
	ending   time.Time
	echo     []byte
	records  [][]byte
	result   Result
	finished bool // result is final
	erp      bool // sense X'0846' seen: the partner's FMH-7 follows
	// deallocating: the CEB with confirmation is sent, its response due.
	deallocating bool
	out          []lu62.Output
}

// NewSource checks cfg; Start begins the APING.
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
	if cfg.SystemType == "" {
		cfg.SystemType = "SNUSNU"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if !qualified(cfg.LocalLU) || !qualified(cfg.PartnerLU) || !qualified(cfg.CP) ||
		len(cfg.SystemType) > 8 || cfg.EchoBytes < 0 || cfg.EchoBytes > 32763 {
		return nil, fmt.Errorf("%w: invalid configuration", ErrAPING)
	}
	return &Source{cfg: cfg}, nil
}

func qualified(name string) bool {
	netID, lu, ok := strings.Cut(name, ".")
	return ok && netID != "" && lu != "" && len(netID) <= 8 && len(lu) <= 8
}

// Result returns the outcome once Finished reports true.
func (s *Source) Result() Result { return s.result }

// Finished reports that the outcome is known; the sessions may still be
// ending (Done).
func (s *Source) Finished() bool { return s.finished }

// Done reports that every session has ended.
func (s *Source) Done() bool { return s.phase == phaseDone }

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
		return nil, ErrAPING
	}
	s.started = s.cfg.Now()
	if s.cfg.SkipCNOS {
		return s.bindUser()
	}
	var pcid [8]byte
	copy(pcid[:], s.random(8))
	cnos, bind, err := lu62.NewSourceCNOS(lu62.Session{Initiator: lu62.LocalInitiated, Number: sessionSNASVCMG}, lu62.SourceCNOSParams{
		LocalLU: s.cfg.LocalLU, PartnerLU: s.cfg.PartnerLU, PCID: pcid, Instance: s.instance(),
		Profile: lu62.ProfileAS400, MaxRU: 0x86, Window: 7, PCIDCP: s.cfg.CP, COS: blankModeCOS, TPF: 4,
		CNOS: lu62.CNOS{Service: 2, SessionLimit: 8, SourceWinners: 4, TargetWinners: 4, ModeWidth: 8},
	})
	if err != nil {
		return nil, err
	}
	s.cnos, s.cnosOpen, s.phase = cnos, true, phaseCNOS
	s.emit(sessionSNASVCMG, &lu62.Open{LocalLU: s.cfg.LocalLU, PartnerLU: s.cfg.PartnerLU, Mode: "SNASVCMG"}, bind)
	return s.take(), nil
}

func (s *Source) bindUser() ([]lu62.Output, error) {
	var pcid [8]byte
	copy(pcid[:], s.random(8))
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileAS400, PLU: s.cfg.LocalLU, SLU: s.cfg.PartnerLU,
		MaxRU: 0xc7, Window: 3, Instance: s.instance(), PCID: pcid, PCIDCP: s.cfg.CP, COS: blankModeCOS})
	if err != nil {
		return nil, err
	}
	s.userBind, s.phase = bind, phaseBind
	s.emit(sessionUser, &lu62.Open{LocalLU: s.cfg.LocalLU, PartnerLU: s.cfg.PartnerLU, Mode: ""}, bind.Clone())
	return s.take(), nil
}

// Receive takes one unit of one of the source's sessions.
func (s *Source) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if session.Initiator != lu62.LocalInitiated {
		return nil, fmt.Errorf("%w: partner session %s", ErrAPING, session)
	}
	if !s.finished {
		s.result.Reached = true
	}
	switch session.Number {
	case sessionSNASVCMG:
		return s.receiveCNOS(u)
	case sessionUser:
		s.receiveUser(u)
		s.collect()
		s.checkDone()
		return s.take(), nil
	}
	return nil, fmt.Errorf("%w: unknown session %s", ErrAPING, session)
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
		s.fail(fmt.Errorf("%w: CNOS: %v", ErrAPING, err), lu62.UnbindSense(u))
		s.unbindAll()
		s.checkDone()
		return s.take(), nil
	case s.cnos.Phase() == lu62.SourceDone:
		s.cnosOpen = false
		s.cnos = nil
	}
	if s.phase == phaseCNOS && (s.cnos == nil || s.cnos.Phase() == lu62.SourceAwaitUnbindResponse) {
		outs := s.take()
		more, err := s.bindUser()
		return append(outs, more...), err
	}
	s.checkDone()
	return s.take(), nil
}

func (s *Source) receiveUser(u lu62.Unit) {
	if s.phase == phaseBind {
		if u.IsUnbindRequest() {
			// An extended BIND is refused with UNBIND (Peer Protocols
			// 3.5.11.2): answer it; the session never started.
			s.emit(sessionUser, nil, lu62.UnbindResponse(u))
			s.fail(fmt.Errorf("%w: %s refused the session with UNBIND, sense %08x", ErrAPING, s.cfg.PartnerLU, lu62.UnbindSense(u)), lu62.UnbindSense(u))
			s.unbindAll()
			return
		}
		if !u.IsBindResponse() {
			return
		}
		if u.Negative() {
			s.fail(fmt.Errorf("%w: %s refused the session, sense %08x", ErrAPING, s.cfg.PartnerLU, sense(u.RU)), sense(u.RU))
			s.unbindAll()
			return
		}
		hs, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: sessionUser}, true, s.userBind, u)
		if err != nil {
			s.abort(err)
			return
		}
		s.hs, s.conv = hs, lu62.NewConversation(hs)
		if err := s.allocate(); err != nil {
			s.abort(err)
		}
		return
	}
	if s.conv == nil {
		return
	}
	events, err := s.conv.Receive(u)
	if err != nil {
		s.abort(err)
		return
	}
	for _, e := range events {
		if err := s.event(e); err != nil {
			s.abort(err)
			return
		}
	}
	// The positive response to the CEB that asked for confirmation ends
	// the bracket: BIS may go now.
	if s.deallocating && s.conv != nil && !u.IsRequest() && !u.IsPacingResponse() && !u.Negative() {
		s.deallocating = false
		s.end()
	}
}

// allocate sends the Attach and the version record and passes the turn.
func (s *Source) allocate() error {
	if err := s.conv.Attach(s.fmh5()); err != nil {
		return err
	}
	if err := s.conv.Send(VersionRecord(s.cfg.SystemType)); err != nil {
		return err
	}
	if err := s.conv.Flush(lu62.FlushTurn, false); err != nil {
		return err
	}
	s.phase = phaseVersion
	return nil
}

// fmh5 is the Attach IBM i's APING sends: mapped conversation, sync level
// confirm, TP APINGD, no access security, the LUW identifier of the
// source LU and a conversation correlator.
func (s *Source) fmh5() []byte {
	lu := ebcdic(s.cfg.LocalLU)
	f := []byte{0, 5, 0x02, 0xff, 0x00, 3, 0xd1, 0x00, 0x40, byte(len(tpAPINGD))}
	f = append(f, tpAPINGD...)
	f = append(f, 0) // no access security
	f = append(f, byte(1+len(lu)+8), byte(len(lu)))
	f = append(f, lu...)
	f = append(f, s.random(6)...)
	f = append(f, 0, 1)
	f = append(f, 8)
	f = append(f, s.random(8)...)
	f[0] = byte(len(f))
	return f
}

func (s *Source) event(e lu62.ConversationEvent) error {
	switch e.Kind {
	case lu62.EventRecord:
		// Between an "ERP message forthcoming" and its FMH-7, and the
		// Error Log GDS after an FMH-7, records are not APINGD's.
		if s.erp || s.finished || lu62.IsErrorLog(e.Record) {
			return nil
		}
		s.records = append(s.records, e.Record)
	case lu62.EventConfirm:
		s.conv.Confirmed(e.Request)
	case lu62.EventTurn:
		records := s.records
		s.records = nil
		return s.turn(records)
	case lu62.EventSignal:
	case lu62.EventEnd:
		if !s.finished {
			s.fail(fmt.Errorf("%w: APINGD on %s ended the conversation", ErrAPING, s.cfg.PartnerLU), 0)
		}
		s.end()
	case lu62.EventBIS:
		s.phase = phaseEnding
		s.conv.BIS()
		if s.conv.BISComplete() {
			s.hs.Unbind()
		}
	case lu62.EventError, lu62.EventNegative:
		if lu62.ERPForthcoming(e.Sense) && !s.finished {
			s.erp = true // the reason follows in an FMH-7
			return nil
		}
		s.erp = false
		s.fail(fmt.Errorf("%w: %s refused APINGD, sense %08x", ErrAPING, s.cfg.PartnerLU, e.Sense), e.Sense)
		s.unbindAll()
	case lu62.EventUnbound:
		s.hs, s.conv = nil, nil
		if !s.finished {
			s.fail(fmt.Errorf("%w: %s ended the session", ErrAPING, s.cfg.PartnerLU), 0)
		}
		s.phase = phaseEnding
	}
	return nil
}

// turn handles the records APINGD sent with the turn: the version
// response, then the echo.
func (s *Source) turn(records [][]byte) error {
	now := s.cfg.Now()
	switch s.phase {
	case phaseVersion:
		if len(records) != 1 {
			return fmt.Errorf("%w: %d records for the version response", ErrAPING, len(records))
		}
		v, err := ParseVersion(records[0])
		if err != nil {
			return err
		}
		s.result.SystemType, s.result.Version, s.result.Allocate = v.SystemType, v.Version, now.Sub(s.started)
		if s.cfg.EchoBytes == 0 {
			s.finish()
			return nil
		}
		s.echo = echoRecord(s.random(s.cfg.EchoBytes))
		if err := s.conv.Send(s.echo); err != nil {
			return err
		}
		s.echoSent, s.phase = now, phaseEcho
		return s.conv.Flush(lu62.FlushTurn, false)
	case phaseEcho:
		if !bytes.Equal(bytes.Join(records, nil), s.echo) {
			return fmt.Errorf("%w: the echo differs from the record sent", ErrAPING)
		}
		s.result.Echo = now.Sub(s.echoSent)
		s.finish()
		return nil
	}
	return fmt.Errorf("%w: unexpected turn", ErrAPING)
}

// finish records success and deallocates: end of bracket with CONFIRM.
// The bracket ends with the partner's positive response; BIS follows it
// (receiveUser), and the UNBIND the partner's BIS.
func (s *Source) finish() {
	s.finished = true
	if err := s.conv.Flush(lu62.FlushEnd, true); err != nil {
		s.unbindAll()
		return
	}
	s.deallocating = true
}

func (s *Source) end() {
	s.phase = phaseEnding
	if s.ending.IsZero() {
		s.ending = s.cfg.Now()
	}
	if s.conv != nil {
		s.conv.BIS()
		if s.conv.BISComplete() {
			s.hs.Unbind()
		}
	}
}

// Close abandons the APING.
func (s *Source) Close() []lu62.Output {
	if s.phase == phaseDone {
		return nil
	}
	s.fail(fmt.Errorf("%w: cancelled", ErrAPING), 0)
	s.unbindAll()
	s.collect()
	s.checkDone()
	return s.take()
}

func (s *Source) abort(err error) {
	s.fail(err, 0)
	s.unbindAll()
}

func (s *Source) fail(err error, sense uint32) {
	if s.phase != phaseEnding && s.phase != phaseDone {
		s.phase = phaseEnding
		s.ending = s.cfg.Now()
	}
	if s.finished {
		return
	}
	s.finished = true
	s.result.Err, s.result.Sense = err, sense
}

func (s *Source) unbindAll() {
	if s.hs != nil && !s.hs.Closed() {
		s.hs.Unbind()
	}
	if s.cnos != nil && s.cnosOpen {
		s.cnosOpen = false
		if fq := s.cnos.FQPCID(); fq != nil {
			s.emit(sessionSNASVCMG, nil, lu62.UnbindRequest(fq))
		}
	}
	s.phase = phaseEnding
	if s.ending.IsZero() {
		s.ending = s.cfg.Now()
	}
}

func (s *Source) collect() {
	if s.hs == nil {
		return
	}
	for _, u := range s.hs.Take() {
		s.emit(sessionUser, nil, u)
	}
}

func (s *Source) checkDone() {
	if s.phase == phaseEnding && s.hs == nil && !s.cnosOpen {
		s.phase = phaseDone
	}
}

// SessionEnded reports that a session's carrier ended without UNBIND.
func (s *Source) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	switch session.Number {
	case sessionSNASVCMG:
		s.cnosOpen = false
		if s.phase == phaseCNOS {
			s.fail(fmt.Errorf("%w: the SNASVCMG session to %s ended", ErrAPING, s.cfg.PartnerLU), 0)
		}
		s.cnos = nil
	case sessionUser:
		s.hs, s.conv = nil, nil
		if !s.finished {
			s.fail(fmt.Errorf("%w: the session to %s ended", ErrAPING, s.cfg.PartnerLU), 0)
		}
		if s.cnosOpen {
			s.unbindAll()
		}
		s.phase = phaseEnding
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
	s.fail(fmt.Errorf("%w: %s cannot be reached", ErrAPING, s.cfg.PartnerLU), 0)
	s.unbindAll()
	s.checkDone()
	return s.take(), nil
}

// Tick enforces the timeouts.
func (s *Source) Tick() ([]lu62.Output, error) {
	now := s.cfg.Now()
	switch {
	case s.phase >= phaseCNOS && s.phase <= phaseEcho && now.Sub(s.started) >= s.cfg.Timeout:
		s.fail(fmt.Errorf("%w: %s did not answer", ErrAPING, s.cfg.PartnerLU), 0)
		s.unbindAll()
		s.collect()
	case s.phase == phaseEnding && !s.ending.IsZero() && now.Sub(s.ending) >= endTimeout:
		s.hs, s.conv, s.cnos, s.cnosOpen = nil, nil, nil, false
		s.phase = phaseDone
	}
	return s.take(), nil
}

// versionPrefix is the GDS identifier X'12FF' and the version fields of
// the records IBM i's APING and APINGD exchange.
var versionPrefix = []byte{0x12, 0xff, 0x01, 0x02, 0x2b, 0x02}

// VersionRecord is the requester's version record: the local system type
// in EBCDIC, ended by a NUL, as IBM i's APING sends it.
func VersionRecord(systemType string) []byte {
	r := []byte{0, 0}
	r = append(r, versionPrefix...)
	r = append(r, ebcdic(systemType)...)
	r = append(r, 0)
	binary.BigEndian.PutUint16(r, uint16(len(r)))
	return r
}

// Version is what an APINGD version record says.
type Version struct {
	// Version is "major.minor", empty when the record is too short.
	Version string
	// SystemType is the partner's system type, empty when absent.
	SystemType string
}

// ParseVersion reads APINGD's version record: its length (counting
// itself), X'12FF', then a format byte (X'01'), the version and release
// (IBM i X'02' X'2B', APING 2.43; z/OS VTAM X'02' X'21', 2R33), a byte
// IBM i sets to X'02' and the system type. Only the length and X'12FF'
// are required: z/OS VTAM answers with the seven-byte record
// 00 07 12 FF 01 02 21, version but no system type. IBM i sends the
// system type in ASCII; text that is not printable ASCII is read as
// EBCDIC.
func ParseVersion(record []byte) (Version, error) {
	if len(record) < 4 || int(binary.BigEndian.Uint16(record)) != len(record) ||
		!bytes.Equal(record[2:4], versionPrefix[:2]) {
		return Version{}, fmt.Errorf("%w: invalid version response", ErrAPING)
	}
	var v Version
	if len(record) >= 7 {
		v.Version = fmt.Sprintf("%d.%d", record[5], record[6])
	}
	if len(record) > len(versionPrefix)+2 {
		v.SystemType = systemTypeText(bytes.TrimRight(record[len(versionPrefix)+2:], "\x00"))
	}
	return v, nil
}

// ParseVersionResponse returns the system type of APINGD's version
// record (ParseVersion).
func ParseVersionResponse(record []byte) (string, error) {
	v, err := ParseVersion(record)
	return v.SystemType, err
}

// systemTypeText decodes a system type to printable text of at most 16
// characters.
func systemTypeText(raw []byte) string {
	if len(raw) > 16 {
		raw = raw[:16]
	}
	ascii := true
	for _, b := range raw {
		if b < 0x20 || b > 0x7e {
			ascii = false
			break
		}
	}
	var out strings.Builder
	for _, b := range raw {
		r := rune(b)
		if !ascii {
			r = charmap.CodePage037.DecodeByte(b)
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		out.WriteRune(r)
	}
	return strings.TrimSpace(out.String())
}

func echoRecord(payload []byte) []byte {
	r := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(r, uint16(len(r)))
	r[2], r[3] = 0x12, 0xff
	copy(r[4:], payload)
	return r
}

func ebcdic(s string) []byte {
	out := make([]byte, len(s))
	for i := range len(s) {
		b, ok := charmap.CodePage037.EncodeRune(rune(s[i]))
		if !ok {
			b = 0x6f // '?'
		}
		out[i] = b
	}
	return out
}

func sense(ru []byte) uint32 {
	if len(ru) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(ru)
}
