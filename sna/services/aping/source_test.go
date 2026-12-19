package aping

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/apingd"
)

// The captured V4R4 records (docs/test-vectors/aping-v4r4.md).
func TestVersionRecordsMatchCapture(t *testing.T) {
	if got := hex.EncodeToString(VersionRecord("OS/400")); got != "000f12ff01022b02d6e261f4f0f000" {
		t.Fatalf("version record %s", got)
	}
	response, _ := hex.DecodeString("000e12ff01022b024f532f343030")
	if got, err := ParseVersionResponse(response); err != nil || got != "OS/400" {
		t.Fatalf("system type %q, %v", got, err)
	}
	// An EBCDIC system type is decoded as such.
	if got, err := ParseVersionResponse(VersionRecord("OS/400")); err != nil || got != "OS/400" {
		t.Fatalf("EBCDIC system type %q, %v", got, err)
	}
	// z/OS VTAM's APINGD answers with version 2R33 and no system type;
	// a bare X'12FF' record is a version record too.
	vtam, _ := hex.DecodeString("000712ff010221")
	if v, err := ParseVersion(vtam); err != nil || v.Version != "2.33" || v.SystemType != "" {
		t.Fatalf("VTAM version record: %+v %v", v, err)
	}
	if v, err := ParseVersion(response); err != nil || v.Version != "2.43" || v.SystemType != "OS/400" {
		t.Fatalf("IBM i version record: %+v %v", v, err)
	}
	if v, err := ParseVersion([]byte{0, 4, 0x12, 0xff}); err != nil || v != (Version{}) {
		t.Fatalf("bare version record: %+v %v", v, err)
	}
	for _, bad := range []string{"", "0003120000", "000f12ff01022b02d6e261f4f0f0", "000e12fe01022b024f532f343030"} {
		b, _ := hex.DecodeString(bad)
		if _, err := ParseVersionResponse(b); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestAttachNamesAPINGD(t *testing.T) {
	s, err := NewSource(Config{LocalLU: "SNUSNU.PING", PartnerLU: "SOLNET.SNAB"})
	if err != nil {
		t.Fatal(err)
	}
	f := s.fmh5()
	a, err := lu62.ParseAttach(f)
	if err != nil || a.TPName != "APINGD" || a.PIP {
		t.Fatalf("attach %x: %+v %v", f, a, err)
	}
	// The same layout as the captured V4R4 Attach, from SOLNET.SNAB.
	s.cfg.LocalLU = "SOLNET.SNAB"
	f = s.fmh5()
	want, _ := hex.DecodeString("2f0502ff0003d1004006c1d7c9d5c7c400140be2d6d3d5c5e34be2d5c1c2")
	if len(f) != 0x2f || !bytes.Equal(f[:len(want)], want) || !bytes.Equal(f[len(want)+6:len(want)+9], []byte{0, 1, 8}) {
		t.Fatalf("attach %x", f)
	}
}

// partner is an APINGD target built from the same pieces as the
// concentrator's SNUSNU.PING responder.
type partner struct {
	t       *testing.T
	localLU string
	refuse  uint32 // sense for refusing the user BIND
	// rejectTP refuses the Attach: -RSP(X'0846') to the request that
	// passes the turn, then an FMH-7 with this sense and CEB.
	rejectTP uint32
	sessions map[uint32]*partnerSession
}

type partnerSession struct {
	hs      *lu62.HalfSession
	conv    *lu62.Conversation
	cnos    *lu62.TargetCNOS
	app     *apingd.Conversation
	records [][]byte
}

func fid2(u lu62.Unit) []byte {
	format := byte(0x2e)
	if u.Expedited {
		format = 0x2f
	}
	return append([]byte{format, 0, 1, 2, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]}, u.RU...)
}

func (p *partner) receive(number uint32, u lu62.Unit) []lu62.Unit {
	t := p.t
	if u.IsBindRequest() {
		b, err := lu62.ParseBind(fid2(u))
		if err != nil {
			t.Fatal(err)
		}
		session := lu62.Session{Initiator: lu62.PartnerInitiated, Number: number}
		if b.Mode == "SNASVCMG" {
			cnos, rsp, err := lu62.NewTargetCNOS(session, u, lu62.TargetCNOSParams{PartnerLU: b.PLU, LocalLU: p.localLU,
				ReceiveWindow: 3, KeepProfile: true, Accept: lu62.CNOSLimit("", 8)})
			if err != nil {
				t.Fatal(err)
			}
			p.sessions[number] = &partnerSession{hs: cnos.HalfSession(), conv: cnos.Conversation(), cnos: cnos}
			return []lu62.Unit{rsp}
		}
		if p.refuse != 0 {
			s := p.refuse
			return []lu62.Unit{{Expedited: true, SNF: u.SNF, RH: [3]byte{0xeb, 0x90, 0}, RU: []byte{byte(s >> 24), byte(s >> 16), byte(s >> 8), byte(s), 0x31}}}
		}
		response, err := lu62.CandidateStandaloneUserResponse(fid2(u), b.PLU, p.localLU, 3)
		if err != nil {
			t.Fatal(err)
		}
		rsp, err := lu62.ParseReducedUnit(response[4:], true)
		if err != nil {
			t.Fatal(err)
		}
		hs, err := lu62.NewHalfSession(session, false, u, rsp)
		if err != nil {
			t.Fatal(err)
		}
		conv := lu62.NewConversation(hs)
		conv.SetForm(lu62.ConversationForm{BISReply: true})
		p.sessions[number] = &partnerSession{hs: hs, conv: conv}
		return []lu62.Unit{rsp}
	}
	ps := p.sessions[number]
	if ps == nil {
		return nil
	}
	if ps.cnos != nil {
		if err := ps.cnos.Receive(u); err != nil {
			t.Fatal(err)
		}
		return ps.hs.Take()
	}
	events, err := ps.conv.Receive(u)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventAttach:
			a, err := lu62.ParseAttach(e.Attach)
			if err != nil || a.TPName != "APINGD" {
				t.Fatalf("attach %x", e.Attach)
			}
			ps.app, _ = apingd.NewConversation(testPeer, "OS/400")
		case lu62.EventRecord:
			ps.records = append(ps.records, e.Record)
		case lu62.EventTurn:
			if p.rejectTP != 0 {
				if err := ps.conv.Reject(&u, p.rejectTP); err != nil {
					t.Fatal(err)
				}
				continue
			}
			ru := bytes.Join(ps.records, nil)
			ps.records = nil
			var reply [][]byte
			if v, err := ps.app.Version(ru); err == nil {
				reply = [][]byte{v}
			} else if reply, err = ps.app.Data(ru, true); err != nil {
				t.Fatal(err)
			}
			for _, r := range reply {
				if err := ps.conv.Send(r); err != nil {
					t.Fatal(err)
				}
			}
			if err := ps.conv.Flush(lu62.FlushTurn, false); err != nil {
				t.Fatal(err)
			}
		case lu62.EventConfirm:
			ps.conv.Confirmed(e.Request)
		}
	}
	return ps.hs.Take()
}

// run passes units between the source and the partner until both are
// quiet.
func run(t *testing.T, s *Source, p *partner, outs []lu62.Output) {
	t.Helper()
	type hop struct {
		toPartner bool
		number    uint32
		unit      lu62.Unit
	}
	var queue []hop
	push := func(outs []lu62.Output, err error) {
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range outs {
			queue = append(queue, hop{true, o.Session.Number, o.Unit})
		}
	}
	push(outs, nil)
	for n := 0; len(queue) != 0; n++ {
		if n > 200 {
			t.Fatal("no end")
		}
		h := queue[0]
		queue = queue[1:]
		if h.toPartner {
			for _, u := range p.receive(h.number, h.unit) {
				queue = append(queue, hop{false, h.number, u})
			}
			continue
		}
		push(s.Receive(lu62.Session{Initiator: lu62.LocalInitiated, Number: h.number}, h.unit))
	}
}

func TestSourceLearnsSystemType(t *testing.T) {
	for _, skip := range []bool{false, true} {
		clock := time.Unix(0, 0)
		s, err := NewSource(Config{LocalLU: "SNUSNU.PING", PartnerLU: "SOLNET.SNAB", EchoBytes: 16, SkipCNOS: skip,
			Now: func() time.Time { clock = clock.Add(time.Millisecond); return clock }})
		if err != nil {
			t.Fatal(err)
		}
		p := &partner{t: t, localLU: "SOLNET.SNAB", sessions: map[uint32]*partnerSession{}}
		outs, err := s.Start()
		if err != nil {
			t.Fatal(err)
		}
		run(t, s, p, outs)
		r := s.Result()
		if !s.Finished() || r.Err != nil || !r.Reached || r.SystemType != "OS/400" || r.Allocate <= 0 || r.Echo <= 0 {
			t.Fatalf("skip=%v: result %+v", skip, r)
		}
		if !s.Done() {
			t.Fatalf("skip=%v: sessions still open, phase %d", skip, s.phase)
		}
	}
}

func TestSourceReportsRefusal(t *testing.T) {
	s, _ := NewSource(Config{LocalLU: "SNUSNU.PING", PartnerLU: "SOLNET.SNAB", SkipCNOS: true})
	p := &partner{t: t, localLU: "SOLNET.SNAB", refuse: 0x08060000, sessions: map[uint32]*partnerSession{}}
	outs, _ := s.Start()
	run(t, s, p, outs)
	r := s.Result()
	if !errors.Is(r.Err, ErrAPING) || r.Sense != 0x08060000 || !r.Reached || !s.Done() {
		t.Fatalf("result %+v, done %v", r, s.Done())
	}
}

// A partner that refuses APINGD with -RSP(X'0846'), "ERP message
// forthcoming", then sends the reason in an FMH-7: the FMH-7's sense is
// the result.
func TestSourceWaitsForTheFMH7AfterERPForthcoming(t *testing.T) {
	s, _ := NewSource(Config{LocalLU: "SNUSNU.PING", PartnerLU: "SOLNET.SNAB", SkipCNOS: true})
	p := &partner{t: t, localLU: "SOLNET.SNAB", rejectTP: 0x10086021, sessions: map[uint32]*partnerSession{}}
	outs, _ := s.Start()
	run(t, s, p, outs)
	r := s.Result()
	if !errors.Is(r.Err, ErrAPING) || r.Sense != 0x10086021 || !s.Done() {
		t.Fatalf("result %+v, done %v", r, s.Done())
	}
	if !lu62.IsErrorLog([]byte{0, 4, 0x12, 0xe1}) || lu62.IsErrorLog([]byte{0, 4, 0x12, 0xff}) {
		t.Fatal("IsErrorLog")
	}
}

func TestSourceTimesOutAndFailsOpen(t *testing.T) {
	clock := time.Unix(0, 0)
	s, _ := NewSource(Config{LocalLU: "SNUSNU.PING", PartnerLU: "SOLNET.SNAB", Now: func() time.Time { return clock }})
	if _, err := s.Start(); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(61 * time.Second)
	if _, err := s.Tick(); err != nil {
		t.Fatal(err)
	}
	if r := s.Result(); !s.Finished() || r.Err == nil || r.Reached {
		t.Fatalf("result %+v", r)
	}
	clock = clock.Add(31 * time.Second)
	s.Tick()
	if !s.Done() {
		t.Fatal("not done after the end timeout")
	}

	s, _ = NewSource(Config{LocalLU: "SNUSNU.PING", PartnerLU: "SOLNET.SNAB"})
	s.Start()
	s.OpenFailed(lu62.Session{Initiator: lu62.LocalInitiated, Number: sessionSNASVCMG})
	if r := s.Result(); r.Err == nil || !s.Done() {
		t.Fatalf("open failure: %+v done %v", r, s.Done())
	}
}

var testPeer = sna.Peer{Principal: "test", NetID: "SNUSNU", CP: "SVC", LU: "PING"}
