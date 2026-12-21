package server

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/dlur"
)

// The probe binds CPSVRMGR, sends REQACTPU to TP X'22F0F0F6' on its
// session, takes the DLUS's own session and records the DLUS's answer.
func TestDLUSProbeFlows(t *testing.T) {
	const vtam = "POCNET.VTAM"
	p := &dlusProbe{dlus: vtam, nodeID: 0x05de0001, owner: &appnOwner{label: "test probe"},
		deadline: time.Now().Add(time.Minute), done: make(chan struct{})}
	if err := p.openOut(); err != nil {
		t.Fatal(err)
	}
	outs := p.take()
	if len(outs) != 1 || outs[0].Open == nil || outs[0].Open.Mode != "CPSVRMGR" || !outs[0].Unit.IsBindRequest() {
		t.Fatalf("first outputs %+v", outs)
	}

	// VTAM answers SVC's BIND and reads the REQACTPU on that session.
	rsp, err := lu62.CPModeResponse(p.outBind, vtam, "CPSVRMGR")
	if err != nil {
		t.Fatal(err)
	}
	vtamOut, err := lu62.NewHalfSession(p.out, false, p.outBind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	vtamOutConv := lu62.NewConversation(vtamOut)
	outs, err = p.Receive(p.out, rsp)
	if err != nil || len(outs) == 0 {
		t.Fatalf("after RSP(BIND): %v %v", outs, err)
	}
	var attach, records []byte
	for _, o := range outs {
		events, err := vtamOutConv.Receive(o.Unit)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			switch e.Kind {
			case lu62.EventAttach:
				attach = e.Attach
			case lu62.EventRecord:
				records = append(records, e.Record...)
			}
		}
	}
	if tp, err := appn.AttachTP(attach); err != nil || !bytes.Equal(tp, dlur.TPReceiveEncap) {
		t.Fatalf("attach %X: %v", attach, err)
	}
	encaps, err := dlur.ParseAll(records)
	if err != nil || len(encaps) != 1 {
		t.Fatalf("records %X: %v", records, err)
	}
	piu, _ := dlur.ParsePIU(encaps[0].PIU)
	if piu.Describe() != "REQACTPU" {
		t.Fatalf("PIU %X", encaps[0].PIU)
	}
	if v, ok := encaps[0].Vector(dlur.CVXIDImage); !ok || !bytes.Equal(v.Data, []byte{2, 6, 0x05, 0xde, 0, 1}) {
		t.Fatalf("XID image %X", v.Data)
	}

	// VTAM binds its own CPSVRMGR session and answers on it.
	var pcid [8]byte
	pcid[0] = 9
	vbind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVRMGR, PLU: vtam, SLU: appnServerCP, Mode: "CPSVRMGR",
		PCID: pcid, COS: "SNASVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	in := lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}
	outs, err = p.Receive(in, vbind)
	if err != nil || len(outs) != 1 || !outs[0].Unit.IsBindResponse() || outs[0].Unit.Negative() {
		t.Fatalf("DLUS BIND: %+v %v", outs, err)
	}
	vtamIn, err := lu62.NewHalfSession(in, true, vbind, outs[0].Unit)
	if err != nil {
		t.Fatal(err)
	}
	vtamInConv := lu62.NewConversation(vtamIn)
	answer := dlur.Encap{
		PIU:     dlur.PIU{RH: [3]byte{0x8b, 0x80, 0}, RU: []byte{0x41, 0x02, 0x3e}}.Marshal(),
		Vectors: []dlur.Vector{{Key: dlur.CVCapabilities, Data: []byte{1, 0, 1, 0, 0, 0, 0, 0x80, 0, 0, 0, 0}}},
	}
	gds, err := answer.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := vtamInConv.Attach(appn.Attach(dlur.TPReceiveEncap, false)); err != nil {
		t.Fatal(err)
	}
	if err := vtamInConv.Send(gds); err != nil {
		t.Fatal(err)
	}
	if err := vtamInConv.Flush(lu62.FlushEnd, false); err != nil {
		t.Fatal(err)
	}
	for _, u := range vtamIn.Take() {
		if _, err := p.Receive(in, u); err != nil {
			t.Fatal(err)
		}
	}
	found := strings.Join(p.findings, "; ")
	if !strings.Contains(found, "DLUS sent +RSP(REQACTPU) (local address 0) with capabilities level 1, network node true, DLUS true, support X'80'") {
		t.Fatalf("findings: %s", found)
	}
	if p.answered.IsZero() {
		t.Fatal("answer not seen")
	}

	// After the linger the probe unbinds both sessions.
	p.answered = time.Now().Add(-dlusProbeLinger)
	outs, err = p.Tick()
	if err != nil || !p.finished {
		t.Fatalf("tick: %v finished %t", err, p.finished)
	}
	unbinds := 0
	for _, o := range outs {
		if len(o.Unit.RU) > 0 && o.Unit.RU[0] == 0x32 {
			unbinds++
		}
	}
	if unbinds != 2 {
		t.Fatalf("UNBINDs %d in %+v", unbinds, outs)
	}
	p.SessionEnded(p.out)
	p.SessionEnded(in)
	select {
	case <-p.done:
	default:
		t.Fatal("probe not done after both sessions ended")
	}
}

// A refused BIND is the finding, and the probe ends.
func TestDLUSProbeBindRefused(t *testing.T) {
	p := &dlusProbe{dlus: "POCNET.VTAM", nodeID: 0x05de0001, owner: &appnOwner{label: "test probe"},
		deadline: time.Now().Add(time.Minute), done: make(chan struct{})}
	if err := p.openOut(); err != nil {
		t.Fatal(err)
	}
	p.take()
	if _, err := p.Receive(p.out, lu62.NegativeBindResponse(p.outBind, 0x08400007)); err != nil {
		t.Fatal(err)
	}
	if !p.finished || len(p.findings) != 1 || !strings.Contains(p.findings[0], "refused sense 08400007") {
		t.Fatalf("findings %v", p.findings)
	}
	p.SessionEnded(p.out)
	select {
	case <-p.done:
	default:
		t.Fatal("probe not done")
	}
}
