package server

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
)

// printerDeviceSession is the script session IBM i binds for the printer device,
// and the step of its BIND: the first host BIND after the source BIND.
func printerDeviceSession(t *testing.T, script *sessionScript) (session, bind int) {
	t.Helper()
	for i := sourceBindStep(t, script) + 1; i < len(script.steps); i++ {
		s := script.steps[i]
		if script.sessions[s.in.session].partner && s.in.unit.IsBindRequest() {
			return s.in.session, i
		}
	}
	t.Fatal("script lacks the device BIND")
	return 0, 0
}

// runFiltered delivers the given steps' inputs and checks their outputs on
// the sessions keep selects.
func (c *sessionCarrier) runFiltered(script *sessionScript, clock *atomic.Int64, steps []int, keep func(int) bool) {
	c.t.Helper()
	for _, i := range steps {
		s := script.steps[i]
		clock.Store(s.at.Unix())
		session := script.sessions[s.in.session]
		_, started := c.circuits[s.in.session]
		if !started && session.partner {
			c.open(s.in.session, session.target)
		}
		if _, ok := c.circuits[s.in.session]; !ok {
			c.t.Fatalf("step %d: no circuit for session %d", i, s.in.session)
		}
		c.send(s.in.session, sessionEventFor(s.in.unit, session.partner, !started))
		var out []scriptUnit
		for _, o := range s.out {
			if keep(o.session) {
				out = append(out, o)
			}
		}
		c.expect(fmt.Sprintf("step %d (%v)", i, s.in.unit), script, out)
	}
}

func controllerCount(a *App, owner string) int {
	s := a.printerService
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for key := range s.controllers {
		if key.owner == owner {
			n++
		}
	}
	return n
}

// hostRebindsThenResume plays IBM i re-binding the device session on its
// own (its mode stays started after a lost link, so no SNASVCMG session or
// CNOS comes first) and printing a file on it; then the pending resume
// becomes due and the same controller starts its SNASVCMG and QRMTWSC
// sessions, as a 5494 at power on, without disturbing the device session.
// backedOff says the recovery backoff had grown before the resume: it
// stands until the resumed conversation is proven.
func hostRebindsThenResume(t *testing.T, a *App, r *testLURouter, script *sessionScript, clock *atomic.Int64, backedOff bool, tick func()) {
	t.Helper()
	device, bind := printerDeviceSession(t, script)
	var deviceSteps, otherSteps []int
	for i := sourceBindStep(t, script) + 1; i < len(script.steps); i++ {
		if script.steps[i].in.session == device {
			deviceSteps = append(deviceSteps, i)
		} else if i < bind || script.sessions[script.steps[i].in.session].partner == false {
			otherSteps = append(otherSteps, i)
		}
	}
	carrier := newSessionCarrier(t, a, r)
	carrier.runFiltered(script, clock, deviceSteps, func(s int) bool { return s == device })
	jobs := waitPrintJobs(t, a, r.owner, 1)
	if len(jobs) != 1 || jobs[0].ByteCount != 571 {
		t.Fatalf("jobs on the re-bound device session: %+v", jobs)
	}
	ctl := a.printerControllerFor(r.owner)
	if ctl == nil || controllerCount(a, r.owner) != 1 {
		t.Fatal("not exactly one controller")
	}
	tick()
	if got := a.printerControllerFor(r.owner); got != ctl || controllerCount(a, r.owner) != 1 {
		t.Fatal("the resume started another controller")
	}
	k := sourceBindStep(t, script)
	var local []scriptUnit
	for _, o := range script.steps[k].out {
		if !script.sessions[o.session].partner {
			local = append(local, o)
		}
	}
	carrier.expect("resume", script, local)
	carrier.runFiltered(script, clock, otherSteps, func(s int) bool { return s != device })
	// The last input, IBM i's acknowledgement of the printer PSID, has no
	// answer to wait for.
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		ctl.mu.Lock()
		established, files, phase := ctl.established, ctl.controller.Files(), ctl.controller.Phase()
		_, deviceUp := ctl.sessions[rws.Session{Initiator: rws.PartnerInitiated, Number: 1}]
		ctl.mu.Unlock()
		if established && files == 1 && phase == rws.ControllerActive && deviceUp {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("merged controller: established=%t files=%d phase=%s device=%t", established, files, phase, deviceUp)
		}
	}
	// The file was printed before the controller's Attach, so the
	// conversation is proven, and the backoff restarts, only once it has
	// lasted a minute.
	if rec, ok := recoveryFor(a, r.owner); !ok || !rec.next.IsZero() || backedOff != (rec.delay != 0) {
		t.Fatalf("recovery after merging: %+v %t", rec, ok)
	}
	clock.Add(int64(2 * time.Minute / time.Second))
	a.printerService.tickControllers()
	if rec, ok := recoveryFor(a, r.owner); !ok || rec.delay != 0 || !rec.next.IsZero() {
		t.Fatalf("recovery after a proven conversation: %+v %t", rec, ok)
	}
	if controllerCount(a, r.owner) != 1 {
		t.Fatal("more than one controller")
	}
}

// The concentrator restarts and IBM i binds the device session again by
// itself before the remembered controller's resume is due, even before
// the first tick loads it.
func TestPrinterSessionHostRebindBeforeResumeAfterRestart(t *testing.T) {
	for _, loadFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("loaded=%t", loadFirst), func(t *testing.T) {
			b, r, script, clock := restartedWithRememberedController(t)
			if loadFirst {
				b.printerService.tickControllers()
			}
			hostRebindsThenResume(t, b, r, script, clock, false, func() {
				b.printerService.tickControllers() // loads, if not yet
				clock.Add(int64((printerRecoveryFirst + time.Second) / time.Second))
				b.printerService.tickControllers()
			})
		})
	}
}

// restartedWithRememberedController establishes a controller, ends the
// concentrator and starts a new one on the same database, to which IBM
// i's router reconnects.
func restartedWithRememberedController(t *testing.T) (*App, *testLURouter, *sessionScript, *atomic.Int64) {
	t.Helper()
	driver, dsn := testdb.Target(t)
	a, url, clock := startSessionPrinterAt(t, driver, dsn)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	established(t, a, r, script, clock)
	r.conn.Close()
	waitControllerGone(t, a, r.owner)
	b, urlB, clockB := startSessionPrinterAt(t, driver, dsn)
	minimalSessionScript(t, b)
	clockB.Store(script.steps[sourceBindStep(t, script)].at.Unix())
	r = reconnectTestLURouter(t, b, urlB, r)
	return b, r, script, clockB
}

// The resume is first: its SNASVCMG open is out when IBM i's own device
// BIND arrives. The one controller serves both and prints.
func TestPrinterSessionResumeBeforeHostRebindAfterRestart(t *testing.T) {
	b, r, script, clock := restartedWithRememberedController(t)
	b.printerService.tickControllers()
	clock.Add(int64((printerRecoveryFirst + time.Second) / time.Second))
	b.printerService.tickControllers()
	ctl := b.printerControllerFor(r.owner)
	if ctl == nil {
		t.Fatal("not resumed")
	}
	k := sourceBindStep(t, script)
	device, bind := printerDeviceSession(t, script)
	carrier := newSessionCarrier(t, b, r)
	var local []scriptUnit
	for _, o := range script.steps[k].out {
		if !script.sessions[o.session].partner {
			local = append(local, o)
		}
	}
	carrier.expect("resume", script, local)
	// IBM i's device BIND and Attach overtake the resumed exchange.
	early := []int{bind, bind + 1}
	if script.steps[bind+1].in.session != device {
		t.Fatal("device Attach does not follow its BIND")
	}
	carrier.runFiltered(script, clock, early, func(s int) bool { return s == device })
	var rest []int
	for i := k + 1; i < len(script.steps); i++ {
		if i != bind && i != bind+1 {
			rest = append(rest, i)
		}
	}
	carrier.runFiltered(script, clock, rest, func(int) bool { return true })
	jobs := waitPrintJobs(t, b, r.owner, 1)
	if len(jobs) != 1 || jobs[0].ByteCount != 571 {
		t.Fatalf("jobs: %+v", jobs)
	}
	if got := b.printerControllerFor(r.owner); got != ctl || controllerCount(b, r.owner) != 1 {
		t.Fatal("not the one resumed controller")
	}
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	if !ctl.established || ctl.controller.Files() != 1 {
		t.Fatalf("established=%t files=%d", ctl.established, ctl.controller.Files())
	}
}

// IBM i's router connection drops and comes back (no restart); IBM i binds
// the device session again by itself before the attempt the router's
// advertisement scheduled.
func TestPrinterSessionHostRebindBeforeResumeAfterRouterDrop(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	established(t, a, r, script, clock)
	r.conn.Close()
	waitControllerGone(t, a, r.owner)
	now := time.Unix(clock.Load(), 0)
	r = reconnectTestLURouter(t, a, url, r)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if rec, _ := recoveryFor(a, r.owner); rec.reachable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("advertisement not seen")
		}
	}
	hostRebindsThenResume(t, a, r, script, clock, true, func() {
		clock.Store(now.Add(2 * printerRecoveryFirst).Unix())
		a.printerService.tickControllers()
	})
}
