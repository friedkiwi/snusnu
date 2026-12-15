package server

import (
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
)

// A remembered controller whose conversation IBM i lost twice within its
// recovery interval is not resumed before the interval has passed: a
// third loss in it would post CPA58D1 and stop the printer until an
// operator answers.
func TestResumeWaitsForTheHostRecoveryInterval(t *testing.T) {
	s := newLocalPrinterService(nil)
	now := time.Unix(10000, 0)
	key := printerControllerKey{owner: "owner", host: "SOLNET.HOST", controller: printerControllerLU}
	limit := new(rws.HostRecoveryLimit)
	limit.Lost(now.Add(-2 * time.Minute))
	until := limit.Lost(now.Add(-time.Minute))
	if until.IsZero() {
		t.Fatal("two losses did not hold")
	}
	s.limits[key] = limit
	r := &printerRecovery{lastActive: now, next: now}
	s.recovery[key] = r
	s.recoverControllers(now)
	if !r.next.Equal(until) || s.controllers[key] != nil {
		t.Fatalf("held resume: next=%s, want %s; controller=%v", r.next.Sub(now), until.Sub(now), s.controllers[key])
	}
}
