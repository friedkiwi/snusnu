package server

import (
	"fmt"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// How long probe results count. The reachability task runs every five
// minutes and APING hourly by default; a result older than this is not
// shown as current.
const (
	reachFresh = 20 * time.Minute
	apingFresh = 3 * time.Hour
)

// nodeStateView is a directory entry's status as the pages show it.
type nodeStateView struct {
	// State is "up", "down" or "unknown"; Label its text and Class the
	// badge's Bootstrap class.
	State, Label, Class string
	// Detail explains the state in a sentence.
	Detail string
	// SystemType is what the entry's APINGD last reported, if anything.
	SystemType string
}

// nodeState derives the status of a directory entry from its probe
// results at now: up when its CP answered the last reachability probe or
// the entry answered an APING recently, down when its CP did not answer
// and no later APING contradicts that, otherwise unknown. Any answer to
// an APING counts, a refusal included: not every system runs APINGD, and
// one that refuses it is still up. A failed APING alone never makes an
// entry down. The concentrator's own entries are always up.
func nodeState(x store.Export, service bool, now time.Time) nodeStateView {
	st := x.Status
	v := nodeStateView{State: "unknown", Label: "Unknown", Class: "text-bg-secondary", SystemType: st.SystemType}
	if service {
		v.State, v.Label, v.Class, v.Detail = "up", "Up", "text-bg-success", "Part of this concentrator."
		return v
	}
	age := func(unix int64) time.Duration { return now.Sub(time.Unix(unix, 0)) }
	reachCurrent := st.ReachCheckedAt != 0 && age(st.ReachCheckedAt) < reachFresh
	answered := st.APINGReachedAt
	if st.APINGOKAt > answered {
		answered = st.APINGOKAt
	}
	apingCurrent := answered != 0 && age(answered) < apingFresh
	switch {
	case reachCurrent && st.Up():
		v.State, v.Label, v.Class = "up", "Up", "text-bg-success"
		how := "answered an LLC TEST"
		if st.Reach == store.ReachLink {
			how = "had an active link"
		}
		v.Detail = fmt.Sprintf("The control point %s %s ago.", how, ago(age(st.ReachCheckedAt)))
	case apingCurrent && (!reachCurrent || age(answered) < age(st.ReachCheckedAt)):
		v.State, v.Label, v.Class = "up", "Up", "text-bg-success"
		if answered == st.APINGOKAt {
			v.Detail = fmt.Sprintf("Answered APING %s ago.", ago(age(answered)))
		} else {
			v.Detail = fmt.Sprintf("Answered %s ago, without running APINGD.", ago(age(answered)))
		}
	case reachCurrent && st.Reach == store.ReachNoAnswer:
		v.State, v.Label, v.Class = "down", "Down", "text-bg-danger"
		v.Detail = fmt.Sprintf("The control point has not answered since %s.", time.Unix(st.ReachChangedAt, 0).UTC().Format("2006-01-02 15:04 UTC"))
	default:
		v.Detail = "Not probed yet, or its router cannot probe it."
	}
	return v
}

// ago is a duration in whole minutes, hours or days.
func ago(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return "1 minute"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
}
