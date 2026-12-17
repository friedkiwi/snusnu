package server

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/gorilla/websocket"
)

// Fixed router WebSocket protocol limits, announced in RouterWelcome.
const (
	maxWSMessage  = 64 * 1024
	maxWSCircuits = 64
	// maxInformationBytes bounds sna_information and DLC type 1 information.
	maxInformationBytes = 16 * 1024
	// maxCircuitWindow bounds allowance minus bytes sent in each direction,
	// including the initial allowance on open. The per-circuit data queue is
	// the same size, so a legal grant always fits: data beyond it means the
	// receiver granted credit it is not reading, and the circuit is reset
	// with RESET_REASON_QUEUE.
	maxCircuitWindow = 1 << 20
	// Uncredited circuit control messages (DLC type 1, link-ready, session
	// pacing credit and CircuitCredit) have their own per-circuit budget in
	// each recipient's queue.
	maxCircuitControlMessages = 8
	maxCircuitControlBytes    = 64 * 1024
	// maxCircuitDataMessages bounds queued data events per circuit, so that
	// tiny events cannot exhaust the connection's message limit.
	maxCircuitDataMessages = 1024
	// Each connection's outbound queue holds every circuit's message budgets
	// with room for route and lifecycle messages. Its byte limit is below
	// every circuit's full window: only a router that grants credit it does
	// not read can fill it, and it is then disconnected as too slow.
	maxQueuedMessages = maxWSCircuits*(maxCircuitDataMessages+maxCircuitControlMessages) + 4096
	maxQueuedBytes    = 32 << 20
	// DLC type 1 and link-ready events are also rate limited per circuit
	// direction: a token bucket refilled at this rate up to the burst.
	circuitControlRate  = 32
	circuitControlBurst = 64
	// Route snapshots are applied at most once per interval per router; a
	// faster snapshot replaces any waiting one and is applied afterwards.
	publishInterval = time.Second
	// maxBindingCandidates bounds the route references in one binding.
	maxBindingCandidates = 64
	wsPingInterval       = 5 * time.Second
	wsReadTimeout        = 15 * time.Second
	wsWriteTimeout       = 10 * time.Second
)

// WebSocket close codes the concentrator sends before closing a router
// connection. Routers treat 1008 and 4000-4999 as an administrative refusal
// and reconnect only after a long delay, so those codes are kept for
// conditions an owner must fix. Transient conditions use standard codes and
// routers reconnect promptly. The table is in docs/websocket-protocol.md.
const (
	closeAuthRevoked       = 4000                             // Credential revoked or expired, router deleted or owner not allowed.
	closePaused            = 4001                             // The owner paused the router.
	closeReplaced          = 4002                             // Another connection with the same router credential replaced this one.
	closeStaleEpoch        = websocket.CloseGoingAway         // 1001: snapshot or connection epoch no longer current.
	closeProtocolViolation = websocket.CloseProtocolError     // 1002: invalid message for the connection.
	closeInternalError     = websocket.CloseInternalServerErr // 1011: the concentrator could not serve the connection.
	closeServerDraining    = websocket.CloseServiceRestart    // 1012: concentrator shutting down or restarting.
	closeRateExceeded      = websocket.CloseTryAgainLater     // 1013: message rate limit exceeded.
	closeTooSlow           = websocket.CloseTryAgainLater     // 1013: the router stopped reading its queued messages.
)

// sessionError ends a router connection with a WebSocket close code.
type sessionError struct {
	code   int
	reason string
}

func (e *sessionError) Error() string { return e.reason }

func protocolError(reason string) error {
	return &sessionError{code: closeProtocolViolation, reason: reason}
}

// RouterLimits are the configurable per-router and per-owner limits of the
// router hub. A zero field selects its default.
type RouterLimits struct {
	// ManagedCPsPerOwner caps managed MAC addresses an owner's CP
	// advertisements can allocate, retired addresses included.
	ManagedCPsPerOwner int
	// ManagedCPAllocationsPerHour caps new managed addresses per owner per hour.
	ManagedCPAllocationsPerHour int
	// CircuitsPerPeer caps circuits, pending or active, from one source owner
	// to one target router.
	CircuitsPerPeer int
	// PendingOpensPerTarget caps opens awaiting one target router's decision.
	PendingOpensPerTarget int
	// ServiceCircuitsPerOwner caps circuits from one source owner to the
	// concentrator's own services. Each system an owner links holds
	// several (two CP-CP sessions, two or three for a 5494 printer, one
	// per session to SNUSNU.SVC or PING), so 8 was too few for an owner
	// with more than one system.
	ServiceCircuitsPerOwner int
	// CircuitIdleTimeout resets a router-to-router circuit with no event or
	// credit in either direction for this long. Negative disables it.
	// Circuits to the concentrator's services are exempt.
	CircuitIdleTimeout time.Duration
}

// DefaultRouterLimits returns the limits used for zero fields.
func DefaultRouterLimits() RouterLimits {
	return RouterLimits{
		ManagedCPsPerOwner:          store.DefaultManagedCPLimits.PerOwner,
		ManagedCPAllocationsPerHour: store.DefaultManagedCPLimits.PerHour,
		CircuitsPerPeer:             16,
		PendingOpensPerTarget:       32,
		ServiceCircuitsPerOwner:     32,
		CircuitIdleTimeout:          24 * time.Hour,
	}
}

func (l RouterLimits) withDefaults() RouterLimits {
	d := DefaultRouterLimits()
	if l.ManagedCPsPerOwner <= 0 {
		l.ManagedCPsPerOwner = d.ManagedCPsPerOwner
	}
	if l.ManagedCPAllocationsPerHour <= 0 {
		l.ManagedCPAllocationsPerHour = d.ManagedCPAllocationsPerHour
	}
	if l.CircuitsPerPeer <= 0 {
		l.CircuitsPerPeer = d.CircuitsPerPeer
	}
	if l.PendingOpensPerTarget <= 0 {
		l.PendingOpensPerTarget = d.PendingOpensPerTarget
	}
	if l.ServiceCircuitsPerOwner <= 0 {
		l.ServiceCircuitsPerOwner = d.ServiceCircuitsPerOwner
	}
	if l.CircuitIdleTimeout == 0 {
		l.CircuitIdleTimeout = d.CircuitIdleTimeout
	}
	return l
}

func (l RouterLimits) managedCP() store.ManagedCPLimits {
	return store.ManagedCPLimits{PerOwner: l.ManagedCPsPerOwner, PerHour: l.ManagedCPAllocationsPerHour}
}

// RouterLimitsFromEnv reads the router hub limits. Unset variables keep
// their defaults; an invalid value is an error.
func RouterLimitsFromEnv(getenv func(string) string) (RouterLimits, error) {
	var l RouterLimits
	counts := []struct {
		name  string
		field *int
		max   int
	}{
		{"SNUSNU_MANAGED_CP_LIMIT", &l.ManagedCPsPerOwner, 1 << 20},
		{"SNUSNU_MANAGED_CP_ALLOCATIONS_PER_HOUR", &l.ManagedCPAllocationsPerHour, 1 << 20},
		{"SNUSNU_ROUTER_CIRCUITS_PER_PEER", &l.CircuitsPerPeer, maxWSCircuits},
		{"SNUSNU_ROUTER_PENDING_OPENS", &l.PendingOpensPerTarget, maxWSCircuits},
		{"SNUSNU_SERVICE_CIRCUITS_PER_OWNER", &l.ServiceCircuitsPerOwner, maxWSCircuits},
	}
	for _, x := range counts {
		value := strings.TrimSpace(getenv(x.name))
		if value == "" {
			continue
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > x.max {
			return RouterLimits{}, fmt.Errorf("%s must be a whole number from 1 to %d", x.name, x.max)
		}
		*x.field = n
	}
	if value := strings.TrimSpace(getenv("SNUSNU_CIRCUIT_IDLE_TIMEOUT")); value != "" {
		d, err := time.ParseDuration(value)
		if err != nil || d < 0 || d > 0 && d < time.Minute {
			return RouterLimits{}, fmt.Errorf("SNUSNU_CIRCUIT_IDLE_TIMEOUT must be 0 (disabled) or a Go duration of at least 1m")
		}
		if d == 0 {
			d = -1
		}
		l.CircuitIdleTimeout = d
	}
	return l.withDefaults(), nil
}
