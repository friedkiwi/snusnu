package tn5250

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// qstate is the RFC 1143 state of one side of one option. Disabling is
// never requested by this server, so WANTNO is not needed.
type qstate uint8

const (
	qNo qstate = iota
	qYes
	qWantYes
)

// NEW-ENVIRON codes (RFC 1572).
const (
	envIS      = 0
	envSend    = 1
	envInfo    = 2
	envVar     = 0
	envValue   = 1
	envEsc     = 2
	envUserVar = 3

	maxTTypeTries = 8
	maxEnvString  = 256
	maxStrayBytes = 4096
)

func errorf(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrNegotiation}, args...)...)
}

// negotiate runs the server side of the option exchange:
//
//	DO NEW-ENVIRON, DO TERMINAL-TYPE
//	on WILL NEW-ENVIRON: SB NEW-ENVIRON SEND VAR USERVAR SE
//	on WILL TERMINAL-TYPE: SB TERMINAL-TYPE SEND SE (again for each
//	  unsupported type, until the client repeats itself)
//	after an accepted type: DO EOR, WILL EOR, DO BINARY, WILL BINARY
//
// It is done when the type is accepted and EOR and BINARY are on in both
// directions, after waiting up to envGrace for a requested NEW-ENVIRON reply.
func (c *Conn) negotiate(ctx context.Context) error {
	deadline := time.Now().Add(c.opts.NegotiationTimeout)
	defer c.nc.SetReadDeadline(time.Time{})

	c.request(optNewEnv)
	c.request(optTType)
	if err := c.flush(); err != nil {
		return err
	}
	var graceEnd time.Time
	stray := 0
	for {
		if c.fail != nil {
			return c.fail
		}
		if c.ready() {
			if !c.envSent || c.envDone {
				return nil
			}
			if graceEnd.IsZero() {
				graceEnd = time.Now().Add(envGrace)
			}
		}
		limit := deadline
		if !graceEnd.IsZero() && graceEnd.Before(limit) {
			limit = graceEnd
		}
		done, err := c.armRead(ctx, limit)
		if err != nil {
			return err
		}
		ev, err := c.nextEvent()
		done()
		if err != nil {
			if e := ctxErr(ctx, err); e != err {
				return e
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if !graceEnd.IsZero() && time.Now().Before(deadline) {
					return nil // proceed without NEW-ENVIRON values
				}
				return errorf("timed out (%s)", c.progress())
			}
			return err
		}
		switch ev.kind {
		case evData:
			if stray++; stray > maxStrayBytes {
				return errorf("data before negotiation finished")
			}
		case evEOR:
			c.rec = c.rec[:0]
		case evOption:
			c.handleOption(ev.b, ev.opt)
		case evSB:
			c.handleSB(ev.opt, ev.sb, false)
		case evSBTooLong:
			return errorf("subnegotiation for option %d too long", ev.opt)
		}
		if err := c.flush(); err != nil {
			return err
		}
	}
}

func (c *Conn) ready() bool {
	return c.ttypeDone &&
		c.him[optEOR] == qYes && c.us[optEOR] == qYes &&
		c.him[optBinary] == qYes && c.us[optBinary] == qYes
}

func (c *Conn) progress() string {
	return fmt.Sprintf("ttype=%v eor=%d/%d binary=%d/%d", c.ttypeDone,
		c.him[optEOR], c.us[optEOR], c.him[optBinary], c.us[optBinary])
}

// request asks the client to enable opt (DO).
func (c *Conn) request(opt byte) {
	if c.him[opt] == qNo {
		c.him[opt] = qWantYes
		c.send(tcDO, opt)
	}
}

// offer offers to enable opt on the server side (WILL).
func (c *Conn) offer(opt byte) {
	if c.us[opt] == qNo {
		c.us[opt] = qWantYes
		c.send(tcWILL, opt)
	}
}

func (c *Conn) send(cmd, opt byte) {
	c.out = append(c.out, tcIAC, cmd, opt)
}

func (c *Conn) sendSB(opt byte, payload ...byte) {
	c.out = append(c.out, tcIAC, tcSB, opt)
	c.out = append(c.out, payload...)
	c.out = append(c.out, tcIAC, tcSE)
}

func acceptHim(opt byte) bool {
	switch opt {
	case optBinary, optSGA, optTType, optEOR, optNewEnv:
		return true
	}
	return false
}

func acceptUs(opt byte) bool {
	switch opt {
	case optBinary, optSGA, optEOR:
		return true
	}
	return false
}

// essential reports whether losing opt ends 5250 transparent mode.
func essential(opt byte) bool { return opt == optBinary || opt == optEOR }

func (c *Conn) handleOption(cmd, opt byte) {
	switch cmd {
	case tcWILL:
		switch c.him[opt] {
		case qNo:
			if !acceptHim(opt) {
				c.send(tcDONT, opt)
				return
			}
			c.him[opt] = qYes
			c.send(tcDO, opt)
			c.himEnabled(opt)
		case qWantYes:
			c.him[opt] = qYes
			c.himEnabled(opt)
		}
	case tcWONT:
		switch c.him[opt] {
		case qYes:
			c.him[opt] = qNo
			c.send(tcDONT, opt)
			c.himDisabled(opt)
		case qWantYes:
			c.him[opt] = qNo
			c.himDisabled(opt)
		}
	case tcDO:
		switch c.us[opt] {
		case qNo:
			if !acceptUs(opt) {
				c.send(tcWONT, opt)
				return
			}
			c.us[opt] = qYes
			c.send(tcWILL, opt)
		case qWantYes:
			c.us[opt] = qYes
		}
	case tcDONT:
		switch c.us[opt] {
		case qYes:
			c.us[opt] = qNo
			c.send(tcWONT, opt)
			c.usDisabled(opt)
		case qWantYes:
			c.us[opt] = qNo
			c.usDisabled(opt)
		}
	}
}

func (c *Conn) himEnabled(opt byte) {
	switch opt {
	case optTType:
		if !c.ttypeDone {
			c.sendSB(optTType, 1) // SEND
		}
	case optNewEnv:
		if !c.envSent {
			c.envSent = true
			c.sendSB(optNewEnv, envSend, envVar, envUserVar)
		}
	}
}

func (c *Conn) himDisabled(opt byte) {
	switch {
	case opt == optTType && !c.ttypeDone:
		c.fail = errorf("client refuses TERMINAL-TYPE")
	case opt == optNewEnv:
		c.envDone = true
	case essential(opt):
		c.fail = errorf("client refuses option %d", opt)
	}
}

func (c *Conn) usDisabled(opt byte) {
	if essential(opt) {
		c.fail = errorf("client refuses server option %d", opt)
	}
}

func (c *Conn) handleSB(opt byte, sb []byte, late bool) {
	switch opt {
	case optTType:
		if !late {
			c.handleTType(sb)
		}
	case optNewEnv:
		if !late {
			c.handleEnv(sb)
		}
		c.p.wipe()
	}
}

func (c *Conn) handleTType(sb []byte) {
	if c.ttypeDone || len(sb) < 1 || sb[0] != 0 { // IS
		return
	}
	raw := sb[1:]
	if len(raw) > 40 {
		raw = raw[:40]
	}
	name := strings.ToUpper(strings.TrimSpace(string(raw)))
	if t, ok := LookupTerminalType(name); ok {
		t.EnvUser, t.EnvDevName = c.term.EnvUser, c.term.EnvDevName
		c.term = t
		c.ttypeDone = true
		c.request(optEOR)
		c.offer(optEOR)
		c.request(optBinary)
		c.offer(optBinary)
		return
	}
	if name == c.lastTType || c.ttypeTries >= maxTTypeTries {
		c.fail = errorf("unsupported terminal type %q", name)
		return
	}
	c.lastTType = name
	c.ttypeTries++
	c.sendSB(optTType, 1)
}

// handleEnv takes USER and DEVNAME from a NEW-ENVIRON IS or INFO reply.
// Everything else, password substitutes and seeds included, is skipped
// without being copied.
func (c *Conn) handleEnv(sb []byte) {
	if len(sb) < 1 || (sb[0] != envIS && sb[0] != envInfo) {
		return
	}
	c.envDone = true
	var name, value [maxEnvString]byte
	defer clear(value[:])
	i := 1
	for i < len(sb) {
		typ := sb[i]
		i++
		if typ == envEsc {
			i++
			continue
		}
		var nn, vn int
		var nameOK, valueOK bool
		nn, nameOK, i = envString(sb, i, name[:])
		if i < len(sb) && sb[i] == envValue {
			vn, valueOK, i = envString(sb, i+1, value[:])
		}
		if typ != envVar && typ != envUserVar || !nameOK || !valueOK {
			continue
		}
		var dst *string
		switch string(name[:nn]) {
		case "USER":
			dst = &c.term.EnvUser
		case "DEVNAME":
			dst = &c.term.EnvDevName
		default:
			continue
		}
		if v := strings.ToUpper(string(value[:vn])); validObjectName(v) {
			*dst = v
		}
	}
}

// envString copies a NEW-ENVIRON name or value starting at sb[i] into buf,
// undoing ESC. It reports ok=false if the string does not fit in buf.
func envString(sb []byte, i int, buf []byte) (n int, ok bool, next int) {
	ok = true
	for i < len(sb) {
		b := sb[i]
		if b == envEsc && i+1 < len(sb) {
			b = sb[i+1]
			i += 2
		} else if b == envVar || b == envValue || b == envUserVar || b == envEsc {
			break
		} else {
			i++
		}
		if n == len(buf) {
			ok = false
			continue
		}
		buf[n] = b
		n++
	}
	return n, ok, i
}
