package tn5250

// Telnet commands (RFC 854, RFC 885).
const (
	tcSE   = 240
	tcNOP  = 241
	tcSB   = 250
	tcWILL = 251
	tcWONT = 252
	tcDO   = 253
	tcDONT = 254
	tcIAC  = 255
	tcEOR  = 239
)

// Telnet options.
const (
	optBinary  = 0  // RFC 856
	optSGA     = 3  // RFC 858
	optTType   = 24 // RFC 1091
	optEOR     = 25 // RFC 885
	optNewEnv  = 39 // RFC 1572
	maxSBBytes = 4096
)

type eventKind uint8

const (
	evNone      eventKind = iota
	evData                // one data byte (IAC IAC already undone)
	evEOR                 // IAC EOR
	evOption              // IAC WILL/WONT/DO/DONT opt
	evSB                  // IAC SB opt ... IAC SE
	evSBTooLong           // subnegotiation longer than maxSBBytes
)

type event struct {
	kind eventKind
	b    byte // data byte, or command for evOption
	opt  byte
	sb   []byte // valid until the next feed call
}

type parseState uint8

const (
	psData parseState = iota
	psIAC
	psOption
	psSBOpt
	psSB
	psSBIAC
)

// parser is a byte-at-a-time Telnet stream parser. Its state survives
// read timeouts, so an interrupted read can resume.
type parser struct {
	st       parseState
	cmd      byte
	sbOpt    byte
	sb       []byte
	overflow bool
}

func (p *parser) feed(b byte) event {
	switch p.st {
	case psData:
		if b == tcIAC {
			p.st = psIAC
			return event{}
		}
		return event{kind: evData, b: b}
	case psIAC:
		p.st = psData
		switch b {
		case tcIAC:
			return event{kind: evData, b: tcIAC}
		case tcEOR:
			return event{kind: evEOR}
		case tcWILL, tcWONT, tcDO, tcDONT:
			p.cmd = b
			p.st = psOption
		case tcSB:
			p.st = psSBOpt
		}
		// NOP, GA, AYT, stray SE and the rest are ignored.
		return event{}
	case psOption:
		p.st = psData
		return event{kind: evOption, b: p.cmd, opt: b}
	case psSBOpt:
		p.sbOpt = b
		p.sb = p.sb[:0]
		p.overflow = false
		p.st = psSB
		return event{}
	case psSB:
		if b == tcIAC {
			p.st = psSBIAC
			return event{}
		}
		p.sbAppend(b)
		return event{}
	case psSBIAC:
		switch b {
		case tcSE:
			p.st = psData
			if p.overflow {
				p.wipe()
				return event{kind: evSBTooLong, opt: p.sbOpt}
			}
			return event{kind: evSB, opt: p.sbOpt, sb: p.sb}
		case tcIAC:
			p.st = psSB
			p.sbAppend(tcIAC)
		default:
			// Not valid inside SB; keep the byte so a sloppy client still
			// gets its subnegotiation ended by the next IAC SE.
			p.st = psSB
		}
		return event{}
	}
	p.st = psData
	return event{}
}

func (p *parser) sbAppend(b byte) {
	if len(p.sb) >= maxSBBytes {
		p.overflow = true
		return
	}
	p.sb = append(p.sb, b)
}

// wipe zeroes the subnegotiation buffer (it may hold NEW-ENVIRON secrets).
func (p *parser) wipe() {
	clear(p.sb[:cap(p.sb)])
	p.sb = p.sb[:0]
}
