package tn5250

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// Defaults for Options fields left zero.
const (
	DefaultNegotiationTimeout = 20 * time.Second
	DefaultWriteTimeout       = 30 * time.Second
	DefaultMaxRecord          = 16 << 10
)

// envGrace is how long negotiation waits for a NEW-ENVIRON reply once
// everything else is agreed.
var envGrace = 2 * time.Second

// Errors returned by Conn.
var (
	ErrNegotiation    = errors.New("tn5250: telnet negotiation failed")
	ErrRecordTooLarge = errors.New("tn5250: record too large")
	ErrBadRecord      = errors.New("tn5250: malformed record")
)

// Options configures Accept.
type Options struct {
	NegotiationTimeout time.Duration // whole negotiation; default 20s
	WriteTimeout       time.Duration // each write; default 30s
	MaxRecord          int           // inbound record limit in bytes; default 16 KiB
}

func (o *Options) setDefaults() {
	if o.NegotiationTimeout <= 0 {
		o.NegotiationTimeout = DefaultNegotiationTimeout
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = DefaultWriteTimeout
	}
	if o.MaxRecord <= 0 {
		o.MaxRecord = DefaultMaxRecord
	}
}

// Conn is a negotiated TN5250 connection. ReadRecord must not be called
// concurrently with itself; WriteRecord may be called from another
// goroutine.
type Conn struct {
	nc   net.Conn
	br   *bufio.Reader
	opts Options
	term Terminal

	p   parser
	rec []byte // inbound record being assembled
	out []byte // pending negotiation output

	us, him [256]qstate

	ttypeDone  bool
	ttypeTries int
	lastTType  string
	envSent    bool
	envDone    bool
	fail       error // sticky protocol failure

	wmu sync.Mutex
}

// Accept negotiates TN5250 on nc as the server. On error nc is left open;
// the caller closes it.
func Accept(ctx context.Context, nc net.Conn, opts Options) (*Conn, error) {
	opts.setDefaults()
	c := &Conn{
		nc:   nc,
		br:   bufio.NewReaderSize(nc, 4096),
		opts: opts,
	}
	if err := c.negotiate(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// Terminal returns the negotiated display description.
func (c *Conn) Terminal() Terminal { return c.term }

// NetConn returns the underlying connection.
func (c *Conn) NetConn() net.Conn { return c.nc }

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.nc.Close() }

// ReadRecord reads the next 5250 record. Telnet commands between records are
// handled. The read ends when ctx is done or its deadline passes.
//
// ErrRecordTooLarge and negotiation errors are permanent: the stream is out
// of step and the connection should be closed. An ErrBadRecord error is for
// one record only.
func (c *Conn) ReadRecord(ctx context.Context) (Record, error) {
	if c.fail != nil {
		return Record{}, c.fail
	}
	done, err := c.armRead(ctx, time.Time{})
	if err != nil {
		return Record{}, err
	}
	defer done()
	for {
		ev, err := c.nextEvent()
		if err != nil {
			return Record{}, ctxErr(ctx, err)
		}
		switch ev.kind {
		case evData:
			if len(c.rec) >= c.opts.MaxRecord {
				c.rec = c.rec[:0]
				c.fail = ErrRecordTooLarge
				return Record{}, c.fail
			}
			c.rec = append(c.rec, ev.b)
		case evEOR:
			r, err := ParseRecord(c.rec)
			c.rec = c.rec[:0]
			return r, err
		case evOption:
			c.handleOption(ev.b, ev.opt)
		case evSB:
			c.handleSB(ev.opt, ev.sb, true)
		case evSBTooLong:
			c.fail = errorf("subnegotiation for option %d too long", ev.opt)
		}
		if err := c.flush(); err != nil {
			return Record{}, err
		}
		if c.fail != nil {
			return Record{}, c.fail
		}
	}
}

// WriteRecord sends one 5250 record.
func (c *Conn) WriteRecord(r Record) error {
	b, err := AppendRecord(nil, r)
	if err != nil {
		return err
	}
	return c.write(b)
}

// armRead sets the read deadline from ctx (or limit, whichever is earlier)
// and arranges for cancellation of ctx to interrupt the read. The returned
// func must be called when the read is over.
func (c *Conn) armRead(ctx context.Context, limit time.Time) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dl, ok := ctx.Deadline()
	if !ok || (!limit.IsZero() && limit.Before(dl)) {
		dl = limit
	}
	if err := c.nc.SetReadDeadline(dl); err != nil {
		return nil, err
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		c.nc.SetReadDeadline(time.Unix(1, 0))
		close(fired)
	})
	return func() {
		if !stop() {
			<-fired
		}
	}, nil
}

// ctxErr returns the context's error when it explains a failed read.
func ctxErr(ctx context.Context, err error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
			return context.DeadlineExceeded
		}
	}
	return err
}

func (c *Conn) nextEvent() (event, error) {
	for {
		b, err := c.br.ReadByte()
		if err != nil {
			return event{}, err
		}
		if ev := c.p.feed(b); ev.kind != evNone {
			return ev, nil
		}
	}
}

func (c *Conn) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.nc.SetWriteDeadline(time.Now().Add(c.opts.WriteTimeout)); err != nil {
		return err
	}
	_, err := c.nc.Write(b)
	return err
}

func (c *Conn) flush() error {
	if len(c.out) == 0 {
		return nil
	}
	err := c.write(c.out)
	c.out = c.out[:0]
	return err
}

// ShowScreen sends s as a Put/Get record. Read the reply with ReadRecord and
// ParseInput.
func (c *Conn) ShowScreen(s *Screen) error {
	data, err := s.Bytes()
	if err != nil {
		return err
	}
	return c.WriteRecord(Record{Opcode: OpPutGet, Data: data})
}

// ShowError shows msg on the error line of the current screen, locking the
// keyboard until Reset, and reads the input fields again.
func (c *Conn) ShowError(msg string) error {
	data := append(ErrorCodeData(msg, c.term.Cols), ReadMDTCommand()...)
	return c.WriteRecord(Record{Opcode: OpPutGet, Data: data})
}

// Query sends the 5250 Query and reads the reply.
func (c *Conn) Query(ctx context.Context) (QueryReply, error) {
	if err := c.WriteRecord(Record{Opcode: OpPutGet, Data: QueryCommand()}); err != nil {
		return QueryReply{}, err
	}
	r, err := c.ReadRecord(ctx)
	if err != nil {
		return QueryReply{}, err
	}
	return ParseQueryReply(r.Data)
}
