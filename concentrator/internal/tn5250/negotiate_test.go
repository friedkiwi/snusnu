package tn5250

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClient is a scripted TN5250 client.
type fakeClient struct {
	nc        net.Conn
	ttypes    []string // offered in turn; the last one repeats
	env       []byte   // NEW-ENVIRON IS payload after the IS byte
	refuseEnv bool
	silentEnv bool   // agree to NEW-ENVIRON but never answer SEND
	preamble  []byte // sent at connect, before reading anything

	mu      sync.Mutex
	log     []string // commands received, in order
	records chan []byte

	p     parser
	rec   []byte
	tries int
	us    map[byte]bool
	him   map[byte]bool
}

func (f *fakeClient) logf(s string) {
	f.mu.Lock()
	f.log = append(f.log, s)
	f.mu.Unlock()
}

func (f *fakeClient) Log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

// waitLog returns the client's log once it holds every entry in want, or
// after two seconds.
func (f *fakeClient) waitLog(t *testing.T, want ...string) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		log := strings.Join(f.Log(), ",")
		all := true
		for _, w := range want {
			all = all && strings.Contains(log, w)
		}
		if all || time.Now().After(deadline) {
			return log
		}
		time.Sleep(5 * time.Millisecond)
	}
}

var optName = map[byte]string{optBinary: "BINARY", optSGA: "SGA", optTType: "TTYPE", optEOR: "EOR", optNewEnv: "NEWENV", 1: "ECHO"}
var cmdName = map[byte]string{tcWILL: "WILL", tcWONT: "WONT", tcDO: "DO", tcDONT: "DONT"}

func (f *fakeClient) run() {
	defer close(f.records)
	f.us, f.him = map[byte]bool{}, map[byte]bool{}
	if len(f.preamble) > 0 {
		f.nc.Write(f.preamble)
	}
	buf := make([]byte, 512)
	for {
		n, err := f.nc.Read(buf)
		if err != nil {
			return
		}
		var out []byte
		for _, b := range buf[:n] {
			ev := f.p.feed(b)
			switch ev.kind {
			case evData:
				f.rec = append(f.rec, ev.b)
			case evEOR:
				f.records <- append([]byte(nil), f.rec...)
				f.rec = f.rec[:0]
			case evOption:
				f.logf(cmdName[ev.b] + " " + optName[ev.opt])
				out = append(out, f.option(ev.b, ev.opt)...)
			case evSB:
				f.logf("SB " + optName[ev.opt])
				out = append(out, f.sb(ev.opt, ev.sb)...)
			}
		}
		if len(out) > 0 {
			if _, err := f.nc.Write(out); err != nil {
				return
			}
		}
	}
}

func (f *fakeClient) option(cmd, opt byte) []byte {
	known := opt == optBinary || opt == optEOR || opt == optTType || (opt == optNewEnv && !f.refuseEnv)
	switch cmd {
	case tcDO:
		if !known {
			return []byte{tcIAC, tcWONT, opt}
		}
		if f.us[opt] {
			return nil
		}
		f.us[opt] = true
		return []byte{tcIAC, tcWILL, opt}
	case tcWILL:
		if !known {
			return []byte{tcIAC, tcDONT, opt}
		}
		if f.him[opt] {
			return nil
		}
		f.him[opt] = true
		return []byte{tcIAC, tcDO, opt}
	}
	return nil
}

func (f *fakeClient) sb(opt byte, sb []byte) []byte {
	switch {
	case opt == optTType && len(sb) == 1 && sb[0] == 1:
		t := f.ttypes[min(f.tries, len(f.ttypes)-1)]
		f.tries++
		out := []byte{tcIAC, tcSB, optTType, 0}
		out = append(out, t...)
		return append(out, tcIAC, tcSE)
	case opt == optNewEnv && len(sb) > 0 && sb[0] == envSend:
		if f.silentEnv {
			return nil
		}
		out := []byte{tcIAC, tcSB, optNewEnv, envIS}
		out = append(out, f.env...)
		return append(out, tcIAC, tcSE)
	}
	return nil
}

func env(parts ...any) []byte {
	var b []byte
	for _, p := range parts {
		switch v := p.(type) {
		case byte:
			b = append(b, v)
		case int:
			b = append(b, byte(v))
		case string:
			b = append(b, v...)
		}
	}
	return b
}

// startPair runs Accept against f over loopback TCP.
func startPair(t *testing.T, f *fakeClient, opts Options) (*Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close(); sc.Close() })
	f.nc = cc
	f.records = make(chan []byte, 16)
	go f.run()
	if opts.NegotiationTimeout == 0 {
		opts.NegotiationTimeout = 5 * time.Second
	}
	return Accept(context.Background(), sc, opts)
}

var tn5250Env = env(envVar, "USER", envValue, "jones",
	envUserVar, "DEVNAME", envValue, "MYDEV07",
	envUserVar, "IBMRSEED", envValue, "\x01\x02\x03\x04\x05\x06\x07\x08",
	envUserVar, "IBMSUBSPW", envValue, "SECRETPW",
	envUserVar, "KBDTYPE", envValue, "USB")

func TestNegotiateTN5250Order(t *testing.T) {
	f := &fakeClient{ttypes: []string{"IBM-3477-FC"}, env: tn5250Env}
	c, err := startPair(t, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := c.Terminal()
	want := Terminal{TerminalType: "IBM-3477-FC", Rows: 27, Cols: 132, Colour: true, Wide: true,
		DeviceType: "3477", DeviceModel: "FC ", EnvUser: "JONES", EnvDevName: "MYDEV07"}
	if got != want {
		t.Fatalf("terminal %+v, want %+v", got, want)
	}
	log := strings.Join(f.Log(), ",")
	wantLog := "DO NEWENV,DO TTYPE,SB NEWENV,SB TTYPE,DO EOR,WILL EOR,DO BINARY,WILL BINARY"
	if log != wantLog {
		t.Fatalf("client saw %s\nwant %s", log, wantLog)
	}
	// The secrets must not survive in the parser buffer.
	if bytes.Contains(c.p.sb[:cap(c.p.sb)], []byte("SECRETPW")) {
		t.Fatal("password substitute kept in buffer")
	}
}

func TestNegotiateClientFirst(t *testing.T) {
	pre := []byte{
		tcIAC, tcWILL, optTType, tcIAC, tcWILL, optEOR, tcIAC, tcDO, optEOR,
		tcIAC, tcWILL, optBinary, tcIAC, tcDO, optBinary,
		tcIAC, tcDO, optSGA, tcIAC, tcWILL, 1, // ECHO: refused
		tcIAC, tcNOP,
	}
	f := &fakeClient{ttypes: []string{"ibm-3179-2"}, refuseEnv: true, preamble: pre}
	c, err := startPair(t, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tt := c.Terminal(); tt.TerminalType != "IBM-3179-2" || tt.Rows != 24 || !tt.Colour || tt.DeviceModel != "2  " {
		t.Fatalf("terminal %+v", tt)
	}
	// The client reads our last replies on its own goroutine: wait for them.
	log := f.waitLog(t, "DONT ECHO", "WILL SGA", "SB TTYPE")
	for _, w := range []string{"DONT ECHO", "WILL SGA", "SB TTYPE"} {
		if !strings.Contains(log, w) {
			t.Errorf("client log %s lacks %s", log, w)
		}
	}
	if strings.Contains(log, "SB NEWENV") {
		t.Errorf("NEW-ENVIRON SEND after WONT: %s", log)
	}
}

func TestNegotiateTTypeCycle(t *testing.T) {
	f := &fakeClient{ttypes: []string{"IBM-3278-2-E", "IBM-3812-1", "IBM-5251-11"}, refuseEnv: true}
	c, err := startPair(t, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tt := c.Terminal(); tt.DeviceType != "5251" || tt.DeviceModel != "11 " || tt.Colour {
		t.Fatalf("terminal %+v", tt)
	}
}

func TestNegotiateUnsupported(t *testing.T) {
	f := &fakeClient{ttypes: []string{"VT100", "XTERM"}, refuseEnv: true}
	_, err := startPair(t, f, Options{})
	if !errors.Is(err, ErrNegotiation) || !strings.Contains(err.Error(), "XTERM") {
		t.Fatalf("err %v", err)
	}
}

func TestNegotiateSilentEnv(t *testing.T) {
	old := envGrace
	envGrace = 100 * time.Millisecond
	defer func() { envGrace = old }()
	f := &fakeClient{ttypes: []string{"IBM-3180-2"}, silentEnv: true}
	c, err := startPair(t, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tt := c.Terminal(); !tt.Wide || tt.Colour || tt.EnvUser != "" {
		t.Fatalf("terminal %+v", tt)
	}
}

func TestNegotiateTimeout(t *testing.T) {
	f := &fakeClient{ttypes: []string{"IBM-3179-2"}, refuseEnv: true}
	f.preamble = nil
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	cc, _ := net.Dial("tcp", ln.Addr().String())
	defer cc.Close()
	sc, _ := ln.Accept()
	defer sc.Close()
	start := time.Now()
	_, err := Accept(context.Background(), sc, Options{NegotiationTimeout: 200 * time.Millisecond})
	if !errors.Is(err, ErrNegotiation) || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

func TestNegotiateCancel(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	cc, _ := net.Dial("tcp", ln.Addr().String())
	defer cc.Close()
	sc, _ := ln.Accept()
	defer sc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, err := Accept(ctx, sc, Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestEnvParsing(t *testing.T) {
	c := &Conn{}
	long := strings.Repeat("A", 300)
	c.handleEnv(env(envIS,
		envVar, "USER", envValue, "toolongname1", // > 10 chars: dropped
		envUserVar, "DEV", envEsc, envValue, "NAME", envValue, "X", // name "DEV\x01NAME"
		envUserVar, long, envValue, "Y",
		envUserVar, "DEVNAME", envValue, "QPADEV0001",
		envValue, "stray",
	))
	if c.term.EnvUser != "" || c.term.EnvDevName != "QPADEV0001" || !c.envDone {
		t.Fatalf("%+v", c.term)
	}
	c = &Conn{}
	c.handleEnv(env(envIS, envUserVar, "DEVNAME", envValue, "BAD NAME"))
	if c.term.EnvDevName != "" {
		t.Fatalf("accepted %q", c.term.EnvDevName)
	}
}

func TestLookupTerminalType(t *testing.T) {
	for name, want := range map[string]string{
		"IBM-3179-2": "3179/2  /24x80/c", "IBM-3180-2": "3180/2  /27x132/m",
		"IBM-3196-A1": "3196/A1 /24x80/m", "IBM-3477-FG": "3477/FG /27x132/m",
		"IBM-3486-BA": "3486/BA /24x80/m", "IBM-3487-HC": "3487/HC /24x80/c",
		"IBM-5292-2": "5292/2  /24x80/c", "IBM-5555-C01": "5555/C01/24x80/c",
	} {
		tt, ok := LookupTerminalType(name)
		if !ok {
			t.Fatalf("%s not accepted", name)
		}
		cm := "m"
		if tt.Colour {
			cm = "c"
		}
		got := tt.DeviceType + "/" + tt.DeviceModel + "/" + strconv.Itoa(tt.Rows) + "x" + strconv.Itoa(tt.Cols) + "/" + cm
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	for _, bad := range []string{"IBM-3278-2", "IBM-3812-1", "IBM-5553-B01", "", "IBM-"} {
		if _, ok := LookupTerminalType(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}
