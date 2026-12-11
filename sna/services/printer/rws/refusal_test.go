package rws

import (
	"bytes"
	"fmt"
	"testing"
)

// refusingSpool refuses the first append of the file with index refuse.
type refusingSpool struct {
	testSpool
	refuse  int
	refused int
}

func (s *refusingSpool) Append(data []byte) error {
	if len(s.files) == s.refuse && s.refused == 0 {
		s.refused++
		return fmt.Errorf("%w: account print storage limit reached", ErrFileRefused)
	}
	return s.testSpool.Append(data)
}

// negativeSense matches an inner negative response with SenseFileRefused
// for the printer station inside a D824 record.
var negativeSense = []byte{0x3c, 0xc1, 0x87}

func refusals(out [][]byte) int {
	n := 0
	for _, piu := range out {
		if i := bytes.Index(piu, negativeSense); i >= 0 && bytes.HasPrefix(piu[i+5:], []byte{8, 0x12, 0, 0}) {
			n++
		}
	}
	return n
}

// A refused file (print storage full) is dropped and answered with a
// negative response carrying sense 0812; every session stays up and the
// next file prints. The capture's IBM i does not react to the refusal, so
// the rest of the refused file arrives and is discarded.
func TestRefusedFileKeepsSessions(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_three_files.txt")
	spool := &refusingSpool{refuse: 1}
	c, now := newReplay(t, steps, &spool.testSpool)
	c.cfg.Spool = spool
	negatives := 0
	for _, s := range steps {
		*now = s.at
		out, err := c.Receive(s.in)
		if err != nil {
			t.Fatalf("line %d: %v", s.line, err)
		}
		if n := refusals(out); n != 0 {
			t.Logf("line %d: %d negative responses: in %x", s.line, n, s.in[:min(len(s.in), 24)])
			negatives += n
		}
	}
	if c.Phase() != ControllerActive || negatives == 0 || spool.refused != 1 {
		t.Fatalf("phase=%s negatives=%d refused appends=%d", c.Phase(), negatives, spool.refused)
	}
	if len(spool.files) != 2 || len(spool.files[0]) != 571 || len(spool.files[1]) != 635 || len(spool.current) != 0 || c.Files() != 2 {
		t.Fatalf("files %d (current %d), controller files %d", len(spool.files), len(spool.current), c.Files())
	}
}

// IBM i ends a chain it sent only in part with CANCEL after a negative
// response; the controller answers it and serves the session as before.
func TestRefusedChainEndsWithCancel(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_minimal.txt")
	var cut int
	for i, s := range steps {
		if bytes.Contains(s.in, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x02}) { // first body element
			cut = i + 1
			break
		}
	}
	if cut == 0 {
		t.Fatal("fixture lacks a chained body")
	}
	spool := &refusingSpool{refuse: 0}
	c, now := newReplay(t, steps, &spool.testSpool)
	c.cfg.Spool = spool
	negatives := 0
	for _, s := range steps[:cut] {
		*now = s.at
		out, err := c.Receive(s.in)
		if err != nil {
			t.Fatalf("line %d: %v", s.line, err)
		}
		negatives += refusals(out)
	}
	if !c.refusing || spool.refused != 1 {
		t.Fatalf("refusing=%t refused=%d", c.refusing, spool.refused)
	}
	if negatives == 0 && !c.negativeOwed {
		t.Fatal("no negative response sent or owed")
	}
	// CANCEL (DFC, definite response) with the turn.
	expectOut(t, c, mustHex(t, "2c00010200f0039120000ad8243cc14b800083"), mustHex(t, "2c0002010000830100"),
		mustHex(t, "2c00020100f0039120000ad8243cc1cb800083"))
	if c.refusing || c.negativeOwed || len(spool.files) != 0 || c.Phase() != ControllerActive {
		t.Fatalf("after CANCEL: refusing=%t owed=%t files=%d phase=%s", c.refusing, c.negativeOwed, len(spool.files), c.Phase())
	}
	expectOut(t, c, mustHex(t, "2c00010200f1039120000bd8243dc16b80003201"), mustHex(t, "2c0002010000830100"),
		mustHex(t, "2c00020100f1039120000ad8243dc1eb800032"))
}
