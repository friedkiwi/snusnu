package passthrough

import "sort"

// A System/36 target takes input records in the form a System/36 source
// sends them: the 6-byte block (X'06', cursor row and column, AID,
// X'0000'), then every input field of the screen at its full length, in
// screen order, whatever the AID, with opcode Invite. A TN5250 client
// answers with SBA orders and only the fields it read, so the source
// keeps the target's format table (s36Fields) and rebuilds the record.

// s36Field is one input field: the buffer address of its first data
// position and its length.
type s36Field struct{ pos, n int }

// s36Fields follows the input fields the target's 5250 data defines.
type s36Fields struct {
	cols   int
	fields []s36Field
}

func newS36Fields() *s36Fields { return &s36Fields{cols: 80} }

// 5250 data stream commands and orders.
const (
	esc5250         = 0x04
	cmdClearUnit    = 0x40
	cmdClearUnitAlt = 0x20
	cmdClearFormat  = 0x50
	cmdWTD          = 0x11
	cmdReadInput    = 0x42
	cmdReadMDT      = 0x52
	cmdReadMDTAlt   = 0x82
	cmdReadImm      = 0x72
	cmdReadScreen   = 0x62
	cmdSave         = 0x02
	cmdRoll         = 0x23
	cmdWSF          = 0xf3
	ordSOH          = 0x01
	ordRA           = 0x02
	ordEA           = 0x03
	ordTD           = 0x10
	ordSBA          = 0x11
	ordWEA          = 0x12
	ordIC           = 0x13
	ordMC           = 0x14
	ordWDSF         = 0x15
	ordSF           = 0x1d
)

// observe takes the 5250 data of one target record. Data it cannot
// follow ends the scan; the fields found so far stay.
func (t *s36Fields) observe(d []byte) {
	i := 0
	for i+1 < len(d) {
		if d[i] != esc5250 {
			return
		}
		cmd := d[i+1]
		i += 2
		switch cmd {
		case cmdClearUnit, cmdClearFormat:
			t.fields = nil
			if cmd == cmdClearUnit {
				t.cols = 80
			}
		case cmdClearUnitAlt:
			if i >= len(d) {
				return
			}
			t.fields, t.cols = nil, 132
			if d[i] != 0 {
				t.cols = 80
			}
			i++
		case cmdReadInput, cmdReadMDT, cmdReadMDTAlt:
			i += 2
		case cmdReadImm, cmdReadScreen, cmdSave:
		case cmdRoll:
			i += 3
		case cmdWSF:
			if i+2 > len(d) {
				return
			}
			i += int(d[i])<<8 | int(d[i+1])
		case cmdWTD:
			i = t.wtd(d, i+2)
			if i < 0 {
				return
			}
		default:
			return
		}
	}
}

// wtd scans the orders of a Write To Display from d[i] and returns the
// index of the next command, or -1.
func (t *s36Fields) wtd(d []byte, i int) int {
	addr := 0
	at := func(r, c byte) int { return (int(r)-1)*t.cols + int(c) - 1 }
	for i < len(d) {
		switch b := d[i]; b {
		case esc5250:
			return i
		case ordSBA, ordIC, ordMC:
			if i+3 > len(d) {
				return -1
			}
			if b == ordSBA {
				addr = at(d[i+1], d[i+2])
			}
			i += 3
		case ordRA:
			if i+4 > len(d) {
				return -1
			}
			addr = at(d[i+1], d[i+2]) + 1
			i += 4
		case ordEA:
			if i+4 > len(d) {
				return -1
			}
			addr = at(d[i+1], d[i+2]) + 1
			i += 3 + int(d[i+3])
		case ordSOH:
			if i+2 > len(d) {
				return -1
			}
			i += 2 + int(d[i+1]) // the length counts the bytes after it
		case ordTD, ordWDSF:
			if i+3 > len(d) {
				return -1
			}
			n := int(d[i+1])<<8 | int(d[i+2])
			if b == ordTD {
				addr += n
				i += 3 + n
			} else {
				i += 1 + n
			}
		case ordWEA:
			i += 3
		case ordSF:
			i++
			input := false
			if i < len(d) && d[i]&0xc0 == 0x40 { // field format word
				input = true
				i += 2
			}
			for i < len(d) && d[i]&0xc0 == 0x80 { // field control words
				i += 2
			}
			if i+3 > len(d) {
				return -1
			}
			n := int(d[i+1])<<8 | int(d[i+2])
			i += 3
			addr++ // the attribute
			if input {
				t.define(addr, n)
			}
		default:
			addr++
			i++
		}
	}
	return i
}

// define records an input field, replacing one that starts there.
func (t *s36Fields) define(pos, n int) {
	for k := range t.fields {
		if t.fields[k].pos == pos {
			t.fields[k].n = n
			return
		}
	}
	t.fields = append(t.fields, s36Field{pos, n})
	sort.Slice(t.fields, func(a, b int) bool { return t.fields[a].pos < t.fields[b].pos })
}

// input rebuilds a client's input (row, column, AID, then the field
// data) as a System/36 source sends it. The client answers Read MDT Fields
// with SBA-addressed fields and Read Input Fields with every field at full
// length, in screen order and with no SBA orders. A field the client did
// not send is blank.
func (t *s36Fields) input(c ClientRecord) []byte {
	row, col, aid := c.Data[0], c.Data[1], c.Data[2]
	got := map[int][]byte{}
	var order []int
	if d := c.Data[3:]; len(d) > 0 && d[0] != ordSBA {
		for _, f := range t.fields {
			n := min(f.n, len(d))
			got[f.pos] = d[:n]
			order = append(order, f.pos)
			d = d[n:]
		}
		if len(t.fields) == 0 {
			got[0], order = d, []int{0}
		}
	}
	for d := c.Data[3:]; len(d) >= 3 && d[0] == ordSBA; {
		pos := (int(d[1])-1)*t.cols + int(d[2]) - 1
		end := 3
		for end < len(d) && d[end] != ordSBA {
			end++
		}
		got[pos] = d[3:end]
		order = append(order, pos)
		d = d[end:]
	}
	out := []byte{}
	if len(t.fields) == 0 {
		// No format table known: the fields as the client sent them.
		for _, pos := range order {
			out = append(out, got[pos]...)
		}
	}
	for _, f := range t.fields {
		v := got[f.pos]
		for k := 0; k < f.n; k++ {
			b := byte(0x40)
			if k < len(v) && v[k] >= 0x40 {
				b = v[k]
			}
			out = append(out, b)
		}
	}
	return dataRecord(c.Flags&FlagHLP, flagBlock, OpInvite, []byte{6, row, col, aid, 0, 0}, out)
}
