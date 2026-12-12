package tn5250

import "strings"

// Terminal describes the negotiated display.
//
// DeviceType and DeviceModel are the values the 5250 Query reply carries:
// the 4-character machine type and the model left-justified and padded with
// blanks to 3 characters ("2  ", "A1 ", "FC ", "11 ", "B01"), as an IBM i
// display station reports them.
type Terminal struct {
	TerminalType string // e.g. "IBM-3179-2"
	Rows, Cols   int    // 24x80 or 27x132
	Colour       bool
	Wide         bool // 27x132 capable
	DBCS         bool // 5555 double-byte station (DBCS is not supported here)
	DeviceType   string
	DeviceModel  string
	EnvUser      string // NEW-ENVIRON USER, validated; empty if absent
	EnvDevName   string // NEW-ENVIRON DEVNAME, validated; empty if absent
}

type termInfo struct {
	wide, colour, dbcs bool
}

// terminalTypes lists the 5250 display terminal types accepted
// (RFC 1205, RFC 2877 and the IBM i TELNET server).
var terminalTypes = map[string]termInfo{
	"IBM-3179-2":   {colour: true},
	"IBM-3180-2":   {wide: true},
	"IBM-3196-A1":  {},
	"IBM-3477-FC":  {wide: true, colour: true},
	"IBM-3477-FG":  {wide: true},
	"IBM-3486-BA":  {},
	"IBM-3487-HA":  {},
	"IBM-3487-HG":  {},
	"IBM-3487-HC":  {colour: true},
	"IBM-5251-11":  {},
	"IBM-5291-1":   {},
	"IBM-5292-2":   {colour: true},
	"IBM-5555-B01": {dbcs: true},
	"IBM-5555-C01": {colour: true, dbcs: true},
}

// LookupTerminalType returns the display described by a TERMINAL-TYPE name
// such as "IBM-3477-FC". Case is ignored. Printer and 3270 types are not
// accepted.
func LookupTerminalType(name string) (Terminal, bool) {
	name = strings.ToUpper(strings.TrimSpace(name))
	ti, ok := terminalTypes[name]
	if !ok {
		return Terminal{}, false
	}
	parts := strings.SplitN(name, "-", 3) // "IBM", type, model
	t := Terminal{
		TerminalType: name,
		Rows:         24,
		Cols:         80,
		Colour:       ti.colour,
		Wide:         ti.wide,
		DBCS:         ti.dbcs,
		DeviceType:   parts[1],
		DeviceModel:  padModel(parts[2]),
	}
	if ti.wide {
		t.Rows, t.Cols = 27, 132
	}
	return t, true
}

func padModel(m string) string {
	for len(m) < 3 {
		m += " "
	}
	return m
}

// validObjectName reports whether s is a valid OS/400 simple name of at most
// 10 characters (A-Z, 0-9, $, #, @, _ and '.', not starting with a digit,
// '_' or '.').
func validObjectName(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c == '$', c == '#', c == '@':
		case (c >= '0' && c <= '9') || c == '_' || c == '.':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
