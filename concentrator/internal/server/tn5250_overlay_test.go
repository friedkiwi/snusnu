package server

import (
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
)

func TestOverlayKeepsTextAroundTheWindow(t *testing.T) {
	base := &tn5250.Screen{Rows: 24, Cols: 80}
	base.AddText(9, 7, "SYSTEMA   Active                      Production system, floor 2", tn5250.AttrNormal)
	base.AddText(3, 2, "Type options, press Enter.", tn5250.AttrBlue)
	base.AddField(tn5250.Field{Name: "opt", Row: 9, Col: 3, Len: 1})
	s := &tn5250.Screen{Rows: 24, Cols: 80}
	w := tn5250.Window{Row: 8, Col: 11, Width: 40, Height: 6}
	overlay(s, base, w)
	if len(s.Fields) != 0 {
		t.Fatalf("fields under a window stay input: %v", s.Fields)
	}
	var row9 []tn5250.Text
	sawRow3 := false
	for _, x := range s.Text {
		if x.Row == 9 && x.Text != "" && x.Col != w.Col { // not the border itself
			row9 = append(row9, x)
		}
		if x.Row == 3 && x.Text == "Type options, press Enter." {
			sawRow3 = true
		}
	}
	if !sawRow3 {
		t.Error("a row the window does not cover lost its text")
	}
	var left, right, opt bool
	for _, x := range row9 {
		end := x.Col + len([]rune(x.Text))
		if x.Col <= w.Col+w.Width+1 && end >= w.Col-1 && x.Col < w.Col+w.Width {
			t.Errorf("text %q at col %d reaches into the window", x.Text, x.Col)
		}
		switch {
		case x.Col == 7 && x.Text == "SY":
			left = true
		case x.Col == 3 && x.Attr == tn5250.AttrUnderline:
			opt = true
		case x.Col == w.Col+w.Width+2:
			right = true
		}
	}
	if !left || !right || !opt {
		t.Errorf("row 9 parts left %v right %v field %v: %+v", left, right, opt, row9)
	}
}
