package printer

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The testdata/separator captures were taken on 2026-11-30 from V5R4 and
// V4R4 writers started with FILESEP(1). Each *_separator_* file is the
// separator print file IBM i sent immediately before the file of the same
// name without "separator".
func renderCapture(t *testing.T, name string) []Page {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "separator", name))
	if err != nil {
		t.Fatal(err)
	}
	pages, err := RenderSCS(data)
	if err != nil || len(pages) == 0 {
		t.Fatalf("%s: %d pages, %v", name, len(pages), err)
	}
	return pages
}

func TestParseSeparatorPageV5R4(t *testing.T) {
	info, ok := ParseSeparatorPage(renderCapture(t, "v5r4_separator_qprtlibl.scs"))
	if !ok {
		t.Fatal("V5R4 separator not recognised")
	}
	want := SeparatorInfo{JobName: "DSP04", User: "QSECOFR", JobNumber: "003207", Date: "11/30/26", Time: "14:31:51",
		FileName: "QPRTLIBL", FileNumber: "000006", JobSystemName: "PRTGUEST", CreationDate: "11/30/26", CreationTime: "14:53:23", CopyNumber: "001"}
	if len(info.Fields) != 11 || info.Fields[0] != (SeparatorField{"Job name", "DSP04"}) || info.Fields[4] != (SeparatorField{"Time", "14:31:51"}) {
		t.Fatalf("fields: %+v", info.Fields)
	}
	info.Fields = nil
	if !reflect.DeepEqual(info, want) {
		t.Fatalf("info:\n got %+v\nwant %+v", info, want)
	}
	other, ok := ParseSeparatorPage(renderCapture(t, "v5r4_separator_qsysprt.scs"))
	if !ok || other.FileName != "QSYSPRT" || other.FileNumber != "000007" || other.CreationTime != "14:53:25" {
		t.Fatalf("second V5R4 separator: %v %+v", ok, other)
	}
}

func TestParseSeparatorPageV4R4(t *testing.T) {
	info, ok := ParseSeparatorPage(renderCapture(t, "v4r4_separator_qprtlibl.scs"))
	if !ok {
		t.Fatal("V4R4 separator not recognised")
	}
	info.Fields = nil
	want := SeparatorInfo{JobName: "DSP03", User: "QSECOFR", JobNumber: "000873", Date: "11/30/26", Time: "14:31:48",
		FileName: "QPRTLIBL", FileNumber: "0004", CopyNumber: "001"}
	if !reflect.DeepEqual(info, want) {
		t.Fatalf("info:\n got %+v\nwant %+v", info, want)
	}
	other, ok := ParseSeparatorPage(renderCapture(t, "v4r4_separator_qsysprt.scs"))
	if !ok || other.FileName != "QSYSPRT" || other.FileNumber != "0003" {
		t.Fatalf("second V4R4 separator: %v %+v", ok, other)
	}
}

func TestParseSeparatorPageRejectsListings(t *testing.T) {
	for _, name := range []string{"v5r4_qprtlibl.scs", "v5r4_qsysprt.scs", "v4r4_qprtlibl.scs", "v4r4_qsysprt.scs"} {
		if info, ok := ParseSeparatorPage(renderCapture(t, name)); ok {
			t.Errorf("%s parsed as a separator: %+v", name, info)
		}
	}
	dsplib, err := RenderSCS(loadHexFixture(t, "v5r4_dsplib.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ParseSeparatorPage(dsplib); ok {
		t.Error("DSPLIB listing parsed as a separator")
	}
	if _, ok := ParseSeparatorPage(nil); ok {
		t.Error("no pages parsed as a separator")
	}
}

func pageOf(lines ...string) Page {
	page := newPage(132, 66)
	page.rows = make([][]byte, page.height)
	for i, line := range lines {
		page.rows[i] = []byte(line)
	}
	return page
}

func TestParseSeparatorPageLines(t *testing.T) {
	separator := []string{
		"     *.Job name  . . . . . :   DSP04     ",
		"",
		"     *.User name . . . . . :   QSECOFR   ",
		"     *.Job number  . . . . :   003207",
		"     *.File name . . . . . :   QPRTLIBL",
		"     *.Time  . . . . . . . :   14:31:51",
	}
	t.Run("unknown labels are kept", func(t *testing.T) {
		info, ok := ParseSeparatorPage([]Page{pageOf(append(separator[:5:5], "     *.Nom du fichier  . . :   QSYSPRT", "     *.Empty . . . . . . . :")...)})
		if !ok || info.JobName != "DSP04" || info.FileName != "QPRTLIBL" ||
			!reflect.DeepEqual(info.Extra, []SeparatorField{{"Nom du fichier", "QSYSPRT"}, {"Empty", ""}}) {
			t.Fatalf("%v %+v", ok, info)
		}
	})
	t.Run("blank pages and repeated separator pages", func(t *testing.T) {
		second := append([]string(nil), separator...)
		second[0] = "     *.Job name  . . . . . :   OTHER"
		info, ok := ParseSeparatorPage([]Page{pageOf(), pageOf(separator...), pageOf(second...)})
		if !ok || info.JobName != "DSP04" || info.Time != "14:31:51" {
			t.Fatalf("%v %+v", ok, info)
		}
	})
	for name, pages := range map[string][]Page{
		"too few fields":      {pageOf(separator[:3]...)},
		"ordinary line":       {pageOf(append(separator[:5:5], "  QSYS        SYS        System Library")...)},
		"no file name":        {pageOf(append(separator[:4:4], separator[5])...)},
		"empty job number":    {pageOf(separator[0], separator[2], "     *.Job number  . . . . :", separator[4], separator[5])},
		"national language":   {pageOf("     *.Nom du travail  . . :   DSP04", "     *.Utilisateur . . . . :   QSECOFR", "     *.Numero du travail . :   003207", "     *.Nom du fichier  . . :   QSYSPRT")},
		"user form":           {pageOf("     *.Customer  . . . . . :   ACME", "     *.Order number  . . . :   12345", "     *.Date  . . . . . . . :   12/11/26", "     *.Ship to . . . . . . :   Ghent", "     *.Amount  . . . . . . :   100.00")},
		"no dotted leader":    {pageOf("*.Job name: A", "*.User name: B", "*.Job number: C", "*.Date: D")},
		"no star prefix":      {pageOf("Job name  . . . . . :   A", "User name . . . . . :   B", "Job number  . . . . :   C", "Date  . . . . . . . :   D")},
		"listing after page":  {pageOf(separator...), pageOf("  Library List")},
		"blank pages only":    {pageOf(), pageOf()},
		"prompt-like listing": {pageOf(" Job name  . . . . . . . . . :   DSP04", " User  . . . . . . . . . . . :   QSECOFR", " Number  . . . . . . . . . . :   003207", " Type  . . . . . . . . . . . :   INTER")},
	} {
		if info, ok := ParseSeparatorPage(pages); ok {
			t.Errorf("%s: parsed as a separator: %+v", name, info)
		}
	}
}
