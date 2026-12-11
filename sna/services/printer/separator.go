package printer

import (
	"regexp"
	"strings"
)

// SeparatorField is one "*.label . . . : value" line of an IBM i separator
// page, as printed with surrounding blanks removed.
type SeparatorField struct {
	Label, Value string
}

// SeparatorInfo is the job and spool file information that IBM i prints on
// a file separator page (printer writer or printer file FILESEP). Values are
// kept as printed: dates and times use the host's date format and the file
// number keeps its leading zeros. A field the page does not carry is empty.
type SeparatorInfo struct {
	JobName, User, JobNumber string
	// FileName and FileNumber identify the spool file within its job.
	FileName, FileNumber string
	// JobSystemName is the system on which the job ran (V5R1 and later).
	JobSystemName string
	// Date and Time are the job's date and time.
	Date, Time string
	// CreationDate and CreationTime are when the spool file was created
	// (V5R1 and later).
	CreationDate, CreationTime string
	CopyNumber                 string
	// Extra holds lines whose labels are not known English labels, such
	// as those of other national-language versions or later releases.
	Extra []SeparatorField
	// Fields holds every line in page order.
	Fields []SeparatorField
}

// separatorLine matches "*.label . . . : value". The label is the shortest
// text followed by blanks, a dotted leader and a colon, so the colons of a
// time value stay in the value.
var separatorLine = regexp.MustCompile(`^\s*\*\.(\S.*?)\s+((?:\.\s*)+):(.*)$`)

// minSeparatorFields is the fewest lines a page needs to count as a
// separator page. V4R4 prints eight and V5R4 eleven.
const minSeparatorFields = 4

// requiredSeparatorLabels are the English labels that every IBM i file
// separator page (V4R4 and V5R4 alike) prints with a value. A page that
// merely looks like one, such as a user's own form with "*.label . . :"
// lines, must name the job and the spool file this way before it is taken
// for a separator and withheld from the print queue.
var requiredSeparatorLabels = []string{"job name", "user name", "job number", "file name"}

var separatorLabels = map[string]func(*SeparatorInfo) *string{
	"job name":        func(s *SeparatorInfo) *string { return &s.JobName },
	"user name":       func(s *SeparatorInfo) *string { return &s.User },
	"job number":      func(s *SeparatorInfo) *string { return &s.JobNumber },
	"date":            func(s *SeparatorInfo) *string { return &s.Date },
	"time":            func(s *SeparatorInfo) *string { return &s.Time },
	"file name":       func(s *SeparatorInfo) *string { return &s.FileName },
	"file number":     func(s *SeparatorInfo) *string { return &s.FileNumber },
	"job system name": func(s *SeparatorInfo) *string { return &s.JobSystemName },
	"creation date":   func(s *SeparatorInfo) *string { return &s.CreationDate },
	"creation time":   func(s *SeparatorInfo) *string { return &s.CreationTime },
	"copy number":     func(s *SeparatorInfo) *string { return &s.CopyNumber },
}

// ParseSeparatorPage reports whether a rendered print file is an IBM i
// separator page and returns its information. IBM i sends each separator
// page as its own print file just before the spool file it describes. A
// separator file has at least one page, every page that is not blank is
// made only of "*.label . . . : value" lines, and each such page has at
// least four of them. The first such page must also carry the English Job
// name, User name, Job number and File name lines with values, as IBM i
// prints them; other national-language separator pages are therefore not
// recognised and are stored as print files. With several separator pages
// (FILESEP greater than 1) the first one is returned.
func ParseSeparatorPage(pages []Page) (SeparatorInfo, bool) {
	var info SeparatorInfo
	found := false
	for _, page := range pages {
		fields, blank, ok := separatorFields(page.Lines())
		if blank {
			continue
		}
		if !ok {
			return SeparatorInfo{}, false
		}
		if !found {
			info = separatorInfo(fields)
			if !hasRequiredSeparatorLabels(fields) {
				return SeparatorInfo{}, false
			}
			found = true
		}
	}
	return info, found
}

func hasRequiredSeparatorLabels(fields []SeparatorField) bool {
	for _, label := range requiredSeparatorLabels {
		present := false
		for _, field := range fields {
			if strings.EqualFold(field.Label, label) && field.Value != "" {
				present = true
				break
			}
		}
		if !present {
			return false
		}
	}
	return true
}

func separatorFields(lines []string) (fields []SeparatorField, blank, ok bool) {
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := separatorLine.FindStringSubmatch(line)
		if m == nil {
			return nil, false, false
		}
		fields = append(fields, SeparatorField{Label: strings.Join(strings.Fields(m[1]), " "), Value: strings.TrimSpace(m[3])})
	}
	if len(fields) == 0 {
		return nil, true, false
	}
	return fields, false, len(fields) >= minSeparatorFields
}

func separatorInfo(fields []SeparatorField) SeparatorInfo {
	info := SeparatorInfo{Fields: fields}
	for _, field := range fields {
		if target := separatorLabels[strings.ToLower(field.Label)]; target != nil && *target(&info) == "" {
			*target(&info) = field.Value
			continue
		}
		info.Extra = append(info.Extra, field)
	}
	return info
}
