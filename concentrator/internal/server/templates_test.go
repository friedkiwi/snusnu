package server

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestTemplatesParse checks that the embedded templates parse and that the
// pages the code renders and the page templates match one to one.
func TestTemplatesParse(t *testing.T) {
	a := &App{}
	pages, err := a.parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	names := regexp.MustCompile(`(?:render\(w, |helpPage\()"([a-z0-9_]+)"`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range names.FindAllStringSubmatch(string(src), -1) {
			used[m[1]] = true
		}
	}
	for name := range used {
		if pages[name] == nil {
			t.Errorf("page %q is rendered but templates/pages/%s.tmpl does not exist", name, name)
		}
	}
	var unused []string
	for name := range pages {
		if !used[name] {
			unused = append(unused, name)
		}
	}
	sort.Strings(unused)
	if len(unused) > 0 {
		t.Errorf("page templates nothing renders: %v", unused)
	}
}

// TestTemplateDir checks that Config.TemplateDir serves edits without a
// restart.
func TestTemplateDir(t *testing.T) {
	dir := t.TempDir()
	src, err := a0().templateFS()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(dir, src); err != nil {
		t.Fatal(err)
	}
	a := &App{Config: Config{TemplateDir: dir}}
	page := filepath.Join(dir, "pages", "help_faq.tmpl")
	if err := os.WriteFile(page, []byte(`{{define "content"}}edited{{end}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	tmpl, err := a.page("help_faq")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tmpl.ExecuteTemplate(&b, "content", nil); err != nil {
		t.Fatal(err)
	}
	if b.String() != "edited" {
		t.Fatalf("content = %q, want the edited template", b.String())
	}
}

func a0() *App { return &App{} }

var betweenTags = regexp.MustCompile(`>\s+<`)

// joinTags drops the whitespace between tags, which template formatting
// adds, so tests can look for a run of markup.
func joinTags(html string) string { return betweenTags.ReplaceAllString(html, "><") }
