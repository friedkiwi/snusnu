package server

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// templateFiles holds the web UI templates:
//
//	templates/layout.tmpl      the page shell; defines "layout"
//	templates/partials/*.tmpl  shared fragments, each a {{define}}
//	templates/pages/*.tmpl     one page each; defines "content"
//
// A page is rendered by the name of its file without the extension.
//
//go:embed templates
var templateFiles embed.FS

// pageTemplates maps a page name to its parsed template set: the layout,
// every partial and that page.
type pageTemplates map[string]*template.Template

// templateFuncs are the functions the templates may call.
func (a *App) templateFuncs() template.FuncMap {
	return template.FuncMap{
		"date": func(unix int64) string {
			if unix == 0 {
				return "Never"
			}
			return time.Unix(unix, 0).UTC().Format(time.RFC3339)
		},
		"prettyJSON":    prettyJSON,
		"add":           func(a, b int) int { return a + b },
		"avatar":        avatarImg,
		"captchaScript": a.captchaScript,
		"buildVersion":  BuildVersion,
		"nodeState": func(x store.Export, serviceOwner string) nodeStateView {
			return nodeState(x, x.OwnerID == serviceOwner, time.Now())
		},
	}
}

// templateFS is where templates are read from: Config.TemplateDir when it
// is set, otherwise the copy embedded in the binary.
func (a *App) templateFS() (fs.FS, error) {
	if a.Config.TemplateDir != "" {
		return os.DirFS(a.Config.TemplateDir), nil
	}
	return fs.Sub(templateFiles, "templates")
}

// parseTemplates parses the layout, the partials and every page.
func (a *App) parseTemplates() (pageTemplates, error) {
	fsys, err := a.templateFS()
	if err != nil {
		return nil, err
	}
	base, err := template.New("layout").Funcs(a.templateFuncs()).ParseFS(fsys, "layout.tmpl", "partials/*.tmpl")
	if err != nil {
		return nil, err
	}
	files, err := fs.Glob(fsys, "pages/*.tmpl")
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no page templates in %v", fsys)
	}
	pages := pageTemplates{}
	for _, file := range files {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if t, err = t.ParseFS(fsys, file); err != nil {
			return nil, err
		}
		if t.Lookup("content") == nil {
			return nil, fmt.Errorf("%s does not define \"content\"", file)
		}
		pages[strings.TrimSuffix(path.Base(file), ".tmpl")] = t
	}
	return pages, nil
}

// page returns the template set for a page. Templates read from
// Config.TemplateDir are parsed again on every call, so edits show on
// reload.
func (a *App) page(name string) (*template.Template, error) {
	pages := a.pages
	if a.Config.TemplateDir != "" || pages == nil {
		var err error
		if pages, err = a.parseTemplates(); err != nil {
			return nil, err
		}
	}
	t, ok := pages[name]
	if !ok {
		return nil, fmt.Errorf("no page template %q", name)
	}
	return t, nil
}
