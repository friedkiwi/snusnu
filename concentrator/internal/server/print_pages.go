package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
)

func (a *App) printJobs(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 80 {
		http.Error(w, "search is too long", http.StatusBadRequest)
		return
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	if page > 40000 {
		http.Error(w, "page is too large", http.StatusBadRequest)
		return
	}
	items, err := a.DB.ListPrintJobs(r.Context(), u.ID, q, 26, (page-1)*25)
	if err != nil {
		dbError(w, err)
		return
	}
	hasNext := len(items) > 25
	if hasNext {
		items = items[:25]
	}
	a.render(w, "print_jobs", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items, "Search": q, "Page": page, "HasPrev": page > 1, "PrevPage": page - 1, "HasNext": hasNext, "NextPage": page + 1})
}

func (a *App) printJob(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	job, raw, err := a.readPrintJob(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		printReadError(w, err)
		return
	}
	var preview []printPreviewPage
	if pages, err := printer.RenderSCS(raw); err == nil {
		preview = previewPages(pages)
	}
	a.render(w, "print_job", map[string]any{"User": u, "CSRF": s.CSRF, "Job": job, "Pages": preview})
}

func (a *App) printJobPDF(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	job, raw, err := a.readPrintJob(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		printReadError(w, err)
		return
	}
	pages, err := printer.RenderSCS(raw)
	if err != nil || len(pages) == 0 {
		http.Error(w, "this print file has no preview; download the raw SCS instead", http.StatusUnprocessableEntity)
		return
	}
	pdf, err := renderGreenbarPDF(pages)
	if err != nil {
		http.Error(w, "print data cannot be rendered", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+job.ID+".pdf\"")
	w.Write(pdf)
}

// printJobSCS returns the stored print data unchanged, including files the
// preview renderer cannot interpret.
func (a *App) printJobSCS(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	job, raw, err := a.readPrintJob(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		printReadError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+job.ID+".scs\"")
	w.Write(raw)
}

func printReadError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, nil)
		return
	}
	http.Error(w, "print data unavailable", http.StatusInternalServerError)
}

// printPreviewPage is one page of the greenbar HTML preview.
type printPreviewPage struct {
	Lines         []string
	Width, Height int
}

func previewPages(pages []printer.Page) []printPreviewPage {
	out := make([]printPreviewPage, len(pages))
	for i, page := range pages {
		out[i] = printPreviewPage{Lines: page.Lines(), Width: page.Width(), Height: page.Height()}
	}
	return out
}
