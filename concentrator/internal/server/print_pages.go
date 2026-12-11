package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
	"github.com/google/uuid"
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
	retention, err := a.printRetentionView(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	missingMetadata := false
	for _, item := range items {
		missingMetadata = missingMetadata || item.Spool == nil
	}
	a.render(w, "print_jobs", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items, "Search": q, "MissingMetadata": missingMetadata, "Page": page, "HasPrev": page > 1, "PrevPage": page - 1, "HasNext": hasNext, "NextPage": page + 1, "Retention": retention})
}

func (a *App) printJob(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	job, raw, err := a.readPrintJob(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		printReadError(w, err)
		return
	}
	a.markPrintJobViewed(r.Context(), &job)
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
	a.markPrintJobViewed(r.Context(), &job)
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
	a.markPrintJobViewed(r.Context(), &job)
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

// markPrintJobViewed records that the owner opened or downloaded a job. A
// failure only leaves the job unread, so it does not fail the request.
func (a *App) markPrintJobViewed(ctx context.Context, job *store.PrintJob) {
	if job.ViewedAt != 0 {
		return
	}
	if err := a.DB.MarkPrintJobViewed(ctx, job.OwnerID, job.ID); err != nil {
		log.Printf("mark print job %s read: %v", job.ID, err)
		return
	}
	job.ViewedAt = store.Now()
}

// selectedPrintJobs returns the job IDs named in a POST form.
func selectedPrintJobs(r *http.Request) ([]string, bool) {
	ids := r.PostForm["id"]
	if len(ids) == 0 || len(ids) > store.MaxPrintJobBatch {
		return nil, false
	}
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		parsed, err := uuid.Parse(id)
		if err != nil || parsed.String() != id {
			return nil, false
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, true
}

// printListReturn is the list URL a bulk action returns to, keeping the
// search and page the user acted from.
func printListReturn(r *http.Request) string {
	v := url.Values{}
	if q := strings.TrimSpace(r.PostFormValue("q")); q != "" && len(q) <= 80 {
		v.Set("q", q)
	}
	if page, err := strconv.Atoi(r.PostFormValue("page")); err == nil && page > 1 && page <= 40000 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return "/prints"
	}
	return "/prints?" + v.Encode()
}

// printJobsMark marks the owner's selected jobs read or unread.
func (a *App) printJobsMark(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	ids, ok := selectedPrintJobs(r)
	if !ok {
		http.Error(w, "select up to 100 print jobs", http.StatusBadRequest)
		return
	}
	var viewed bool
	switch r.PostFormValue("action") {
	case "read":
		viewed = true
	case "unread":
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if _, err := a.DB.SetPrintJobsViewed(r.Context(), u.ID, ids, viewed); err != nil {
		dbError(w, err)
		return
	}
	http.Redirect(w, r, printListReturn(r), http.StatusSeeOther)
}

// printJobsDelete deletes the owner's selected jobs. Without confirm=yes it
// shows the jobs it would delete and asks for confirmation.
func (a *App) printJobsDelete(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	ids, ok := selectedPrintJobs(r)
	if !ok {
		http.Error(w, "select up to 100 print jobs", http.StatusBadRequest)
		return
	}
	if r.PostFormValue("confirm") != "yes" {
		jobs := make([]store.PrintJob, 0, len(ids))
		for _, id := range ids {
			job, err := a.DB.PrintJobByID(r.Context(), u.ID, id)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				dbError(w, err)
				return
			}
			jobs = append(jobs, job)
		}
		if len(jobs) == 0 {
			http.NotFound(w, r)
			return
		}
		a.render(w, "print_delete", map[string]any{"User": u, "CSRF": s.CSRF, "Jobs": jobs, "Search": r.PostFormValue("q"), "Page": r.PostFormValue("page")})
		return
	}
	for _, id := range ids {
		if _, err := a.deletePrintJob(r.Context(), u.ID, id); err != nil {
			dbError(w, err)
			return
		}
	}
	http.Redirect(w, r, printListReturn(r), http.StatusSeeOther)
}

func (a *App) printJobsDeleteReadPage(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	var count int
	if err := a.DB.Row(r.Context(), "SELECT COUNT(*) FROM print_jobs WHERE owner_id=? AND viewed_at<>0", u.ID).Scan(&count); err != nil {
		dbError(w, err)
		return
	}
	a.render(w, "print_delete_read", map[string]any{"User": u, "CSRF": s.CSRF, "Count": count})
}

// printJobsDeleteRead deletes every job the owner has read.
func (a *App) printJobsDeleteRead(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	if r.PostFormValue("confirm") != "yes" {
		http.Redirect(w, r, "/prints/delete-read", http.StatusSeeOther)
		return
	}
	for {
		ids, err := a.DB.ReadPrintJobIDs(r.Context(), u.ID, printPurgeBatch)
		if err != nil {
			dbError(w, err)
			return
		}
		for _, id := range ids {
			if _, err := a.deletePrintJob(r.Context(), u.ID, id); err != nil {
				dbError(w, err)
				return
			}
		}
		if len(ids) < printPurgeBatch {
			break
		}
	}
	http.Redirect(w, r, "/prints", http.StatusSeeOther)
}

// setPrintRetention saves the user's retention choice from Settings.
func (a *App) setPrintRetention(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	var choice int
	switch r.PostFormValue("retention") {
	case "default":
		choice = 0
	case "keep":
		choice = PrintRetentionKeep
	case "days":
		days, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("days")))
		if err != nil || days < 1 {
			http.Error(w, "enter a number of days", http.StatusBadRequest)
			return
		}
		choice = days
	default:
		http.Error(w, "choose a retention option", http.StatusBadRequest)
		return
	}
	if err := a.printRetention().validateChoice(choice); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := a.DB.SetPrintRetention(r.Context(), u.ID, choice); err != nil {
		dbError(w, err)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
