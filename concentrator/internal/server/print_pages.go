package server

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	usage, err := a.printUsageView(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	missingMetadata := false
	for _, item := range items {
		missingMetadata = missingMetadata || item.Spool == nil
	}
	a.render(w, "print_jobs", map[string]any{"User": u, "CSRF": s.CSRF, "Items": items, "Search": q, "MissingMetadata": missingMetadata, "Page": page, "HasPrev": page > 1, "PrevPage": page - 1, "HasNext": hasNext, "NextPage": page + 1, "Retention": retention, "Usage": usage})
}

const (
	// printRenderSlots bounds the print renders (previews and PDFs) that
	// run at once across all users; each may hold a 32 MiB job, its page
	// image and its output.
	printRenderSlots = 3
	// printWebMaxCells bounds the page image a web render may build: 8 MiB
	// of one-byte cells, room for 1000 full 132x66 pages. Larger jobs are
	// downloadable as raw SCS only.
	printWebMaxCells = 8 << 20
	// printPreviewPages is the most pages the HTML preview shows; the PDF
	// has them all.
	printPreviewPages = 100
	// printDownloadTimeout replaces the server's 10 s write timeout for
	// print downloads, so a large PDF or SCS file reaches a slow client.
	printDownloadTimeout = 10 * time.Minute
)

var printRenderSem = make(chan struct{}, printRenderSlots)

// printRenderWait is how long a request waits for a render slot.
var printRenderWait = 30 * time.Second

// acquirePrintRender waits for a render slot. It reports false, having
// answered the request, when the wait times out or the client leaves.
func acquirePrintRender(w http.ResponseWriter, r *http.Request) (func(), bool) {
	timer := time.NewTimer(printRenderWait)
	defer timer.Stop()
	select {
	case printRenderSem <- struct{}{}:
		return func() { <-printRenderSem }, true
	case <-timer.C:
		w.Header().Set("Retry-After", "30")
		http.Error(w, "the print renderer is busy; try again shortly", http.StatusServiceUnavailable)
	case <-r.Context().Done():
	}
	return nil, false
}

// extendPrintWrite lets this response outlast the server's write timeout.
func extendPrintWrite(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(printDownloadTimeout))
}

func (a *App) printJob(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	job, raw, err := a.readPrintJob(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		printReadError(w, err)
		return
	}
	a.markPrintJobViewed(r.Context(), &job)
	release, ok := acquirePrintRender(w, r)
	if !ok {
		return
	}
	var preview []printPreviewPage
	total := 0
	if pages, err := printer.RenderSCSLimit(raw, printWebMaxCells); err == nil {
		total = len(pages)
		preview = previewPages(pages[:min(len(pages), printPreviewPages)])
	}
	release()
	extendPrintWrite(w)
	a.render(w, "print_job", map[string]any{"User": u, "CSRF": s.CSRF, "Job": job, "Pages": preview, "TotalPages": total, "MorePages": total > len(preview)})
}

func (a *App) printJobPDF(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	job, err := a.DB.PrintJobByID(r.Context(), u.ID, r.PathValue("id"))
	if err == nil {
		_, err = uuid.Parse(job.ID)
	}
	if err != nil {
		printReadError(w, store.ErrNotFound)
		return
	}
	extendPrintWrite(w)
	file, err := os.Open(a.printPDFPath(job.ID))
	if errors.Is(err, os.ErrNotExist) {
		file, err = a.renderPrintPDF(w, r, job)
		if file == nil && err == nil {
			return // answered
		}
	}
	if err != nil {
		printReadError(w, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		printReadError(w, err)
		return
	}
	a.markPrintJobViewed(r.Context(), &job)
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+job.ID+".pdf\"")
	http.ServeContent(w, r, "", info.ModTime(), file)
}

func (a *App) printPDFPath(id string) string { return filepath.Join(a.printDir, id+".pdf") }

// renderPrintPDF renders a job's PDF into a temporary file in the print
// directory and returns it open for reading. The PDF is then kept as the
// job's cached copy if it fits the owner's quota and the free-space floor;
// otherwise the temporary file is removed once the caller has served it.
// It returns (nil, nil) after answering the request itself.
func (a *App) renderPrintPDF(w http.ResponseWriter, r *http.Request, job store.PrintJob) (*os.File, error) {
	q := a.printQuota()
	if err := checkPrintDiskFree(a.printDir, q.MinFreeBytes, job.ByteCount); err != nil {
		w.Header().Set("Retry-After", "300")
		http.Error(w, "print storage is full; download the raw SCS instead", http.StatusServiceUnavailable)
		return nil, nil
	}
	release, ok := acquirePrintRender(w, r)
	if !ok {
		return nil, nil
	}
	_, raw, err := a.readPrintJob(r.Context(), job.OwnerID, job.ID)
	if err != nil {
		release()
		return nil, err
	}
	pages, err := printer.RenderSCSLimit(raw, printWebMaxCells)
	if err != nil || len(pages) == 0 {
		release()
		http.Error(w, "this print file has no preview; download the raw SCS instead", http.StatusUnprocessableEntity)
		return nil, nil
	}
	file, err := os.CreateTemp(a.printDir, job.ID+".pdf-*.tmp")
	if err != nil {
		release()
		return nil, err
	}
	err = writeGreenbarPDF(file, pages)
	release()
	if err == nil {
		err = file.Sync()
	}
	var size int64
	if err == nil {
		size, err = file.Seek(0, io.SeekEnd)
	}
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		file.Close()
		os.Remove(file.Name())
		return nil, err
	}
	if a.cachePrintPDF(r.Context(), job, file.Name(), size) {
		return file, nil
	}
	// Not cached: unlink now; the open file stays readable until closed.
	os.Remove(file.Name())
	return file, nil
}

// cachePrintPDF keeps a rendered PDF as the job's cached copy when the
// owner's quota and the free-space floor allow. The size is recorded
// before the file is renamed into place, so a cached PDF is never
// uncounted; one left by a job deleted meanwhile is an orphan the
// print-orphan-files task removes.
func (a *App) cachePrintPDF(ctx context.Context, job store.PrintJob, temp string, size int64) bool {
	q := a.printQuota()
	if checkPrintDiskFree(a.printDir, q.MinFreeBytes, 0) != nil {
		return false
	}
	usage, err := a.DB.PrintUsage(ctx, job.OwnerID)
	if err != nil || q.check(usage, printPending{bytes: size}) != nil {
		return false
	}
	if ok, err := a.DB.SetPrintJobPDFBytes(ctx, job.OwnerID, job.ID, size); err != nil || !ok {
		return false
	}
	if err := os.Rename(temp, a.printPDFPath(job.ID)); err != nil {
		a.DB.SetPrintJobPDFBytes(ctx, job.OwnerID, job.ID, 0)
		return false
	}
	return true
}

// printJobSCS returns the stored print data unchanged, including files the
// preview renderer cannot interpret. The file is streamed, not loaded.
func (a *App) printJobSCS(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	job, err := a.DB.PrintJobByID(r.Context(), u.ID, r.PathValue("id"))
	if err == nil {
		_, err = uuid.Parse(job.ID)
	}
	if err != nil {
		printReadError(w, store.ErrNotFound)
		return
	}
	file, err := os.Open(filepath.Join(a.printDir, job.ID+".scs"))
	if errors.Is(err, os.ErrNotExist) {
		err = store.ErrNotFound
	}
	if err != nil {
		printReadError(w, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() != job.ByteCount {
		printReadError(w, errors.New("stored print data is incomplete"))
		return
	}
	extendPrintWrite(w)
	a.markPrintJobViewed(r.Context(), &job)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+job.ID+".scs\"")
	http.ServeContent(w, r, "", info.ModTime(), file)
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
