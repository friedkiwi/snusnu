package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// New print emails go out from one background worker so that storing a
// print never waits for, or fails because of, the mail server. Each user
// gets at most printNoticeLimit emails per printNoticeWindow seconds; prints
// beyond that are stored as usual without an email.
const (
	printNoticeLimit  = 2
	printNoticeWindow = 60
	printNoticeQueue  = 256
)

// mailConfigured reports whether this concentrator can send email that is
// not only written to the log.
func (a *App) mailConfigured() bool {
	return a.Config.SMTPAddr != "" && a.Config.SMTPFrom != ""
}

// queuePrintNotice hands a stored job to the notification worker. It never
// blocks: when the queue is full the email is skipped and logged.
func (a *App) queuePrintNotice(job store.PrintJob) {
	if !a.mailConfigured() {
		return
	}
	a.printNoticeOnce.Do(func() {
		size := a.printNoticeQueue
		if size <= 0 {
			size = printNoticeQueue
		}
		a.printNotices = make(chan store.PrintJob, size)
		go func() {
			for job := range a.printNotices {
				a.deliverPrintNotice(context.Background(), job)
			}
		}()
	})
	select {
	case a.printNotices <- job:
	default:
		log.Printf("print notice queue full; no email for job=%s owner=%s", job.ID, job.OwnerID)
	}
}

// deliverPrintNotice emails the job's owner if they asked for it, have a
// verified address and are within the rate limit. It reports whether an
// email was sent; every failure is logged and otherwise ignored.
func (a *App) deliverPrintNotice(ctx context.Context, job store.PrintJob) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	on, err := a.DB.PrintNotify(ctx, job.OwnerID)
	if err != nil {
		log.Printf("print notice for job=%s: read setting: %v", job.ID, err)
		return false
	}
	if !on {
		return false
	}
	u, err := a.DB.UserByID(ctx, job.OwnerID)
	if err != nil {
		log.Printf("print notice for job=%s: read owner: %v", job.ID, err)
		return false
	}
	if u.VerifiedAt == 0 || u.Email == "" {
		log.Printf("print notice skipped: job=%s owner=%s has no verified email address", job.ID, job.OwnerID)
		return false
	}
	if n, over := a.overLimit(ctx, store.Hash("print-notice:"+job.OwnerID), printNoticeLimit, printNoticeWindow); over {
		log.Printf("print notice skipped: job=%s owner=%s over the limit of %d emails per minute (%d)", job.ID, job.OwnerID, printNoticeLimit, n)
		return false
	}
	routerName := ""
	if r, err := a.DB.RouterByID(ctx, job.SourceRouterID); err == nil {
		routerName = r.DisplayName
	}
	subject, body := a.printNoticeMessage(job, routerName)
	if err := a.sendMail(u.Email, subject, body); err != nil {
		log.Printf("print notice delivery failed: job=%s address %s: %v", job.ID, a.logAddress(u.Email), err)
		return false
	}
	return true
}

// printNoticeMessage writes the email for a new print: what arrived and
// where to find it, never the print itself.
func (a *App) printNoticeMessage(job store.PrintJob, routerName string) (subject, body string) {
	name := job.Title
	if name == "" && job.Spool != nil && job.Spool.FileName != "" {
		name = job.Spool.FileName
	}
	if name == "" {
		name = job.DisplayTitle()
	}
	subject = "New print: " + name
	var b strings.Builder
	b.WriteString("A new print is available on snusnu.\n\n")
	b.WriteString(strings.TrimRight(a.Config.Origin, "/") + "/prints/" + job.ID + "\n\n")
	line := func(label, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%-11s %s\n", label+":", value)
		}
	}
	line("Title", job.Title)
	if s := job.Spool; s != nil {
		file := s.FileName
		if s.FileNumber > 0 {
			file = strings.TrimSpace(file + " (file " + strconv.FormatInt(s.FileNumber, 10) + ")")
		}
		line("Spool file", file)
		var parts []string
		if s.JobName != "" {
			parts = append(parts, "name "+s.JobName)
		}
		if s.JobUser != "" {
			parts = append(parts, "user "+s.JobUser)
		}
		if s.JobNumber != "" {
			parts = append(parts, "number "+s.JobNumber)
		}
		line("Job", strings.Join(parts, ", "))
	}
	source := job.SourceNetID + "." + job.SourceCP + " / " + job.SourceLU
	if routerName != "" {
		source += " via " + routerName
	}
	line("Source", source)
	if job.PageCount > 0 {
		line("Pages", strconv.FormatInt(job.PageCount, 10))
	}
	line("Size", printSize(job.ByteCount))
	line("Received", time.Unix(job.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	b.WriteString("\nYou receive this email because new print notifications are on in your settings:\n")
	b.WriteString(strings.TrimRight(a.Config.Origin, "/") + "/settings#print-notify\n")
	return subject, b.String()
}

func printSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB (%d bytes)", float64(n)/(1<<20), n)
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB (%d bytes)", float64(n)/(1<<10), n)
	}
	return fmt.Sprintf("%d bytes", n)
}

// setPrintNotify saves the new print email choice from Settings.
func (a *App) setPrintNotify(w http.ResponseWriter, r *http.Request, u store.User, _ store.Session) {
	on := r.PostFormValue("notify") == "1"
	if on && !a.mailConfigured() {
		http.Error(w, "this concentrator cannot send email", http.StatusBadRequest)
		return
	}
	if err := a.DB.SetPrintNotify(r.Context(), u.ID, on); err != nil {
		dbError(w, err)
		return
	}
	http.Redirect(w, r, "/settings#print-notify", http.StatusSeeOther)
}
