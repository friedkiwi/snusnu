package server

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
	"github.com/google/uuid"
)

// savePrintJob is called only after a printer conversation has accepted a
// complete job. The authenticated circuit source supplies the owner and SNA
// names; printer bytes never supply account ownership. separator is the IBM
// i separator page sent just before the file, or nil; it alone supplies the
// job's title and spool metadata.
func (a *App) savePrintJob(ctx context.Context, peer LocalPeer, device string, separator *printer.SeparatorInfo, scs []byte) (store.PrintJob, error) {
	if !peer.SNAPeer().Valid() || peer.RouterID == "" || len(scs) == 0 || len(scs) > printer.MaxJobBytes || !validRouterName(device) || len(device) > 32 {
		return store.PrintJob{}, errors.New("invalid print job source or data")
	}
	// The host has already handed this file over; a stream the preview
	// renderer cannot interpret is still stored, without a page count.
	pages, err := printer.RenderSCS(scs)
	if err != nil {
		log.Printf("print job stored without preview: render SCS: %v", err)
		pages = nil
	}
	var spool *store.PrintSpoolInfo
	var title string
	if separator != nil {
		spool = printSpoolInfo(*separator)
		title = printJobTitle(spool, separator.CopyNumber)
	}
	id := uuid.NewString()
	finalPath := filepath.Join(a.printDir, id+".scs")
	tempPath := filepath.Join(a.printDir, id+".tmp")
	file, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return store.PrintJob{}, err
	}
	defer os.Remove(tempPath)
	if _, err = file.Write(scs); err != nil {
		file.Close()
		return store.PrintJob{}, err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return store.PrintJob{}, err
	}
	if err = file.Close(); err != nil {
		return store.PrintJob{}, err
	}
	if err = os.Rename(tempPath, finalPath); err != nil {
		return store.PrintJob{}, err
	}
	// The file contents are synced above. Persist the new directory entry before
	// committing a database row or acknowledging the print to its sender.
	dir, err := os.Open(a.printDir)
	if err != nil {
		os.Remove(finalPath)
		return store.PrintJob{}, err
	}
	err = dir.Sync()
	closeErr := dir.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(finalPath)
		return store.PrintJob{}, err
	}
	job := store.PrintJob{ID: id, OwnerID: peer.OwnerID, SourceRouterID: peer.RouterID, SourceNetID: peer.NetID, SourceCP: peer.CP, SourceLU: peer.LU, DeviceName: device, Title: title, ByteCount: int64(len(scs)), PageCount: int64(len(pages)), CreatedAt: store.Now(), Spool: spool}
	if err = a.DB.InsertPrintJob(ctx, job); err != nil {
		os.Remove(finalPath)
		return store.PrintJob{}, err
	}
	a.queuePrintNotice(job)
	return job, nil
}

func (a *App) readPrintJob(ctx context.Context, ownerID, id string) (store.PrintJob, []byte, error) {
	job, err := a.DB.PrintJobByID(ctx, ownerID, id)
	if err != nil {
		return store.PrintJob{}, nil, err
	}
	if _, err = uuid.Parse(job.ID); err != nil {
		return store.PrintJob{}, nil, store.ErrNotFound
	}
	file, err := os.Open(filepath.Join(a.printDir, job.ID+".scs"))
	if errors.Is(err, os.ErrNotExist) {
		// Deleted between the row lookup and the open.
		return store.PrintJob{}, nil, store.ErrNotFound
	}
	if err != nil {
		return store.PrintJob{}, nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, printer.MaxJobBytes+1))
	if err != nil || len(data) != int(job.ByteCount) || len(data) > printer.MaxJobBytes {
		return store.PrintJob{}, nil, errors.New("stored print data is incomplete")
	}
	return job, data, nil
}

// maxSeparatorText bounds each stored separator label and value, in runes.
const maxSeparatorText = 64

// printSpoolInfo converts separator metadata for storage. Printed text is
// trimmed to bounded, printable strings; it is shown but never trusted.
func printSpoolInfo(info printer.SeparatorInfo) *store.PrintSpoolInfo {
	spool := &store.PrintSpoolInfo{Source: store.PrintSpoolSeparator, JobName: separatorText(info.JobName), JobUser: separatorText(info.User),
		JobNumber: separatorText(info.JobNumber), FileName: separatorText(info.FileName), JobSystemName: separatorText(info.JobSystemName),
		Created: separatorText(strings.TrimSpace(info.CreationDate + " " + info.CreationTime))}
	if n, err := strconv.ParseInt(info.FileNumber, 10, 32); err == nil && n > 0 {
		spool.FileNumber = n
	}
	for i, field := range info.Fields {
		if i == 32 {
			break
		}
		spool.Fields = append(spool.Fields, store.PrintSpoolField{Label: separatorText(field.Label), Value: separatorText(field.Value)})
	}
	return spool
}

func separatorText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > maxSeparatorText {
		s = string(runes[:maxSeparatorText])
	}
	return s
}

// printJobTitle names a job by its spool file and IBM i qualified job, as
// in "QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)". A copy after the first
// adds ", copy 2". Without a spool file or job name the title is empty.
func printJobTitle(spool *store.PrintSpoolInfo, copyNumber string) string {
	var details []string
	if job := spool.QualifiedJob(); job != "" {
		details = append(details, "job "+job)
	}
	if spool.FileNumber > 0 {
		details = append(details, "file "+strconv.FormatInt(spool.FileNumber, 10))
	}
	if n, err := strconv.Atoi(copyNumber); err == nil && n > 1 {
		details = append(details, "copy "+strconv.Itoa(n))
	}
	if spool.FileName == "" && spool.JobName == "" && spool.JobNumber == "" {
		return ""
	}
	title := spool.FileName
	if title == "" {
		title = "Spool file"
	}
	if len(details) != 0 {
		title += " (" + strings.Join(details, ", ") + ")"
	}
	if runes := []rune(title); len(runes) > 80 {
		title = string(runes[:80])
	}
	return title
}
