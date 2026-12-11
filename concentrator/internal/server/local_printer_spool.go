package server

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"sync"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/sna/services/printer"
)

// printerSpool holds one uncommitted printer file in a private temporary
// file. Each append is synced before it returns, because the caller then
// acknowledges that data to the host. A file ends at the host's closing
// definite-response chain (printer.EndsPrintFile); finish publishes it.
//
// A writer started with FILESEP sends each spool file's IBM i separator page
// as its own complete file just before the spool file. finish keeps such a
// page's metadata, instead of storing it, and attaches it to the next file
// this spool (one circuit's printer device) completes. A later separator
// replaces an unused one, and close (circuit end, device reset or an
// abandoned file) drops it, so metadata never reaches a file it was not
// sent with. The stored SCS is only the spool file itself.
type printerSpool struct {
	// mu guards path, which the stale-spool sweep reads from another
	// goroutine. Everything else belongs to the one goroutine that feeds
	// the circuit's printer data, which may be a worker rather than the
	// hub's delivery goroutine.
	mu        sync.Mutex
	file      *os.File
	path      string
	size      int
	separator *printer.SeparatorInfo

	// app and owner select the quota a file is charged to. appendFor
	// and finish set them; they survive close, since a circuit keeps its
	// authenticated owner across files.
	app   *App
	owner string
	// stored is the owner's stored use when this file began, and
	// reserved the bytes this file holds in app.printPending; counted
	// is set once the file holds one pending file there.
	stored   store.PrintUsage
	reserved int64
	counted  bool
}

// maxSeparatorBytes bounds the files examined for a separator page. The
// V4R4 and V5R4 separators are under 1 KiB.
const maxSeparatorBytes = 16 << 10

// livePath is the partial file this spool owns, or "".
func (s *printerSpool) livePath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

func (s *printerSpool) setPath(path string) {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
}

// bind charges this spool's files to the authenticated owner's quota.
func (s *printerSpool) bind(a *App, ownerID string) {
	if s.app == nil && a != nil && ownerID != "" {
		s.app, s.owner = a, ownerID
	}
}

// appendFor appends data for the circuit's authenticated source. Before
// the data is written, and so before the controller acknowledges it, it
// checks the free-space floor and the owner's job and byte quotas; a
// refusal returns an error wrapping errPrintStorageFull. It is safe to call
// from any one goroutine per spool.
func (s *printerSpool) appendFor(a *App, source LocalPeer, data []byte) error {
	s.bind(a, source.OwnerID)
	return s.append(a.printDir, data)
}

// append appends data to the file. Without an owner bound by appendFor or
// an earlier finish, only the free-space floor is checked here; finish
// still checks the owner's quota before storing the file.
func (s *printerSpool) append(dir string, data []byte) error {
	if len(data) == 0 || len(data) > printer.MaxJobBytes-s.size {
		return errors.New("printer spool size limit exceeded")
	}
	if err := s.admit(dir, int64(len(data))); err != nil {
		return err
	}
	if s.file == nil {
		file, err := os.CreateTemp(dir, "printer-*.partial")
		if err != nil {
			return err
		}
		if err := file.Chmod(0600); err != nil {
			file.Close()
			os.Remove(file.Name())
			return err
		}
		parent, err := os.Open(dir)
		if err != nil {
			file.Close()
			os.Remove(file.Name())
			return err
		}
		err = parent.Sync()
		closeErr := parent.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			file.Close()
			os.Remove(file.Name())
			return err
		}
		s.file = file
		s.setPath(file.Name())
	}
	n, err := s.file.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	s.size += len(data)
	return nil
}

// admit checks that n more bytes may be stored and reserves them against
// the owner's quota.
func (s *printerSpool) admit(dir string, n int64) error {
	q := s.app.printQuota()
	if err := checkPrintDiskFree(dir, q.MinFreeBytes, n); err != nil {
		logPrintRefusal(s.owner, err)
		return err
	}
	if s.app == nil {
		return nil
	}
	if !s.counted {
		stored, err := s.app.printUsage(s.owner)
		if err != nil {
			return err
		}
		if err := s.app.printPending.reserve(s.owner, stored, q, n, true); err != nil {
			logPrintRefusal(s.owner, err)
			return err
		}
		s.stored, s.counted, s.reserved = stored, true, n
		return nil
	}
	if err := s.app.printPending.reserve(s.owner, s.stored, q, n, false); err != nil {
		logPrintRefusal(s.owner, err)
		return err
	}
	s.reserved += n
	return nil
}

// releaseQuota returns this file's pending reservation.
func (s *printerSpool) releaseQuota() {
	if s.app != nil && (s.counted || s.reserved != 0) {
		s.app.printPending.release(s.owner, s.reserved, s.counted)
	}
	s.stored, s.reserved, s.counted = store.PrintUsage{}, 0, false
}

// checkQuotaAtCommit checks the owner's quota against current stored use
// before a complete file is stored: other circuits may have stored files
// since this one began, and a file appended before an owner was bound has
// no reservation yet.
func (s *printerSpool) checkQuotaAtCommit() error {
	if s.app == nil {
		return nil
	}
	q := s.app.printQuota()
	if err := checkPrintDiskFree(s.app.printDir, q.MinFreeBytes, int64(s.size)); err != nil {
		logPrintRefusal(s.owner, err)
		return err
	}
	stored, err := s.app.printUsage(s.owner)
	if err != nil {
		return err
	}
	// Other files still being received, then this one.
	others := s.app.printPending.get(s.owner)
	others.bytes -= s.reserved
	if s.counted {
		others.files--
	}
	others.bytes += int64(s.size)
	others.files++
	if err := q.check(stored, others); err != nil {
		logPrintRefusal(s.owner, err)
		return err
	}
	return nil
}

// finish publishes the complete file. It only touches this spool, the
// database and the print directory, so it may run on a worker goroutine
// while other circuits continue; it renders the file once, to count its
// pages, with no lock held.
func (s *printerSpool) finish(ctx context.Context, a *App, source LocalPeer, device string) error {
	if s.file == nil || s.size == 0 {
		return errors.New("empty printer spool")
	}
	s.bind(a, source.OwnerID)
	if err := s.file.Close(); err != nil {
		return err
	}
	s.file = nil
	data, err := os.ReadFile(s.livePath())
	if err != nil {
		return err
	}
	if len(data) != s.size {
		return errors.New("printer spool size changed")
	}
	if info, ok := separatorPage(data); ok {
		if s.separator != nil {
			log.Printf("printer separator replaced before use: source=%s.%s/%s device=%s file=%s", source.NetID, source.CP, source.LU, device, s.separator.FileName)
		}
		s.separator = &info
		a.debugSNA("printer separator held: source=%s.%s/%s device=%s job=%s/%s/%s file=%s number=%s copy=%s", source.NetID, source.CP, source.LU, device,
			info.JobNumber, info.User, info.JobName, info.FileName, info.FileNumber, info.CopyNumber)
		s.removeFile()
		return nil
	}
	if err := s.checkQuotaAtCommit(); err != nil {
		return err
	}
	separator := s.separator
	s.separator = nil
	job, err := a.savePrintJob(ctx, source, device, separator, data)
	if err != nil {
		return err
	}
	log.Printf("printer file stored: job=%s owner=%s source=%s.%s/%s device=%s bytes=%d pages=%d separator=%t", job.ID, job.OwnerID, job.SourceNetID, job.SourceCP, job.SourceLU, device, job.ByteCount, job.PageCount, job.Spool != nil)
	s.removeFile()
	return nil
}

// removeFile deletes the partial file and returns its quota reservation.
func (s *printerSpool) removeFile() {
	if path := s.livePath(); path != "" {
		os.Remove(path)
	}
	s.setPath("")
	s.size = 0
	s.releaseQuota()
}

// separatorPage reports whether a complete file is an IBM i separator page.
func separatorPage(data []byte) (printer.SeparatorInfo, bool) {
	if len(data) > maxSeparatorBytes {
		return printer.SeparatorInfo{}, false
	}
	pages, err := printer.RenderSCS(data)
	if err != nil {
		return printer.SeparatorInfo{}, false
	}
	return printer.ParseSeparatorPage(pages)
}

// close drops the partial file and any held separator metadata. The
// owner binding is kept.
func (s *printerSpool) close() {
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	s.removeFile()
	s.separator = nil
}
