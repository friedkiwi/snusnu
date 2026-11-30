package server

import (
	"context"
	"errors"
	"io"
	"log"
	"os"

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
	file      *os.File
	path      string
	size      int
	separator *printer.SeparatorInfo
}

// maxSeparatorBytes bounds the files examined for a separator page. The
// V4R4 and V5R4 separators are under 1 KiB.
const maxSeparatorBytes = 16 << 10

func (s *printerSpool) append(dir string, data []byte) error {
	if len(data) == 0 || len(data) > printer.MaxJobBytes-s.size {
		return errors.New("printer spool size limit exceeded")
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
		s.file, s.path = file, file.Name()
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

func (s *printerSpool) finish(ctx context.Context, a *App, source LocalPeer, device string) error {
	if s.file == nil || s.size == 0 {
		return errors.New("empty printer spool")
	}
	if err := s.file.Close(); err != nil {
		return err
	}
	s.file = nil
	data, err := os.ReadFile(s.path)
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
		os.Remove(s.path)
		s.path, s.size = "", 0
		return nil
	}
	separator := s.separator
	s.separator = nil
	job, err := a.savePrintJob(ctx, source, device, separator, data)
	if err != nil {
		return err
	}
	log.Printf("printer file stored: job=%s owner=%s source=%s.%s/%s device=%s bytes=%d pages=%d separator=%t", job.ID, job.OwnerID, job.SourceNetID, job.SourceCP, job.SourceLU, device, job.ByteCount, job.PageCount, job.Spool != nil)
	os.Remove(s.path)
	s.path, s.size = "", 0
	return nil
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

// close drops the partial file and any held separator metadata.
func (s *printerSpool) close() {
	if s.file != nil {
		s.file.Close()
	}
	if s.path != "" {
		os.Remove(s.path)
	}
	*s = printerSpool{}
}
