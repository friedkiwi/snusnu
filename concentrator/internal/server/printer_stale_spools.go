package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// printerStaleSpoolMinAge keeps the scheduled sweep away from any partial
// file modified recently, in addition to the live-circuit check.
const printerStaleSpoolMinAge = time.Hour

// removeStalePrinterSpools deletes printer-*.partial files that no live
// printer circuit owns and that were last modified at least minAge ago. The
// host must resend those files: their circuits are gone. It holds the
// printer service's mutex for the whole sweep, so no circuit can create,
// publish or discard a spool file meanwhile.
//
// StartLocalSNA calls it with minAge 0 before any circuit can exist, to
// clear files left by an earlier process; the printer-stale-spools task
// calls it with printerStaleSpoolMinAge. Without a printer service (the QA
// printer probe keeps its own spools) it removes nothing.
func (a *App) removeStalePrinterSpools(minAge time.Duration) (int, error) {
	s := a.printerService
	if s == nil {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	live := make(map[string]bool, len(s.circuits))
	for _, c := range s.circuits {
		if c.spool == nil {
			continue
		}
		if path := c.spool.spool.livePath(); path != "" {
			live[filepath.Clean(path)] = true
		}
	}
	for _, ctl := range s.controllers {
		if path := ctl.spool.spool.livePath(); path != "" {
			live[filepath.Clean(path)] = true
		}
	}
	matches, err := filepath.Glob(filepath.Join(a.printDir, "printer-*.partial"))
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, path := range matches {
		if live[filepath.Clean(path)] {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if minAge > 0 && time.Since(info.ModTime()) < minAge {
			continue
		}
		if err := os.Remove(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("remove stale printer spool %s: %v", filepath.Base(path), err)
			}
			continue
		}
		removed++
	}
	return removed, nil
}

// printerStaleSpoolsTask is the printer-stale-spools scheduled task.
func (a *App) printerStaleSpoolsTask(context.Context) (string, error) {
	if a.printerService == nil {
		return "Printer service is not running; no spool files checked.", nil
	}
	removed, err := a.removeStalePrinterSpools(printerStaleSpoolMinAge)
	return fmt.Sprintf("Removed %d stale printer spool files.", removed), err
}
