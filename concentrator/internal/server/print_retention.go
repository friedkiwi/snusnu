package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// DefaultPrintRetentionDays applies when SNUSNU_PRINT_RETENTION_DAYS is unset.
	DefaultPrintRetentionDays = 30
	// DefaultPrintRetentionMaxDays applies when SNUSNU_PRINT_RETENTION_MAX_DAYS is unset.
	DefaultPrintRetentionMaxDays = 365
	// PrintRetentionKeep (-1) as the default means no automatic purge; as the
	// maximum it means no upper limit, so users may also keep prints forever.
	PrintRetentionKeep = -1
	// printRetentionLimitDays is a sanity bound of about 100 years.
	printRetentionLimitDays = 36500
	// printOrphanMinAge keeps the periodic orphan sweep away from a file that
	// savePrintJob has written but not yet recorded.
	printOrphanMinAge = time.Hour
	printPurgeBatch   = 500
)

// ParsePrintRetention parses the SNUSNU_PRINT_RETENTION_DAYS and
// SNUSNU_PRINT_RETENTION_MAX_DAYS values. An empty value selects its default.
func ParsePrintRetention(defaultValue, maxValue string) (int, int, error) {
	parse := func(name, value string, fallback int) (int, error) {
		value = strings.TrimSpace(value)
		if value == "" {
			return fallback, nil
		}
		days, err := strconv.Atoi(value)
		if err != nil || !validRetentionSetting(days) {
			return 0, fmt.Errorf("%s must be -1 or a number of days from 1 to %d", name, printRetentionLimitDays)
		}
		return days, nil
	}
	defaultDays, err := parse("SNUSNU_PRINT_RETENTION_DAYS", defaultValue, DefaultPrintRetentionDays)
	if err != nil {
		return 0, 0, err
	}
	maxDays, err := parse("SNUSNU_PRINT_RETENTION_MAX_DAYS", maxValue, DefaultPrintRetentionMaxDays)
	if err != nil {
		return 0, 0, err
	}
	if err = validatePrintRetention(defaultDays, maxDays); err != nil {
		return 0, 0, err
	}
	return defaultDays, maxDays, nil
}

func validRetentionSetting(days int) bool {
	return days == PrintRetentionKeep || (days >= 1 && days <= printRetentionLimitDays)
}

func validatePrintRetention(defaultDays, maxDays int) error {
	if !validRetentionSetting(defaultDays) || !validRetentionSetting(maxDays) {
		return fmt.Errorf("print retention must be -1 or a number of days from 1 to %d", printRetentionLimitDays)
	}
	if maxDays == PrintRetentionKeep {
		return nil
	}
	if defaultDays == PrintRetentionKeep {
		return errors.New("SNUSNU_PRINT_RETENTION_DAYS=-1 (keep) requires SNUSNU_PRINT_RETENTION_MAX_DAYS=-1")
	}
	if defaultDays > maxDays {
		return errors.New("SNUSNU_PRINT_RETENTION_DAYS must not exceed SNUSNU_PRINT_RETENTION_MAX_DAYS")
	}
	return nil
}

// printRetentionPolicy holds the concentrator limits. A user's stored choice
// is 0 (follow Default), -1 (keep until deleted) or a number of days.
type printRetentionPolicy struct{ Default, Max int }

func (a *App) printRetention() printRetentionPolicy {
	return printRetentionPolicy{Default: a.Config.PrintRetentionDays, Max: a.Config.PrintRetentionMaxDays}
}

// validateChoice checks a choice a user is about to save.
func (p printRetentionPolicy) validateChoice(choice int) error {
	switch {
	case choice == 0:
		return nil
	case choice == PrintRetentionKeep:
		if p.Max != PrintRetentionKeep {
			return fmt.Errorf("prints can be kept for at most %d days", p.Max)
		}
		return nil
	case choice < 1 || choice > printRetentionLimitDays:
		return fmt.Errorf("choose a number of days from 1 to %d", p.limit())
	case p.Max != PrintRetentionKeep && choice > p.Max:
		return fmt.Errorf("prints can be kept for at most %d days", p.Max)
	}
	return nil
}

// limit is the largest number of days a user may enter.
func (p printRetentionPolicy) limit() int {
	if p.Max == PrintRetentionKeep {
		return printRetentionLimitDays
	}
	return p.Max
}

// effective returns the days after which a stored choice purges a job, or -1
// to keep it. A choice above a since-lowered maximum is clamped here, at
// purge time; the stored choice is left unchanged.
func (p printRetentionPolicy) effective(choice int) int {
	if choice == 0 {
		choice = p.Default
	}
	if p.Max == PrintRetentionKeep {
		return choice
	}
	if choice == PrintRetentionKeep || choice > p.Max {
		return p.Max
	}
	return choice
}

// printRetentionView describes a user's retention for the Prints and Settings
// pages.
type printRetentionView struct {
	Choice, Default, Max, Effective, Limit int
	// Days prefills the "delete after" field.
	Days int
	// Clamped is set when the saved choice exceeds the current maximum.
	Clamped bool
	// Mode selects the Settings option: "default", "days" or "keep".
	Mode string
}

func (a *App) printRetentionView(ctx context.Context, userID string) (printRetentionView, error) {
	choice, err := a.DB.PrintRetention(ctx, userID)
	if err != nil {
		return printRetentionView{}, err
	}
	p := a.printRetention()
	v := printRetentionView{Choice: choice, Default: p.Default, Max: p.Max, Effective: p.effective(choice), Limit: p.limit(), Days: choice}
	v.Clamped = p.Max != PrintRetentionKeep && (choice == PrintRetentionKeep || choice > p.Max)
	switch {
	case choice == 0:
		v.Mode = "default"
	case choice == PrintRetentionKeep && p.Max == PrintRetentionKeep:
		v.Mode = "keep"
	default:
		v.Mode = "days"
	}
	if v.Days <= 0 {
		v.Days = v.Effective
		if v.Days <= 0 {
			v.Days = min(DefaultPrintRetentionDays, v.Limit)
		}
	}
	return v, nil
}

// purgeExpiredPrintJobs deletes jobs older than each owner's effective
// retention and returns how many it removed.
func (a *App) purgeExpiredPrintJobs(ctx context.Context, now time.Time) (int, error) {
	owners, err := a.DB.PrintRetentionOwners(ctx)
	if err != nil {
		return 0, err
	}
	p := a.printRetention()
	removed := 0
	for _, owner := range owners {
		days := p.effective(owner.Days)
		if days == PrintRetentionKeep {
			continue
		}
		cutoff := now.Unix() - int64(days)*86400
		for {
			ids, err := a.DB.ExpiredPrintJobIDs(ctx, owner.ID, cutoff, printPurgeBatch)
			if err != nil {
				return removed, err
			}
			for _, id := range ids {
				deleted, err := a.deletePrintJob(ctx, owner.ID, id)
				if err != nil {
					return removed, err
				}
				if deleted {
					removed++
				}
			}
			if len(ids) < printPurgeBatch {
				break
			}
		}
	}
	return removed, nil
}

// deletePrintJob removes the owner's job row and then its spool file. The row
// goes first, so a job is never listed without its data; a file left behind
// by a failed removal is collected by the orphan sweep.
func (a *App) deletePrintJob(ctx context.Context, ownerID, id string) (bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return false, nil
	}
	deleted, err := a.DB.DeletePrintJob(ctx, ownerID, id)
	if err != nil || !deleted {
		return false, err
	}
	a.removePrintFile(id)
	return true, nil
}

// removePrintFile deletes a job's spool file, tolerating one already gone.
func (a *App) removePrintFile(id string) {
	if _, err := uuid.Parse(id); err != nil {
		return
	}
	if err := os.Remove(filepath.Join(a.printDir, id+".scs")); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("remove print file %s: %v", id, err)
	}
}

// removeOrphanPrintFiles deletes <uuid>.scs files that have no job row and
// leftover <uuid>.tmp files. Files modified within minAge are skipped, so a
// sweep while the service runs cannot race savePrintJob; at startup, before
// any printer connection, minAge is 0.
func (a *App) removeOrphanPrintFiles(ctx context.Context, minAge time.Duration) (int, error) {
	entries, err := os.ReadDir(a.printDir)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		ext := filepath.Ext(name)
		if (ext != ".scs" && ext != ".tmp") || !entry.Type().IsRegular() {
			continue
		}
		id := strings.TrimSuffix(name, ext)
		if parsed, err := uuid.Parse(id); err != nil || parsed.String() != id {
			continue
		}
		if minAge > 0 {
			info, err := entry.Info()
			if err != nil || time.Since(info.ModTime()) < minAge {
				continue
			}
		}
		if ext == ".scs" {
			exists, err := a.DB.PrintJobExists(ctx, id)
			if err != nil {
				return removed, err
			}
			if exists {
				continue
			}
		}
		if err := os.Remove(filepath.Join(a.printDir, name)); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("remove orphaned print file %s: %v", name, err)
			}
			continue
		}
		removed++
	}
	return removed, nil
}

// printRetentionTask is the hourly maintenance run.
func (a *App) printRetentionTask(ctx context.Context) (string, error) {
	purged, err := a.purgeExpiredPrintJobs(ctx, time.Now())
	if err != nil {
		return fmt.Sprintf("Deleted %d expired print jobs before an error.", purged), err
	}
	orphans, err := a.removeOrphanPrintFiles(ctx, printOrphanMinAge)
	return fmt.Sprintf("Deleted %d expired print jobs and %d orphaned print files.", purged, orphans), err
}

// cleanPrintStoreAtStartup removes every orphaned spool file and purges
// expired jobs. Call it before the service accepts printer connections.
func (a *App) cleanPrintStoreAtStartup(ctx context.Context) {
	if n, err := a.removeOrphanPrintFiles(ctx, 0); err != nil {
		log.Printf("print orphan cleanup: %v", err)
	} else if n > 0 {
		log.Printf("removed %d orphaned print files", n)
	}
	if _, err := a.maintenance.run(ctx, "print-retention", "scheduled", ""); err != nil && !errors.Is(err, errMaintenanceRunning) {
		log.Printf("print retention: %v", err)
	}
}

// deleteUserAccount deletes the account and the spool files of the print jobs
// its cascade removed.
func (a *App) deleteUserAccount(ctx context.Context, userID string) error {
	ids, err := a.DB.DeleteUserWithPrintJobs(ctx, userID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		a.removePrintFile(id)
	}
	return nil
}
