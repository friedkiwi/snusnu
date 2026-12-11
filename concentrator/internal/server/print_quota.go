package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

const (
	// DefaultPrintQuotaBytes is each account's stored print data limit when
	// SNUSNU_PRINT_QUOTA_BYTES is unset.
	DefaultPrintQuotaBytes = 1 << 30
	// DefaultPrintQuotaJobs is each account's stored job limit when
	// SNUSNU_PRINT_QUOTA_JOBS is unset.
	DefaultPrintQuotaJobs = 10000
	// DefaultPrintMinFreeBytes is the free space SNUSNU_DATA_DIR keeps when
	// SNUSNU_PRINT_MIN_FREE_BYTES is unset.
	DefaultPrintMinFreeBytes = 1 << 30
	// PrintQuotaUnlimited (-1) turns a per-account limit off.
	PrintQuotaUnlimited = -1
)

// PrintQuota limits the print data the concentrator stores. Bytes and Jobs
// apply to each account (the router owner); MinFreeBytes is a floor on the
// free space of the file system holding SNUSNU_DATA_DIR, for all accounts.
// Zero selects the default; -1 turns a limit off. Cached PDFs count
// towards Bytes.
type PrintQuota struct {
	Bytes, Jobs, MinFreeBytes int64
}

// ParsePrintQuota parses SNUSNU_PRINT_QUOTA_BYTES, SNUSNU_PRINT_QUOTA_JOBS
// and SNUSNU_PRINT_MIN_FREE_BYTES. Byte values take an optional K, M, G or T
// suffix (powers of 1024, with or without "iB"). An empty value selects
// its default.
func ParsePrintQuota(bytesValue, jobsValue, minFreeValue string) (PrintQuota, error) {
	var q PrintQuota
	var err error
	if q.Bytes, err = parsePrintLimit("SNUSNU_PRINT_QUOTA_BYTES", bytesValue, DefaultPrintQuotaBytes, true, true); err != nil {
		return PrintQuota{}, err
	}
	if q.Jobs, err = parsePrintLimit("SNUSNU_PRINT_QUOTA_JOBS", jobsValue, DefaultPrintQuotaJobs, false, true); err != nil {
		return PrintQuota{}, err
	}
	if q.MinFreeBytes, err = parsePrintLimit("SNUSNU_PRINT_MIN_FREE_BYTES", minFreeValue, DefaultPrintMinFreeBytes, true, false); err != nil {
		return PrintQuota{}, err
	}
	if q.MinFreeBytes == 0 {
		q.MinFreeBytes = -1 // off; zero in Config selects the default
	}
	return q, nil
}

func parsePrintLimit(name, value string, fallback int64, size, unlimited bool) (int64, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback, nil
	}
	if unlimited && value == "-1" {
		return PrintQuotaUnlimited, nil
	}
	multiplier := int64(1)
	if size {
		upper := strings.TrimSuffix(strings.TrimSuffix(strings.ToUpper(value), "IB"), "B")
		for i, suffix := range []string{"K", "M", "G", "T"} {
			if strings.HasSuffix(upper, suffix) {
				multiplier = 1 << (10 * (i + 1))
				upper = strings.TrimSuffix(upper, suffix)
				break
			}
		}
		value = strings.TrimSpace(upper)
	}
	n, err := strconv.ParseInt(value, 10, 64)
	minimum := int64(1)
	if !unlimited {
		minimum = 0 // a zero free-space floor turns the check off
	}
	if err != nil || n < minimum || n > (1<<62)/multiplier {
		if unlimited {
			return 0, fmt.Errorf("%s must be -1 or a positive number", name)
		}
		return 0, fmt.Errorf("%s must be zero or a positive number", name)
	}
	return n * multiplier, nil
}

// printQuota returns the configured limits with defaults applied.
func (a *App) printQuota() PrintQuota {
	if a == nil {
		return PrintQuota{Bytes: DefaultPrintQuotaBytes, Jobs: DefaultPrintQuotaJobs, MinFreeBytes: DefaultPrintMinFreeBytes}
	}
	q := a.Config.PrintQuota
	if q.Bytes == 0 {
		q.Bytes = DefaultPrintQuotaBytes
	}
	if q.Jobs == 0 {
		q.Jobs = DefaultPrintQuotaJobs
	}
	if q.MinFreeBytes == 0 {
		q.MinFreeBytes = DefaultPrintMinFreeBytes
	} else if q.MinFreeBytes < 0 {
		q.MinFreeBytes = 0
	}
	return q
}

// errPrintStorageFull refuses print data. The printer service passes it to
// the 5494 controller as rws.ErrFileRefused: the controller drops the file
// and answers IBM i with a negative response (sense 0812), keeping its
// sessions, and IBM i keeps the spool file to print again (see
// docs/printer.md, "When print storage is full").
var errPrintStorageFull = errors.New("print storage full")

// printPendingUsage counts each owner's print files that are being received
// and not yet stored, across all printer circuits, so that concurrent
// files cannot each pass the quota on their own.
type printPendingUsage struct {
	mu    sync.Mutex
	owner map[string]printPending
}

type printPending struct{ bytes, files int64 }

// reserve adds bytes (and one file when newFile) to owner's pending use if
// the stored use plus all pending use stays within q; otherwise it refuses
// and changes nothing.
func (p *printPendingUsage) reserve(owner string, stored store.PrintUsage, q PrintQuota, bytes int64, newFile bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owner == nil {
		p.owner = make(map[string]printPending)
	}
	pending := p.owner[owner]
	pending.bytes += bytes
	if newFile {
		pending.files++
	}
	if err := q.check(stored, pending); err != nil {
		return err
	}
	p.owner[owner] = pending
	return nil
}

// release returns a file's reservation.
func (p *printPendingUsage) release(owner string, bytes int64, file bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pending := p.owner[owner]
	pending.bytes -= bytes
	if file {
		pending.files--
	}
	if pending.bytes <= 0 && pending.files <= 0 {
		delete(p.owner, owner)
		return
	}
	p.owner[owner] = pending
}

func (p *printPendingUsage) get(owner string) printPending {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.owner[owner]
}

// check reports whether stored plus pending use is within the per-account
// limits.
func (q PrintQuota) check(stored store.PrintUsage, pending printPending) error {
	if q.Jobs >= 0 && stored.Jobs+pending.files > q.Jobs {
		return fmt.Errorf("%w: account print job limit of %d reached", errPrintStorageFull, q.Jobs)
	}
	if q.Bytes >= 0 && stored.Bytes+pending.bytes > q.Bytes {
		return fmt.Errorf("%w: account print storage limit of %s reached (%s stored)", errPrintStorageFull, formatPrintBytes(q.Bytes), formatPrintBytes(stored.Bytes))
	}
	return nil
}

// printDiskFreeHook lets tests simulate a full data volume.
var printDiskFreeHook = printDiskFree

// checkPrintDiskFree refuses a write of n bytes into dir that would leave
// less than minFree bytes available. A file system whose free space cannot
// be read is not checked.
func checkPrintDiskFree(dir string, minFree, n int64) error {
	if minFree <= 0 {
		return nil
	}
	free, ok := printDiskFreeHook(dir)
	if ok && free-n < minFree {
		return fmt.Errorf("%w: less than %s free on the data volume", errPrintStorageFull, formatPrintBytes(minFree))
	}
	return nil
}

// printUsage returns the owner's stored use with a short timeout; it is
// called while the printer controller waits.
func (a *App) printUsage(ownerID string) (store.PrintUsage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.DB.PrintUsage(ctx, ownerID)
}

// printRefusals rate-limits the refusal log to one line per owner a minute;
// the host may retry a refused file as soon as the circuit returns.
var printRefusals sync.Map // owner -> time.Time

func logPrintRefusal(owner string, err error) {
	now := time.Now()
	if last, ok := printRefusals.Load(owner); ok && now.Sub(last.(time.Time)) < time.Minute {
		return
	}
	printRefusals.Store(owner, now)
	log.Printf("printer file refused: owner=%s: %v", owner, err)
}

// printUsageView describes an account's use for the Prints page.
type printUsageView struct {
	Bytes, Jobs           int64
	QuotaBytes, QuotaJobs string
	Used                  string
	Percent               int
	Unlimited, Full       bool
}

func (a *App) printUsageView(ctx context.Context, ownerID string) (printUsageView, error) {
	usage, err := a.DB.PrintUsage(ctx, ownerID)
	if err != nil {
		return printUsageView{}, err
	}
	q := a.printQuota()
	v := printUsageView{Bytes: usage.Bytes, Jobs: usage.Jobs, Used: formatPrintBytes(usage.Bytes), QuotaBytes: formatPrintBytes(q.Bytes), QuotaJobs: strconv.FormatInt(q.Jobs, 10)}
	v.Unlimited = q.Bytes < 0 && q.Jobs < 0
	if q.Bytes > 0 {
		v.Percent = int(min(100, usage.Bytes*100/q.Bytes))
	}
	if q.Jobs > 0 {
		v.Percent = max(v.Percent, int(min(100, usage.Jobs*100/q.Jobs)))
	}
	v.Full = q.check(usage, printPending{bytes: 1, files: 1}) != nil
	if q.Bytes < 0 {
		v.QuotaBytes = ""
	}
	if q.Jobs < 0 {
		v.QuotaJobs = ""
	}
	return v, nil
}

// formatPrintBytes formats a size in binary units, e.g. "1.5 GiB".
func formatPrintBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " bytes"
	}
	value, suffix := float64(n), ""
	for _, s := range []string{"KiB", "MiB", "GiB", "TiB", "PiB"} {
		value /= unit
		suffix = s
		if value < unit {
			break
		}
	}
	text := strconv.FormatFloat(value, 'f', 1, 64)
	return strings.TrimSuffix(text, ".0") + " " + suffix
}
