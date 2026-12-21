package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

type maintenanceDefinition struct {
	Name, Title, Description string
	// Settings are the effective schedule settings; schedule is their parse.
	Settings TaskSettings
	schedule taskSchedule
	Run      func(context.Context) (string, error)
}

type maintenanceRun struct {
	Name, Title, Description, Schedule   string
	Enabled, RunAtStart                  bool
	StartedAt, FinishedAt, DurationMS    int64
	NextRun                              int64
	Status, Trigger, TriggeredBy, Result string
	Error                                string
	// Running is true while this process runs the task, so it can be
	// cancelled; Cancelling once a cancel was asked for.
	Running, Cancelling bool
}

// maxTaskRun bounds every run of a scheduled task.
const maxTaskRun = 10 * time.Minute

// activeRun is a run in progress in this process.
type activeRun struct {
	cancel      context.CancelFunc
	cancelledBy string
}

type maintenanceManager struct {
	a       *App
	mu      sync.Mutex
	running map[string]*activeRun
	next    map[string]time.Time
	tasks   map[string]maintenanceDefinition
	// ctx parents manual runs; StartMaintenance sets it to the scheduler's
	// context so shutdown cancels them too.
	ctx context.Context
	// now and after are the scheduler's clock; tests replace them.
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
}

func newMaintenanceManager(a *App, settings map[string]TaskSettings) (*maintenanceManager, error) {
	m := &maintenanceManager{a: a, running: make(map[string]*activeRun), ctx: context.Background(), next: make(map[string]time.Time), tasks: make(map[string]maintenanceDefinition), now: time.Now, after: time.After}
	for _, def := range []maintenanceDefinition{
		{Name: "expired-records", Title: "Expired authentication records",
			Description: "Remove expired sessions, verification and password-reset tokens, WebAuthn ceremonies, and rate-limit records, and delete accounts still unverified 24 hours after registration.",
			Run: func(ctx context.Context) (string, error) {
				n, err := a.DB.CleanupExpired(ctx)
				if err != nil {
					return fmt.Sprintf("Deleted %d expired records.", n), err
				}
				users, err := a.purgeUnverifiedUsers(ctx)
				return fmt.Sprintf("Deleted %d expired records and %d unverified accounts.", n, users), err
			}},
		{Name: "router-log-retention", Title: "Router log retention",
			Description: "Delete router flow and operational log records older than 30 days.",
			Run: func(ctx context.Context) (string, error) {
				n, err := a.DB.CleanupRouterLogs(ctx)
				return fmt.Sprintf("Deleted %d expired router log records.", n), err
			}},
		{Name: "sna-circuit-history", Title: "SNA circuit history retention",
			Description: "Delete completed SNA circuit summaries older than 90 days.",
			Run: func(ctx context.Context) (string, error) {
				n, err := a.DB.CleanupCircuitHistory(ctx)
				return fmt.Sprintf("Deleted %d expired SNA circuit summaries.", n), err
			}},
		{Name: "purge-expired-prints", Title: "Purge expired prints",
			Description: "Delete print jobs older than each owner's print retention, with their spool files.",
			Run:         a.purgeExpiredPrintsTask},
		{Name: "print-orphan-files", Title: "Print orphan files",
			Description: "Delete print spool files that have no print job and leftover temporary files, once they are ten minutes old.",
			Run:         a.printOrphanFilesTask},
		{Name: "printer-stale-spools", Title: "Stale printer spools",
			Description: "Delete partial printer files that no connected printer circuit owns, once they are an hour old. The host must resend those files.",
			Run:         a.printerStaleSpoolsTask},
		{Name: "revoked-router-credentials", Title: "Revoked router credentials",
			Description: "Delete router credentials that were revoked or expired more than the grace period (SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS) ago. Current credentials are never deleted.",
			Run:         a.revokedRouterCredentialsTask},
		{Name: "node-reachability", Title: "Node reachability",
			Description: "Ask each router whether the systems behind its control point routes are on its LAN (a connected link, or an answer to an LLC TEST command), for the directory's status column. Results not refreshed for 30 days are deleted.",
			Run:         a.nodeReachabilityTask},
		{Name: "node-aping", Title: "Node APING",
			Description: "Run APING from SNUSNU.PING to each LU 6.2 in the directory and record the system type its APINGD reports. LUs whose control point did not answer the last reachability probe are skipped.",
			Run:         a.nodeAPINGTask},
		{Name: "network-node-lus", Title: "LUs behind network nodes",
			Description: "Search each member network node, through SNUSNU.SVC's CP-CP sessions with it, for the LUs its router lists behind it (at most 64 per network node). A Found keeps the LU listed for 7 more days. Sightings older than 7 days are deleted.",
			Run:         a.networkNodeLUsTask},
		{Name: "dlus-probe", Title: "DLUS probe",
			Description: "Open a CPSVRMGR pipe from SNUSNU.SVC to the VTAM that SNUSNU_DLUS_PROBE_CP names, send one REQACTPU for an internal PU (SNUSNU_DLUS_PROBE_NODE_ID, default 05DE0001; SNUSNU_DLUS_PROBE_PU names it) and report the answers. The pipe ends within a minute; ACTPU and ACTLU are not answered.",
			Run:         a.dlusProbeTask},
	} {
		def.Settings = defaultTaskSettings[def.Name]
		if configured, ok := settings[def.Name]; ok {
			def.Settings = configured
		}
		schedule, err := parseTaskSchedule(def.Settings.Schedule)
		if err != nil {
			return nil, fmt.Errorf("task %s: %w", def.Name, err)
		}
		def.schedule = schedule
		m.tasks[def.Name] = def
	}
	for name := range settings {
		if _, ok := m.tasks[name]; !ok {
			return nil, fmt.Errorf("unknown scheduled task %q", name)
		}
	}
	return m, nil
}

// StartMaintenance starts the persistence workers and the task scheduler,
// which runs the tasks shown in the admin panel on their configured schedules
// until ctx ends. Calling it more than once is harmless only when the caller
// owns one App.
func (a *App) StartMaintenance(ctx context.Context) {
	a.workersOnce.Do(func() {
		a.workersRunning.Store(true)
		workerCtx, cancel := context.WithCancel(context.Background())
		a.workerCancel = cancel
		schedulerCtx, schedulerCancel := context.WithCancel(ctx)
		a.schedulerCancel = schedulerCancel
		a.maintenance.mu.Lock()
		a.maintenance.ctx = schedulerCtx
		a.maintenance.mu.Unlock()
		a.startCircuitHistoryWriter(workerCtx)
		a.startRouterLogWriter(workerCtx)
		a.workersWG.Add(1)
		go func() {
			defer a.workersWG.Done()
			a.maintenance.schedule(schedulerCtx)
		}()
	})
}

// ShutdownBackground fences producers before waiting for both persistence
// queues and the maintenance scheduler to stop.
func (a *App) ShutdownBackground(ctx context.Context) error {
	if a.schedulerCancel != nil {
		a.schedulerCancel()
	}
	a.routerLogs.close(false)
	a.circuitHistory.close(false)
	done := make(chan struct{})
	go func() { a.workersWG.Wait(); close(done) }()
	select {
	case <-done:
		a.workersRunning.Store(false)
		return nil
	case <-ctx.Done():
		a.routerLogs.close(true)
		a.circuitHistory.close(true)
		if a.workerCancel != nil {
			a.workerCancel()
		}
		return ctx.Err()
	}
}

var (
	errMaintenanceRunning    = errors.New("maintenance task is already running")
	errMaintenanceNotRunning = errors.New("maintenance task is not running")
)

// run runs a task to completion, refusing with errMaintenanceRunning while
// it already runs.
func (m *maintenanceManager) run(ctx context.Context, name, trigger, actor string) (string, error) {
	execute, err := m.begin(ctx, name, trigger, actor)
	if err != nil {
		return "", err
	}
	return execute()
}

// start begins a manual run in the background and returns once the run is
// claimed, so the task already shows as running.
func (m *maintenanceManager) start(name, actor string) error {
	m.mu.Lock()
	parent := m.ctx
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, maxTaskRun)
	execute, err := m.begin(ctx, name, "manual", actor)
	if err != nil {
		cancel()
		return err
	}
	m.a.workersWG.Add(1)
	go func() {
		defer m.a.workersWG.Done()
		defer cancel()
		execute()
	}()
	return nil
}

// cancel asks a task running in this process to stop. The run is recorded
// as cancelled once the task returns.
func (m *maintenanceManager) cancel(name, actor string) error {
	if _, ok := m.tasks[name]; !ok {
		return store.ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	run := m.running[name]
	if run == nil {
		return errMaintenanceNotRunning
	}
	if run.cancelledBy == "" {
		run.cancelledBy = actor
		log.Printf("task %s cancelled by %s", name, actor)
	}
	run.cancel()
	return nil
}

// begin claims a run of a task, in this process and in maintenance_runs,
// and returns the function that runs it and records the outcome.
func (m *maintenanceManager) begin(ctx context.Context, name, trigger, actor string) (func() (string, error), error) {
	def, ok := m.tasks[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	runCtx, cancel := context.WithCancel(ctx)
	active := &activeRun{cancel: cancel}
	m.mu.Lock()
	if m.running[name] != nil {
		m.mu.Unlock()
		cancel()
		return nil, errMaintenanceRunning
	}
	m.running[name] = active
	m.mu.Unlock()
	release := func() {
		cancel()
		m.mu.Lock()
		delete(m.running, name)
		m.mu.Unlock()
	}

	started := store.Now()
	claim, err := m.a.DB.Exec(ctx, `INSERT INTO maintenance_runs(task_name,started_at,finished_at,status,trigger_kind,triggered_by,result)
		VALUES(?,?,0,'running',?,?,'')
		ON CONFLICT(task_name) DO UPDATE SET started_at=excluded.started_at,finished_at=0,status='running',trigger_kind=excluded.trigger_kind,triggered_by=excluded.triggered_by,result='',duration_ms=0,error=''
		WHERE maintenance_runs.status<>'running' OR maintenance_runs.started_at<?`, name, started, trigger, actor, started-3600)
	if err != nil {
		release()
		return nil, err
	}
	claimed, err := claim.RowsAffected()
	if err != nil {
		release()
		return nil, err
	}
	if claimed == 0 {
		release()
		return nil, errMaintenanceRunning
	}
	return func() (string, error) {
		defer release()
		begun := time.Now()
		result, runErr := runRecovered(runCtx, def.Run)
		duration := time.Since(begun)
		m.mu.Lock()
		cancelledBy := active.cancelledBy
		m.mu.Unlock()
		status, errText := "success", ""
		switch {
		case runErr != nil && cancelledBy != "":
			status, errText = "cancelled", "Cancelled by "+cancelledBy+"."
			log.Printf("task %s cancelled after %s", name, duration.Round(time.Millisecond))
		case runErr != nil:
			status, errText = "failed", runErr.Error()
			log.Printf("task %s failed after %s: %v", name, duration.Round(time.Millisecond), runErr)
		default:
			log.Printf("task %s (%s) finished in %s: %s", name, trigger, duration.Round(time.Millisecond), result)
		}
		// Use a fresh bounded context so cancellation of the task does not
		// leave a permanently displayed running state.
		finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer finishCancel()
		_, finishErr := m.a.DB.Exec(finishCtx, "UPDATE maintenance_runs SET finished_at=?,status=?,result=?,duration_ms=?,error=? WHERE task_name=?", store.Now(), status, result, duration.Milliseconds(), errText, name)
		if runErr != nil {
			return result, runErr
		}
		return result, finishErr
	}, nil
}

// runRecovered runs a task, turning a panic into an error so that one
// failing task cannot stop the process or the scheduler.
func runRecovered(ctx context.Context, run func(context.Context) (string, error)) (result string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return run(ctx)
}

func (m *maintenanceManager) list(ctx context.Context) ([]maintenanceRun, error) {
	rows, err := m.a.DB.Query(ctx, "SELECT task_name,started_at,finished_at,status,trigger_kind,triggered_by,result,duration_ms,error FROM maintenance_runs")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byName := make(map[string]maintenanceRun)
	for rows.Next() {
		var run maintenanceRun
		if err = rows.Scan(&run.Name, &run.StartedAt, &run.FinishedAt, &run.Status, &run.Trigger, &run.TriggeredBy, &run.Result, &run.DurationMS, &run.Error); err != nil {
			return nil, err
		}
		if run.Status == "running" && run.StartedAt < store.Now()-3600 {
			run.Status = "failed"
			run.FinishedAt = store.Now()
			run.Error = "The previous run did not complete; its worker may have stopped."
		}
		byName[run.Name] = run
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	result := make([]maintenanceRun, 0, len(m.tasks))
	for name, def := range m.tasks {
		run := byName[name]
		run.Name, run.Title, run.Description = name, def.Title, def.Description
		run.Schedule, run.Enabled, run.RunAtStart = def.Settings.Schedule, def.Settings.Enabled, def.Settings.RunAtStart
		if next := m.nextRun(name); !next.IsZero() {
			run.NextRun = next.Unix()
		}
		m.mu.Lock()
		if active := m.running[name]; active != nil {
			run.Running, run.Cancelling, run.Status = true, active.cancelledBy != "", "running"
		}
		m.mu.Unlock()
		result = append(result, run)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Title < result[j].Title })
	return result, nil
}

type adminRouterSession struct {
	ID, Name, IP, Protocol, Epoch, SoftwareName, SoftwareVersion string
	// OwnerID is the router's owner; the page fills in OwnerName.
	OwnerID, OwnerName                                                          string
	ConnectedAt                                                                 int64
	RouteCount                                                                  int
	RouteRevision                                                               uint64
	OutboundQueued, OutboundLimit, OutboundBytes, OutboundHighWater, DataQueued int
	OutboundDropped                                                             uint64
}

func (h *routerHub) adminRouterSessions() []adminRouterSession {
	routers := make([]adminRouterSession, 0, h.sessionCount())
	for _, c := range h.sessions() {
		c.mu.Lock()
		queue := c.out.stats()
		item := adminRouterSession{ID: c.router.ID, OwnerID: c.router.OwnerID, Name: c.router.DisplayName, IP: c.ip, Protocol: c.subprotocol, Epoch: c.epoch, SoftwareName: c.softwareName, SoftwareVersion: c.softwareVersion, ConnectedAt: c.connectedAt.Unix(), OutboundQueued: queue.Depth, OutboundLimit: queue.Limit, OutboundBytes: queue.Bytes, OutboundHighWater: queue.HighWater, OutboundDropped: queue.Dropped}
		if c.snapshot != nil {
			item.RouteCount = len(c.snapshot.Routes)
			item.RouteRevision = c.snapshot.Revision
		}
		for _, bytes := range c.queued {
			item.DataQueued += bytes
		}
		c.mu.Unlock()
		routers = append(routers, item)
	}
	sort.Slice(routers, func(i, j int) bool {
		if routers[i].Name == routers[j].Name {
			return routers[i].ID < routers[j].ID
		}
		return routers[i].Name < routers[j].Name
	})
	return routers
}

func (a *App) adminOperations(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	policyVersion, policyRouters, policyBlocks := uint64(0), 0, 0
	if policy := a.hub.policy.Load(); policy != nil {
		policyVersion, policyRouters, policyBlocks = policy.version, len(policy.routers), len(policy.blocks)
	}
	logs, history := a.routerLogs.stats(), a.circuitHistory.stats()
	a.historyMu.Lock()
	pendingHistory := len(a.historyPending)
	a.historyMu.Unlock()
	a.render(w, "admin_operations", map[string]any{"User": u, "CSRF": s.CSRF, "PolicyVersion": policyVersion, "PolicyRouters": policyRouters, "PolicyBlocks": policyBlocks, "RouterLogQueue": logs, "HistoryQueue": history, "WriteFailures": a.writeFailures.Load(), "RouterLogStale": a.routerLogStale.Load(), "HistoryPending": pendingHistory, "HistoryArchived": a.historyArchived.Load(), "HistoryPersisted": a.historyPersisted.Load(), "HistoryRetries": a.historyRetries.Load(), "HistoryFailed": a.historyFailed.Load(), "HeartbeatFailures": a.heartbeatFailures.Load(), "LastHeartbeat": a.lastHeartbeat.Load(), "Draining": a.hub.draining.Load()})
}

// adminTasks shows the task scheduler: every task, its last run and next
// run, with Run now and Cancel.
func (a *App) adminTasks(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	tasks, err := a.maintenance.list(r.Context())
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		dbError(w, err)
		return
	}
	anyRunning := false
	for _, t := range tasks {
		anyRunning = anyRunning || t.Status == "running"
	}
	a.render(w, "admin_tasks", map[string]any{"User": u, "CSRF": s.CSRF, "Tasks": tasks, "AnyRunning": anyRunning})
}

func (a *App) runMaintenanceTask(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	a.maintenanceAction(w, r, a.maintenance.start(r.PathValue("task"), u.Email))
}

func (a *App) cancelMaintenanceTask(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	a.maintenanceAction(w, r, a.maintenance.cancel(r.PathValue("task"), u.Email))
}

func (a *App) maintenanceAction(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, errMaintenanceRunning), errors.Is(err, errMaintenanceNotRunning):
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		dbError(w, err)
	default:
		// The outcome is recorded and shown on the task scheduler page.
		http.Redirect(w, r, "/admin/tasks", http.StatusSeeOther)
	}
}
