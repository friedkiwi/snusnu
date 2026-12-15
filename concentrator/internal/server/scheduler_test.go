package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeWait struct {
	d    time.Duration
	fire chan time.Time
}

// fakeClock drives the scheduler: each wait is handed to the test, which
// advances the clock and fires it.
type fakeClock struct {
	mu    sync.Mutex
	t     time.Time
	waits chan fakeWait
}

func newFakeClock(a *App) *fakeClock {
	c := &fakeClock{t: time.Date(2026, 11, 30, 10, 15, 0, 0, time.UTC), waits: make(chan fakeWait, 16)}
	a.maintenance.now = c.now
	a.maintenance.after = c.after
	return c
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) after(d time.Duration) <-chan time.Time {
	fire := make(chan time.Time, 1)
	c.waits <- fakeWait{d: d, fire: fire}
	return fire
}
func (c *fakeClock) advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

func (c *fakeClock) nextWait(t *testing.T) fakeWait {
	t.Helper()
	select {
	case w := <-c.waits:
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("scheduler did not wait")
		return fakeWait{}
	}
}

// testTasks replaces the app's tasks with counting tasks.
func testTasks(t *testing.T, a *App, settings map[string]TaskSettings) map[string]chan struct{} {
	t.Helper()
	ran := make(map[string]chan struct{})
	a.maintenance.tasks = make(map[string]maintenanceDefinition)
	for name, set := range settings {
		schedule, err := parseTaskSchedule(set.Schedule)
		if err != nil {
			t.Fatal(err)
		}
		ch := make(chan struct{}, 16)
		ran[name] = ch
		a.maintenance.tasks[name] = maintenanceDefinition{Name: name, Title: name, Settings: set, schedule: schedule,
			Run: func(context.Context) (string, error) { ch <- struct{}{}; return "ok", nil }}
	}
	return ran
}

// settle returns the scheduler's next wait once every run it dispatched
// before parking on that wait has finished and released its task. The
// scheduler adds each run to workersWG before it calls after, so no Add
// races the Wait. Firing the wait before the runs finish would make the
// scheduler skip a still-running task, as it must in production.
func settle(t *testing.T, a *App, clock *fakeClock) fakeWait {
	t.Helper()
	w := clock.nextWait(t)
	a.workersWG.Wait()
	return w
}

// runs reports how many times each task ran since the last call.
func runs(ran map[string]chan struct{}) map[string]int {
	got := make(map[string]int)
	for name, ch := range ran {
		for len(ch) > 0 {
			<-ch
			got[name]++
		}
	}
	return got
}

func expectRuns(t *testing.T, ran map[string]chan struct{}, want map[string]int) {
	t.Helper()
	got := runs(ran)
	for name := range ran {
		if got[name] != want[name] {
			t.Fatalf("task runs %v, want %v", got, want)
		}
	}
}

func waitTaskStatus(t *testing.T, a *App, name, status string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got string
		err := a.DB.Row(context.Background(), "SELECT status FROM maintenance_runs WHERE task_name=?", name).Scan(&got)
		if err == nil && got == status {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("task %s status %q, want %q (%v)", name, got, status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTaskSettings(t *testing.T) {
	settings, err := TaskSettingsFromEnv(func(string) string { return "" })
	if err != nil || settings["purge-expired-prints"] != (TaskSettings{Schedule: "@every 1h", Enabled: true, RunAtStart: true}) || settings["expired-records"].RunAtStart {
		t.Fatalf("default task settings: %+v %v", settings, err)
	}
	env := map[string]string{
		"SNUSNU_TASK_PURGE_EXPIRED_PRINTS_SCHEDULE":     "@daily",
		"SNUSNU_TASK_PURGE_EXPIRED_PRINTS_RUN_AT_START": "false",
		"SNUSNU_TASK_PRINT_ORPHAN_FILES_ENABLED":        "0",
	}
	settings, err = TaskSettingsFromEnv(func(k string) string { return env[k] })
	if err != nil || settings["purge-expired-prints"] != (TaskSettings{Schedule: "@daily", Enabled: true}) || settings["print-orphan-files"].Enabled {
		t.Fatalf("overridden task settings: %+v %v", settings, err)
	}
	for _, bad := range []map[string]string{
		{"SNUSNU_TASK_EXPIRED_RECORDS_SCHEDULE": "@every 5s"},
		{"SNUSNU_TASK_EXPIRED_RECORDS_SCHEDULE": "*/5 * * * *"},
		{"SNUSNU_TASK_EXPIRED_RECORDS_ENABLED": "maybe"},
	} {
		if _, err = TaskSettingsFromEnv(func(k string) string { return bad[k] }); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	a := testApp(t)
	cfg := a.Config
	cfg.DataDir = t.TempDir()
	cfg.Tasks = map[string]TaskSettings{"no-such-task": {Schedule: "@hourly"}}
	if _, err = NewApp(a.DB, cfg); err == nil {
		t.Fatal("NewApp accepted an unknown task")
	}

	at := time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC) // a Saturday
	for spec, want := range map[string]time.Time{
		"@every 90m": at.Add(90 * time.Minute),
		"@hourly":    time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC),
		"@daily":     time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
		"@weekly":    time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
	} {
		schedule, err := parseTaskSchedule(spec)
		if err != nil || !schedule(at).Equal(want) {
			t.Errorf("%s after %s: %v", spec, at, err)
		}
	}
}

func TestSchedulerRunsOnScheduleAtStartAndSkipsDisabled(t *testing.T) {
	a := testApp(t)
	clock := newFakeClock(a)
	ran := testTasks(t, a, map[string]TaskSettings{
		"at-start": {Schedule: "@every 1h", Enabled: true, RunAtStart: true},
		"hourly":   {Schedule: "@every 1h", Enabled: true},
		"daily":    {Schedule: "@daily", Enabled: true},
		"disabled": {Schedule: "@every 1h", Enabled: false, RunAtStart: true},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.maintenance.schedule(ctx); close(done) }()
	defer func() { cancel(); <-done; a.workersWG.Wait() }()

	// 10:15: only the run-at-start task runs.
	w := settle(t, a, clock)
	if w.d != time.Hour {
		t.Fatalf("first wait %s", w.d)
	}
	expectRuns(t, ran, map[string]int{"at-start": 1})
	// 11:15: both hourly tasks.
	w.fire <- clock.advance(time.Hour)
	w = settle(t, a, clock)
	expectRuns(t, ran, map[string]int{"at-start": 1, "hourly": 1})
	// Every hour up to 23:15, then only the daily task at midnight.
	for clock.now().Hour() != 23 {
		w.fire <- clock.advance(w.d)
		w = settle(t, a, clock)
		expectRuns(t, ran, map[string]int{"at-start": 1, "hourly": 1})
	}
	if w.d != 45*time.Minute {
		t.Fatalf("wait for midnight %s", w.d)
	}
	w.fire <- clock.advance(w.d)
	w = settle(t, a, clock)
	expectRuns(t, ran, map[string]int{"daily": 1})
	if !a.maintenance.nextRun("disabled").IsZero() || a.maintenance.nextRun("hourly").IsZero() {
		t.Fatal("next run for disabled or enabled task")
	}
	var status string
	if err := a.DB.Row(context.Background(), "SELECT status FROM maintenance_runs WHERE task_name='hourly'").Scan(&status); err != nil || status != "success" {
		t.Fatalf("hourly status %q (%v)", status, err)
	}
}

func TestSchedulerNeverOverlapsATask(t *testing.T) {
	a := testApp(t)
	clock := newFakeClock(a)
	var active, peak, runs atomic.Int32
	started, release := make(chan struct{}, 4), make(chan struct{})
	schedule, _ := parseTaskSchedule("@every 1m")
	a.maintenance.tasks = map[string]maintenanceDefinition{"slow": {Name: "slow", Title: "Slow", Settings: TaskSettings{Schedule: "@every 1m", Enabled: true}, schedule: schedule,
		Run: func(context.Context) (string, error) {
			n := active.Add(1)
			if n > peak.Load() {
				peak.Store(n)
			}
			runs.Add(1)
			started <- struct{}{}
			<-release
			active.Add(-1)
			return "done", nil
		}}}
	ctx := context.Background()
	a.maintenance.next["slow"] = clock.now()
	a.maintenance.dispatchDue(ctx, clock.now())
	<-started
	// The task is due again while still running: the scheduler skips it, and
	// a manual run is refused.
	a.maintenance.dispatchDue(ctx, clock.advance(2*time.Minute))
	if _, err := a.maintenance.run(ctx, "slow", "manual", "test"); !errors.Is(err, errMaintenanceRunning) {
		t.Fatalf("concurrent manual run: %v", err)
	}
	close(release)
	a.workersWG.Wait()
	if runs.Load() != 1 || peak.Load() != 1 {
		t.Fatalf("runs %d, peak concurrency %d", runs.Load(), peak.Load())
	}
	// Once finished it runs again.
	a.maintenance.dispatchDue(ctx, clock.advance(2*time.Minute))
	<-started
	a.workersWG.Wait()
	if runs.Load() != 2 {
		t.Fatalf("runs after completion %d", runs.Load())
	}
}

func TestSchedulerRecordsErrorsAndPanics(t *testing.T) {
	a := testApp(t)
	schedule, _ := parseTaskSchedule("@hourly")
	a.maintenance.tasks = map[string]maintenanceDefinition{
		"panics": {Name: "panics", Title: "Panics", schedule: schedule, Run: func(context.Context) (string, error) { panic("boom") }},
		"fails":  {Name: "fails", Title: "Fails", schedule: schedule, Run: func(context.Context) (string, error) { return "Half done.", errors.New("disk full") }},
	}
	ctx := context.Background()
	if _, err := a.maintenance.run(ctx, "panics", "scheduled", ""); err == nil || err.Error() != "panic: boom" {
		t.Fatalf("panic result: %v", err)
	}
	if _, err := a.maintenance.run(ctx, "fails", "scheduled", ""); err == nil {
		t.Fatal("error not returned")
	}
	runs, err := a.maintenance.list(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]maintenanceRun{}
	for _, run := range runs {
		got[run.Name] = run
	}
	if r := got["panics"]; r.Status != "failed" || r.Error != "panic: boom" || r.FinishedAt == 0 {
		t.Fatalf("panic record: %+v", r)
	}
	if r := got["fails"]; r.Status != "failed" || r.Result != "Half done." || r.Error != "disk full" {
		t.Fatalf("error record: %+v", r)
	}
}

func TestRunNowIsAdminOnlyAndRecordsPurge(t *testing.T) {
	a := testApp(t)
	_, adminCookie, adminSession := uiUser(t, a, "cron-admin@example.com", "admin", "cron-password-1234")
	owner, userCookie, userSession := uiUser(t, a, "cron-user@example.com", "user", "cron-password-1234")
	expired := testPrintJob(t, a, owner, "Expired", 40*24*time.Hour)
	path := "/admin/tasks/purge-expired-prints/run"
	if code := postForm(a, path, url.Values{"csrf": {userSession.CSRF}}, userCookie).Code; code != http.StatusForbidden {
		t.Fatalf("user run now: %d", code)
	}
	if code := postForm(a, path, url.Values{}, adminCookie).Code; code != http.StatusForbidden {
		t.Fatalf("run now without CSRF: %d", code)
	}
	if row, _ := printJobStored(t, a, expired.ID); !row {
		t.Fatal("refused run purged")
	}
	page := uiGet(t, a, "/admin/tasks", adminCookie).Body.String()
	if !strings.Contains(page, "Task scheduler") || !strings.Contains(page, "Purge expired prints") || !strings.Contains(page, "Scheduler not running") {
		t.Fatalf("scheduled tasks view: %s", page)
	}
	if w := postForm(a, path, url.Values{"csrf": {adminSession.CSRF}}, adminCookie); w.Code != http.StatusSeeOther {
		t.Fatalf("admin run now: %d %s", w.Code, w.Body.String())
	}
	a.workersWG.Wait()
	if row, file := printJobStored(t, a, expired.ID); row || file {
		t.Fatal("run now did not purge")
	}
	var status, result, errText, trigger, by string
	var duration, finished int64
	if err := a.DB.Row(context.Background(), "SELECT status,result,error,trigger_kind,triggered_by,duration_ms,finished_at FROM maintenance_runs WHERE task_name='purge-expired-prints'").Scan(&status, &result, &errText, &trigger, &by, &duration, &finished); err != nil {
		t.Fatal(err)
	}
	if status != "success" || result != "Deleted 1 expired print jobs." || errText != "" || trigger != "manual" || by != "cron-admin@example.com" || duration < 0 || finished == 0 {
		t.Fatalf("recorded run: %s %q %q %s %s %d %d", status, result, errText, trigger, by, duration, finished)
	}
	page = uiGet(t, a, "/admin/tasks", adminCookie).Body.String()
	if !strings.Contains(page, "Deleted 1 expired print jobs.") || !strings.Contains(page, " ms</small>") {
		t.Fatalf("recorded run not shown: %s", page)
	}
}

// A running task shows as running with a Cancel button; cancelling stops it
// and records the run as cancelled by the admin.
func TestCancelRunningTask(t *testing.T) {
	a := testApp(t)
	_, adminCookie, adminSession := uiUser(t, a, "cancel-admin@example.com", "admin", "cancel-password-1234")
	schedule, _ := parseTaskSchedule("@hourly")
	started := make(chan struct{})
	a.maintenance.tasks = map[string]maintenanceDefinition{"slow": {Name: "slow", Title: "Slow", Settings: TaskSettings{Schedule: "@hourly", Enabled: true}, schedule: schedule,
		Run: func(ctx context.Context) (string, error) {
			close(started)
			<-ctx.Done()
			return "Stopped early.", ctx.Err()
		}}}
	csrf := url.Values{"csrf": {adminSession.CSRF}}
	if code := postForm(a, "/admin/tasks/slow/cancel", csrf, adminCookie).Code; code != http.StatusConflict {
		t.Fatalf("cancel idle task: %d", code)
	}
	if code := postForm(a, "/admin/tasks/slow/run", csrf, adminCookie).Code; code != http.StatusSeeOther {
		t.Fatalf("run now: %d", code)
	}
	<-started
	page := uiGet(t, a, "/admin/tasks", adminCookie).Body.String()
	for _, want := range []string{">Running</span>", "/admin/tasks/slow/cancel", `http-equiv="refresh"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("running task page missing %q: %s", want, page)
		}
	}
	if code := postForm(a, "/admin/tasks/slow/run", csrf, adminCookie).Code; code != http.StatusConflict {
		t.Fatalf("second run now: %d", code)
	}
	if code := postForm(a, "/admin/tasks/slow/cancel", url.Values{}, adminCookie).Code; code != http.StatusForbidden {
		t.Fatalf("cancel without CSRF: %d", code)
	}
	if code := postForm(a, "/admin/tasks/slow/cancel", csrf, adminCookie).Code; code != http.StatusSeeOther {
		t.Fatalf("cancel: %d", code)
	}
	a.workersWG.Wait()
	runs, err := a.maintenance.list(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := runs[0]; r.Running || r.Status != "cancelled" || r.Error != "Cancelled by cancel-admin@example.com." || r.Result != "Stopped early." || r.FinishedAt == 0 {
		t.Fatalf("cancelled record: %+v", r)
	}
	page = uiGet(t, a, "/admin/tasks", adminCookie).Body.String()
	if !strings.Contains(page, ">Cancelled</span>") || strings.Contains(page, `http-equiv="refresh"`) || !strings.Contains(page, "/admin/tasks/slow/run") {
		t.Fatalf("cancelled task page: %s", page)
	}
}
