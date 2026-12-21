package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TaskSettings configures one scheduled task, in the manner of Gitea's
// [cron.<task>] sections.
type TaskSettings struct {
	// Schedule is "@every <duration>" (at least one minute), "@hourly",
	// "@daily" (or "@midnight") or "@weekly"; times are UTC.
	Schedule   string
	Enabled    bool
	RunAtStart bool
}

// defaultTaskSettings lists every scheduled task and its defaults.
var defaultTaskSettings = map[string]TaskSettings{
	"expired-records":      {Schedule: "@every 1h", Enabled: true},
	"router-log-retention": {Schedule: "@every 1h", Enabled: true},
	"sna-circuit-history":  {Schedule: "@every 1h", Enabled: true},
	"purge-expired-prints": {Schedule: "@every 1h", Enabled: true, RunAtStart: true},
	"print-orphan-files":   {Schedule: "@every 1h", Enabled: true, RunAtStart: true},
	"printer-stale-spools": {Schedule: "@every 1h", Enabled: true},
	"node-reachability":    {Schedule: "@every 5m", Enabled: true, RunAtStart: true},
	"node-aping":           {Schedule: "@every 1h", Enabled: true, RunAtStart: true},
	"network-node-lus":     {Schedule: "@every 1h", Enabled: true},
	// dlus-probe runs only from the operations page unless enabled.
	"dlus-probe": {Schedule: "@daily"},
	// revoked-router-credentials keeps rows for SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS.
	"revoked-router-credentials": {Schedule: "@daily", Enabled: true},
}

// TaskEnvPrefix returns the environment variable prefix for a task, for
// example SNUSNU_TASK_PURGE_EXPIRED_PRINTS_ for "purge-expired-prints".
func TaskEnvPrefix(name string) string {
	return "SNUSNU_TASK_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_"
}

// TaskSettingsFromEnv reads <prefix>SCHEDULE, <prefix>ENABLED and
// <prefix>RUN_AT_START for every task, keeping the default for unset values.
func TaskSettingsFromEnv(getenv func(string) string) (map[string]TaskSettings, error) {
	out := make(map[string]TaskSettings, len(defaultTaskSettings))
	for name, settings := range defaultTaskSettings {
		prefix := TaskEnvPrefix(name)
		if v := strings.TrimSpace(getenv(prefix + "SCHEDULE")); v != "" {
			settings.Schedule = v
		}
		for _, flag := range []struct {
			suffix string
			dst    *bool
		}{{"ENABLED", &settings.Enabled}, {"RUN_AT_START", &settings.RunAtStart}} {
			if v := strings.TrimSpace(getenv(prefix + flag.suffix)); v != "" {
				b, err := strconv.ParseBool(v)
				if err != nil {
					return nil, fmt.Errorf("%s%s must be true or false", prefix, flag.suffix)
				}
				*flag.dst = b
			}
		}
		if _, err := parseTaskSchedule(settings.Schedule); err != nil {
			return nil, fmt.Errorf("%sSCHEDULE: %w", prefix, err)
		}
		out[name] = settings
	}
	return out, nil
}

// taskSchedule returns the first run time strictly after t.
type taskSchedule func(t time.Time) time.Time

func parseTaskSchedule(spec string) (taskSchedule, error) {
	spec = strings.TrimSpace(spec)
	switch spec {
	case "@hourly":
		return func(t time.Time) time.Time { return t.UTC().Truncate(time.Hour).Add(time.Hour) }, nil
	case "@daily", "@midnight":
		return func(t time.Time) time.Time {
			y, m, d := t.UTC().Date()
			return time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC)
		}, nil
	case "@weekly":
		return func(t time.Time) time.Time {
			y, m, d := t.UTC().Date()
			return time.Date(y, m, d+7-int(t.UTC().Weekday()), 0, 0, 0, 0, time.UTC)
		}, nil
	}
	if rest, ok := strings.CutPrefix(spec, "@every "); ok {
		every, err := time.ParseDuration(strings.TrimSpace(rest))
		if err != nil || every < time.Minute {
			return nil, fmt.Errorf("%q: @every needs a duration of at least 1m", spec)
		}
		return func(t time.Time) time.Time { return t.Add(every) }, nil
	}
	return nil, fmt.Errorf("unsupported schedule %q; use @every <duration>, @hourly, @daily or @weekly", spec)
}

// schedule runs enabled tasks on their schedules until ctx ends. A task
// with RunAtStart runs immediately. It uses m.now and m.after, which tests
// replace.
func (m *maintenanceManager) schedule(ctx context.Context) {
	now := m.now()
	m.mu.Lock()
	for name, def := range m.tasks {
		switch {
		case !def.Settings.Enabled:
			delete(m.next, name)
		case def.Settings.RunAtStart:
			m.next[name] = now
		default:
			m.next[name] = def.schedule(now)
		}
	}
	m.mu.Unlock()
	for {
		wait, ok := m.dispatchDue(ctx, m.now())
		if !ok {
			<-ctx.Done()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-m.after(wait):
		}
	}
}

// dispatchDue starts every task due at now, skipping one whose previous
// run is still going, and returns the wait until the next due task.
func (m *maintenanceManager) dispatchDue(ctx context.Context, now time.Time) (time.Duration, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.next))
	for name := range m.next {
		names = append(names, name)
	}
	sort.Strings(names)
	var earliest time.Time
	for _, name := range names {
		def := m.tasks[name]
		if !m.next[name].After(now) {
			m.next[name] = def.schedule(now)
			if m.running[name] != nil {
				log.Printf("scheduled task %s skipped: previous run still in progress", name)
			} else {
				m.a.workersWG.Add(1)
				go func() {
					defer m.a.workersWG.Done()
					runCtx, cancel := context.WithTimeout(ctx, maxTaskRun)
					defer cancel()
					if _, err := m.run(runCtx, name, "scheduled", ""); err != nil && err != errMaintenanceRunning {
						log.Printf("scheduled task %s failed: %v", name, err)
					}
				}()
			}
		}
		if earliest.IsZero() || m.next[name].Before(earliest) {
			earliest = m.next[name]
		}
	}
	if earliest.IsZero() {
		return 0, false
	}
	return earliest.Sub(now), true
}

// nextRun reports when a task is next scheduled; zero when it is disabled
// or the scheduler is not running.
func (m *maintenanceManager) nextRun(name string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.next[name]
}
