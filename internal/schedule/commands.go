package schedule

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

var groups = map[string]string{"backups": "database_backup", "volume-backups": "volume_backup", "tasks": "scheduled_task", "docker-cleanups": "docker_cleanup"}

func Command(a *app.App, name string, argv []string, out io.Writer) error {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(out)
	group := flags.String("type", "", "schedules to select")
	var server int64 = -1
	var frequency string
	var chunk, delay, limit int
	var dry bool
	switch name {
	case "cleanup:database":
		days := flags.Int("keep-days", 60, "history in days")
		yes := flags.Bool("yes", false, "apply changes")
		if err := flags.Parse(argv); err != nil {
			return err
		}
		if flags.NArg() != 0 || *days < 1 || *days > 36500 {
			return errors.New("expected keep-days between 1 and 36500")
		}
		cleanupDatabase(a.DB, *days, *yes, out)
		return nil
	case "logs:scheduled":
		return deliveryLog(a.DB, argv, out)
	case "scheduled:diagnostics":
		flags.Int64Var(&server, "server", -1, "server id")
	case "schedule:run-manual":
		flags.StringVar(&frequency, "frequency", "", "exact frequency")
		flags.IntVar(&chunk, "chunk", 5, "jobs per batch")
		flags.IntVar(&delay, "delay", 30, "seconds between batches")
		flags.IntVar(&limit, "max", 0, "limit for each kind")
		flags.BoolVar(&dry, "dry-run", false, "only print jobs")
	case "app:update-channel":
		if len(argv) != 1 || !slices.Contains(channels, argv[0]) {
			return errors.New("expected stable, preview or nightly")
		}
		values := args{"update_channel": argv[0]}
		SwitchChannel(a.Settings(), values)
		a.UpdateSettings(values)
		fmt.Fprintf(out, "The instance follows the %s channel\n", argv[0])
		return nil
	case "scheduled:dispatch":
	default:
		return errors.New("unknown schedule command")
	}
	if err := flags.Parse(argv); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	now := store.Now()
	switch name {
	case "scheduled:dispatch":
		if *group != "" && groups[*group] == "" {
			return fmt.Errorf("unknown type [%s]", *group)
		}
		for _, e := range entries(a, now) {
			if table(e.kind) != "" && (*group == "" || groups[*group] == e.kind) {
				e.run(a, now)
			}
		}
	case "scheduled:diagnostics":
		if *group == "docker-cleanup" {
			*group = "docker-cleanups"
		}
		if groups[*group] == "" && !slices.Contains([]string{"", "all", "deliveries", "server-jobs"}, *group) {
			return fmt.Errorf("unknown type [%s]", *group)
		}
		diagnostics(a, now, *group, server, out)
	case "schedule:run-manual":
		if !slices.Contains([]string{"", "all", "tasks", "backups"}, *group) || chunk < 1 || delay < 0 || limit < 0 {
			return errors.New("invalid batch options")
		}
		for _, kind := range []string{"database_backup", "scheduled_task"} {
			if *group != "" && *group != "all" && groups[*group] != kind {
				continue
			}
			count := 0
			for _, r := range a.DB.All(table(kind), "enabled=1 ORDER BY id") {
				if frequency != "" && frequency != r.Str("frequency") {
					continue
				}
				parent := resource(a.DB, r)
				if parent == nil {
					if kind != "database_backup" || r.Str("database_type") != "instance" || r.Int("team_id") != 0 {
						continue
					}
				} else {
					host := app.ServerOf(a.DB, parent)
					if host == nil || !app.Functional(a.DB, host) || kind == "scheduled_task" && !running(a.DB, parent) {
						continue
					}
				}
				at := now.Add(time.Duration(count/chunk) * time.Duration(delay) * time.Second)
				if !dry {
					a.Jobs.PushAt(at, fmt.Sprintf("manual:%s:%d", kind, r.ID()), kind, args{"id": r.ID()})
				}
				fmt.Fprintf(out, "%s %d %s %s\n", kind, r.ID(), r.Str("frequency"), at.Format(time.RFC3339))
				count++
				if count == limit {
					break
				}
			}
		}
	}
	return nil
}

func diagnostics(a *app.App, now time.Time, group string, server int64, out io.Writer) {
	d := a.DB
	all := group == "" || group == "all"
	fmt.Fprintf(out, "Scheduler last run: %s\n", store.String(d.Value("SELECT max(last_scheduled_for) FROM scheduled_job_states")))
	if group == "deliveries" || all {
		for _, r := range d.All(deliveries, "status IN ('pending','enqueued','claimed') ORDER BY scheduled_for") {
			fmt.Fprintln(out, r.Str("schedule_key"), r.Str("status"), r.Time("scheduled_for").Format(time.RFC3339))
		}
	}
	for _, e := range entries(a, now) {
		if table(e.kind) == "" || !all && groups[group] != e.kind || e.kind == "docker_cleanup" && server >= 0 && server != e.id {
			continue
		}
		fmt.Fprintln(out, e.key, e.loc, "due", !e.next.After(now), "next", e.cron.Next(now.In(e.loc)).Format(time.RFC3339))
	}
	if group == "server-jobs" || all {
		for _, r := range d.Rows("SELECT kind, json_extract(args,'$.server'), run_at FROM jobs WHERE json_extract(args,'$.server') IS NOT NULL ORDER BY run_at") {
			if server < 0 || server == store.ToInt(r[1]) {
				fmt.Fprintln(out, r[0], r[1], time.UnixMilli(store.ToInt(r[2])).Format(time.RFC3339))
			}
		}
	}
}

// deliveryLog reads the persisted delivery history without printing job payloads.
func deliveryLog(d *store.DB, argv []string, out io.Writer) error {
	f := flag.NewFlagSet("logs:scheduled", flag.ContinueOnError)
	f.SetOutput(out)
	date := f.String("date", store.Now().Format(time.DateOnly), "day in UTC")
	lines := f.Int("lines", 50, "number of recent deliveries")
	follow := f.Bool("follow", false, "show changes until interrupted")
	failed := f.Bool("errors", false, "failed deliveries")
	all := f.Bool("all", false, "all deliveries")
	taskID := f.Int64("task-id", 0, "task id")
	backupID := f.Int64("backup-id", 0, "backup id")
	task := f.String("task-name", "", "task name")
	backup := f.String("backup-name", "", "database name")
	frequency := f.String("frequency", "", "exact frequency")
	aliases := map[string]*bool{}
	for _, name := range []string{"hourly", "daily", "weekly", "monthly"} {
		aliases[name] = f.Bool(name, false, name+" schedules")
	}
	if err := f.Parse(argv); err != nil {
		return err
	}
	start, err := time.Parse(time.DateOnly, *date)
	if err != nil || *lines < 1 || f.NArg() != 0 {
		return errors.New("expected a YYYY-MM-DD date and a positive line count")
	}
	for name, selected := range aliases {
		if *selected {
			if *frequency != "" {
				return errors.New("select a single frequency")
			}
			*frequency = name
		}
	}
	seen := map[int64]string{}
	for {
		var results []string
		for _, row := range d.All(deliveries, "scheduled_for>=? AND scheduled_for<? ORDER BY updated_at DESC,id DESC", start, start.AddDate(0, 0, 1)) {
			status := row.Str("status")
			if seen[row.ID()] == status {
				continue
			}
			seen[row.ID()] = status
			if !*all && *failed != (status == "failed") {
				continue
			}
			kind := strings.ReplaceAll(row.Str("job_type"), "-", "_")
			if kind != "scheduled_task" && kind != "database_backup" && kind != "volume_backup" {
				continue
			}
			id := row.Int("resource_id")
			name, freq := "", ""
			r := d.Find(table(kind), id)
			if r != nil {
				freq = r.Str("frequency")
				if kind == "scheduled_task" {
					name = r.Str("name")
				} else if owner := resource(d, r); owner != nil {
					name = owner.Str("name")
				} else if kind == "database_backup" && r.Str("database_type") == "instance" {
					name = "instance"
				}
			}
			if *frequency != "" && freq != *frequency {
				continue
			}
			if *taskID != 0 || *task != "" {
				if kind != "scheduled_task" || *taskID != 0 && *taskID != id || !strings.Contains(strings.ToLower(name), strings.ToLower(*task)) {
					continue
				}
			}
			if *backupID != 0 || *backup != "" {
				if kind == "scheduled_task" || *backupID != 0 && *backupID != id || !strings.Contains(strings.ToLower(name), strings.ToLower(*backup)) {
					continue
				}
			}
			if len(results) < *lines {
				results = append(results, fmt.Sprintf("%s %s %d %q %s %s", row.Time("scheduled_for").UTC().Format(time.RFC3339), kind, id, name, freq, status))
			}
		}
		slices.Reverse(results)
		for _, line := range results {
			if _, err := fmt.Fprintln(out, line); err != nil {
				return err
			}
		}
		if !*follow {
			return nil
		}
		time.Sleep(time.Second)
	}
}
