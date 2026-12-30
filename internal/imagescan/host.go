package imagescan

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

const (
	maxHostFindings    = 20000 // that are counted
	storedHostFindings = 500
)

var (
	debKernel     = regexp.MustCompile(`^linux-.*?-(\d+\.\d+(?:\.\d+)?-\d+)(?:-|$)`)
	releaseNumber = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?-\d+`)
	rpmKernel     = regexp.MustCompile(`^kernel(?:-core|-modules(?:-core|-extra)?|-default|-debug|-rt)?$`)
)

// OtherKernel tells whether the package is an installed kernel that the server does not run.
func OtherKernel(pkg, version, running string) bool {
	if running == "" {
		return false
	}
	if m := debKernel.FindStringSubmatch(pkg); m != nil {
		active := releaseNumber.FindString(running)
		return active != "" && active != m[1]
	}
	if !rpmKernel.MatchString(pkg) {
		return false
	}
	if _, v, ok := strings.Cut(version, ":"); ok {
		version = v
	}
	if base, _, ok := strings.Cut(running, "-default"); ok {
		return !strings.HasPrefix(version, base+".") && version != base
	}
	if n := strings.LastIndexByte(running, '.'); n >= 0 {
		return running[:n] != version
	}
	return false
}

func hostJob(a *app.App) func(app.Job) error {
	return func(j app.Job) error {
		s := a.DB.Find("servers", j.Int("server"))
		if s == nil {
			return nil
		}
		defer a.Events.Send(app.Message{Team: s.Int("team_id"), Type: "server_host_scan", UUID: s.UUID()})
		if !canScan(a, s) {
			return nil
		}
		err := scanHost(j.Context, a, s)
		if err == nil {
			return nil
		}
		var f *Failure
		if !errors.As(err, &f) {
			f = because("unknown", "%v", err)
		}
		if f.Code == "lock_busy" && j.Attempt < 6 {
			return app.Later{After: 5 * time.Minute, Args: j.Args}
		}
		slog.Warn("host scan failed", "server", s.Str("name"), "code", f.Code, "detail", f.Detail)
		f.Context["server"] = s.Str("name")
		saveHost(a.DB, s, Fields{"error_code": f.Code, "error_context": f.Context}) // the findings of the last scan stay
		return nil
	}
}

func saveHost(db *store.DB, s *store.Row, f Fields) {
	row := db.One("server_host_scans", "server_id = ?", s.ID())
	if row == nil {
		f["server_id"] = s.ID()
		db.Create("server_host_scans", f)
		return
	}
	db.Update(row, f)
}

// scanHost matches the OS packages of the server.
func scanHost(ctx context.Context, a *app.App, on *store.Row) error {
	release, ok := acquire(ctx, a, on, 0)
	if !ok {
		return because("lock_busy", "")
	}
	defer release()
	a.DB.Exec("UPDATE jobs SET key = NULL WHERE key = ?", hostKey(on)) // a request from now on, such as after an update of packages, scans again
	s := newScanner(ctx, a, on)
	defer s.end()
	built, err := s.databaseDate()
	if err != nil {
		return err
	}
	o, err := s.must("packages-size", 120, s.hostSize())
	if err != nil {
		return err
	}
	if err = s.room(int64(o.sizes["packages-size"]) << 10); err != nil {
		return err
	}
	o, _, err = s.run("sbom", s.save+s.syft+60, s.sbomOfHost())
	if err != nil {
		return err
	}
	if code, ran := o.codes["copy"]; ran && code == 1 {
		return because("no_package_database", "")
	}
	for _, step := range []string{"copy", "sbom"} {
		if err = o.check(step); err != nil {
			return err
		}
	}
	report, err := s.findings(hostSBOM, maxHostFindings)
	if err != nil {
		return err
	}
	kernel := strings.TrimSpace(remote.Try(ctx, a.Remote, on, "uname -r"))
	counts := map[string]int{"fixable": 0, "exploited": 0, "likely": 0, "other_kernels": 0, "total": len(report.Findings)}
	for _, severity := range Severities {
		counts[severity] = 0
	}
	fixable := func(f Fields) int {
		if f["fixedIn"] != nil {
			return 1
		}
		return 0
	}
	other := func(f Fields) int {
		if OtherKernel(store.String(f["package"]), store.String(f["version"]), kernel) {
			return 1
		}
		return 0
	}
	rows := slices.DeleteFunc(report.Findings, func(f Fields) bool { return !relevant(f, false) })
	for _, f := range rows {
		if other(f) == 1 { // no risk while it does not run
			counts["other_kernels"]++
			continue
		}
		counts[store.String(f["severity"])]++
		counts["fixable"] += fixable(f)
		switch signal(f) {
		case 2:
			counts["exploited"]++
		case 1:
			counts["likely"]++
		}
	}
	slices.SortStableFunc(rows, func(x, y Fields) int {
		return cmp.Or(other(x)-other(y), signal(y)-signal(x), fixable(y)-fixable(x), cmp.Compare(number(y["risk"]), number(x["risk"])))
	})
	summary := Fields{"running_kernel": nil}
	if kernel != "" {
		summary["running_kernel"] = kernel
	}
	for k, n := range counts {
		summary[k] = n
	}
	saveHost(a.DB, on, Fields{"error_code": nil, "error_context": nil, "eol": report.EOL, "summary": summary, "findings": rows[:min(storedHostFindings, len(rows))],
		"findings_truncated": report.Truncated || len(rows) > storedHostFindings, "grype_db_built_at": built, "scanned_at": store.Now()})
	return nil
}
