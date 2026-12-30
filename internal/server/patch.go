package server

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

var packageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+:-]*$`)

const unusedPackages = "unused"

// PackageUpdate is what a user wants from the package manager: these packages, everything, or the removal of the
// packages that nothing needs.
type PackageUpdate struct {
	Packages    []string
	All, Unused bool
}

func (u PackageUpdate) commands(manager string) ([]string, error) {
	if u.Unused {
		// apt removes old kernels with the rest. dnf fails when there is no old kernel.
		commands := map[string][]string{"apt": {"env DEBIAN_FRONTEND=noninteractive apt-get -y autoremove"}, "dnf": {"dnf autoremove -y", "sh -c 'dnf remove -y --oldinstallonly || true'"}, "zypper": {"zypper --non-interactive purge-kernels"}}[manager]
		if commands == nil {
			return nil, errors.New("Jangada cannot remove unused packages on this operating system.")
		}
		return commands, nil
	}
	if len(u.Packages) == 0 && !u.All {
		return nil, errors.New("Select the packages to update.")
	}
	var args []string
	if !u.All {
		for _, p := range u.Packages {
			if !packageName.MatchString(p) {
				return nil, errors.New("Invalid package name. Package names can only contain alphanumeric characters, hyphens, underscores, periods, plus signs, and colons.")
			}
			if !slices.Contains(args, remote.Quote(p)) {
				args = append(args, remote.Quote(p))
			}
		}
	}
	var commands []string
	switch manager {
	case "apt":
		// apt never asks and keeps changed configuration files.
		const apt = "env DEBIAN_FRONTEND=noninteractive apt-get "
		cmd := apt + "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
		if u.All {
			cmd += "--with-new-pkgs upgrade"
		} else {
			cmd += "install --only-upgrade"
		}
		commands = []string{apt + "update -qq", cmd}
	case "dnf":
		commands = []string{"dnf upgrade -y"}
	case "zypper":
		commands = []string{"zypper --non-interactive update"}
	case "pacman":
		if !u.All {
			return nil, errors.New("This operating system supports only a full system upgrade. Use \"Update all packages\".")
		}
		commands = []string{"pacman -Syu --noconfirm"}
	case "apk":
		commands = []string{"apk update", "apk upgrade"}
	default:
		return nil, errors.New("Unsupported package manager")
	}
	if !u.All {
		commands[len(commands)-1] += " " + strings.Join(args, " ")
	}
	return commands, nil
}

// QueuePackageUpdate starts the update in the background. Its output is in the activity of the server.
func QueuePackageUpdate(a *app.App, db *store.DB, s *store.Row, u PackageUpdate) error {
	if !app.Functional(db, s) || Transferred(s) {
		return errors.New("Server is not reachable or not ready.")
	}
	manager := store.String(app.SettingsOf(db, s).Map("patch_check_result")["package_manager"])
	if manager == "" {
		return errors.New("Run \"Check for updates\" first.")
	}
	if _, err := u.commands(manager); err != nil {
		return err
	}
	var packages any = u.Packages
	if u.All {
		packages = "all"
	} else if u.Unused {
		packages = unusedPackages
	}
	key := "packages:" + s.UUID()
	return db.Tx(func(tx *store.DB) error {
		if tx.Value("SELECT 1 FROM jobs WHERE key=?", key) != nil {
			return errors.New("An update of the packages already runs on this server.")
		}
		x := tx.Create("activity_log", payload{"description": "", "subject_type": app.Class("servers"), "subject_id": s.ID(), "event": "packages", "properties": payload{"server_uuid": s.UUID(), "type_uuid": s.UUID(), "status": "queued", "team_id": s.Int("team_id"), "packages": packages, "package_manager": manager}})
		args := payload{"server": s.ID(), "activity": x.ID()}
		if by, _ := db.By.(*app.By); by != nil && by.Actor != nil && by.Actor.User != nil {
			user := by.Actor.User
			args["actor"] = payload{"actor_id": user.ID(), "actor_name": user.Str("name"), "actor_email": user.Str("email")}
		}
		a.Audit(tx, "ui.server.packages_update_requested", payload{"team_id": s.Int("team_id"), "server_uuid": s.UUID(), "server_name": s.Str("name"), "packages": packages, "package_manager": manager, "activity_id": x.ID()})
		a.Jobs.Enqueue(tx, store.Now(), key, "update_packages", args)
		return nil
	})
}

// PackageActivity is the last update that a user started on this server.
func PackageActivity(db *store.DB, s *store.Row) *store.Row {
	x := db.One("activity_log", "subject_type=? AND subject_id=? AND event='packages' ORDER BY id DESC", app.Class("servers"), s.ID())
	if x == nil || store.ToInt(x.Map("properties")["team_id"]) != s.Int("team_id") {
		return nil
	}
	return x
}

func updatePackages(a *app.App, j app.Job, s *store.Row) (err error) {
	x := a.DB.Find("activity_log", j.Int("activity"))
	if x == nil || x.Int("subject_id") != s.ID() || x.Str("event") != "packages" {
		return errors.New("Package update not found.")
	}
	p := maps.Clone(x.Map("properties"))
	log := &activityLog{Runner: a.Remote, db: a.DB, row: x}
	p["status"] = "in_progress"
	a.DB.Update(x, payload{"properties": p})
	defer func() {
		p["status"], p["exitCode"] = "finished", 0
		result, level := "success", "info"
		if err != nil {
			p["status"], p["exitCode"] = "error", 1
			result, level = "failed", "error"
			if exit := (*remote.Error)(nil); errors.As(err, &exit) {
				p["exitCode"] = exit.Code
			}
			log.write(true, "\n"+err.Error())
		}
		log.save()
		a.DB.Update(x, payload{"properties": p})
		details := payload{"team_id": s.Int("team_id"), "server_uuid": s.UUID(), "server_name": s.Str("name"), "packages": p["packages"], "package_manager": p["package_manager"], "activity_id": x.ID(), "result": result, "exit_code": p["exitCode"]}
		actor, _ := j.Args["actor"].(payload)
		maps.Copy(details, actor)
		a.Audit(a.DB, "ui.server.packages_update_finished", details, level)
		QueuePatchCheck(a, s)
		if a.Jobs.Has("scan_host_packages") && app.SettingsOf(a.DB, s).Bool("is_image_scan_enabled") {
			queueCheck(a, s, "scan_host_packages")
		}
	}()
	names, _ := p["packages"].([]any)
	u := PackageUpdate{All: p["packages"] == "all", Unused: p["packages"] == unusedPackages}
	for _, name := range names {
		u.Packages = append(u.Packages, store.String(name))
	}
	commands, err := u.commands(store.String(p["package_manager"]))
	if err != nil {
		return err
	}
	_, err = remote.Run(j.Context, log, s, commands...)
	return err
}

// activityLog keeps the end of the output of a long command in its activity.
type activityLog struct {
	remote.Runner
	db    *store.DB
	row   *store.Row
	mu    sync.Mutex
	text  string
	saved time.Time
}

func (l *activityLog) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	c.Output, c.Stream = l.write, true
	return l.Runner.Do(ctx, c)
}

func (l *activityLog) write(_ bool, text string) {
	l.mu.Lock()
	l.text += text
	if over := len(l.text) - 256<<10; over > 0 {
		l.text = strings.ToValidUTF8(l.text[over:], "")
	}
	due := time.Since(l.saved) > time.Second
	l.mu.Unlock()
	if due {
		l.save()
	}
}

func (l *activityLog) save() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saved = time.Now()
	l.db.Update(l.row, payload{"description": l.text})
}

// QueuePatchCheck starts a check that a user waits for: it reports also a server that is down, and sends no notice.
func QueuePatchCheck(a *app.App, s *store.Row) {
	a.Jobs.PushOnce("server_patch_check:"+s.UUID(), "server_patch_check", payload{"server": s.ID(), "manual": true})
}

func PatchCheckRuns(db *store.DB, s *store.Row) bool {
	return db.Value("SELECT 1 FROM jobs WHERE kind='server_patch_check' AND json_extract(args,'$.server')=? AND run_at<=?", s.ID(), store.Now().UnixMilli()) != nil
}

// CheckUpdates saves the updates that the package manager offers.
func CheckUpdates(ctx context.Context, a *app.App, s *store.Row) (err error) {
	if !app.Functional(a.DB, s) || Transferred(s) {
		return nil
	}
	data := payload{}
	defer func() {
		result, failure := data, any(nil)
		if err != nil {
			failure = err.Error()
			result = payload{}
			for _, key := range []string{"osId", "package_manager"} {
				if data[key] != nil {
					result[key] = data[key]
				}
			}
		}
		a.DB.Update(app.SettingsOf(a.DB, s), payload{"patch_check_error": failure, "patch_check_result": result, "patch_checked_at": store.Now()})
	}()
	run := func(commands ...string) string {
		if err != nil {
			return ""
		}
		var out string
		out, err = remote.Run(ctx, a.Remote, s, commands...)
		return out
	}
	try := func(command string) string { return remote.Try(ctx, a.Remote, s, command) }
	release := run("cat /etc/os-release")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(release, "\n") {
		if id, ok := strings.CutPrefix(line, "ID="); ok {
			data["osId"] = strings.Trim(id, "\"'")
		}
	}
	manager := map[string]string{"debian": "apt", "rhel": "dnf", "sles": "zypper", "arch": "pacman", "alpine": "apk"}[supportedOS(release)]
	if manager == "" {
		return errors.New("Unsupported package manager")
	}
	data["package_manager"] = manager
	var updates []payload
	held := map[string]string{}
	security, known := map[string]bool{}, manager == "apt"
	switch manager {
	case "apt":
		updates = parseUpdates("apt", run("apt-get update -qq", "LANG=C apt list --upgradable 2>/dev/null"))
		held = aptHeld(try(aptHeldCommand), try(aptUpgradeCommand), try(aptPhasedCommand))
	case "dnf":
		updates = parseUpdates("dnf", run(dnfUpgradesCommand))
		setInstalled(updates, run(rpmInstalledCommand))
		security, known = dnfSecurity(try(dnfSecurityCommand)), true
	case "zypper":
		if updates, err = zypperUpdates(run("LANG=C zypper -tx list-updates")); err != nil {
			return err
		}
		security, known = zypperSecurity(try(zypperSecurityCommand)), true
	case "pacman":
		updates = parseUpdates("pacman", run(pacmanCheckCommand))
	case "apk":
		updates = parseUpdates("apk", run("apk update -q", "LANG=C apk list --upgradable 2>/dev/null"))
		held = apkHeld(updates, try(apkUpgradeCommand))
	}
	if err != nil {
		return err
	}
	offered, waiting, important := []payload{}, []payload{}, 0
	for _, u := range updates {
		name := store.String(u["package"])
		if why := held[name]; why != "" {
			u["held_reason"] = why
			waiting = append(waiting, u)
			continue
		}
		if manager != "apt" {
			u["security"] = security[name]
		}
		u["risk"] = nil
		if risk := PackageRisk(manager, name); risk != "" {
			u["risk"] = risk
		}
		if u["security"] == true {
			important++
		}
		offered = append(offered, u)
	}
	data["updates"], data["total_updates"], data["security_updates"] = offered, len(offered), nil
	if manager == "apt" || manager == "apk" {
		data["held_updates"] = waiting
	}
	if known {
		data["security_updates"] = important
	}
	data["reboot_required"] = map[string]any{"REBOOT=yes": true, "REBOOT=no": false}[try(rebootCheck)]
	data["kernels"] = nil
	if k := parseKernels(try(kernelsCommand)); k != nil {
		data["kernels"] = k
	}
	if data["osId"] == "amzn" {
		data["newer_release"] = newerAmazonRelease(try(amazonReleaseCommand))
	}
	// Another program may have removed the settings of the automatic updates.
	if st := app.SettingsOf(a.DB, s); st.Bool("is_auto_security_updates_enabled") && AutomaticUpdates(manager) {
		if err := ConfigureAutomaticSecurityUpdates(ctx, a, s, manager, true, st.Str("auto_security_updates_time")); err != nil {
			slog.Warn("could not configure automatic security updates again", "server", s.ID(), "error", err)
		}
	}
	return nil
}

func AutomaticUpdates(manager string) bool { return manager == "apt" || manager == "dnf" }
