package server

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
)

var packageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+:-]*$`)

func UpdatePackage(ctx context.Context, a *app.App, s *store.Row, manager string, packages []string, all bool) error {
	if !app.Functional(a.DB, s) || Transferred(s) {
		return errors.New("Server is not functional.")
	}
	if len(packages) == 0 && !all {
		return errors.New("No packages selected.")
	}
	var args []string
	if !all {
		for _, p := range packages {
			if !packageName.MatchString(p) {
				return errors.New("Invalid package name. Package names can only contain alphanumeric characters, hyphens, underscores, periods, plus signs, and colons.")
			}
			if !slices.Contains(args, remote.Quote(p)) {
				args = append(args, remote.Quote(p))
			}
		}
	}
	var commands []string
	switch manager {
	case "apt":
		const apt = "env DEBIAN_FRONTEND=noninteractive apt-get "
		cmd := apt + "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
		if all {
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
		if !all {
			return errors.New("This operating system supports only a full system upgrade.")
		}
		commands = []string{"pacman -Syu --noconfirm"}
	case "apk":
		commands = []string{"apk update", "apk upgrade"}
	default:
		return errors.New("Unsupported package manager")
	}
	if !all {
		commands[len(commands)-1] += " " + strings.Join(args, " ")
	}
	if _, err := remote.Run(ctx, a.Remote, s, commands...); err != nil {
		return err
	}
	if a.Jobs.Has("scan_host_packages") && app.SettingsOf(a.DB, s).Bool("is_image_scan_enabled") {
		queueCheck(a, s, "scan_host_packages")
	}
	return nil
}

// PackageUpdate returns the version that the last check found for one package. Pacman only updates everything.
func PackageUpdate(check map[string]any, name string) (version string, found bool) {
	updates, _ := check["updates"].([]any)
	for _, v := range updates {
		if m, _ := v.(map[string]any); m["package"] == name && check["package_manager"] != "pacman" {
			return store.String(m["new_version"]), true
		}
	}
	return "", false
}

var aptUpdate = regexp.MustCompile(`^(.+?)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: (.+?)\]`)
var apkUpdate = regexp.MustCompile(`^(.+)-([0-9]\S*) (\S+) \{\S+\} \([^)]+\) \[upgradable from: .+?-([0-9][^\]]+)\]$`)

func parseUpdates(manager, out string) []any {
	updates := []any{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		var name, old, next, arch, repo string
		switch manager {
		case "apt":
			m := aptUpdate.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			name, repo, next, arch, old = m[1], m[2], m[3], m[4], m[5]
		case "apk":
			m := apkUpdate.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			name, next, arch, old = m[1], m[2], m[3], m[4]
		case "dnf":
			if len(fields) != 4 {
				continue
			}
			name, arch, next, repo, old = fields[0], fields[1], strings.TrimPrefix(fields[2], "0:"), fields[3], "unknown"
		case "pacman":
			if len(fields) != 4 || fields[2] != "->" {
				continue
			}
			name, old, next = fields[0], fields[1], fields[3]
		case "zypper":
			parts := strings.Split(line, "|")
			if len(parts) != 6 || strings.TrimSpace(parts[0]) != "v" {
				continue
			}
			repo, name, old, next, arch = strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), strings.TrimSpace(parts[3]), strings.TrimSpace(parts[4]), strings.TrimSpace(parts[5])
		default:
			continue
		}
		if !packageName.MatchString(name) {
			continue
		}
		v := map[string]any{"package": name, "current_version": old, "new_version": next, "security": slices.ContainsFunc(strings.Split(repo, ","), func(r string) bool { return strings.HasSuffix(r, "-security") }), "risk": nil}
		if arch != "" {
			v["architecture"] = arch
		}
		if repo != "" {
			v["repository"] = repo
		}
		updates = append(updates, v)
	}
	return updates
}
func CheckUpdates(ctx context.Context, a *app.App, s *store.Row) (err error) {
	if !app.Functional(a.DB, s) || Transferred(s) {
		return nil
	}
	st := app.SettingsOf(a.DB, s)
	data := map[string]any{}
	defer func() {
		var failure any
		if err != nil {
			failure = err.Error()
		}
		a.DB.Update(st, map[string]any{"patch_check_error": failure, "patch_check_result": data, "patch_checked_at": store.Now()})
	}()
	release, e := remote.Run(ctx, a.Remote, s, "cat /etc/os-release")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(release, "\n") {
		if id, ok := strings.CutPrefix(line, "ID="); ok {
			data["osId"] = strings.Trim(id, "\"'")
		}
	}
	manager := map[string]string{"debian": "apt", "rhel": "dnf", "sles": "zypper", "arch": "pacman", "alpine": "apk"}[supportedOS(release)]
	data["package_manager"] = manager
	if st.Bool("is_auto_security_updates_enabled") && (manager == "apt" || manager == "dnf") {
		if err := ConfigureAutomaticSecurityUpdates(ctx, a, s, manager, true, st.Str("auto_security_updates_time")); err != nil {
			return err
		}
	}
	commands := map[string][]string{"apt": {"apt-get update -qq", "LANG=C apt list --upgradable 2>/dev/null"}, "apk": {"apk update -q", "LANG=C apk list --upgradable 2>/dev/null"}, "dnf": {`LANG=C dnf -q repoquery --upgrades --latest-limit 1 --qf '%{name} %{arch} %{epoch}:%{version}-%{release} %{repoid}'`}, "zypper": {"LANG=C zypper list-updates"}, "pacman": {"checkupdates || test $? -eq 2"}}
	if manager == "" {
		return errors.New("Unsupported package manager")
	}
	out, e := remote.Run(ctx, a.Remote, s, commands[manager]...)
	if e != nil {
		return e
	}
	updates := parseUpdates(manager, out)
	data["updates"] = updates
	data["total_updates"] = len(updates)
	data["security_updates"] = nil
	if manager == "apt" {
		n := 0
		for _, v := range updates {
			if v.(map[string]any)["security"] == true {
				n++
			}
		}
		data["security_updates"] = n
	}
	switch remote.Try(ctx, a.Remote, s, rebootCheck) {
	case "REBOOT=yes":
		data["reboot_required"] = true
	case "REBOOT=no":
		data["reboot_required"] = false
	default:
		data["reboot_required"] = nil
	}
	return nil
}
