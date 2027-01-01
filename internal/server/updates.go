package server

import (
	"encoding/xml"
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/store"
)

const (
	aptHeldCommand = "apt-mark showhold 2>/dev/null"
	// apt list shows an update that apt holds back in a phased rollout. The difference of these simulations finds
	// it: apt 2.4 does not say why it keeps a package.
	aptUpgradeCommand = "LANG=C apt-get -s --with-new-pkgs upgrade 2>/dev/null"
	aptPhasedCommand  = "LANG=C apt-get -s --with-new-pkgs -o APT::Get::Always-Include-Phased-Updates=true upgrade 2>/dev/null"
	// A version pin in /etc/apk/world blocks an update that apk list shows.
	apkUpgradeCommand   = "LANG=C apk upgrade -s 2>/dev/null"
	rpmInstalledCommand = `rpm -qa --qf "%{NAME} %{ARCH} %{VERSION}-%{RELEASE}\n"`
	dnfUpgradesCommand  = `LANG=C dnf repoquery -q --refresh --upgrades --latest-limit 1 --qf "%{name} %{arch} %{evr} %{repoid}\n"`
	dnfSecurityCommand  = "sh -c 'LANG=C dnf updateinfo list --security -q 2>/dev/null; exit 0'"
	// list-patches has no package names, so this asks what the security patches would install.
	zypperSecurityCommand = "sh -c 'LANG=C zypper -n -x patch --dry-run --category security 2>/dev/null; exit 0'"
	// pacman -Sy on the live database would make the next install a partial upgrade. checkupdates needs fakeroot as
	// root; without them the same sync uses a temporary database, which the alpm user must be able to read.
	pacmanCheckCommand = `sh -c 'if command -v checkupdates >/dev/null 2>&1 && command -v fakeroot >/dev/null 2>&1; then checkupdates; rc=$?; if [ $rc -eq 2 ]; then exit 0; fi; exit $rc; fi; db=$(mktemp -d) || exit 1; chmod 755 "$db"; ln -s /var/lib/pacman/local "$db/local"; if ! LANG=C pacman -Sy --dbpath "$db" --logfile /dev/null >/dev/null; then rm -rf "$db"; exit 1; fi; pacman -Qu --dbpath "$db" 2>/dev/null; rm -rf "$db"; exit 0'`
	// Amazon Linux 2023 stays on its installed release, so dnf offers the updates of that release only.
	amazonReleaseCommand = `sh -c 'echo "CURRENT|$(rpm -q --qf "%{VERSION}" system-release 2>/dev/null)"; echo "LATEST|$(LANG=C dnf -q --releasever=latest repoquery --latest-limit 1 --qf "%{version}" system-release 2>/dev/null | tail -n 1)"; exit 0'`
	// The running kernel, every installed kernel, and the one that boots next when the boot loader tells it.
	kernelsCommand = `sh -c 'echo "RUNNING|$(uname -r)"; if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f="\${db:Status-Abbrev}|\${Package}|\${Version}\n" "linux-image-[0-9]*" 2>/dev/null | sed -n "s/^ii *|/KERNEL|/p"; fi; if command -v rpm >/dev/null 2>&1; then rpm -q --qf "KERNEL|%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n" kernel-core kernel kernel-uek-core 2>/dev/null | grep "^KERNEL|"; rpm -qa --qf "KERNEL|%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n" "kernel6.[0-9]" "kernel6.[0-9][0-9]" 2>/dev/null; fi; if command -v grubby >/dev/null 2>&1; then b=$(grubby --default-kernel 2>/dev/null); case "$b" in */vmlinuz-*) echo "BOOT|${b##*/vmlinuz-}";; esac; elif [ -f /etc/default/grub ]; then d=$(cat /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null | sed -n "s/^[[:space:]]*GRUB_DEFAULT=//p" | tail -n 1 | tr -d "\042\047"); if [ "$d" = saved ]; then d=$(grub-editenv list 2>/dev/null | sed -n "s/^saved_entry=//p"); fi; case "$d" in ""|0) echo "BOOT|newest";; *) r=$(printf "%s\n" "$d" | sed -n -e "s/.*with Linux \([^ ]*\).*/\1/p" -e "s/.*gnulinux-\([0-9][^>]*\)-\(advanced\|recovery\)-.*/\1/p" | head -n 1); if [ -n "$r" ]; then echo "BOOT|$r"; fi;; esac; fi; exit 0'`
)

// riskyPackages interrupt the server when they change: a Docker update restarts the containers, a kernel needs a
// reboot, and the others restart core services.
var riskyPackages = map[string]map[string]string{
	"apt": {
		"docker": "docker-ce docker-ce-cli docker-ce-rootless-extras docker-buildx-plugin docker-compose-plugin containerd.io containerd runc docker.io",
		"kernel": "linux-image-* linux-modules-* linux-generic* linux-virtual* linux-aws* linux-azure* linux-gcp* linux-oracle* linux-kvm* linux-raspi*",
		"system": "libc6 libc-bin systemd systemd-sysv libsystemd0 udev dbus openssh-server openssh-sftp-server",
	},
	"dnf": {
		"docker": "docker-ce docker-ce-cli docker-ce-rootless-extras docker-buildx-plugin docker-compose-plugin containerd.io containerd runc moby-engine docker",
		"kernel": "kernel kernel-core kernel-modules kernel-modules-core kernel-modules-extra kernel-uek kernel-uek-core kernel-uek-modules kernel6.[0-9] kernel6.[0-9][0-9]",
		"system": "glibc glibc-common glibc-langpack-* systemd systemd-libs systemd-udev dbus dbus-broker openssh-server",
	},
	"zypper": {
		"docker": "docker docker-ce containerd runc docker-compose docker-buildx",
		"kernel": "kernel-default kernel-default-base kernel-azure kernel-kvmsmall",
		"system": "glibc systemd libsystemd0 udev dbus-1 openssh openssh-server",
	},
	"pacman": {
		"docker": "docker containerd runc docker-compose docker-buildx",
		"kernel": "linux linux-lts linux-zen linux-hardened",
		"system": "glibc systemd systemd-libs dbus openssh",
	},
	"apk": {
		"docker": "docker docker-engine docker-cli docker-openrc docker-cli-compose docker-cli-buildx containerd runc",
		"kernel": "linux-lts linux-virt linux-edge",
		"system": "musl openrc openssh openssh-server",
	},
}

var RiskLabels = map[string]string{"docker": "Restarts Docker and the running containers", "kernel": "Needs a reboot to apply", "system": "Restarts core system services"}

// PackageRisk returns docker, kernel, system, or nothing.
func PackageRisk(manager, name string) string {
	for risk, patterns := range riskyPackages[manager] {
		for _, pattern := range strings.Fields(patterns) {
			if ok, _ := path.Match(pattern, name); ok {
				return risk
			}
		}
	}
	return ""
}

var aptUpdate = regexp.MustCompile(`^(.+?)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: (.+?)\]`)
var apkUpdate = regexp.MustCompile(`^(.+)-([0-9]\S*) (\S+) \{\S+\} \([^)]+\) \[upgradable from: .+?-([0-9][^\]]+)\]$`)

func parseUpdates(manager, out string) []payload {
	updates := []payload{}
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
			name, old, next, arch, repo = fields[0], fields[1], fields[3], "unknown", "unknown"
		default:
			continue
		}
		if !packageName.MatchString(name) {
			continue
		}
		v := payload{"package": name, "current_version": old, "new_version": next}
		if manager == "apt" {
			v["security"] = slices.ContainsFunc(strings.Split(repo, ","), func(r string) bool { return strings.HasSuffix(r, "-security") })
		}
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

// setInstalled adds the versions that rpm knows: dnf shows only the new ones.
func setInstalled(updates []payload, out string) {
	installed := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			installed[f[0]+"."+f[1]] = f[2]
		}
	}
	for _, u := range updates {
		if v := installed[store.String(u["package"])+"."+store.String(u["architecture"])]; v != "" {
			u["current_version"] = v
		}
	}
}

func zypperUpdates(out string) ([]payload, error) {
	var stream struct {
		Updates []struct {
			Name    string `xml:"name,attr"`
			Edition string `xml:"edition,attr"`
			Old     string `xml:"edition-old,attr"`
			Arch    string `xml:"arch,attr"`
			Summary string `xml:"summary"`
			Text    string `xml:"description"`
			Source  struct {
				Alias string `xml:"alias,attr"`
			} `xml:"source"`
		} `xml:"update-status>update-list>update"`
	}
	if out == "" || xml.Unmarshal([]byte(out), &stream) != nil {
		return nil, errors.New("Failed to parse the output of zypper.")
	}
	updates := []payload{}
	for _, u := range stream.Updates {
		updates = append(updates, payload{"package": u.Name, "new_version": u.Edition, "current_version": u.Old, "architecture": u.Arch, "repository": u.Source.Alias, "summary": u.Summary, "description": u.Text})
	}
	return updates, nil
}

// name-[epoch:]version-release.arch
var rpmPackage = regexp.MustCompile(`^(.+)-[^-/]+-[^-/]+\.[A-Za-z0-9_]+$`)

func dnfSecurity(out string) map[string]bool {
	names := map[string]bool{}
	for _, token := range strings.Fields(out) {
		if m := rpmPackage.FindStringSubmatch(token); m != nil {
			names[m[1]] = true
		}
	}
	return names
}

var zypperUpgrade = regexp.MustCompile(`(?s)<to-upgrade>.*?</to-upgrade>`)
var zypperSolvable = regexp.MustCompile(`<solvable\b[^>]*\bkind="package"[^>]*>`)
var xmlName = regexp.MustCompile(`\sname="([^"]+)"`)

func zypperSecurity(out string) map[string]bool {
	names := map[string]bool{}
	for _, block := range zypperUpgrade.FindAllString(out, -1) {
		for _, solvable := range zypperSolvable.FindAllString(block, -1) {
			if m := xmlName.FindStringSubmatch(solvable); m != nil {
				names[m[1]] = true
			}
		}
	}
	return names
}

// Without its summary line a simulation failed and tells nothing.
var aptSummary, aptInstall = regexp.MustCompile(`(?m)^\d+ upgraded,`), regexp.MustCompile(`(?m)^Inst ([^\s:]+)`)
var aptHold = regexp.MustCompile(`(?m)^([^\s:]+)`)
var apkSummary, apkInstall = regexp.MustCompile(`(?m)^OK: `), regexp.MustCompile(`(?m)^\(\s*\d+/\d+\) Upgrading (\S+) \(`)

func names(pattern *regexp.Regexp, out string) []string {
	var found []string
	for _, m := range pattern.FindAllStringSubmatch(out, -1) {
		found = append(found, m[1])
	}
	return found
}

func aptHeld(holds, upgrade, withPhased string) map[string]string {
	held := map[string]string{}
	if aptSummary.MatchString(upgrade) && aptSummary.MatchString(withPhased) {
		now := names(aptInstall, upgrade)
		for _, name := range names(aptInstall, withPhased) {
			if !slices.Contains(now, name) {
				held[name] = "phased"
			}
		}
	}
	for _, name := range names(aptHold, holds) {
		held[name] = "held"
	}
	return held
}

func apkHeld(updates []payload, simulation string) map[string]string {
	held := map[string]string{}
	if apkSummary.MatchString(simulation) {
		now := names(apkInstall, simulation)
		for _, u := range updates {
			if name := store.String(u["package"]); !slices.Contains(now, name) {
				held[name] = "held"
			}
		}
	}
	return held
}

var amazonRelease = regexp.MustCompile(`(?m)^(CURRENT|LATEST)\|([0-9.]+)$`)

func newerAmazonRelease(out string) any {
	release := map[string]string{}
	for _, m := range amazonRelease.FindAllStringSubmatch(out, -1) {
		release[m[1]] = m[2]
	}
	if release["CURRENT"] == "" || release["LATEST"] == "" || versionAtLeast(release["CURRENT"], release["LATEST"]) {
		return nil
	}
	return release["LATEST"]
}

func parseKernels(out string) payload {
	var running, boot string
	installed := []any{}
	newest := payload{}
	for line := range strings.SplitSeq(out, "\n") {
		p := append(strings.Split(strings.TrimSpace(line), "|"), "", "", "")
		switch {
		case p[1] == "":
		case p[0] == "RUNNING":
			running = p[1]
		case p[0] == "BOOT":
			boot = p[1]
		case p[0] == "KERNEL" && p[2] != "":
			// What uname -r says of this kernel.
			release := strings.TrimPrefix(p[1], "linux-image-")
			if p[3] != "" {
				release = p[2] + "." + p[3]
			}
			kernel := payload{"package": p[1], "version": p[2], "release": release}
			installed = append(installed, kernel)
			if newest["version"] == nil || versionAtLeast(p[2], store.String(newest["version"])) {
				newest = kernel
			}
		}
	}
	if running == "" {
		return nil
	}
	kernels := payload{"running": running, "boot": nil, "installed": installed}
	if boot == "newest" {
		kernels["boot"] = newest["release"]
	} else if boot != "" {
		kernels["boot"] = boot
	}
	return kernels
}

func kernelByRelease(check payload, which string) payload {
	kernels, _ := check["kernels"].(payload)
	release := store.String(kernels[which])
	for _, raw := range list(kernels["installed"]) {
		if k := object(raw); release != "" && k["release"] == release {
			return k
		}
	}
	return nil
}

// BootKernel is the release of the kernel that starts at the next reboot, or "" when the last check could not tell.
func BootKernel(check payload) string { return store.String(kernelByRelease(check, "boot")["release"]) }

const (
	FixedAfterReboot = "fixed_after_reboot" // the package belongs to the running kernel, and the next one has the fix
	RunsAfterReboot  = "runs_after_reboot"  // the package belongs to the next kernel
)

// KernelStatus tells what a reboot changes for a vulnerable package.
func KernelStatus(name, version, fixedIn string, check payload) string {
	running, boot := kernelByRelease(check, "running"), kernelByRelease(check, "boot")
	if running == nil || boot == nil || running["release"] == boot["release"] {
		return ""
	}
	belongs := func(kernel payload) bool {
		return strings.HasSuffix(name, "-"+store.String(kernel["release"])) || strings.HasPrefix(name, "kernel") && withoutEpoch(version) == withoutEpoch(store.String(kernel["version"]))
	}
	switch {
	case belongs(running):
		if fixedIn != "" && versionAtLeast(store.String(boot["version"]), fixedIn) {
			return FixedAfterReboot
		}
	case belongs(boot):
		return RunsAfterReboot
	}
	return ""
}

var kernelPackage = regexp.MustCompile(`^linux-.*?-\d+\.\d+\.\d+[^-]*(?:-\d+)?-([a-z].*)$`)
var kernelMeta = regexp.MustCompile(`^linux-(?:(?:signed-|unsigned-)?image-|headers-|modules-(?:extra-)?|tools-)?([a-z][a-z0-9-]*?)(?:-(?:hwe|lts)-[\d.]+(?:-edge)?)?$`)

// kernelFlavor tells a generic kernel from the one of a cloud, so that an update of another one is no fix.
func kernelFlavor(name string) string {
	m := kernelPackage.FindStringSubmatch(name)
	if m == nil {
		m = kernelMeta.FindStringSubmatch(name)
	}
	if m == nil {
		return ""
	}
	if m[1] == "virtual" {
		return "generic"
	}
	return m[1]
}

// FixingUpdates are the updates of the last check that replace a vulnerable package. Debian has the version of a kernel
// in the names of its packages, so the fix is a new package that comes with a kernel update of the same flavor.
func FixingUpdates(name string, check payload) []payload {
	manager := store.String(check["package_manager"])
	if manager == "pacman" {
		return nil
	}
	var fixes []payload
	flavor := kernelFlavor(name)
	kernel := flavor != "" && PackageRisk(manager, name) == "kernel"
	for _, raw := range list(check["updates"]) {
		u := object(raw)
		if u["package"] == name {
			return []payload{u}
		}
		if kernel && u["risk"] == "kernel" && kernelFlavor(store.String(u["package"])) == flavor {
			fixes = append(fixes, u)
		}
	}
	return fixes
}

func withoutEpoch(version string) string {
	if epoch, rest, ok := strings.Cut(version, ":"); ok {
		if _, err := strconv.Atoi(epoch); err == nil {
			return rest
		}
	}
	return version
}

var versionPart = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

func versionAtLeast(version, minimum string) bool {
	a, b := versionPart.FindAllString(withoutEpoch(version), -1), versionPart.FindAllString(withoutEpoch(minimum), -1)
	for i := range min(len(a), len(b)) {
		x, e := strconv.Atoi(a[i])
		y, f := strconv.Atoi(b[i])
		switch {
		case e == nil && f == nil && x != y:
			return x > y
		case (e == nil) != (f == nil):
			return e == nil
		case e != nil && a[i] != b[i]:
			return a[i] > b[i]
		}
	}
	return len(a) >= len(b)
}
