package server

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func TestPackageCommands(t *testing.T) {
	const apt = "env DEBIAN_FRONTEND=noninteractive apt-get "
	const keep = "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
	for manager, want := range map[string][2]string{
		"apt":    {apt + "update -qq\n" + apt + keep + "--with-new-pkgs upgrade", apt + "update -qq\n" + apt + keep + "install --only-upgrade 'python3.11'"},
		"dnf":    {"dnf upgrade -y", "dnf upgrade -y 'python3.11'"},
		"zypper": {"zypper --non-interactive update", "zypper --non-interactive update 'python3.11'"},
		"pacman": {"pacman -Syu --noconfirm", `error: This operating system supports only a full system upgrade. Use "Update all packages".`},
		"apk":    {"apk update\napk upgrade", "apk update\napk upgrade 'python3.11'"},
		"yum":    {"error: Unsupported package manager", "error: Unsupported package manager"},
	} {
		for i, u := range []PackageUpdate{{All: true}, {Packages: []string{"python3.11", "python3.11"}}} {
			commands, err := u.commands(manager)
			got := strings.Join(commands, "\n")
			if err != nil {
				got = "error: " + err.Error()
			}
			if got != want[i] {
				t.Errorf("%s: got %q, want %q", manager, got, want[i])
			}
		}
	}
	for _, bad := range []string{"--help", "bad name", "a;b", ""} {
		if _, err := (PackageUpdate{Packages: []string{bad}}).commands("apt"); err == nil {
			t.Error("accepted", bad)
		}
	}
	if _, err := (PackageUpdate{}).commands("apt"); err == nil {
		t.Error("no package means nothing, not everything")
	}
	if c, _ := (PackageUpdate{Unused: true}).commands("dnf"); len(c) != 2 || !strings.HasSuffix(c[1], "|| true'") {
		t.Error(c)
	}
	if _, err := (PackageUpdate{Unused: true}).commands("apk"); err == nil {
		t.Error("apk has no unused packages")
	}
}

// The samples are real output, collected by the Coolify project.
func TestUpdateLists(t *testing.T) {
	check := func(name string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", name, got, want)
		}
	}
	list := func(updates []payload, fields ...string) (out []string) {
		for _, u := range updates {
			var row []string
			for _, f := range fields {
				row = append(row, store.String(u[f]))
			}
			out = append(out, strings.Join(row, " "))
		}
		return out
	}
	check("pacman", parseUpdates("pacman", "libarchive 3.8.9-1 -> 3.8.10-1\nzlib 1:1.3.2-3 -> 1:1.3.2-4\n"), []payload{
		{"package": "libarchive", "current_version": "3.8.9-1", "new_version": "3.8.10-1", "architecture": "unknown", "repository": "unknown"},
		{"package": "zlib", "current_version": "1:1.3.2-3", "new_version": "1:1.3.2-4", "architecture": "unknown", "repository": "unknown"},
	})
	// Rocky Linux 9: dnf4 adds its own newline after --qf.
	rows := parseUpdates("dnf", "acl x86_64 2.4.0-1.el9_8 baseos\n\nopenssl x86_64 1:3.5.8-2.el9_8 baseos\n\npython3.11 x86_64 0:3.11.13-1.el9 appstream\n\n")
	setInstalled(rows, "acl x86_64 2.3.1-3.el9\nopenssl x86_64 3.0.1-41.el9_0\nbash x86_64 5.1.8-4.el9\n")
	check("dnf4", list(rows, "package", "current_version", "new_version", "repository", "architecture"), []string{
		"acl 2.3.1-3.el9 2.4.0-1.el9_8 baseos x86_64", "openssl 3.0.1-41.el9_0 1:3.5.8-2.el9_8 baseos x86_64", "python3.11 unknown 3.11.13-1.el9 appstream x86_64"})
	rows = parseUpdates("dnf", "ca-certificates noarch 2026.2.90_v9.0.317-1.fc44 updates\ncurl x86_64 8.18.0-14.fc44 updates\n")
	setInstalled(rows, "curl x86_64 8.18.0-12.fc44\n")
	check("dnf5", list(rows, "package", "architecture", "current_version"), []string{"ca-certificates noarch unknown", "curl x86_64 8.18.0-12.fc44"})

	rows = parseUpdates("apt", `Listing... Done
libsystemd0/noble-security 255.4-1ubuntu8.18 amd64 [upgradable from: 255.4-1ubuntu8.17]
openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
perl-base/oldstable-security 5.36.0-7+deb12u4 amd64 [upgradable from: 5.36.0-7+deb12u3]
curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.1]`)
	check("apt", list(rows, "package", "security", "current_version"), []string{"libsystemd0 1 255.4-1ubuntu8.17", "openssl 1 3.0.13-0ubuntu3.1", "perl-base 1 5.36.0-7+deb12u3", "curl  8.5.0-2ubuntu10.1"})

	const now = "Calculating upgrade...\nThe following upgrades have been deferred due to phasing:\n  cloud-init\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\nInst zlib1g [1:1.3.dfsg-3.1ubuntu2.2] (1:1.3.dfsg-3.1ubuntu2.3 Ubuntu:24.04/noble-updates [amd64])\n"
	const later = "2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst zlib1g [1:1.3.dfsg-3.1ubuntu2.2] (1:1.3.dfsg-3.1ubuntu2.3 Ubuntu:24.04/noble-updates [amd64])\nInst cloud-init [25.1.4] (26.2 Ubuntu:24.04/noble-updates [all])\n"
	check("phased", aptHeld("", now, later), map[string]string{"cloud-init": "phased"})
	check("failed simulation", aptHeld("", "", later), map[string]string{})
	check("held", aptHeld("tzdata\n", "", ""), map[string]string{"tzdata": "held"})

	// Alpine 3.20 with busybox=1.36.1-r28 in /etc/apk/world.
	rows = parseUpdates("apk", `busybox-1.36.1-r31 x86_64 {busybox} (GPL-2.0-only) [upgradable from: busybox-1.36.1-r28]
busybox-binsh-1.36.1-r31 x86_64 {busybox} (GPL-2.0-only) [upgradable from: busybox-binsh-1.36.1-r28]
zlib-1.3.2-r0 x86_64 {zlib} (Zlib) [upgradable from: zlib-1.3.1-r1]`)
	check("apk pin", apkHeld(rows, "(1/1) Upgrading zlib (1.3.1-r1 -> 1.3.2-r0)\nOK: 8 MiB in 14 packages\n"), map[string]string{"busybox": "held", "busybox-binsh": "held"})
	check("apk 3", apkHeld(rows, "( 1/3) Upgrading busybox (1 -> 2)\n( 2/3) Upgrading busybox-binsh (1 -> 2)\n( 3/3) Upgrading zlib (1 -> 2)\nOK: 8 MiB in 14 packages\n"), map[string]string{})
	check("apk failed", apkHeld(rows, "ERROR: unable to lock database\n"), map[string]string{})

	keys := func(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }
	check("dnf4 security", keys(dnfSecurity("RLSA-2026:42736 Important/Sec. acl-2.4.0-1.el9_8.x86_64\nRLSA-2025:23343 Moderate/Sec.  binutils-gold-2.35.2-67.el9_7.1.x86_64\n")), []string{"acl", "binutils-gold"})
	check("dnf5 security", keys(dnfSecurity("Name Type Severity Package Issued\nFEDORA-2026-11d7d4d8f3 security Moderate     vim-data-2:9.2.390-1.fc42.noarch 2026-05-07 01:26:58\nFEDORA-2026-7af660d639 security Moderate   openssl-libs-1:3.2.6-4.fc42.x86_64 2026-05-08 01:24:13\n")), []string{"openssl-libs", "vim-data"})
	check("zypper security", keys(zypperSecurity(`<stream><install-summary>
<to-install><solvable type="patch" kind="patch" name="openSUSE-SLE-15.6-2024-1234" edition="1" arch="noarch"/></to-install>
<to-upgrade>
<solvable type="package" kind="package" name="openssh" edition="9.6p1" arch="x86_64" edition-old="9.6"/>
<solvable kind="package" name="libopenssl3" edition="3.1.4" arch="x86_64"/>
</to-upgrade></install-summary></stream>`)), []string{"libopenssl3", "openssh"})
	check("zypper nothing", keys(zypperSecurity("<stream><message>Nothing to do.</message></stream>")), []string(nil))
	rows, err := zypperUpdates(`<?xml version='1.0'?><stream><update-status version="0.6"><update-list>
<update kind="package" name="curl" edition="8.6.0-2" arch="x86_64" edition-old="8.6.0-1"><summary>A tool</summary><description>Long</description><source url="https://example.org" alias="repo-oss"/></update>
</update-list></update-status></stream>`)
	check("zypper", rows, []payload{{"package": "curl", "new_version": "8.6.0-2", "current_version": "8.6.0-1", "architecture": "x86_64", "repository": "repo-oss", "summary": "A tool", "description": "Long"}})
	if _, bad := zypperUpdates("not xml"); err != nil || bad == nil {
		t.Error(err, bad)
	}
	for out, want := range map[string]any{"CURRENT|2023.5.20240722\nLATEST|2023.6.20241010": "2023.6.20241010", "CURRENT|2023.6.20241010\nLATEST|2023.6.20241010": nil, "CURRENT|\nLATEST|2023.6": nil} {
		check("amazon", newerAmazonRelease(out), want)
	}

	for _, row := range strings.Split(`apt docker-ce docker|apt containerd.io docker|apt linux-image-6.8.0-45-generic kernel|apt libc6 system|apt openssh-server system|apt docker-compose|apt linux-firmware|apt curl|dnf kernel-core kernel|dnf kernel6.12 kernel|dnf glibc system|dnf moby-engine docker|zypper kernel-default kernel|pacman linux-lts kernel|pacman linux-firmware|apk docker-engine docker|apk musl system`, "|") {
		f := append(strings.Fields(row), "")
		check(row, PackageRisk(f[0], f[1]), f[2])
	}
}

func TestKernelStatus(t *testing.T) {
	debian := "RUNNING|6.8.0-130-generic\nKERNEL|linux-image-6.8.0-130-generic|6.8.0-130.140\nKERNEL|linux-image-6.8.0-139-generic|6.8.0-139.149\n"
	rhel := "RUNNING|5.14.0-427.13.1.el9_4.x86_64\nKERNEL|kernel-core|5.14.0-427.13.1.el9_4|x86_64\nKERNEL|kernel-core|5.14.0-503.11.1.el9_5|x86_64\nKERNEL|kernel-core|5.14.0-570.1.1.el9_6|x86_64\nBOOT|5.14.0-503.11.1.el9_5.x86_64"
	for _, tc := range []struct{ kernels, name, version, fixed, want string }{
		{debian + "BOOT|newest", "linux-modules-6.8.0-130-generic", "6.8.0-130.140", "6.8.0-135.1", FixedAfterReboot},
		{debian + "BOOT|newest", "linux-modules-6.8.0-139-generic", "6.8.0-139.149", "", RunsAfterReboot},
		{debian + "BOOT|6.8.0-139-generic", "linux-modules-6.8.0-130-generic", "6.8.0-130.140", "6.8.0-135.1", FixedAfterReboot},
		{debian + "BOOT|6.8.0-130-generic", "linux-modules-6.8.0-130-generic", "6.8.0-130.140", "6.8.0-135.1", ""},
		{debian + "BOOT|6.8.0-130-generic", "linux-modules-6.8.0-139-generic", "6.8.0-139.149", "", ""},
		{debian, "linux-modules-6.8.0-130-generic", "6.8.0-130.140", "6.8.0-135.1", ""},
		{rhel, "kernel-core", "5.14.0-427.13.1.el9_4", "5.14.0-503.1.1.el9_5", FixedAfterReboot},
		{rhel, "kernel-core", "5.14.0-427.13.1.el9_4", "5.14.0-570.1.1.el9_6", ""},
		{rhel, "kernel-core", "5.14.0-570.1.1.el9_6", "", ""},
		{rhel, "curl", "8.0", "9.0", ""},
	} {
		if got := KernelStatus(tc.name, tc.version, tc.fixed, payload{"kernels": parseKernels(tc.kernels)}); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.name, tc.version, got, tc.want)
		}
	}
	if parseKernels("BOOT|newest") != nil {
		t.Error("kernels without the running one")
	}
	check := payload{"package_manager": "apt", "updates": []any{payload{"package": "linux-image-generic-hwe-24.04", "risk": "kernel"}, payload{"package": "linux-image-aws", "risk": "kernel"}, payload{"package": "curl"}}}
	for name, want := range map[string]string{"curl": "curl", "linux-modules-6.8.0-130-generic": "linux-image-generic-hwe-24.04", "linux-image-6.8.0-1009-aws": "linux-image-aws", "linux-firmware": "", "openssl": ""} {
		got := ""
		for _, fix := range FixingUpdates(name, check) {
			got += store.String(fix["package"])
		}
		if got != want {
			t.Errorf("%s: fixed by %q, want %q", name, got, want)
		}
	}
}

func TestPackageUpdateJob(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	a.Jobs.Register("scan_host_packages", app.Kind{Run: func(app.Job) error { return nil }})
	s := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, s)
	a.DB.Update(st, payload{"is_reachable": false})
	code := 0
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: code, Stdout: "Setting up curl"} }}
	a.Remote = fake
	for _, want := range []string{"Server is not reachable or not ready.", `Run "Check for updates" first.`} {
		if err := QueuePackageUpdate(a, a.DB, s, PackageUpdate{All: true}); err == nil || err.Error() != want {
			t.Error(err)
		}
		a.DB.Update(st, payload{"is_reachable": true, "is_usable": true, "is_image_scan_enabled": true})
	}
	a.DB.Update(s, payload{"user": "ubuntu"})
	a.DB.Update(st, payload{"patch_check_result": payload{"package_manager": "apt"}})
	for _, tc := range []struct {
		u              PackageUpdate
		code           int
		status, result string
		packages       any
	}{{PackageUpdate{All: true}, 0, "finished", "success", "all"}, {PackageUpdate{Packages: []string{"curl"}}, 100, "error", "failed", []any{"curl"}}} {
		code = tc.code
		if err := QueuePackageUpdate(a, a.DB, s, tc.u); err != nil {
			t.Fatal(err)
		}
		if QueuePackageUpdate(a, a.DB, s, tc.u) == nil {
			t.Error("two updates on one server")
		}
		var args payload
		if err := json.Unmarshal([]byte(store.String(a.DB.Value("SELECT args FROM jobs WHERE kind='update_packages'"))), &args); err != nil {
			t.Fatal(err)
		}
		err := a.Jobs.Kind("update_packages").Run(app.Job{Context: t.Context(), Args: args})
		a.DB.Exec("DELETE FROM jobs WHERE kind='update_packages'")
		if (err != nil) != (tc.code != 0) {
			t.Fatal(err)
		}
		x := PackageActivity(a.DB, a.DB.Find("servers", 0))
		p := x.Map("properties")
		if p["status"] != tc.status || store.ToInt(p["exitCode"]) != int64(tc.code) || !strings.Contains(x.Str("description"), "Setting up curl") {
			t.Error(p, x.Str("description"))
		}
		for event, result := range map[string]string{"requested": "", "finished": tc.result} {
			e := a.DB.One("audit_events", "event=? ORDER BY id DESC", "ui.server.packages_update_"+event)
			if m := e.Map("metadata"); !reflect.DeepEqual(m["packages"], tc.packages) || store.String(m["result"]) != result || store.ToInt(m["activity_id"]) != x.ID() || e.Str("resource_uuid") != s.UUID() || e.Int("team_id") != 0 {
				t.Error(event, m)
			}
		}
	}
	for _, kind := range []string{"server_patch_check", "scan_host_packages"} {
		if a.DB.Value("SELECT 1 FROM jobs WHERE kind=?", kind) == nil {
			t.Error("no " + kind + " after an update")
		}
	}
	if !PatchCheckRuns(a.DB, s) {
		t.Error("the check is not running")
	}
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq") || !strings.Contains(calls, "--with-new-pkgs upgrade") {
		t.Error(calls)
	}
}

func TestPatchCheckResult(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	s := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, s)
	a.DB.Update(st, payload{"is_reachable": true, "is_usable": true, "is_auto_security_updates_enabled": true})
	configured, broken := 0, false
	a.Remote = &apptest.Remote{Reply: func(c string) remote.Result {
		switch {
		case strings.Contains(c, "os-release"):
			return remote.Result{Stdout: "ID=ubuntu\n"}
		case broken:
			return remote.Result{Code: 100, Stderr: "apt is locked"}
		case strings.Contains(c, "apt list"):
			return remote.Result{Stdout: "docker-ce/noble-security 2 amd64 [upgradable from: 1]\ntzdata/noble-updates 2 all [upgradable from: 1]\n"}
		case strings.Contains(c, "showhold"):
			return remote.Result{Stdout: "tzdata\n"}
		case strings.Contains(c, "RUNNING|"):
			return remote.Result{Stdout: "RUNNING|6.8.0-130-generic\nBOOT|newest"}
		case strings.Contains(c, "unattended-upgrades"):
			configured++
		case strings.Contains(c, "REBOOT="):
			return remote.Result{Stdout: "REBOOT=no\n"}
		}
		return remote.Result{}
	}}
	if err := CheckUpdates(t.Context(), a, s); err != nil {
		t.Fatal(err)
	}
	r := app.SettingsOf(a.DB, s).Map("patch_check_result")
	held, _ := r["held_updates"].([]any)
	if store.ToInt(r["total_updates"]) != 1 || store.ToInt(r["security_updates"]) != 1 || object(list(r["updates"])[0])["risk"] != "docker" || len(held) != 1 || object(held[0])["held_reason"] != "held" || r["reboot_required"] != false || object(r["kernels"])["running"] != "6.8.0-130-generic" || configured == 0 {
		t.Error(r, configured)
	}
	broken = true
	err := CheckUpdates(t.Context(), a, s)
	st = app.SettingsOf(a.DB, s)
	if r = st.Map("patch_check_result"); err == nil || !strings.Contains(st.Str("patch_check_error"), "apt is locked") || r["package_manager"] != "apt" || r["updates"] != nil {
		t.Error(err, r)
	}
}
