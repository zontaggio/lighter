package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

const aptConfig = `APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Origins-Pattern {
    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
    "origin=Debian,codename=${distro_codename},label=Debian-Security";
    "origin=Ubuntu,archive=${distro_codename}-security";
    "origin=UbuntuESMApps,archive=${distro_codename}-apps-security";
    "origin=UbuntuESM,archive=${distro_codename}-infra-security";
};`
const aptFile = "/etc/apt/apt.conf.d/52coolify-unattended-upgrades"
const aptTimer = "/etc/systemd/system/apt-daily-upgrade.timer.d"
const aptService = "/etc/systemd/system/apt-daily-upgrade.service.d"
const dnfTimer = `t=dnf-automatic.timer; if [ -e /usr/lib/systemd/system/dnf5-automatic.timer ]; then t=dnf5-automatic.timer; fi; `

var securityTime = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func encoded(text string) string {
	return "echo " + base64.StdEncoding.EncodeToString([]byte(text)) + " | base64 -d"
}
func ConfigureAutomaticSecurityUpdates(ctx context.Context, a *app.App, h *store.Row, manager string, enable bool, at string) error {
	if !securityTime.MatchString(at) {
		return errors.New("The time must be in HH:MM format (00:00 to 23:59).")
	}
	if Transferred(h) || app.SettingsOf(a.DB, h).Bool("force_disabled") {
		return errors.New("Server is disabled.")
	}
	timer := encoded("[Timer]\nOnCalendar=\nOnCalendar=*-*-* " + at + "\nRandomizedDelaySec=0\n")
	var check, apply, disable string
	switch manager {
	case "apt":
		service := encoded("[Service]\nExecStartPre=-/usr/bin/apt-get -qq update\n")
		files := aptFile + " " + aptTimer + "/coolify.conf " + aptService + "/coolify.conf"
		check = "command -v unattended-upgrade >/dev/null 2>&1 && " + encoded(aptConfig) + " | cmp -s - " + aptFile + " && " + timer + " | cmp -s - " + aptTimer + "/coolify.conf && " + service + " | cmp -s - " + aptService + "/coolify.conf && systemctl is-enabled --quiet apt-daily.timer && systemctl is-enabled --quiet apt-daily-upgrade.timer"
		apply = "command -v unattended-upgrade >/dev/null 2>&1 || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades; }; mkdir -p " + aptTimer + " " + aptService + "; " + encoded(aptConfig) + " > " + aptFile + "; " + timer + " > " + aptTimer + "/coolify.conf; " + service + " > " + aptService + "/coolify.conf; chmod 644 " + files + "; systemctl daemon-reload; systemctl enable --now apt-daily.timer apt-daily-upgrade.timer"
		disable = "rm -f " + files + "; systemctl daemon-reload"
	case "dnf":
		check = dnfTimer + `grep -qx "upgrade_type = security" /etc/dnf/automatic.conf && grep -qx "apply_updates = yes" /etc/dnf/automatic.conf && ` + timer + ` | cmp -s - /etc/systemd/system/$t.d/coolify.conf && systemctl is-enabled --quiet $t`
		apply = `dnf install -y dnf-automatic; f=/etc/dnf/automatic.conf; touch $f; sed -i -E "/^[[:space:]]*(upgrade_type|apply_updates)[[:space:]]*=/d" $f; grep -q "^\[commands\]" $f || printf "\n[commands]\n" >> $f; sed -i -e "/^\[commands\]/a upgrade_type = security" -e "/^\[commands\]/a apply_updates = yes" $f; chmod 644 $f; ` + dnfTimer + `mkdir -p /etc/systemd/system/$t.d; ` + timer + ` > /etc/systemd/system/$t.d/coolify.conf; chmod 644 /etc/systemd/system/$t.d/coolify.conf; systemctl daemon-reload; systemctl enable --now $t`
		disable = dnfTimer + `if [ -e /usr/lib/systemd/system/$t ]; then systemctl disable --now $t; fi; rm -f /etc/systemd/system/$t.d/coolify.conf; systemctl daemon-reload`
	default:
		return fmt.Errorf("Automatic security updates are not supported for the package manager %s.", manager)
	}
	if !enable {
		apply = disable
	} else if strings.Contains(remote.Try(ctx, a.Remote, h, "sh -c "+remote.Quote("if "+check+"; then echo CONFIGURED=yes; else echo CONFIGURED=no; fi")), "CONFIGURED=yes") {
		return nil
	}
	_, err := remote.Run(ctx, a.Remote, h, "sh -c "+remote.Quote("set -e; "+apply))
	return err
}

func daemonConfig(raw, bridge string) (string, error) {
	config := map[string]any{}
	if strings.TrimSpace(raw) != "" && (json.Unmarshal([]byte(raw), &config) != nil || config == nil) {
		return "", errors.New("/etc/docker/daemon.json is not a valid JSON object. Fix it, then install Sysbox again.")
	}
	pools := list(config["default-address-pools"])
	if store.String(config["bip"]) == "" {
		gateway, subnet, _ := strings.Cut(strings.TrimSpace(bridge), " ")
		ip, e := netip.ParseAddr(gateway)
		network, err := netip.ParsePrefix(subnet)
		if e != nil || err != nil || !ip.Is4() || !network.Contains(ip) {
			return "", errors.New("Could not read the address of the default Docker bridge network.")
		}
		config["bip"] = netip.PrefixFrom(ip, network.Bits()).String()
	} else if len(pools) > 0 {
		return "", nil
	}
	if len(pools) == 0 {
		for i := 17; i <= 31; i++ {
			pools = append(pools, map[string]any{"base": fmt.Sprintf("172.%d.0.0/16", i), "size": 16})
		}
		config["default-address-pools"] = append(pools, map[string]any{"base": "192.168.0.0/16", "size": 20})
	}
	data, e := json.MarshalIndent(config, "", "    ")
	return string(data), e
}

var kernelVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+`)

func InstallSysbox(ctx context.Context, a *app.App, h *store.Row) error {
	if Transferred(h) || app.SettingsOf(a.DB, h).Bool("force_disabled") {
		return errors.New("Server is disabled.")
	}
	query := func(cmd string) string { return strings.TrimSpace(remote.Try(ctx, a.Remote, h, cmd)) }
	if query("command -v apt-get || true") == "" {
		return errors.New("Automatic Sysbox installation is only available on Debian and Ubuntu servers.")
	}
	arch := query("dpkg --print-architecture")
	checksum := map[string]string{"amd64": "9d6d5484f980d0a17f86c492c1262015c2afb66280bdb97215b79fde6a0261c5", "arm64": "04ca894ae0b53f0fa54eaacc173ce40363c9a95ea5450f773716a84ef650a69b"}[arch]
	if checksum == "" {
		return fmt.Errorf("Sysbox packages are not available for the %s architecture.", arch)
	}
	kernel := query("uname -r")
	if newerVersion("5.12", kernelVersion.FindString(kernel)) {
		return fmt.Errorf("Sysbox needs Linux kernel 5.12 or newer. This server runs %s.", kernel)
	}
	raw, e := remote.Run(ctx, a.Remote, h, "if test -f /etc/docker/daemon.json; then cat /etc/docker/daemon.json; fi")
	if e != nil {
		return e
	}
	config, e := daemonConfig(raw, query("docker network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}} {{.Subnet}}{{end}}'"))
	if e != nil {
		return e
	}
	script := "set -e; "
	if config != "" {
		script += "mkdir -p /etc/docker; if test -f /etc/docker/daemon.json; then cp /etc/docker/daemon.json /etc/docker/daemon.json.before-sysbox; fi; " + encoded(config) + " > /etc/docker/daemon.json; "
	}
	script += `pkg=$(mktemp /tmp/sysbox-XXXXXX.deb); trap 'rm -f "$pkg"' EXIT; curl -fsSL -o "$pkg" https://github.com/nestybox/sysbox/releases/download/v0.7.1/sysbox-ce_0.7.1.linux_` + arch + `.deb; echo "` + checksum + `  $pkg" | sha256sum -c -; export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update; apt-get -o DPkg::Lock::Timeout=300 install -y fuse3 "$pkg"; systemctl is-active --quiet sysbox-mgr sysbox-fs; test -x /usr/bin/fusermount3; docker info --format '{{range $name, $runtime := .Runtimes}}{{$name}} {{end}}' | grep -qw sysbox-runc`
	_, e = remote.Run(ctx, a.Remote, h, "sh -c "+remote.Quote(script))
	return e
}

// dockerInstall uses Docker's repository for distributions the convenience
// installer cannot identify. Amazon Linux ships its own engine.
func dockerInstall(family string) string {
	const packages = "docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"
	const generic = "script=$(curl -fsSL https://get.docker.com) && sh -c \"$script\""
	const start = " && systemctl enable --now docker"
	switch family {
	case "arch":
		return "pacman -Syu --noconfirm --needed docker docker-compose" + start
	case "alpine":
		return "apk update && apk add docker docker-cli-buildx docker-cli-compose && mkdir -p /etc/docker && rc-update add docker default && rc-service docker restart"
	case "sles":
		return "(" + generic + " || (zypper addrepo https://download.docker.com/linux/sles/docker-ce.repo && zypper --non-interactive refresh && zypper --non-interactive install " + packages + "))" + start
	case "rhel":
		return `. /etc/os-release
if [ "$ID" = amzn ]; then
  plugin=/usr/local/lib/docker/cli-plugins
  dnf install -y docker && mkdir -p "$plugin" &&
  curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-$(uname -m)" -o "$plugin/docker-compose" && chmod 755 "$plugin/docker-compose"
else
  ` + generic + ` || (dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo && dnf install -y ` + packages + `)
fi` + start
	case "debian":
		return "(" + generic + ` || (
set -e
. /etc/os-release
codename="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
case "$ID:$codename: $ID_LIKE " in
  raspbian:trixie:*) repo=debian ;;
  *" ubuntu "*) repo=ubuntu ;;
  *) repo="$ID" ;;
esac
install -m 0755 -d /etc/apt/keyrings
curl -fsSL "https://download.docker.com/linux/$repo/gpg" -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$repo $codename stable" > /etc/apt/sources.list.d/docker.list
apt-get update && apt-get install -y ` + packages + "))" + start
	}
	return generic
}
