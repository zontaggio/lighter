package server

import (
	"context"

	"errors"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"html"
	"slices"
	"strconv"
	"strings"
	"time"
)

func Transferred(s *store.Row) bool {
	return remote.Transferred(s)
}
func RestoreIP(db *store.DB, s *store.Row) bool {
	restored := false
	err := db.Tx(func(d *store.DB) error {
		r := d.Find("servers", s.ID())
		if r == nil || Transferred(r) || r.Str("ip") != "1.2.3.4" {
			return nil
		}
		ip := r.Str("ip_previous")
		if ip == "" || ip == "1.2.3.4" || d.Exists("servers", "ip=? AND port=?", ip, r.Int("port")) {
			return nil
		}
		d.Update(r, map[string]any{"ip": ip, "validation_logs": nil})
		restored = true
		return nil
	})
	return err == nil && restored
}
func supportedOS(release string) string {
	kv := map[string]string{}
	for _, line := range strings.Split(release, "\n") {
		k, v, _ := strings.Cut(line, "=")
		kv[k] = strings.Trim(strings.ToLower(v), "\"' ")
	}
	if kv["ID"] == "amzn" && kv["VERSION_ID"] == "2" {
		return ""
	}
	for _, candidate := range strings.Fields(kv["ID"] + " " + kv["ID_LIKE"]) {
		switch candidate {
		case "ubuntu", "debian", "raspbian", "pop":
			return "debian"
		case "centos", "fedora", "rhel", "ol", "rocky", "amzn", "almalinux":
			return "rhel"
		case "sles", "opensuse-leap", "opensuse-tumbleweed":
			return "sles"
		case "arch", "alpine":
			return candidate
		}
	}
	return ""
}
func checkConnection(ctx context.Context, a *app.App, s *store.Row) error {
	if pendingAddress(s.Str("ip")) || Transferred(s) {
		return errors.New("Server skipped.")
	}
	result, e := a.Remote.Do(ctx, remote.Call{Server: s, Script: "uptime"})
	if e == nil && result.Code != 0 {
		e = remote.Failure(result)
	}
	if e == nil && strings.TrimSpace(result.Stdout) == "" {
		e = errors.New("Server did not report uptime.")
	}
	st := app.SettingsOf(a.DB, s)
	if e == nil {
		a.DB.Update(st, map[string]any{"is_reachable": true, "force_disabled": false})
		a.DB.Update(s, map[string]any{"unreachable_count": 0})
	} else {
		a.DB.Update(st, map[string]any{"is_reachable": false})
		a.DB.Update(s, map[string]any{"unreachable_count": s.Int("unreachable_count") + 1})
	}
	return e
}
func Validate(ctx context.Context, a *app.App, s *store.Row, install bool, attempt int) (err error) {
	if Transferred(s) {
		return errors.New("This server was transferred to another Jangada instance and cannot be revalidated here.")
	}
	db := a.DB
	st := app.SettingsOf(db, s)
	db.Update(s, map[string]any{"is_validating": true, "validation_logs": nil})
	step := func(index int) { a.ServerProgress.Store("validation:"+s.UUID(), index) }
	step(0)
	retry := false
	defer func() {
		if retry {
			return
		}
		values := map[string]any{"is_validating": false}
		if err != nil {
			values["validation_logs"] = err.Error()
		}
		db.Update(s, values)
	}()
	if !install && !s.Null("cloud_provider_token_id") {
		// A stale power state must not block SSH validation when the
		// provider is temporarily unavailable.
		if cloudStatus(ctx, a, s) == nil {
			if e := providerReady(s); e != nil {
				return e
			}
		}
	}
	if e := checkConnection(ctx, a, s); e != nil {
		return errors.New(`Server is not reachable. Please validate your configuration and connection.<br>Check this <a target="_blank" class="text-black underline dark:text-white" href="https://coolify.io/docs/knowledge-base/server/openssh">documentation</a> for further help. <br><br><div class="text-error">Error: ` + html.EscapeString(app.RedactText(e.Error(), nil, nil)) + "</div>")
	}
	step(1)
	os := supportedOS(remote.Try(ctx, a.Remote, s, "cat /etc/os-release"))
	if os == "" {
		return errors.New(`Server OS type is not supported. See the <a target="_blank" class="underline" href="https://coolify.io/docs/start-with-self-hosted#2-supported-operating-systems">supported operating systems</a>. Amazon Linux 2 reached its end of life: use Amazon Linux 2023.`)
	}
	installAndRetry := func(command string) error {
		if _, e := remote.Run(ctx, a.Remote, s, "sh -c "+remote.Quote(command)); e != nil {
			return errors.New("An error occurred during validation: " + html.EscapeString(app.RedactText(e.Error(), nil, nil)))
		}
		a.Jobs.PushAt(store.Now().Add(30*time.Second), "", "validate_and_install_server", map[string]any{"server": s.ID(), "tries": attempt + 1})
		retry = true
		return nil
	}
	step(2)
	var missing []string
	prerequisites := []string{"git", "curl", "jq"}
	if os == "alpine" {
		prerequisites = append(prerequisites, "bash")
	}
	for _, cmd := range prerequisites {
		if out, _ := remote.RunRaw(ctx, a.Remote, s, "command -v "+cmd); out == "" {
			missing = append(missing, cmd)
		}
	}
	if len(missing) > 0 {
		prefix := "Prerequisites (" + strings.Join(missing, ", ") + ") "
		if !install {
			return errors.New(prefix + "are not installed. Please install them before continuing or use the validation with installation endpoint.")
		}
		if attempt >= 3 {
			return errors.New(prefix + "could not be installed after 3 attempts. Please install them manually before continuing.")
		}
		return installAndRetry(map[string]string{"alpine": "apk add --no-cache", "arch": "pacman -Sy --noconfirm", "sles": "zypper --non-interactive install", "debian": "apt-get update && apt-get install -y", "rhel": "dnf install -y"}[os] + " " + strings.Join(prerequisites, " "))
	}
	step(3)
	binary, _ := remote.RunRaw(ctx, a.Remote, s, "command -v docker")
	dockerInstalled := binary != "" && remote.Try(ctx, a.Remote, s, "docker version") != ""
	if dockerInstalled {
		step(4)
	}
	if !dockerInstalled || remote.Try(ctx, a.Remote, s, "docker compose version") == "" {
		db.Update(st, map[string]any{"is_usable": false})
		if !install || attempt >= 3 {
			return errors.New(`Docker Engine is not installed. Please install Docker manually before continuing: <a target="_blank" class="text-black underline dark:text-white" href="https://docs.docker.com/engine/install/#server">documentation</a>.`)
		}
		return installAndRetry(dockerInstall(os))
	}
	step(5)
	docker := app.DockerVersion(remote.Try(ctx, a.Remote, s, "docker version --format json"))

	compose := strings.TrimPrefix(remote.Try(ctx, a.Remote, s, "docker compose version --short"), "v")
	major, _, _ := strings.Cut(strings.TrimPrefix(docker, "v"), ".")
	usable := store.ToInt(major) >= 24
	db.Update(st, map[string]any{"docker_version": docker, "docker_version_checked_at": store.Now(), "compose_version": compose, "compose_version_checked_at": store.Now(), "is_usable": usable})
	if docker == "" {
		command := "docker version --format json"
		if s.Str("user") != "" && s.Str("user") != "root" {
			command = "sudo " + command
		}
		return errors.New(`Jangada could not read the Docker Engine version. Run "` + command + `" on the server as the ` + html.EscapeString(s.Str("user")) + ` user. It must exit without an error and print only JSON. Text from shell startup files (for example ~/.bashrc) breaks the output.`)
	}
	if !usable {
		return errors.New("Docker Engine " + html.EscapeString(docker) + ` is installed, but Jangada needs version 24 or newer. Please upgrade Docker: <a target="_blank" class="underline" href="https://docs.docker.com/engine/install/#server">documentation</a>.`)
	}
	if install {
		gatherMetadata(ctx, a, s, docker)
		if SentinelEnabled(s, st) {
			queueCheck(a, s, "check_and_start_sentinel")
		}
		if !proxyDisabled(s, st) {
			if ok, e := CheckProxy(ctx, a, s, true); e != nil {
				a.ServerProgress.Store("validation:"+s.UUID(), "Server validated, but the proxy cannot start. "+e.Error())
			} else if ok {
				queueCheck(a, s, "start_proxy")
			}
		}
	}
	return nil
}

const metadataCommand = `echo "---PRETTY_NAME---"; grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '"'
echo "---ARCH---"; uname -m
echo "---KERNEL---"; uname -r
echo "---CPUS---"; nproc
echo "---MEMORY---"; free -b | awk '/Mem:/{print $2}'
echo "---UPTIME_SINCE---"; uptime -s || true
echo "---GPUS---"; nvidia-smi --query-gpu=index,uuid,memory.total,name --format=csv,noheader,nounits 2>/dev/null || true
echo "---NVIDIA_TOOLKIT---"; command -v nvidia-container-runtime-hook nvidia-ctk 2>/dev/null || true`

func gatherMetadata(ctx context.Context, a *app.App, h *store.Row, docker string) {
	raw := remote.Try(ctx, a.Remote, h, metadataCommand)
	sections := map[string]string{}
	var field string
	gpus := []any{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "---") && strings.HasSuffix(line, "---") {
			field = strings.Trim(line, "-")
			continue
		}
		sections[field] = line
		if field == "GPUS" {
			cols := strings.SplitN(line, ",", 4)
			if len(cols) != 4 {
				continue
			}
			for i, v := range cols {
				cols[i] = strings.TrimSpace(v)
			}
			if _, err := strconv.ParseUint(cols[0], 10, 32); err != nil {
				continue
			}
			gpus = append(gpus, map[string]any{"index": cols[0], "uuid": cols[1], "memory_mb": store.ToInt(cols[2]), "name": cols[3]})
		}
	}
	if sections["ARCH"] == "" {
		return
	}
	values := map[string]any{"docker_version": docker, "os": sections["PRETTY_NAME"], "arch": sections["ARCH"], "kernel": sections["KERNEL"], "cpus": store.ToInt(sections["CPUS"]), "memory_bytes": store.ToInt(sections["MEMORY"]), "uptime_since": sections["UPTIME_SINCE"], "gpus": gpus, "nvidia_container_toolkit": sections["NVIDIA_TOOLKIT"] != "", "collected_at": store.Now().UTC().Format(time.RFC3339)}
	a.DB.Tx(func(d *store.DB) error {
		current := d.Find("servers", h.ID())
		if current == nil {
			return nil
		}
		for k, v := range current.Map("server_metadata") {
			if _, ok := values[k]; !ok {
				values[k] = v
			}
		}
		d.Update(current, map[string]any{"server_metadata": values})
		return nil
	})
}
func providerReady(h *store.Row) error {
	if status := h.Str("hetzner_server_status"); !h.Null("hetzner_server_id") && slices.Contains(strings.Fields("initializing starting stopping off deleting rebuilding migrating"), status) {
		if status == "off" {
			return errors.New("Hetzner server is off. Power it on before validating.")
		}
		return errors.New("Hetzner server is " + status + ". Wait until it is running, then validate.")
	}
	for _, p := range []struct{ field, name, blocked string }{{"digitalocean_droplet", "DigitalOcean droplet", "off archive deleted"}, {"vultr_instance", "Vultr instance", "stopped suspended deleted"}, {"hostinger_virtual_machine", "Hostinger VPS", "stopping stopped suspending suspended destroying destroyed error"}} {
		if h.Null(p.field + "_id") {
			continue
		}
		state := h.Str(p.field + "_status")
		if !slices.Contains(strings.Fields(p.blocked), state) {
			continue
		}
		if state == "deleted" {
			return errors.New(p.name + " is deleted or no longer accessible. Relink this server before validating.")
		}
		return errors.New(p.name + " is " + state + ". Power it on before validating.")
	}
	return nil
}
