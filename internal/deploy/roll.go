package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// Expand HOME in the SSH shell before sudo changes it. The SSH user's
// registry credentials should not switch the daemon selected for deployments.
func hostDockerConfig(s *store.Row) string {
	if user := s.Str("user"); user != "" && user != "root" {
		return `DOCKER_CONTEXT=default DOCKER_CONFIG="$(find "$HOME/.docker/config.json" -maxdepth 0 -exec dirname {} \; 2>/dev/null)" `
	}
	return ""
}

func sudo(s *store.Row, cmd string) string {
	if u := s.Str("user"); u != "" && u != "root" {
		return remote.SudoCommand(cmd, u)
	}
	return cmd
}

func (d *deployment) composePath() string {
	file := d.dir + "/docker-compose.yaml"
	if d.pr != 0 {
		file = fmt.Sprintf("%s/docker-compose-pr-%d.yaml", d.dir, d.pr)
	}
	return file
}
func (d *deployment) save() error {
	d.persisted = true
	file := d.composePath()
	readme := d.dir + "/README.md"
	text := "Resource name: " + d.r.Str("name") + "\nLatest Deployment Date: " + store.Now().UTC().Format("2006-01-02 15:04:05")
	for _, cmd := range []string{"mkdir -p " + d.dir, "rm -f " + file + " " + readme, "tee " + file + " > /dev/null", "echo " + remote.Quote(text) + " | tee " + readme + " > /dev/null"} {
		if strings.HasPrefix(cmd, "tee ") {
			if err := remote.Input(d.ctx, d.a.Remote, d.server, sudo(d.server, cmd), d.compose); err != nil {
				return err
			}
		} else if _, err := remote.RunRaw(d.ctx, d.a.Remote, d.server, sudo(d.server, cmd)); err != nil {
			return err
		}
	}
	return nil
}

func containers(ctx context.Context, a *app.App, s, r *store.Row, pr int64) []string {
	id := r.UUID()
	out := remote.Try(ctx, a.Remote, s, "docker ps -a --filter "+remote.Quote("label=coolify.applicationUuid="+id)+" --format '{{json .}}'",
		"docker ps -a --filter 'label=coolify.applicationId' --filter "+remote.Quote("label=com.docker.compose.project="+id)+" --format '{{json .}}'",
		"docker ps -a --filter 'label=coolify.applicationId' --filter "+remote.Quote("name="+id)+" --format '{{json .}}'")
	var names []string
	for line := range strings.SplitSeq(out, "\n") {
		var c struct{ Names, Labels, State string }
		if json.Unmarshal([]byte(line), &c) != nil || !safeName.MatchString(c.Names) || slices.Contains(names, c.Names) {
			continue
		}
		if ownerUUID(c.Labels) != id {
			continue
		}
		ids := previewIDs(c.Labels)
		if pr == 0 && len(ids) == 0 || slices.Contains(ids, pr) {
			names = append(names, c.Names)
		}
	}
	return names
}
func (d *deployment) old() []string {
	names := containers(d.ctx, d.a, d.server, d.r, d.pr)
	if d.s.Bool("is_consistent_container_name_enabled") {
		return names
	}
	return slices.DeleteFunc(names, func(n string) bool { return n == d.container })
}
func (d *deployment) command(key string) {
	cmd := d.r.Str(key)
	if cmd == "" {
		return
	}
	names := containers(d.ctx, d.a, d.server, d.r, d.pr)
	if len(names) == 0 {
		return
	}
	name := names[0]
	if len(names) > 1 {
		specified := d.r.Str(key + "_container")
		match := slices.IndexFunc(names, func(n string) bool { return strings.HasPrefix(n, specified+"-"+d.uuid) })
		if specified == "" || match < 0 {
			fail("Could not select the deployment command container. Available: " + strings.Join(names, ", "))
		}
		name = names[match]
	}
	cmd = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(cmd)
	d.log("Executing "+strings.ReplaceAll(key, "_", " ")+".", "stdout", "")
	d.adminOutput = true
	defer func() { d.adminOutput = false }()
	d.log(cmd, "stdout", "")
	d.host("docker exec " + name + " sh -c " + remote.Quote(cmd))
}

func (d *deployment) stop(name string) {
	d.call(d.server, app.DockerStop(d.a.DB, d.server, app.StopGracePeriod(d.s), remote.Quote(name)), true)
	d.call(d.server, remote.RemoveContainer(name), true)
}
func (d *deployment) inspectLabels(image string) {
	raw := d.host("docker image inspect --format '{{json .Config.Labels}}' " + remote.Quote(image) + " 2>/dev/null")
	var labels map[string]any
	if raw != "" && json.Unmarshal([]byte(raw), &labels) != nil {
		fail("Cannot verify image labels.")
	}
	for k := range labels {
		key := strings.ToLower(k)
		if strings.HasPrefix(key, "traefik.") || strings.HasPrefix(key, "caddy") || strings.HasPrefix(key, "coolify.") {
			fail("Reserved image label: " + k)
		}
	}
}
func (d *deployment) startDeploy() {
	if d.a.DB.Exec("UPDATE application_deployment_queues SET deploy_started_at = ? WHERE id = ? AND status = 'in_progress'", store.Now(), d.q.ID()) != 1 {
		fail("Deployment cancelled.")
	}
}

// pins pulls the exact builds of a security update and gives them the tags that the start uses.
func (d *deployment) pins(text string, images ...string) bool {
	if d.pr != 0 || d.q.Bool("rollback") {
		return false
	}
	found := false
	pins := imagescan.TakePins(d.a, d.r, d.server)
	for _, image := range images {
		if pull := imagescan.PinFor(pins, image); pull != "" {
			if !found {
				d.log(text, "stdout", "")
			}
			found = true
			d.host(imagescan.PullPinned(d.server, image, pull))
		}
	}
	return found
}

// stayBlocked stops a deployment that the gate blocked before, for example when it runs again after a restart.
func (d *deployment) stayBlocked() {
	if d.q.Map("scan_gate_result")["blocked"] == true && d.q.Blank("scan_gate_bypassed_by") {
		fail("Image scan blocked deployment.")
	}
}

// scan runs the gate for the image of the deployment. It returns true when the start must not pull: the compose file
// names the exact image that was scanned.
func (d *deployment) scan() bool {
	d.stayBlocked()
	remote := d.pack == "dockerimage"
	ready := remote && d.pins("Pulling the scanned build of "+d.image+".", d.image)
	d.gate.Pull = remote && d.pr == 0 && !ready
	if !remote && d.builder != d.server {
		d.gate.Server, d.gate.Built = d.builder, true
	}
	start, err := d.gate.Check(d.ctx, d.image)
	if err != nil {
		d.blocked(err)
	}
	if start != "" && (remote || d.builder != d.server || d.swarm) {
		m, err := doc.ParseMap(d.compose)
		if err != nil {
			fail(err.Error())
		}
		for _, name := range m.Map("services").Keys() {
			m.Map("services").Map(name).Set("image", start)
		}
		d.compose = doc.Dump(m, 10, 4)
		d.log("Image scan: the deployment starts "+start+".", "stdout", "")
		if d.gate.Scanned[d.image] {
			d.gate.Scanned[start] = true
		}
		d.image, ready = start, true
	}
	d.started = []string{d.image}
	return ready
}

// blocked stops the deployment. The gate has logged its own decision already, but not another error.
func (d *deployment) blocked(err error) {
	if d.q.Map("scan_gate_result")["blocked"] == true {
		fail("")
	}
	fail(err.Error())
}

func (d *deployment) roll() {
	if d.pr != 0 {
		if pull := hostDockerConfig(d.server) + "docker pull " + remote.Quote(d.image); d.pack == "dockerimage" {
			d.pull(func() { d.host(pull) })
		} else if d.builder != d.server {
			d.host(pull)
		}
		d.inspectLabels(d.image)
	}
	pinned := d.scan()
	d.startDeploy()
	file := d.work + "/docker-compose.yaml"
	d.call(d.builder, "docker exec "+d.id+" rm -f "+file, false)
	if err := remote.Input(d.ctx, d.a.Remote, d.builder, sudo(d.builder, "docker exec -i "+d.id+" tee "+file+" > /dev/null"), d.compose); err != nil {
		fail(err.Error())
	}
	dir := d.work
	if d.builder != d.server {
		if err := d.save(); err != nil {
			fail(err.Error())
		}
		dir = d.dir
	}
	if d.swarm {
		cmd := "docker stack deploy --detach=true --with-registry-auth -c " + dir + "/docker-compose.yaml " + d.name
		if d.builder != d.server {
			d.host(cmd)
		} else {
			d.helper(cmd)
		}
		return
	}
	old := d.old()
	rolling := d.pr == 0 && d.r.Blank("ports_mappings") && !d.s.Bool("is_consistent_container_name_enabled") && !strings.Contains(d.r.Str("custom_docker_run_options"), "--ip")
	if d.pr != 0 {
		d.stop(d.container)
	} else if !rolling {
		for _, name := range old {
			d.stop(name)
		}
	}
	d.writeMissing()
	d.host("touch " + d.dir + "/.env")
	n := remote.Quote(d.network)
	d.host("docker network connect --gw-priority -1 " + n + " coolify-proxy >/dev/null 2>&1 || docker network connect " + n + " coolify-proxy >/dev/null 2>&1 || true")
	compose := "docker compose --project-name " + d.name + " --project-directory " + dir
	prefix, pull := "", ""
	if d.pack == "dockerimage" {
		if d.pr == 0 && !pinned && !d.gate.Local {
			d.pull(func() { d.helper(compose + " pull") })
		}
	} else {
		compose += " -f " + dir + "/docker-compose.yaml"
		for _, k := range d.builtins.Keys() {
			if v := d.builtins.Str(k); v != "" {
				prefix += k + "=" + remote.Quote(v) + " "
			}
		}
	}
	if d.builder != d.server {
		if d.pr == 0 && !pinned {
			pull = " --pull always"
		}
		prefix = hostDockerConfig(d.server) + prefix
		d.host(prefix + " " + compose + " up" + pull + " --build -d")
	} else {
		d.helper(prefix + " " + compose + " up --build -d")
	}
	if !rolling {
		return
	}
	if d.r.Bool("health_check_enabled") || d.r.Bool("custom_healthcheck_found") {
		d.health()
	}
	// Another deployment may have started a container while this one was becoming healthy.
	remaining := func() []string {
		return slices.DeleteFunc(d.old(), func(name string) bool { return !slices.Contains(old, name) })
	}
	d.drain(remaining())
	for _, name := range remaining() {
		d.stop(name)
	}
}

func (d *deployment) drain(names []string) {
	seconds := min(max(d.s.Int("rolling_update_drain_seconds"), 0), 300)
	if seconds > 0 && len(names) > 0 {
		cmd := "docker inspect --format '{{json .Config.Labels}}' " + remote.Quote(d.container)
		for _, name := range names {
			cmd += " " + remote.Quote(name)
		}
		if proxyLabelsChanged(d.call(d.server, cmd, true)) {
			d.log("The proxy labels changed, so the old containers stop without waiting.", "stdout", "")
		} else {
			if d.drainHealth() {
				for _, old := range names {
					d.call(d.server, drainCommand(old), true)
				}
			}
			d.log(fmt.Sprintf("Waiting %d seconds for the proxy to send traffic to the new container.", seconds), "stdout", "")
			d.a.Remote.Sleep(time.Duration(seconds) * time.Second)
		}
	}
}

// pull starts the image that is on the server when no registry has it: it was built there or loaded from a file.
func (d *deployment) pull(run func()) {
	defer func() {
		if e := recover(); e != nil {
			if d.call(d.server, "docker image inspect --format '{{.Id}}' "+remote.Quote(d.image)+" 2>/dev/null", true) == "" {
				panic(e)
			}
			d.log("Could not pull the image ("+d.image+") from the registry. Using the image that is already on the server.", "stderr", "")
		}
	}()
	run()
}

// Traefik continues balancing between healthy replicas until Docker reports
// the old one unhealthy. Let it finish serving while that event propagates.
// /dev/shm is private to the container and is cleared on restart.
const drainMarker = "/dev/shm/.lighter-draining"

func (d *deployment) drainHealth() bool {
	proxy := d.server.Map("proxy")
	return d.pr == 0 && !d.swarm && d.r.Bool("health_check_enabled") && d.r.Blank("ports_mappings") && d.s.Int("rolling_update_drain_seconds") > 0 && proxy["type"] == "TRAEFIK" && proxy["status"] == "running"
}

func drainCommand(name string) string {
	n := remote.Quote(name)
	// Older containers may lack the drain check, or have it with the old name of Lighter. A detached timer clears the
	// marker if the worker is interrupted before stopping the container.
	return `marker=$(docker inspect --format '{{json .Config.Healthcheck.Test}}' ` + n + ` | grep -Eo '/dev/shm/\.(lighter|jangada)-draining' | head -n 1)
[ -n "$marker" ] || exit 0
docker exec -d ` + n + ` sh -c "mkdir $marker || exit 1; sleep 420; rmdir $marker" || exit 0
i=0
while [ "$i" -lt 90 ] && [ "$(docker inspect --format '{{.State.Health.Status}}' ` + n + `)" = healthy ]; do
 sleep 1
 i=$((i+1))
done`
}

func (d *deployment) health() {
	d.adminOutput = true
	defer func() { d.adminOutput = false }()
	name := remote.Quote(d.container)
	if waitHealthy(d.r, time.Now, d.a.Remote.Sleep, func() string {
		state := d.host("docker inspect --format='{{json .State.Health.Status}}' " + name)
		d.call(d.server, "docker inspect --format='{{json .State.Health.Log}}' "+name, true)
		return strings.Trim(state, "\"")
	}) {
		return
	}
	if cmd := d.r.Str("health_check_command"); cmd != "" && d.r.Str("health_check_type") == "cmd" {
		d.log(cmd, "stderr", "")
	}
	d.call(d.server, "timeout -k 5s 30s docker logs -n 100 "+name, true)
	d.call(d.server, app.DockerStop(d.a.DB, d.server, app.StopGracePeriod(d.s), name), true)
	fail("Container is unhealthy.")
}

func (d *deployment) writeMissing() {
	var paths, contents []string
	for _, f := range d.files() {
		if !f.Bool("is_directory") && !f.Blank("content") {
			paths = append(paths, remote.Quote(d.filePath(f)))
			contents = append(contents, f.Str("content"))
		}
	}
	if len(paths) == 0 {
		return
	}
	states, err := remote.Run(d.ctx, d.a.Remote, d.server, "sh -c "+remote.Quote(fileState)+" sh "+strings.Join(paths, " "))
	if err != nil {
		fail(err.Error())
	}
	for i, p := range paths {
		if slices.Contains(strings.Split(states, "\n"), fmt.Sprintf("%d:missing", i+1)) {
			d.host(write(p, contents[i]))
		}
	}
}

func CleanupCancelled(ctx context.Context, a *app.App, q *store.Row) {
	r := a.DB.Find("applications", q.Get("application_id"))
	s := a.DB.Find("servers", q.Get("server_id"))
	if team, ok := a.TeamOf(a.DB, r); !ok || s == nil || team != s.Int("team_id") {
		return
	}
	defer NextAfterCancel(a, s, r)
	if s == nil || !safeName.MatchString(q.Str("deployment_uuid")) {
		return
	}
	a.DB.Update(q, map[string]any{"current_process_id": nil})
	name := q.Str("deployment_uuid")
	stopped, failed := false, false
	for _, server := range a.DB.All("servers", "team_id = ? AND id IN (?,?) ORDER BY id = ? DESC", s.Get("team_id"), q.Get("build_server_id"), s.ID(), q.Get("build_server_id")) {
		names, err := remote.Run(ctx, a.Remote, server, "docker ps -a --filter name="+name+" --format '{{.Names}}'")
		if err != nil {
			failed = true
			continue
		}
		if slices.Contains(strings.Fields(names), name) {
			if _, err := remote.Run(ctx, a.Remote, server, "docker rm -f "+name); err != nil {
				failed = true
				continue
			}
			stopped = true
			if r.Str("build_pack") == "railpack" {
				remote.Try(ctx, a.Remote, server, remote.RailpackHelper(a.HelperImage+":"+a.HelperTag(), "true"))
			}
		}
	}
	if stopped {
		appendLog(a.DB, q, "Deployment container stopped.", "stdout", nil, false, 1)
	} else if !failed {
		appendLog(a.DB, q, "Deployment container not yet started. Will be cancelled when job checks status.", "stdout", nil, false, 1)
	}
}

const fileState = `i=0
for path in "$@"; do
    i=$((i + 1))
    if [ -L "$path" ]; then
        if [ -f "$path" ]; then state=file; else state=other; fi
    elif [ -f "$path" ]; then
        state=file
    elif [ -d "$path" ]; then
        state=directory
        if entries=$(ls -A "$path" 2>/dev/null); then
            if [ -z "$entries" ]; then state=empty-directory; fi
        fi
    elif [ -e "$path" ]; then
        state=other
    else
        state=missing
    fi
    printf "%s:%s\n" "$i" "$state"
done`

func Cancel(ctx context.Context, a *app.App, q *store.Row) bool {
	cancelled := false
	a.DB.Tx(func(db *store.DB) error {
		current := db.One(queues, "id=? AND status IN ('queued','in_progress')", q.ID())
		if current == nil {
			return nil
		}
		db.Update(current, map[string]any{"status": "cancelled-by-user"})
		appendLog(db, current, "Deployment cancelled by user via API.", "stderr", nil, false, 1)
		if !current.Blank("parent_deployment_uuid") {
			if r := db.Find("applications", current.Get("application_id")); r != nil {
				finish(a, db, current, r)
			}
		}
		cancelled = true
		return nil
	})
	if !cancelled {
		return false
	}
	CleanupCancelled(ctx, a, q)
	return true
}

func proxyLabelsChanged(out string) bool {
	var first map[string]string
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		labels := map[string]string{}
		if json.Unmarshal([]byte(line), &labels) != nil || labels == nil {
			labels = map[string]string{}
		}
		maps.DeleteFunc(labels, func(k, v string) bool { return !strings.HasPrefix(k, "traefik.") && !strings.HasPrefix(k, "caddy") })
		if first != nil && !maps.Equal(first, labels) {
			return true
		}
		first = labels
	}
	return false
}
