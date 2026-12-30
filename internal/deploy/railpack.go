package deploy

import (
	"slices"
	"strings"

	"jangada/internal/doc"
	"jangada/internal/remote"
)

func (d *deployment) railpack(vars, control *doc.Map) string {
	if d.helper("DOCKER_CONFIG=/root/.docker docker buildx version >/dev/null 2>&1 && echo available || echo not-available") == "not-available" {
		fail("Railpack requires Docker Buildx in the helper container.")
	}
	file := d.work + "/railpack.json"
	option := ""
	state := d.helper("if [ ! -f " + file + ` ]; then echo missing; else case "$(realpath ` + file + `)" in "$(realpath ` + d.root + `)"/*) echo exists ;; *) echo outside ;; esac; fi`)
	if state == "outside" {
		fail("Railpack configuration outside repository.")
	}
	if state == "exists" {
		v, err := doc.ParseJSON(d.helper("cat " + file))
		m, ok := v.(*doc.Map)
		if err != nil || !ok {
			fail("Invalid railpack.json.")
		}
		if deploy := m.Map("deploy"); deploy.Has("aptPackages") {
			pkgs := deploy.List("aptPackages")
			for _, p := range []string{"curl", "wget"} {
				if !slices.Contains(pkgs, any(p)) {
					pkgs = append(pkgs, p)
				}
			}
			deploy.Set("aptPackages", pkgs)
		}
		m.Set("$schema", "https://schema.railpack.com")
		dir := d.work + "/.coolify"
		d.helper("if [ -L " + dir + " ]; then rm -f " + dir + "; fi; mkdir -p " + dir)
		dst := dir + "/railpack.generated.json"
		d.helper("rm -f " + dst + " && " + write(dst, pretty(m)))
		option = " --config-file '.coolify/railpack.generated.json'"
	}
	if command := d.r.Str("install_command"); command != "" {
		control.Set("RAILPACK_INSTALL_CMD", command)
	}
	key := "RAILPACK_DEPLOY_APT_PACKAGES"
	pkgs := strings.Fields(control.Str(key))
	if !slices.Contains(pkgs, "...") {
		pkgs = append([]string{"..."}, pkgs...)
	}
	for _, pkg := range []string{"curl", "wget"} {
		if !slices.Contains(pkgs, pkg) {
			pkgs = append(pkgs, pkg)
		}
	}
	control.Set(key, strings.Join(pkgs, " "))
	prefix := "env "
	for _, k := range control.Keys() {
		prefix += remote.Quote(k+"="+control.Str(k)) + " "
	}
	for _, k := range vars.Keys() {
		control.Set(k, vars.Str(k))
	}
	cmd := "railpack prepare"
	for _, key := range []string{"build", "start"} {
		if val := d.r.Str(key + "_command"); val != "" {
			cmd += " --" + key + "-cmd " + remote.Quote(val)
		}
	}
	d.helper(cmd + flags(control) + option + " --plan-out /artifacts/railpack-plan.json " + d.work)
	d.helper("cat /artifacts/railpack-plan.json")
	args := "--build-arg cache-key=" + remote.Quote(d.uuid)
	if d.q.Bool("force_rebuild") {
		args = "--no-cache"
	}
	args += " --build-arg secrets-hash=" + d.hash(control)
	for _, k := range control.Keys() {
		args += " --secret " + remote.Quote("id="+k+",env="+k)
	}
	return `DOCKER_CONFIG=/root/.docker docker buildx create --name coolify-railpack --driver docker-container 2>/dev/null || true
exec 9>/root/.docker/buildx/coolify-railpack.lock; if flock -s 9; then :; else exit $?; fi; exec 8>/root/.docker/buildx/coolify-railpack-bootstrap.lock; flock -x 8; DOCKER_CONFIG=/root/.docker docker buildx inspect --bootstrap coolify-railpack >/dev/null 2>&1; flock -u 8; (` + d.sourceEnv() + prefix + `DOCKER_CONFIG=/root/.docker docker buildx build --builder coolify-railpack  --network host --build-arg BUILDKIT_SYNTAX="ghcr.io/railwayapp/railpack-frontend:v` + "$" + `{RAILPACK_VERSION:-$(railpack --version | cut -d " " -f 3)}" ` + args + " -f /artifacts/railpack-plan.json --progress plain --load -t " + d.image + " " + d.work + `); status=$?; if flock -n -x 9; then DOCKER_CONFIG=/root/.docker docker buildx stop coolify-railpack >/dev/null 2>&1; fi; exit $status`
}
