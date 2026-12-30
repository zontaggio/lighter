package imagescan

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

const (
	baseDir     = "/data/coolify/image-scans"
	sbomDir     = baseDir + "/sboms"
	dbVolume    = "coolify-grype-db"
	hostSBOM    = "host" // the name of the SBOM with the OS packages of the server
	scannerUser = "65534:65534"
	outputLimit = 10 << 20

	// ulimit counts blocks of 512 bytes: 20 MiB for output that is read, 1 GiB for an SBOM.
	outputBlocks = 40960
	sbomBlocks   = 2097152
)

// The tools run by digest, so a moved tag cannot change what runs on a server.
var tools = map[string]string{
	"syft":   "anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a",
	"grype":  "anchore/grype@sha256:621d56d1d68106b787022c81546f7e0a36202a25d1239f0c20195fab8c16f7ea",
	"regctl": "regclient/regctl@sha256:45b57933c2b67bb1e280b4baaa220ef1ab212c81268ab19589fa1e83719c7c82",
	"init":   "alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f",
}

//go:embed grype.tmpl
var grypeTemplate string

//go:embed syft.tmpl
var syftTemplate string

var (
	runID    = regexp.MustCompile(`^[a-z0-9]{8,32}$`)
	platform = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9]+)?$`)
	sbomName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	imageID  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	marker   = regexp.MustCompile(`^coolify-scan-exit ([a-z-]+) (\d+)(?: +(\d+))?$`)
	stopped  = regexp.MustCompile(`^coolify-scan-(oom|tls) ([a-z-]+)$`)
)

var (
	packageDatabases = strings.Fields("/var/lib/dpkg/status /var/lib/dpkg/status.d /lib/apk/db/installed /var/lib/rpm /usr/lib/sysimage/rpm /var/lib/pacman/local")
	hostPaths        = append(strings.Fields("/etc/os-release /usr/lib/os-release"), packageDatabases...)
)

// MemoryOptions are the limits in MB that fit the memory of the server; all of them while it is unknown.
func MemoryOptions(server *store.Row) []float64 {
	return fitting([]float64{1024, 2048, 4096, 8192}, float64(store.ToInt(server.Map("server_metadata")["memory_bytes"])>>20))
}

// CPUOptions are the limits that Docker accepts on the server.
func CPUOptions(server *store.Row) []float64 {
	return fitting([]float64{.5, 1, 2, 4}, number(server.Map("server_metadata")["cpus"]))
}

func fitting(options []float64, capacity float64) []float64 {
	n := len(options)
	for capacity > 0 && n > 1 && options[n-1] > capacity {
		n--
	}
	return options[:n]
}

type limits struct {
	memory, syft, grype, save int // MB and seconds
	cpus                      string
}

func limitsOf(server, settings *store.Row) limits {
	timeout := func(column string) int {
		if settings.Null(column) {
			return 600
		}
		return int(min(3600, max(300, settings.Int(column))))
	}
	l := limits{memory: 1024, syft: timeout("image_scan_syft_timeout"), grype: timeout("image_scan_grype_timeout")}
	if !settings.Null("image_scan_memory_mb") {
		l.memory = int(settings.Int("image_scan_memory_mb"))
	}
	l.save = max(600, l.syft)
	cpus := 1.
	if !settings.Null("image_scan_cpus") {
		cpus = number(settings.Get("image_scan_cpus"))
	}
	l.cpus = strconv.FormatFloat(min(slices.Max(CPUOptions(server)), max(.5, cpus)), 'f', -1, 64)
	return l
}

// commands builds the shell lines of one run on a server. A list can run again after a lost connection: it first
// removes the container and the work directory of the run. Each step prints "coolify-scan-exit {step} {code} [{bytes}]",
// and output of a tool comes after the line coolify-scan-payload. The tools never get the Docker socket, and the host
// never reads a file in place that a container could write. The lines also work with the sudo rules of package remote,
// which is why there is no trap and no variable for the work directory.
type commands struct {
	limits
	id   string
	user string // of the server; root needs no other Docker config
}

func newCommands(db *store.DB, server *store.Row, id string) commands {
	if !runID.MatchString(id) {
		panic("invalid scan id " + id)
	}
	return commands{limitsOf(server, app.SettingsOf(db, server)), id, server.Str("user")}
}

func (c commands) container() string       { return "coolify-scan-" + c.id }
func (c commands) work(path string) string { return remote.Quote(baseDir + "/tmp-" + c.id + path) }
func (c commands) part(name string) string {
	return remote.Quote(sbomDir + "/" + name + ".json.tmp-" + c.id)
}
func (c commands) remove() string {
	return "docker rm -f " + c.container() + " >/dev/null 2>&1 || true"
}
func (c commands) clear() string { return "rm -rf " + c.work("") + " || true" }

func shell(script string) string { return "sh -c " + remote.Quote(script) }

func step(name, command string) string {
	return "if " + command + "; then echo 'coolify-scan-exit " + name + " 0'; else echo \"coolify-scan-exit " + name + " $?\"; fi"
}

func file(content, path string) string {
	return "echo " + remote.Quote(base64.StdEncoding.EncodeToString([]byte(content))) + " | base64 -d | tee " + path + " >/dev/null"
}

var sbomDirectory = []string{"mkdir -p -m 0700 '" + sbomDir + "'", "chown " + scannerUser + " '" + sbomDir + "'", "chmod 700 '" + sbomDir + "'"}

// own gives the work directory to the scanner before a container used it. The CA certificates of the server come
// along, so a registry with a private CA works.
func (c commands) own(auth string) []string {
	lines := []string{
		shell("mkdir -p -m 0700 " + c.work("/ca") + " && for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem /etc/pki/tls/cacert.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do if [ -f \"$f\" ]; then cp \"$f\" " + c.work("/ca/host.pem") + " || true; break; fi; done"),
		"chown -R " + scannerUser + " " + c.work(""),
		"chmod 700 " + c.work(""),
	}
	if auth != "" {
		lines = append(lines, "chmod 600 "+c.work("/auth/config.json"))
	}
	return lines
}

type tool struct {
	name    string
	timeout int
	network bool
	env     []string
	mounts  []string
	auth    string
	args    []string
}

// run is a docker run with all limits. There is no --rm: ended reads first why the container stopped.
func (c commands) run(t tool) string {
	work := baseDir + "/tmp-" + c.id
	// One worker and no file metadata keep Syft below the memory limit; GOMEMLIMIT makes Go collect garbage before it.
	env := []string{"SYFT_CHECK_FOR_APP_UPDATE=false", "SYFT_PARALLELISM=1", "SYFT_FILE_METADATA_SELECTION=none", "GRYPE_CHECK_FOR_APP_UPDATE=false", fmt.Sprintf("GOMEMLIMIT=%dMiB", c.memory*85/100), "TMPDIR=/scratch", "XDG_CACHE_HOME=/scratch/cache"}
	for _, e := range t.env {
		name, _, _ := strings.Cut(e, "=")
		env = append(slices.DeleteFunc(env, func(v string) bool { return strings.HasPrefix(v, name+"=") }), e)
	}
	mounts := append([]string{"type=bind,src=" + work + "/scratch,dst=/scratch"}, t.mounts...)
	if t.auth != "" {
		env = append(env, "DOCKER_CONFIG=/auth")
		mounts = append(mounts, "type=bind,src="+work+"/auth,dst=/auth,readonly")
	}
	network := " --network none"
	if t.network {
		network = ""
		env = append(env, "SSL_CERT_DIR=/etc/coolify-ca")
		mounts = append(mounts, "type=bind,src="+work+"/ca,dst=/etc/coolify-ca,readonly")
	}
	line := fmt.Sprintf("timeout -k 10 %d docker run --name %s --cap-drop ALL --security-opt no-new-privileges --read-only --pids-limit 256 --user %s --cpus %s --memory %dm --memory-swap %dm --log-driver none%s",
		t.timeout, c.container(), scannerUser, c.cpus, c.memory, c.memory, network)
	for _, e := range env {
		line += " -e " + remote.Quote(e)
	}
	for _, m := range mounts {
		line += " --mount " + remote.Quote(m)
	}
	line += " " + remote.Quote(tools[t.name])
	for _, arg := range t.args {
		line += " " + remote.Quote(arg)
	}
	return line
}

// ended tells whether the memory limit stopped the container, and removes it.
func (c commands) ended(step string) string {
	return "if [ \"$(docker inspect -f '{{.State.OOMKilled}}' " + c.container() + " 2>/dev/null)\" = true ]; then echo 'coolify-scan-oom " + step + "'; fi; docker rm -f " + c.container() + " >/dev/null 2>&1"
}

// The output of Grype for a host repeats thousands of problems for every binary package of a kernel, so this keeps one
// line per problem, package, version, and fix, before the size limit applies. All packages of a kernel count as one,
// and the line of its image wins, because only that package has the update.
const onePerProblem = `{ if (!match($0, /"id":"[^"]*"/)) { line[++n] = $0; next } ` +
	`k = substr($0, RSTART, RLENGTH); image = 0; ` +
	`if (match($0, /"pkg":"[^"]*"/)) { p = substr($0, RSTART, RLENGTH); ` +
	`if (p ~ /^"pkg":"(linux|kernel)[-"]/) { image = (p ~ /^"pkg":"(linux-(image|modules)-[^"]*|kernel(-core)?)"$/); p = "kernel" } k = k p } ` +
	`if (match($0, /"ver":"[^"]*"/)) k = k substr($0, RSTART, RLENGTH); ` +
	`if (match($0, /"fix":"[^"]*"/)) k = k substr($0, RSTART, RLENGTH); ` +
	`if (match($0, /"fixv":\[[^]]*\]/)) k = k substr($0, RSTART, RLENGTH); ` +
	`if (k in at) { if (image && !isImage[k]) { line[at[k]] = $0; isImage[k] = 1 } next } ` +
	`at[k] = ++n; isImage[k] = image; line[n] = $0 } ` +
	`END { for (i = 1; i <= n; i++) print line[i] }`

// capture runs a tool and prints its output after the markers.
func (c commands) capture(name string, t tool, template, content string) []string {
	out, fail := c.work("/out"), c.work("/out.err")
	run := c.run(t) + " > " + out + " 2> " + fail + "; rc=$?"
	if name == "grype" && slices.Contains(t.mounts, sbomMount(hostSBOM)) {
		run = "( " + c.run(t) + " 2>/dev/null; echo $? > " + out + ".rc ) | grep -v -F '\"fix\":\"wont-fix\"' | awk '" + onePerProblem + "' > " + out + "; frc=$?; rc=$(cat " + out + ".rc 2>/dev/null || echo 1); if [ \"$rc\" -eq 0 ]; then rc=$frc; fi"
	}
	lines := []string{c.remove(), c.clear(), "mkdir -p -m 0700 " + c.work("/scratch")}
	if template != "" {
		lines[2] += " " + c.work("/tpl")
		lines = append(lines, file(content, c.work("/tpl/"+template)))
	}
	lines = append(lines, c.login(t.auth)...)
	lines = append(lines, c.own(t.auth)...)
	return append(lines,
		shell(fmt.Sprintf("ulimit -f %d; %s; %s; if grep -q -e 'x509: ' -e 'tls: ' %s 2>/dev/null; then echo 'coolify-scan-tls %s'; fi; size=$(wc -c < %s 2>/dev/null | tr -cd 0-9); size=${size:-0}; if [ \"$size\" -ge %d ]; then rc=0; fi; echo \"coolify-scan-exit %s $rc $size\"",
			outputBlocks, run, c.ended(name), fail, name, out, outputBlocks*512, name)),
		c.remove(), "echo coolify-scan-payload", fmt.Sprintf("head -c %d %s 2>/dev/null || true", outputLimit+1, out), c.clear())
}

func (c commands) login(auth string) []string {
	if auth == "" {
		return nil
	}
	return []string{"mkdir -p -m 0700 " + c.work("/auth"), file(auth, c.work("/auth/config.json"))}
}

// writeSBOM moves only the output of a complete run into place.
func (c commands) writeSBOM(name string, t tool) []string {
	part, final := c.part(name), remote.Quote(sbomDir+"/"+name+".json")
	return []string{
		shell(fmt.Sprintf("ulimit -f %d; %s > %s 2>/dev/null; rc=$?; %s; if [ $rc -eq 0 ]; then chown %s %s && chmod 600 %s && mv -f %s %s; rc=$?; fi; echo \"coolify-scan-exit sbom $rc\"",
			sbomBlocks, c.run(t), part, c.ended("sbom"), scannerUser, part, part, part, final)),
		c.remove(), "rm -f " + part + " || true", c.clear(),
	}
}

func (c commands) beforeSBOM(name string) []string {
	return slices.Concat([]string{c.remove(), c.clear()}, sbomDirectory, []string{"rm -f " + c.part(name) + " || true"})
}

// database makes the volume of the vulnerability database for the scanner user.
func (c commands) database() string {
	script := "mkdir -p /db/tmp && chown 65534:65534 /db && chown -h 65534:65534 /db/tmp && chmod 700 /db/tmp"
	return shell(step("db-volume", "docker volume create "+dbVolume+" >/dev/null && timeout -k 10 120 docker run --rm --name "+c.container()+
		" --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges --read-only --pids-limit 64 --user 0:0 --cpus 0.5 --memory 64m --memory-swap 64m --log-driver none --mount type=volume,src="+
		dbVolume+",dst=/db "+remote.Quote(tools["init"])+" sh -c "+remote.Quote(script)+" >/dev/null 2>&1"))
}

func (c commands) prepare() []string {
	lines := append([]string{c.remove()}, sbomDirectory...)
	for _, name := range []string{"syft", "grype", "regctl", "init"} {
		lines = append(lines, step("pull-"+name, "timeout -k 10 600 docker pull "+remote.Quote(tools[name])+" >/dev/null 2>&1"))
	}
	return append(lines, c.database())
}

func (c commands) scannerImages() []string {
	images := ""
	for _, name := range []string{"syft", "grype", "regctl", "init"} {
		images += " " + remote.Quote(tools[name])
	}
	return []string{c.remove(), step("scanner-images", "docker image inspect"+images+" >/dev/null 2>&1")}
}

func (c commands) updateDatabase() []string {
	run := c.run(tool{name: "grype", timeout: 900, network: true, env: []string{"GRYPE_DB_CACHE_DIR=/db", "TMPDIR=/db/tmp"}, mounts: []string{"type=volume,src=" + dbVolume + ",dst=/db"}, args: []string{"db", "update"}})
	return slices.Concat([]string{c.remove(), c.clear(), "mkdir -p -m 0700 " + c.work("/scratch")}, c.own(""),
		[]string{c.database(), step("db-update", run+" >/dev/null 2>&1"), c.remove(), c.clear()})
}

var readDatabase = []string{"GRYPE_DB_CACHE_DIR=/db", "GRYPE_DB_AUTO_UPDATE=false"}

const databaseMount = "type=volume,src=" + dbVolume + ",dst=/db,readonly"

func sbomMount(name string) string {
	return "type=bind,src=" + sbomDir + "/" + name + ".json,dst=/sbom/sbom.json,readonly"
}

func (c commands) databaseStatus() []string {
	return c.capture("db-status", tool{name: "grype", timeout: c.grype, env: readDatabase, mounts: []string{databaseMount}, args: []string{"db", "status", "-o", "json"}}, "", "")
}

// dockerConfig lets the Docker client of root use the registry logins of the server user.
func (c commands) dockerConfig() string {
	if c.user == "" || c.user == "root" {
		return ""
	}
	return `DOCKER_CONTEXT=default DOCKER_CONFIG="$(find "$HOME/.docker/config.json" -maxdepth 0 -exec dirname {} \; 2>/dev/null)" `
}

func (c commands) pull(ref Ref) []string {
	return []string{c.remove(), step("pull", c.dockerConfig()+"timeout -k 10 600 docker pull "+remote.Quote(ref.String())+" >/dev/null 2>&1")}
}

// inspect prints {id}|{repo digest or empty}|{os}/{arch}|{size}. The image is a reference or an ID.
func (c commands) inspect(image string) []string {
	image = remote.Quote(image)
	return []string{c.remove(), step("inspect", "docker image inspect --format '{{.Id}}' "+image+" >/dev/null 2>&1"), "echo coolify-scan-payload",
		"docker image inspect --format '{{.Id}}|{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}|{{.Os}}/{{.Architecture}}|{{.Size}}' " + image + " 2>/dev/null || true"}
}

func (c commands) diskFree() []string {
	return []string{c.remove(), "mkdir -p -m 0755 '" + baseDir + "'",
		`df -P -B1 "$(docker info -f '{{.DockerRootDir}}')" | awk 'NR==2 {printf "%s ", $4}'`,
		"df -P -B1 '" + baseDir + "' | awk 'NR==2 {print $4}'"}
}

func (c commands) diskUsage() []string {
	usage := func(step, path string) string {
		return shell("echo \"coolify-scan-exit " + step + " 0 $(du -sb " + path + " 2>/dev/null | cut -f1 | grep -E '^[0-9]+$' || echo 0)\"")
	}
	return []string{c.remove(), usage("disk-db", `"$(docker volume inspect -f '{{.Mountpoint}}' `+dbVolume+` 2>/dev/null)"`), usage("disk-sboms", "'"+baseDir+"'")}
}

// sbomOfImage saves the image by its ID, because a tag can move after inspect.
func (c commands) sbomOfImage(id string) []string {
	name := strings.TrimPrefix(id, "sha256:")
	return slices.Concat(c.beforeSBOM(name),
		[]string{"mkdir -p -m 0700 " + c.work("/in") + " " + c.work("/scratch"),
			step("save", fmt.Sprintf("timeout -k 10 %d docker save -o %s %s >/dev/null 2>&1", c.save, c.work("/in/image.tar"), remote.Quote(id)))},
		c.own(""), c.writeSBOM(name, c.syftIn("docker-archive:/in/image.tar")))
}

func (c commands) syftIn(source string, args ...string) tool {
	return tool{name: "syft", timeout: c.syft, mounts: []string{"type=bind,src=" + baseDir + "/tmp-" + c.id + "/in,dst=/in,readonly"}, args: slices.Concat([]string{"scan", source}, args, []string{"-o", "syft-json", "-q"})}
}

func quoteAll(prefix string, paths []string) string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = remote.Quote(prefix + p)
	}
	return strings.Join(out, " ")
}

// hostSize prints the KiB of the package databases that sbomOfHost copies.
func (c commands) hostSize() []string {
	return []string{shell("total=0; failed=0; for p in " + quoteAll("", hostPaths) + `; do if [ -e "$p" ]; then if out=$(du -skL "$p" 2>/dev/null); then total=$((total + ${out%%[[:space:]]*})); else failed=1; fi; fi; done; echo "coolify-scan-exit packages-size $failed $total"`)}
}

// sbomOfHost copies only the package databases, without links, and reads the copy. The step copy ends with 1 when the
// server has no such database, and with 2 when a copy failed, so a part never looks like the whole.
func (c commands) sbomOfHost() []string {
	host := baseDir + "/tmp-" + c.id + "/in/host"
	script := "failed=0; "
	for _, p := range hostPaths {
		link := ""
		if p == "/var/lib/rpm" {
			link = " && [ ! -L '" + p + "' ]"
		}
		script += fmt.Sprintf("if [ -e '%s' ]%s; then mkdir -p \"$(dirname '%s%s')\" && cp -RL '%s' '%s%s' 2>/dev/null || failed=1; fi; ", p, link, host, p, p, host, p)
	}
	script += "found=0; for p in " + quoteAll(host, packageDatabases) + `; do if [ -e "$p" ]; then found=1; fi; done; if [ $failed -eq 1 ]; then echo 'coolify-scan-exit copy 2'; elif [ $found -eq 1 ]; then echo 'coolify-scan-exit copy 0'; else echo 'coolify-scan-exit copy 1'; fi`
	return slices.Concat(c.beforeSBOM(hostSBOM), []string{"mkdir -p -m 0700 " + remote.Quote(host) + " " + c.work("/scratch"), shell(script)},
		c.own(""), c.writeSBOM(hostSBOM, c.syftIn("dir:/in/host", "--override-default-catalogers", "dpkg-db-cataloger,rpm-db-cataloger,apk-db-cataloger,alpm-db-cataloger")))
}

func (c commands) sbomOfRegistry(ref Ref, arch, name, login string) ([]string, error) {
	auth, err := loginFor(login, ref)
	if err != nil {
		return nil, err
	}
	if !platform.MatchString(arch) || !sbomName.MatchString(name) {
		return nil, errors.New("invalid platform or SBOM name")
	}
	return slices.Concat(c.beforeSBOM(name), []string{"mkdir -p -m 0700 " + c.work("/scratch")}, c.login(auth), c.own(auth),
		c.writeSBOM(name, tool{name: "syft", timeout: c.syft, network: true, auth: auth, args: []string{"scan", "--platform", arch, "registry:" + ref.String(), "-o", "syft-json", "-q"}})), nil
}

func (c commands) match(name string) []string {
	return c.capture("grype", tool{name: "grype", timeout: c.grype, env: readDatabase, mounts: []string{databaseMount, sbomMount(name), "type=bind,src=" + baseDir + "/tmp-" + c.id + "/tpl,dst=/tpl,readonly"},
		args: []string{"sbom:/sbom/sbom.json", "-o", "template", "-t", "/tpl/grype.tmpl", "-q"}}, "grype.tmpl", grypeTemplate)
}

func (c commands) packages(name string) []string {
	return c.capture("packages", tool{name: "syft", timeout: 300, mounts: []string{sbomMount(name), "type=bind,src=" + baseDir + "/tmp-" + c.id + "/tpl,dst=/tpl,readonly"},
		args: []string{"convert", "/sbom/sbom.json", "-o", "template", "-t", "/tpl/syft.tmpl", "-q"}}, "syft.tmpl", syftTemplate)
}

// registry asks a registry with regctl: the step tags or digest.
func (c commands) registry(step string, ref Ref, login string, args ...string) ([]string, error) {
	auth, err := loginFor(login, ref)
	if err != nil {
		return nil, err
	}
	return c.capture(step, tool{name: "regctl", timeout: 30, network: true, auth: auth, args: args}, "", ""), nil
}
func (c commands) tags(ref Ref, login string) ([]string, error) {
	return c.registry("tags", ref, login, "tag", "ls", ref.Name())
}
func (c commands) digest(ref Ref, arch, login string) ([]string, error) {
	if arch == "" {
		return c.registry("digest", ref, login, "image", "digest", ref.String())
	}
	if !platform.MatchString(arch) {
		return nil, errors.New("invalid platform")
	}
	return c.registry("digest", ref, login, "image", "digest", "--platform", arch, ref.String())
}

// cleanup also removes what runs left that crashed more than an hour ago.
func (c commands) cleanup() []string {
	return []string{c.remove(), c.clear(),
		"find '" + baseDir + "' -maxdepth 1 -name 'tmp-*' -mmin +60 -exec rm -rf {} + 2>/dev/null || true",
		"find '" + sbomDir + "' -maxdepth 1 -name '*.json.tmp-*' -mmin +60 -delete 2>/dev/null || true"}
}

func (c commands) deleteData() []string {
	return []string{c.remove(), "rm -rf '" + baseDir + "' || true", "docker volume rm -f " + dbVolume + " >/dev/null 2>&1 || true",
		"docker image rm " + quoteAll("", []string{tools["syft"], tools["grype"], tools["regctl"]}) + " >/dev/null 2>&1 || true"}
}

// running prints one JSON line per container after the markers.
func (c commands) running() []string {
	return []string{c.remove(), shell(fmt.Sprintf(`ids=$(docker ps -q --no-trunc 2>/dev/null); rc=$?; echo "coolify-scan-exit containers $rc"; echo coolify-scan-payload; if [ -n "$ids" ]; then docker inspect --format '{"id":{{json .Image}},"ref":{{json .Config.Image}},"labels":{{json .Config.Labels}}}' $ids 2>/dev/null | head -c %d; fi`, outputLimit+1))}
}

func (c commands) deleteSBOMs(ids []string) []string {
	paths := make([]string, len(ids))
	for i, id := range ids {
		if !imageID.MatchString(id) {
			panic("invalid image id " + id)
		}
		paths[i] = sbomDir + "/" + strings.TrimPrefix(id, "sha256:") + ".json"
	}
	return []string{c.remove(), shell("rm -f " + quoteAll("", paths) + `; echo "coolify-scan-exit sbom-delete $?"`)}
}

// loginFor checks that a Docker config has the login of the registry of the image and nothing else. It returns the JSON.
func loginFor(login string, ref Ref) (string, error) {
	if login == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(login)
	var config map[string]map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &config) != nil || len(config) != 1 || len(config["auths"]) != 1 {
		return "", errors.New("the registry credentials must be a Docker config for one registry")
	}
	for host, entry := range config["auths"] {
		var fields map[string]any
		if json.Unmarshal(entry, &fields) != nil {
			return "", errors.New("the registry credentials must be a Docker config for one registry")
		}
		host = strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://"), "/")
		if host != ref.Registry && (ref.Registry != "docker.io" || !slices.Contains([]string{"index.docker.io/v1", "index.docker.io", "registry-1.docker.io"}, host)) {
			return "", errors.New("the registry credentials are not for the registry of the image")
		}
	}
	return string(raw), nil
}

// output is what one list printed.
type output struct {
	codes, sizes map[string]int
	oom, tls     map[string]bool
	payload      string
}

// read takes markers only before the payload, so the payload cannot fake one.
func read(raw string) output {
	o := output{codes: map[string]int{}, sizes: map[string]int{}, oom: map[string]bool{}, tls: map[string]bool{}}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if i := slices.Index(lines, "coolify-scan-payload"); i >= 0 {
		o.payload = strings.Join(lines[i+1:], "\n")
		lines = lines[:i]
	}
	for _, line := range lines {
		if m := stopped.FindStringSubmatch(line); m != nil {
			map[string]map[string]bool{"oom": o.oom, "tls": o.tls}[m[1]][m[2]] = true
		} else if m := marker.FindStringSubmatch(line); m != nil {
			o.codes[m[1]], _ = strconv.Atoi(m[2])
			if m[3] != "" {
				o.sizes[m[1]], _ = strconv.Atoi(m[3])
			}
		}
	}
	return o
}

// text returns the complete lines of the payload, and whether some are missing.
func (o output) text(step string) (string, bool) {
	if o.sizes[step] <= outputLimit && len(o.payload) <= outputLimit {
		return o.payload, false
	}
	cut := o.payload[:min(outputLimit, len(o.payload))]
	return cut[:max(0, strings.LastIndexByte(cut, '\n'))], true
}
