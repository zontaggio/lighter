package imagescan

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

const testRun = "run1234abcd"

func login(json string) string { return base64.StdEncoding.EncodeToString([]byte(json)) }

func testCommands(t *testing.T, settings, server Fields) commands {
	t.Helper()
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	a.DB.Update(s, server)
	a.DB.Update(a.DB.One("server_settings", "server_id = 0"), settings)
	return newCommands(a.DB, s, testRun)
}

func allLists(t *testing.T, c commands) map[string][]string {
	must := func(lines []string, err error) []string {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
		return lines
	}
	app, _ := ParseRef("localhost:5000/team/app:1.2")
	private, _ := ParseRef("ghcr.io/a/b:1")
	auth := login(`{"auths":{"ghcr.io":{"auth":"dXNlcjp0b2tlbg=="}}}`)
	return map[string][]string{
		"prepare": c.prepare(), "update": c.updateDatabase(), "status": c.databaseStatus(), "images": c.scannerImages(), "inspect": c.inspect(app.String()), "pull": c.pull(app),
		"free": c.diskFree(), "usage": c.diskUsage(), "image": c.sbomOfImage(sha), "host": c.sbomOfHost(), "registry": must(c.sbomOfRegistry(app, "linux/amd64", "cand-1", "")),
		"registry login": must(c.sbomOfRegistry(private, "linux/arm64/v8", "cand-1", auth)), "match": c.match("cand-1"), "packages": c.packages("cand-1"),
		"tags": must(c.tags(app, "")), "tags login": must(c.tags(private, auth)), "digest": must(c.digest(app, "", "")), "digest login": must(c.digest(private, "linux/amd64", auth)),
		"cleanup": c.cleanup(), "delete": c.deleteData(), "running": c.running(), "sboms": c.deleteSBOMs([]string{sha}),
	}
}

// script reads a line as the shell of sh -c runs it.
func script(line string) string {
	if rest, ok := strings.CutPrefix(line, "sh -c '"); ok {
		return strings.ReplaceAll(strings.TrimSuffix(rest, "'"), `'\''`, "'")
	}
	return line
}

// Every tool runs with all limits, by digest, without the Docker socket, and with a network only when it needs one.
func TestCommandLimits(t *testing.T) {
	c := testCommands(t, Fields{"image_scan_memory_mb": 4096, "image_scan_cpus": 4, "image_scan_syft_timeout": 1800, "image_scan_grype_timeout": 5}, Fields{"server_metadata": Fields{"cpus": 2}})
	networked := regexp.MustCompile("^(update|registry|tags|digest)")
	runs := 0
	for name, lines := range allLists(t, c) {
		if lines[0] != "docker rm -f coolify-scan-"+testRun+" >/dev/null 2>&1 || true" || strings.Contains(strings.Join(lines, "\n"), "docker.sock") {
			t.Error(name, lines[0])
		}
		for i, line := range lines {
			line = script(line)
			if !strings.Contains(line, " docker run ") || strings.Contains(line, "'alpine@sha256:") {
				continue
			}
			runs++
			for _, flag := range []string{"--name coolify-scan-" + testRun, "--cap-drop ALL", "--security-opt no-new-privileges", "--read-only", "--pids-limit 256", "--user 65534:65534", "--cpus 2",
				"--memory 4096m", "--memory-swap 4096m", "--log-driver none", "-e 'GOMEMLIMIT=3481MiB'", "-e 'SYFT_PARALLELISM=1'", "-e 'SYFT_FILE_METADATA_SELECTION=none'", "-e 'XDG_CACHE_HOME=/scratch/cache'"} {
				if strings.Count(line, flag+" ") != 1 {
					t.Error(name, flag)
				}
			}
			on := networked.MatchString(name)
			if strings.Contains(line, "--network none") == on || strings.Contains(line, "SSL_CERT_DIR=/etc/coolify-ca") != on || strings.Contains(line, "/ca,dst=/etc/coolify-ca,readonly") != on || strings.Contains(line, "--rm") {
				t.Error(name, line)
			}
			if own := slices.Index(lines, "chown -R 65534:65534 '/data/coolify/image-scans/tmp-"+testRun+"'"); own < 0 || own > i {
				t.Error(name, "runs before the directory belongs to the scanner")
			}
			if !regexp.MustCompile(`'(anchore/(syft|grype)|regclient/regctl)@sha256:[a-f0-9]{64}'`).MatchString(line) {
				t.Error(name, "not pinned")
			}
			want := map[string]string{"image": "1800", "host": "1800", "registry": "1800", "match": "300", "status": "300", "packages": "300", "tags": "30", "update": "900"}[name]
			if !strings.Contains(line, "timeout -k 10 "+want) {
				t.Error(name, "time limit", line[:80])
			}
		}
	}
	if runs != 12 {
		t.Error(runs)
	}
	plain := testCommands(t, nil, nil).limits
	if plain != (limits{1024, 600, 600, 600, "1"}) {
		t.Error(plain)
	}
}

func TestServerOptions(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	for _, tc := range []struct {
		data        Fields
		memory, cpu int
	}{{nil, 4, 4}, {Fields{"memory_bytes": 4080000000, "cpus": 2}, 2, 3}, {Fields{"memory_bytes": 8 << 30, "cpus": 8}, 4, 4}, {Fields{"memory_bytes": 512 << 20, "cpus": 1}, 1, 2}} {
		a.DB.Update(s, Fields{"server_metadata": tc.data})
		if m, c := MemoryOptions(s), CPUOptions(s); len(m) != tc.memory || len(c) != tc.cpu {
			t.Error(tc, m, c)
		}
	}
}

// The exact scripts matter: they tell a full memory from a time limit, and move only a complete SBOM into place.
func TestCommandScripts(t *testing.T) {
	c := testCommands(t, nil, nil)
	lists := allLists(t, c)
	work, box := "/data/coolify/image-scans/tmp-"+testRun, "coolify-scan-"+testRun
	name := sha[7:]
	oom := func(step string) string {
		return "if [ \"$(docker inspect -f '{{.State.OOMKilled}}' " + box + " 2>/dev/null)\" = true ]; then echo 'coolify-scan-oom " + step + "'; fi; docker rm -f " + box + " >/dev/null 2>&1; "
	}
	for list, wants := range map[string][]string{
		"image": {"docker save -o '" + work + "/in/image.tar' '" + sha + "' >/dev/null 2>&1", "ulimit -f 2097152; timeout ",
			"> '/data/coolify/image-scans/sboms/" + name + ".json.tmp-" + testRun + "' 2>/dev/null; rc=$?; " + oom("sbom") + "if [ $rc -eq 0 ]; then chown 65534:65534 ", "; rc=$?; fi; echo \"coolify-scan-exit sbom $rc\""},
		"match": {"ulimit -f 40960; timeout ", " > '" + work + "/out' 2> '" + work + "/out.err'; rc=$?; " + oom("grype") + "if grep -q -e 'x509: ' -e 'tls: ' '" + work + "/out.err' 2>/dev/null; then echo 'coolify-scan-tls grype'; fi; size=$(wc -c < '" + work + "/out' 2>/dev/null | tr -cd 0-9); size=${size:-0}; if [ \"$size\" -ge 20971520 ]; then rc=0; fi; echo \"coolify-scan-exit grype $rc $size\"",
			"head -c 10485761 '" + work + "/out' 2>/dev/null || true", "--mount 'type=volume,src=coolify-grype-db,dst=/db,readonly'", "dst=/sbom/sbom.json,readonly'", "-e 'GRYPE_DB_AUTO_UPDATE=false'"},
		"host": {"cp -RL '/var/lib/dpkg/status' '" + work + "/in/host/var/lib/dpkg/status'", "[ -e '/var/lib/rpm' ] && [ ! -L '/var/lib/rpm' ]", "'scan' 'dir:/in/host' '--override-default-catalogers' 'dpkg-db-cataloger,rpm-db-cataloger,apk-db-cataloger,alpm-db-cataloger'",
			"echo 'coolify-scan-exit copy 1'", "echo 'coolify-scan-exit copy 2'"},
		"registry":     {"'scan' '--platform' 'linux/amd64' 'registry:localhost:5000/team/app:1.2'"},
		"tags":         {"'tag' 'ls' 'localhost:5000/team/app'"},
		"tags login":   {"chmod 600 '" + work + "/auth/config.json'", "-e 'DOCKER_CONFIG=/auth'", "dst=/auth,readonly"},
		"digest login": {"'image' 'digest' '--platform' 'linux/amd64' 'ghcr.io/a/b:1'"},
		"inspect":      {"docker image inspect --format '{{.Id}}|{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}|{{.Os}}/{{.Architecture}}|{{.Size}}' 'localhost:5000/team/app:1.2' 2>/dev/null || true"},
		"prepare":      {"docker volume create coolify-grype-db", "--network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges --read-only", "chown -h 65534:65534 /db/tmp"},
		"usage":        {"coolify-scan-exit disk-db 0", "coolify-scan-exit disk-sboms 0"},
		"cleanup":      {"rm -rf '" + work + "' || true", "-name '*.json.tmp-*' -mmin +60 -delete"},
		"delete":       {"rm -rf '/data/coolify/image-scans' || true", "docker volume rm -f coolify-grype-db >/dev/null 2>&1 || true"},
		"sboms":        {"rm -f '/data/coolify/image-scans/sboms/" + name + ".json'; echo \"coolify-scan-exit sbom-delete $?\""},
		"running":      {`{"id":{{json .Image}},"ref":{{json .Config.Image}},"labels":{{json .Config.Labels}}}`},
	} {
		lines := []string{}
		for _, line := range lists[list] {
			lines = append(lines, script(line))
		}
		for _, want := range wants {
			if !strings.Contains(strings.Join(lines, "\n"), want) {
				t.Error(list, "misses", want)
			}
		}
	}
	if strings.Contains(strings.Join(lists["tags"], ""), "/auth") || strings.Contains(strings.Join(lists["match"], ""), "wont-fix") {
		t.Error("login or host filter where it does not belong")
	}
}

// With sudo each script stays one command, and a login never becomes an argument of sudo, which would log it.
func TestCommandsWithSudo(t *testing.T) {
	c := testCommands(t, nil, Fields{"user": "ubuntu"})
	secret := base64.StdEncoding.EncodeToString([]byte(`{"auths":{"ghcr.io":{"auth":"dXNlcjp0b2tlbg=="}}}`))
	for name, lines := range allLists(t, c) {
		for i, line := range remote.Sudo(lines, "ubuntu") {
			if at := strings.Index(line, secret); strings.Contains(line, "sudo sudo") || at >= 0 && strings.Index(line, "sudo") < at {
				t.Error(name, line)
			}
			if strings.HasPrefix(lines[i], "sh -c ") && line != "sudo "+lines[i] {
				t.Error(name, line)
			}
			if strings.HasPrefix(lines[i], "if ") && !regexp.MustCompile(`^if sudo (DOCKER_CONTEXT=default DOCKER_CONFIG="\$\(.+\)" )?(timeout -k 10 \d+ docker|docker image inspect) .*\$\?"; fi$`).MatchString(line) {
				t.Error(name, line)
			}
		}
	}
	ref, _ := ParseRef("ghcr.io/a/b:1")
	if got := remote.Sudo(c.pull(ref), "ubuntu")[1]; got != `if sudo DOCKER_CONTEXT=default DOCKER_CONFIG="$(sudo find "$HOME/.docker/config.json" -maxdepth 0 -exec dirname {} \; 2>/dev/null)" timeout -k 10 600 docker pull 'ghcr.io/a/b:1' >/dev/null 2>&1; then echo 'coolify-scan-exit pull 0'; else echo "coolify-scan-exit pull $?"; fi` {
		t.Error(got)
	}
}

func TestCommandInput(t *testing.T) {
	c := testCommands(t, nil, nil)
	for _, tc := range []struct {
		auth, ref string
		ok        bool
	}{
		{login(`{"auths":{"ghcr.io":{"auth":"eA=="}}}`), "ghcr.io/a/b:1", true},
		{login(`{"auths":{"https://ghcr.io":{"auth":"eA=="}}}`), "ghcr.io/a/b:1", true},
		{login(`{"auths":{"https://index.docker.io/v1/":{"auth":"eA=="}}}`), "nginx", true},
		{login(`{"auths":{"registry-1.docker.io":{"auth":"eA=="}}}`), "nginx", true},
		{login(`{"auths":{"ghcr.io":{"auth":"eA=="}}}`), "nginx", false},
		{login(`{"auths":{"ghcr.io.evil.com":{"auth":"eA=="}}}`), "ghcr.io/a/b", false},
		{login(`{"auths":{"localhost:5001":{"auth":"eA=="}}}`), "localhost:5000/app", false},
		{login(`{"auths":{"a.io":{"auth":"x"},"b.io":{"auth":"y"}}}`), "a.io/app", false},
		{login(`{"auths":{"a.io":{"auth":"x"}},"credsStore":"desktop"}`), "a.io/app", false},
		{"abc'; id; '", "nginx", false},
	} {
		ref, _ := ParseRef(tc.ref)
		if _, err := c.tags(ref, tc.auth); (err == nil) != tc.ok {
			t.Error(tc, err)
		}
	}
	ref, _ := ParseRef("nginx")
	for _, bad := range [][2]string{{"linux/amd64;id", "c1"}, {"linux/amd64", "x;id"}, {"linux", "c1"}, {"linux/amd64", "../x"}} {
		if _, err := c.sbomOfRegistry(ref, bad[0], bad[1], ""); err == nil {
			t.Error(bad)
		}
	}
	for _, run := range []func(){func() { c.deleteSBOMs([]string{"sha256:../../etc/passwd"}) }, func() { newCommands(nil, nil, "a;rm -rf /") }} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("accepted")
				}
			}()
			run()
		}()
	}
}

func TestReadOutput(t *testing.T) {
	o := read("coolify-scan-exit save 0\r\ncoolify-scan-oom grype\ncoolify-scan-tls tags\ncoolify-scan-exit grype 137 12\ncoolify-scan-payload\ncoolify-scan-exit grype 0 9\ncoolify-scan-oom packages\n{}")
	if len(o.codes) != 2 || o.codes["grype"] != 137 || o.sizes["grype"] != 12 || !o.oom["grype"] || o.oom["packages"] || !o.tls["tags"] || !strings.HasPrefix(o.payload, "coolify-scan-exit grype 0 9\n") {
		t.Error(o)
	}
	o = output{sizes: map[string]int{"grype": outputLimit + 1}, payload: "{1}\n{2}\n{3"}
	if text, cut := o.text("grype"); !cut || text != "{1}\n{2}" {
		t.Error(text)
	}
}

// localScript runs a script of a list on this computer, with a program in the place of docker run.
func localScript(t *testing.T, lines []string, marker, program string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tool"), []byte("#!/bin/sh\n"+program), 0o755)
	i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, marker) })
	text := regexp.MustCompile(`timeout -k 10 \d+ docker run .*?( 2>/dev/null; echo| > )`).ReplaceAllString(script(lines[i]), dir+"/tool$1")
	text = strings.ReplaceAll(text, "/data/coolify/image-scans/tmp-"+testRun, dir)
	out, _ := exec.Command("sh", "-c", text).Output()
	return string(out), dir
}

func TestHostFilter(t *testing.T) {
	c := testCommands(t, nil, nil)
	lines := []string{
		`{"eol":null}`,
		`{"fix":"fixed","fixv":["3.0.15-1"],"id":"CVE-1","pkg":"libssl3","ver":"3.0.14-1"}`,
		`{"fix":"fixed","fixv":["3.0.15-1"],"id":"CVE-1","pkg":"openssl","ver":"3.0.14-1"}`,
		`{"fix":"fixed","fixv":["3.0.15-1"],"id":"CVE-1","pkg":"openssl","ver":"3.0.14-1"}`,
		`{"fix":"not-fixed","fixv":[],"id":"CVE-2","pkg":"linux-headers-6.1.0-18-common","ver":"6.1.76-1"}`,
		`{"fix":"not-fixed","fixv":[],"id":"CVE-2","pkg":"linux-image-6.1.0-18-amd64","ver":"6.1.76-1"}`,
		`{"fix":"fixed","fixv":["6.2"],"id":"CVE-2","pkg":"linux-libc-dev","ver":"6.1.76-1"}`,
		`{"fix":"wont-fix","fixv":[],"id":"CVE-4","pkg":"linux-image","ver":"6.1"}`,
		`{"fix":"not-fixed","fixv":[],"id":"CVE-2","pkg":"linux-image","ver":"6.0"}`,
		`{"fix":"not-fixed","fixv":[],"id":"CVE-3","pkg":"kernelshark","ver":"5.14.0-503.el9"}`,
	}
	want := strings.Join([]string{lines[0], lines[1], lines[2], lines[5], lines[6], lines[8], lines[9]}, "\n") + "\n"
	program := "cat <<'END'\n" + strings.Join(lines, "\n") + "\nEND\n"
	for code, exit := range map[string]string{"0": "", "2": "exit 2\n"} {
		out, dir := localScript(t, c.match(hostSBOM), "coolify-scan-exit grype", program+exit)
		kept, _ := os.ReadFile(filepath.Join(dir, "out"))
		if string(kept) != want || !strings.Contains(out, "coolify-scan-exit grype "+code+" ") {
			t.Errorf("%s\n%s", out, kept)
		}
	}
}

func TestCertificates(t *testing.T) {
	c := testCommands(t, nil, nil)
	ref, _ := ParseRef("registry.example.com:5050/group/api")
	lines, _ := c.tags(ref, "")
	for message, want := range map[string]bool{"tls: failed to verify certificate: x509: signed by unknown authority": true, "unauthorized: authentication required": false} {
		out, _ := localScript(t, lines, "coolify-scan-exit tags", "echo '"+message+"' >&2\nexit 1\n")
		if o := read(out); o.codes["tags"] != 1 || o.tls["tags"] != want {
			t.Error(message, out)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "rhel.crt"), []byte("bundle"), 0o600)
	i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "/ca/host.pem") })
	text := strings.NewReplacer("/data/coolify/image-scans/tmp-"+testRun, dir, "/etc/ssl/certs/ca-certificates.crt", dir+"/debian.crt", "/etc/pki/tls/certs/ca-bundle.crt", dir+"/rhel.crt").Replace(script(lines[i]))
	if err := exec.Command("sh", "-c", text).Run(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "ca/host.pem")); string(got) != "bundle" {
		t.Error("no certificates")
	}
}
