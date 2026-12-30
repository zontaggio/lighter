package deploy

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/doc"
)

func TestComposeBuildPaths(t *testing.T) {
	for _, v := range []struct {
		build any
		file  string
	}{
		{"services/api", "services/api/Dockerfile"}, {".", "./Dockerfile"}, {"..", "../Dockerfile"}, {"my app", "my app/Dockerfile"},
		{doc.New("context", "./api", "dockerfile", "docker/prod.Dockerfile"), "./api/docker/prod.Dockerfile"},
		{doc.New("dockerfile", "Dockerfile.prod"), "./Dockerfile.prod"},
		{doc.New("dockerfile", "/srv/app/Dockerfile"), "/srv/app/Dockerfile"},
		{"https://git.example/org/repo.git", ""}, {"git@github.com:org/demo.git", ""}, {"${APP_DIR:-.}", ""}, {"$(echo .)", ""},
		{doc.New("dockerfile", "${DOCKERFILE}"), ""}, {doc.New("dockerfile_inline", "FROM alpine"), ""},
		{"", ""}, {doc.New("context", []any{"nested"}), ""}, {42, ""},
	} {
		if got := composeDockerfile(v.build); got != v.file {
			t.Errorf("%v gave %q", v.build, got)
		}
	}
	for _, v := range []struct {
		base, context string
		outside       bool
	}{
		{"/", "..", true}, {"/", "../", true}, {"/", "../../", true}, {"/apps", "../..", true}, {"/", "./docker/../../", true},
		{"/", ".", false}, {"/", "services/api", false}, {"/apps/web", "..", false}, {"apps", "..", false}, {"/", "/srv/app", false},
		{"/", "https://example.org/app", false}, {"/", "${APP_DIR:-..}", false},
	} {
		for _, build := range []any{v.context, doc.New("context", v.context)} {
			err := checkBuildContexts(doc.New("api", doc.New("build", build)), v.base, "/docker/docker-compose.yml")
			if (err != nil) != v.outside || err != nil && !strings.Contains(err.Error(), "set Base Directory to "+strings.TrimRight(v.base, "/")+"/docker and Docker Compose Location to /docker-compose.yml") {
				t.Error(v, err)
			}
		}
	}
}

func TestComposeBuildLinks(t *testing.T) {
	root := t.TempDir()
	d := deployment{root: root + "/checkout", work: root + "/checkout/base"}
	for _, dir := range []string{d.work + "/app", d.root + "/docker", root + "/outside"} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"link": root + "/outside", "gone": root + "/missing", "inner": "../docker"} {
		if err := os.Symlink(target, d.work+"/"+link); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []struct{ p, want string }{
		{"./app", "inside"}, {".", "inside"}, {"./inner", "inside"}, {"./app/../../docker/x", "inside"}, {"./absent", "inside"},
		{"./link", "outside ./link"}, {"./gone", "outside ./gone"}, {"link/..", "outside link/.."}, {"absent/../link", "outside " + d.work + "/link"}, {"./app/../link", "outside ./app/../link"},
	} {
		out, err := exec.Command("sh", "-c", d.buildPathCommand([]string{v.p})).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != v.want {
			t.Error(v, err, string(out))
		}
	}
}

func TestComposeArgWarnings(t *testing.T) {
	keys := strings.Fields("A B C D E F G H I J K L M")
	keys = append(keys, "BAD NAME;id")
	for _, tc := range []struct {
		build  any
		reason string
	}{
		{"git@example.org:repo.git", "remote"}, {"https://example.org/repo", "remote"}, {"${DIR}", "variables"}, {doc.New("dockerfile", "${FILE}"), "variables"}, {doc.New("dockerfile_inline", "FROM alpine"), "inline"}, {doc.New("context", []any{"bad"}), "cannot inspect"},
	} {
		got := composeArgWarning("api", tc.build, keys)
		if !strings.Contains(got, tc.reason) || !strings.HasSuffix(got, "A, B, C, D, E, F, G, H, I, J and 3 more.") || strings.Contains(got, "BAD") {
			t.Error(got)
		}
	}
}
