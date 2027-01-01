package compose

import (
	"github.com/zontaggio/lighter/internal/doc"
	"reflect"
	"testing"
)

func TestRawLabels(t *testing.T) {
	required := []any{"coolify.managed=true", "coolify.applicationUuid=app", "coolify.type=application"}
	custom := append([]any{"example.description=demo"}, required...)
	for _, tc := range []struct{ input, want any }{
		{nil, required},
		{[]any{"example.description=demo", "coolify.managed=false", "coolify.type=service"}, custom},
		{doc.New("example.description", "demo"), doc.New("example.description", "demo", "coolify.managed", "true", "coolify.applicationUuid", "app", "coolify.type", "application")},
	} {
		svc := doc.New("image", "nginx", "labels", tc.input)
		m := doc.New("services", doc.New("web", svc))
		for range 2 {
			if _, err := PrepareRaw(m, "app", "/srv/app"); err != nil || !reflect.DeepEqual(svc.Get("labels"), tc.want) {
				t.Error(err, svc.Get("labels"))
			}
		}
	}
}

func TestRawVolumePaths(t *testing.T) {
	bind := func(s string) *doc.Map { return doc.New("source", s, "type", "bind", "target", "/data") }
	prepare := func(volumes ...any) ([]string, error) {
		m := doc.New("services", doc.New("web", doc.New("image", "nginx", "volumes", volumes)))
		return PrepareRaw(m, "app", "/srv/app")
	}
	for _, bad := range []string{" ", "\x00", "/tmp/a\nb", "/tmp/a\tb", "/tmp/a;b", "/tmp/a|b", "/tmp/a&b", "/tmp/a>b", "/tmp/a<b", "/tmp/`value`", "${DATA:/srv}", "${DATA:-$(value)}", "../../../outside"} {
		if paths, err := prepare("./data:/app", bind(bad)); err == nil || len(paths) > 0 {
			t.Error(bad, paths)
		}
	}
	if _, err := prepare("./a;b:/data"); err == nil {
		t.Fatal("unsafe short bind")
	}
	paths, err := prepare("appdata:/data", "./data/nested:/data", doc.New("source", "appdata", "type", "volume"), bind("/tmp"), bind("/var/run/docker.sock"), bind("${DATA}"), bind("${DATA}/dir"), bind("${DATA:-/srv}"), bind("/srv/data"), bind("-option"), bind("/tmp/it's"))
	if err != nil || !reflect.DeepEqual(paths, []string{"/srv/app/data/nested", "/srv/data", "-option", "/tmp/it's"}) {
		t.Fatal(paths, err)
	}
}
