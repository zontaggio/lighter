package compose

import (
	"crypto/md5"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/doc"
	"strings"
	"testing"
)

func TestTraefikNetworkLabels(t *testing.T) {
	for name, want := range map[string]string{"web_api.v2": "web-api-v2-39c2", "api.test": "api-test-9df9", "api-test": "api-test-f734"} {
		if got := serviceKey(name); got != want {
			t.Error(name, got)
		}
	}
	d := apptest.New(t).DB
	host := d.Find("servers", 0)
	r := d.New("services", map[string]any{"name": "demo"})
	opts := d.New("service_applications", map[string]any{"name": "web"})
	p := parser{db: d, server: host, service: true, r: r, options: r, settings: app.SettingsOf(d, host), domains: doc.New(), network: "private-net"}
	for _, name := range []string{"api.test", "api-test"} {
		for _, custom := range []string{"", "traefik.docker.network=other", "traefik.docker.network"} {
			svc := doc.New("image", "example")
			if custom != "" {
				svc.Set("labels", []any{custom})
			}
			got := strings.Join(p.labels(name, svc, "demo", "https://[2001:db8::2]:8000", opts), "\n")
			if strings.Contains(got, "traefik.docker.network=private-net") != (custom == "") || !strings.Contains(got, custom) || !strings.Contains(got, fmt.Sprintf("api-test-%.2x.rule=Host(`2001:db8::2`)", md5.Sum([]byte(name)))) {
				t.Fatal(got)
			}
		}
	}
}
