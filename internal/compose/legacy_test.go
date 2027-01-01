package compose

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
)

// Recorded by running parse() in the official image on the same stack with
// compose_parsing_version forced after creation. Only IDs and timestamps vary.
func TestLegacyCompose(t *testing.T) {
	const source = `services:
  web:
    image: nginx
    environment:
      - VAR=test
      - TOKEN=${TOKEN:-hello}
    volumes:
      - data:/var/data
      - ./foo:/bar
`
	f, err := os.Open("testdata/legacy.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var expected map[string]any
	if err := json.NewDecoder(z).Decode(&expected); err != nil || len(expected) != 8 {
		t.Fatal(err, len(expected))
	}
	stamp := regexp.MustCompile(`[0-9]{8}[tT][0-9]{6}`)
	for key, want := range expected {
		t.Run(key, func(t *testing.T) {
			db := apptest.New(t).DB
			host := db.Find("servers", 0)
			db.Update(host, map[string]any{"ip": "host"})
			db.Update(app.SettingsOf(db, host), map[string]any{"generate_exact_labels": false})
			proj := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
			e := db.One("environments", "project_id=?", proj.ID())
			table, version := key[:len(key)-1], key[len(key)-1:]
			data := map[string]any{"name": version, "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": source}
			uuid := "referenceservice00000001"
			if table == "applications" {
				data["git_branch"], data["git_repository"], data["build_pack"] = "main", "", "dockercompose"
				uuid = "referenceapplication0001"
			} else {
				data["server_id"] = 0
				data["service_type"] = version
			}
			r := db.Create(table, data)
			db.Update(r, map[string]any{"compose_parsing_version": version, "uuid": uuid})
			m, err := Parse(db, r, 0)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(m)
			text := stamp.ReplaceAllString(string(b), "STAMP")
			if table == "services" {
				part := db.One("service_applications", "service_id=?", r.ID())
				text = strings.ReplaceAll(text, part.UUID(), "part-web")
			}
			var got any
			if err := json.Unmarshal([]byte(text), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("got %s want %v", text, want)
			}
		})
	}
}
