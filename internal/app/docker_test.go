package app_test

import (
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDockerStop(t *testing.T) {
	db := apptest.New(t).DB
	server := db.Find("servers", 0)
	for raw, want := range map[string]string{"29.4.3": "29.4.3", "28.0": "28.0.0", "28.0.1-ce": "28.0.1", "29.4.3+azure": "29.4.3", "27.5.1": "27.5.1", "24.0.0": "24.0.0", "": "", "not-a-version": ""} {
		if app.DockerVersion(`{"Server":{"Version":"`+raw+`"}}`) != want {
			t.Error(raw)
		}
		db.Update(app.SettingsOf(db, server), map[string]any{"docker_version": raw})
		flag := "--time"
		if want >= "28" {
			flag = "--timeout"
		}
		if got := app.DockerStop(db, server, 30, "app-1"); got != "docker stop "+flag+"=30 app-1" {
			t.Error(got)
		}
	}
	for _, raw := range []string{`{"Client":{"Version":"29.4.3"}}`, "not-json"} {
		if app.DockerVersion(raw) != "" {
			t.Error(raw)
		}
	}
}

func TestDockerStopCallSites(t *testing.T) {
	hardcoded := regexp.MustCompile(`docker\s+(?:stop|restart)\s+--time\b`)
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(path)
		if hardcoded.Match(raw) {
			t.Error(path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
