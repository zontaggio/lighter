// Package app holds what every part of the product shares: the database, the settings of the instance,
// background jobs, live events, and the audit log.
package app

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// Version is the Coolify version whose behavior and API this build follows. Build is the version of the fork.
var (
	Version = "4.7.13"
	Build   = "dev"
)

type Config struct {
	DataDir                                            string // the database, SSH keys, and uploads
	BasePath                                           string // the directory of Coolify on managed servers
	AppKey                                             string
	URL                                                string
	Listen                                             string
	VersionsURL, ChangelogURL, UpdateURL, TemplatesURL string
	RegistryURL                                        string
	HelperImage                                        string
	HelperVersion                                      string
	HelperPinned                                       bool
	RealtimePort                                       string
	RateLimit                                          int
	FailedLimit                                        int
	HostKeys                                           string // what to do when the SSH host key of a server changed: warn, enforce, or off
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func ConfigFromEnv() Config {
	registry := env("REGISTRY_URL", "docker.io")
	mode := strings.ToLower(strings.TrimSpace(env("SSH_HOST_KEY_CHECKING", "warn")))
	if mode != "off" && mode != "enforce" && mode != "warn" {
		slog.Warn("Unknown SSH_HOST_KEY_CHECKING mode, using warn", "value", mode)
		mode = "warn"
	}
	return Config{
		VersionsURL: os.Getenv("VERSIONS_URL"), ChangelogURL: os.Getenv("CHANGELOG_URL"), UpdateURL: os.Getenv("UPDATE_URL"), TemplatesURL: os.Getenv("TEMPLATES_URL"),
		DataDir: env("DATA_DIR", "/data/lighter"), BasePath: env("BASE_CONFIG_PATH", "/data/coolify"), AppKey: os.Getenv("APP_KEY"), URL: os.Getenv("APP_URL"),
		Listen: env("LISTEN", ":8080"), RegistryURL: registry, HelperImage: env("HELPER_IMAGE", registry+"/coollabsio/coolify-helper"), HelperVersion: env("HELPER_VERSION", "1.0.19"), HelperPinned: os.Getenv("HELPER_VERSION") != "",
		RateLimit: int(store.ToInt(env("API_RATE_LIMIT", "200"))), FailedLimit: int(store.ToInt(env("API_FAILED_REQUEST_RATE_LIMIT", "30"))),
		HostKeys: mode,
	}
}

type App struct {
	KeyFiles sync.Mutex // serializes SSH key writes and removal
	Config
	DB              *store.DB
	Jobs            *Jobs
	Events          *Hub
	Limits          *Limiter
	Remote          remote.Runner
	HTTP            *http.Client // for calls to other services
	ValidateStorage func(context.Context, *App, *store.Row) error
	// ProjectIcon and SaveProjectIcon read and replace the picture of a project.
	ProjectIcon     func(project *store.Row) ([]byte, error)
	SaveProjectIcon func(project *store.Row, jpeg []byte) error
	ServerProgress  sync.Map // server checks, cached addresses and validation progress
	SentinelCache   sync.Map // server UUID to the cached Sentinel responses for this instance
	ImageScans      sync.Map // state of the image scanner by server or resource
	settings        atomic.Pointer[store.Row]

	// OpenShell starts a command with a terminal on a server.
	OpenShell func(ctx context.Context, server *store.Row, command string, columns, rows int) (remote.Shell, error)
	// DropConnection closes the open SSH connection of a server after its address or key changed.
	DropConnection func(server int64)
	// EndSessions signs the user out in every browser.
	EndSessions func(db *store.DB, user int64)
	// Answered sees each answer of the API. Tests count the routes that they reach with it.
	Answered func(method, path string, status int)
	// TokenFailing tells the team that requests with an API token fail all the time.
	TokenFailing func(token *store.Row, lastRequest string)
}

func (c Config) Database() string { return filepath.Join(c.DataDir, "lighter.db") }

// Adopt takes over the database of an installation from before 2027, when Lighter had the name Jangada. The rename is the last
// step, so that an interrupted start does all of it again.
func (c Config) Adopt() error {
	old := filepath.Join(c.DataDir, "jangada.db")
	if _, err := os.Lstat(c.Database()); err == nil {
		return nil
	}
	if _, err := os.Lstat(old); err != nil {
		return nil
	}
	db, err := store.Open(old, c.AppKey)
	if err != nil {
		return err
	}
	const dir = "/data/jangada/"
	db.Exec("UPDATE scheduled_database_backup_executions SET filename=?||substr(filename,?) WHERE filename LIKE ?", c.DataDir+"/", len(dir)+1, dir+"%")
	if err = db.Close(); err != nil { // this also empties the write-ahead log
		return err
	}
	return os.Rename(old, c.Database())
}

func New(c Config) (*App, error) {
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		return nil, err
	}
	a := &App{Config: c, DB: db, Events: NewHub(), Limits: NewLimiter(), HTTP: &http.Client{Timeout: 30 * time.Second}}
	db.Owner = a
	ssh := &remote.SSH{DB: db, HostKeys: c.HostKeys}
	a.Remote, a.OpenShell, a.DropConnection = ssh, ssh.Open, ssh.Drop
	a.Jobs = NewJobs(a)
	db.Exec("CREATE TABLE IF NOT EXISTS git_provider_keys (hosts TEXT PRIMARY KEY, lines TEXT NOT NULL)")
	db.Exec("CREATE TABLE IF NOT EXISTS transfer_webhooks (kind TEXT, uuid TEXT, seen_at INTEGER, PRIMARY KEY(kind,uuid))")
	db.Exec("CREATE TABLE IF NOT EXISTS image_scan_state (name TEXT PRIMARY KEY, value TEXT NOT NULL, until INTEGER NOT NULL)")
	db.On("instance_settings", func(_ *store.DB, _ store.Event, _ *store.Row) { a.settings.Store(nil) })
	a.hooks()
	a.seed()
	return a, nil
}

func (a *App) Close() { a.Jobs.Stop(); a.DB.Close() }

// Settings returns the settings of the instance. Do not change the row: use UpdateSettings.
func (a *App) Settings() *store.Row {
	if r := a.settings.Load(); r != nil {
		return r
	}
	r := a.DB.Find("instance_settings", 0)
	for i := range r.T.Cols { // decode once, so that readers in many goroutines change nothing
		r.Get(r.T.Cols[i].Name)
	}
	a.settings.Store(r)
	return r
}

func (a *App) UpdateSettings(values map[string]any) {
	a.DB.Update(a.DB.Find("instance_settings", 0), values)
	a.settings.Store(nil)
}

// Go runs f in the background and logs a panic instead of ending the process.
func Go(name string, f func()) {
	go func() {
		defer Recover(name)
		f()
	}()
}

func Recover(name string) {
	if e := recover(); e != nil {
		slog.Error("panic", "in", name, "error", e, "stack", stack())
	}
}

// StripTags removes HTML tags from names and descriptions.
func StripTags(s string) string {
	if !strings.Contains(s, "<") {
		return s
	}
	var b strings.Builder
	depth := false
	for i, r := range s {
		switch {
		case r == '<' && i+1 < len(s) && !strings.ContainsRune(" \t\n", rune(s[i+1])):
			depth = true
		case r == '>' && depth:
			depth = false
		case !depth:
			b.WriteRune(r)
		}
	}
	return b.String()
}
