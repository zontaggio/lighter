package app

import (
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

var oauthProviders = []string{"azure", "bitbucket", "clerk", "discord", "github", "gitlab", "google", "oidc", "authentik", "infomaniak", "zitadel"}

// seed creates the rows that every instance has. It runs at each start and only adds what is missing.
func (a *App) seed() {
	err := a.DB.Tx(func(d *store.DB) error {
		if d.Find("instance_settings", 0) == nil {
			d.Create("instance_settings", map[string]any{"id": 0, "auto_update_frequency": randomMinute()})
		}
		if d.Find("teams", 0) == nil {
			d.Create("teams", map[string]any{"id": 0, "name": "Root Team", "description": "The root team", "personal_team": true, "show_boarding": true})
		}
		if d.Find("github_apps", 0) == nil {
			d.Create("github_apps", map[string]any{"id": 0, "name": "Public GitHub", "api_url": "https://api.github.com", "html_url": "https://github.com", "is_public": true, "team_id": 0})
		}
		if d.Find("gitlab_apps", 0) == nil {
			d.Create("gitlab_apps", map[string]any{"id": 0, "name": "Public GitLab", "api_url": "https://gitlab.com/api/v4", "html_url": "https://gitlab.com", "is_public": true, "team_id": 0})
		}
		for _, p := range oauthProviders {
			if !d.Exists("oauth_settings", "provider = ?", p) {
				d.Create("oauth_settings", map[string]any{"provider": p, "allow_registration": p == "oidc", "require_email_verified": p != "authentik"})
			}
		}
		a.seedLocalhost(d)
		if url := os.Getenv("DEV_SENTINEL_URL"); os.Getenv("APP_ENV") == "local" && url != "" {
			d.Exec("UPDATE server_settings SET sentinel_custom_url=?", url)
		}
		a.seedRootUser(d)
		return nil
	})
	if err != nil {
		panic(err)
	}
	for _, k := range a.DB.All("private_keys", "1") {
		if err := a.StoreKey(k); err != nil {
			slog.Error("restore SSH key", "error", err)
		}
	}
}

// seedLocalhost registers the machine of the instance with the key that the install script made.
func (a *App) seedLocalhost(d *store.DB) {
	user := "root"
	if d.Find("private_keys", 0) == nil {
		found, _ := filepath.Glob(filepath.Join(a.DataDir, "ssh", "keys", "id.*@host.docker.internal"))
		if len(found) == 0 {
			slog.Warn("no SSH key for this machine: put it in ssh/keys/id.root@host.docker.internal to manage it as a server")
			return
		}
		key, err := os.ReadFile(found[0])
		if err != nil {
			slog.Error("read the SSH key of this machine", "error", err)
			return
		}
		user = strings.TrimSuffix(strings.TrimPrefix(filepath.Base(found[0]), "id."), "@host.docker.internal")
		row := d.New("private_keys", map[string]any{"id": 0, "team_id": 0, "name": "localhost's key", "description": "The private key for the Jangada host machine (localhost).", "private_key": string(key)})
		d.Save(row.With("legacy", true))
	}
	if d.Find("servers", 0) == nil {
		d.Create("servers", map[string]any{"id": 0, "name": "localhost", "description": "This program runs on this server. Do not delete it.", "user": user,
			"ip": "host.docker.internal", "team_id": 0, "private_key_id": 0, "proxy": map[string]any{"type": "TRAEFIK", "status": "exited"}})
	}
	d.Update(d.One("server_settings", "server_id = 0"), map[string]any{"is_reachable": true, "is_usable": true})
}

var rootName = regexp.MustCompile(`^[\w\s-]+$`)

// RootAccount gives the account of the installer settings, if they have one, and what is wrong with it.
func RootAccount() (data map[string]any, problems []string) {
	email, password := os.Getenv("ROOT_USER_EMAIL"), os.Getenv("ROOT_USER_PASSWORD")
	if email == "" || password == "" {
		return nil, nil
	}
	data = map[string]any{"email": email, "username": env("ROOT_USERNAME", "Root User"), "password": password}
	errs := valid.Check(data, valid.Rules{"email": {"required", "email", "max:255"}, "username": {"required", "string", "min:3", "max:255", rootName}, "password": {"required", "string", valid.Func(StrongPassword)}})
	for _, field := range []string{"email", "username", "password"} {
		problems = append(problems, errs[field]...)
	}
	return data, problems
}

func (a *App) seedRootUser(d *store.DB) {
	data, problems := RootAccount()
	if data == nil || d.Find("users", 0) != nil {
		return
	}
	if len(problems) > 0 {
		slog.Error("Invalid Root User Environment Variables", "errors", "→ "+strings.Join(problems, " → "))
		return
	}
	d.Create("users", map[string]any{"id": 0, "name": data["username"], "email": data["email"], "password": HashPassword(data["password"].(string))})
	d.Update(d.Find("instance_settings", 0), map[string]any{"is_registration_enabled": false})
}

// StrongPassword is the rule for new passwords.
func StrongPassword(v any) []string {
	s, _ := v.(string)
	var errs []string
	has := func(f func(rune) bool) bool { return slices.ContainsFunc([]rune(s), f) }
	lower, upper := has(func(r rune) bool { return r >= 'a' && r <= 'z' }), has(func(r rune) bool { return r >= 'A' && r <= 'Z' })
	if len([]rune(s)) < 8 {
		errs = append(errs, "The password field must be at least 8 characters.")
	}
	if !lower || !upper {
		errs = append(errs, "The password field must contain at least one uppercase and one lowercase letter.")
	}
	if !lower && !upper {
		errs = append(errs, "The password field must contain at least one letter.")
	}
	if !has(func(r rune) bool { return r >= '0' && r <= '9' }) {
		errs = append(errs, "The password field must contain at least one number.")
	}
	if !has(func(r rune) bool { return strings.ContainsRune("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ", r) || r > 127 }) {
		errs = append(errs, "The password field must contain at least one symbol.")
	}
	return errs
}

// PasswordCost makes each guess of a password take a quarter of a second. Tests lower it.
var PasswordCost = 12

func HashPassword(password string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(password[:min(len(password), 72)]), PasswordCost)
	if err != nil {
		panic(err)
	}
	return string(h)
}

// CheckPassword accepts the hashes of Coolify, which start with $2y$.
func CheckPassword(hash, password string) bool {
	if rest, ok := strings.CutPrefix(hash, "$2y$"); ok {
		hash = "$2a$" + rest
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password[:min(len(password), 72)])) == nil
}
