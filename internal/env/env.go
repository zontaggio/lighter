// Package env gives the values of environment variables: shared references, secret managers, and the escaping for the
// files that Docker reads.
package env

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/integration"
	"github.com/zontaggio/jangada/internal/store"
)

var (
	reference = regexp.MustCompile(`\{\{\s*(\w+)\.([^{}\s]+)\s*\}\}`)
	secret    = regexp.MustCompile(`\{\{\s*vault\.([A-Za-z0-9_]+)\s*\}\}`)
	types     = []string{"team", "project", "environment", "server"}
)

// Ref is a reference to a shared variable, such as {{team.KEY}}.
type Ref struct{ Text, Type, Key string }

func Refs(value string) []Ref {
	if !strings.Contains(value, "{{") {
		return nil
	}
	var refs []Ref
	for _, m := range reference.FindAllStringSubmatch(value, -1) {
		if slices.Contains(types, m[1]) {
			refs = append(refs, Ref{m[0], m[1], m[2]})
		}
	}
	return refs
}

// Env resolves the variables of one resource. Make a new one for each operation: it keeps what it has read.
type Env struct {
	DB       *store.DB
	Resource *store.Row // application, service, or database
	Server   *store.Row // the server that the resource runs on; a deployment to another server changes it

	// Fetch asks the secret manager of the resource for its values.
	Fetch func(link *store.Row) (map[string]string, error)

	shared  map[string]*store.Row
	ids     map[string]int64
	link    *store.Row
	linked  bool
	secrets map[string]string
	exact   map[string]bool
}

// StoredInCompose lists the variables whose stored value a Compose file used before exact escaping. The package that
// parses Compose files sets it. It only matters for variables that were imported from an old Coolify.
var StoredInCompose = func(compose string) []string { return nil }

func New(db *store.DB, resource *store.Row) *Env {
	e := &Env{DB: db, Resource: resource, Server: app.ServerOf(db, resource)}
	e.Fetch = func(link *store.Row) (map[string]string, error) { return integration.FetchSecrets(db, link) }
	return e
}

// IDs returns the team, project, environment, and server of the resource, by type of shared variable.
func (e *Env) IDs() map[string]int64 {
	if e.ids == nil {
		e.ids = map[string]int64{}
		if environment := e.DB.Find("environments", e.Resource.Get("environment_id")); environment != nil {
			e.ids["environment"] = environment.ID()
			if project := e.DB.Find("projects", environment.Get("project_id")); project != nil {
				e.ids["project"], e.ids["team"] = project.ID(), project.Int("team_id")
			}
		}
	}
	ids := maps.Clone(e.ids)
	if e.Server != nil {
		ids["server"] = e.Server.ID()
	}
	return ids
}

// Shared returns the shared variable of the reference, or nil.
func (e *Env) Shared(r Ref) *store.Row {
	if e.shared != nil {
		return e.shared[r.Type+"."+r.Key]
	}
	ids := e.IDs()
	id, ok := ids[r.Type]
	if !ok {
		return nil
	}
	return e.DB.One("shared_environment_variables", "type = ? AND key = ? AND team_id = ? AND "+r.Type+"_id = ?", r.Type, r.Key, ids["team"], id)
}

// Resolve replaces the references to shared variables. With may, only those that pass it.
func (e *Env) Resolve(value string, may func(shared *store.Row) bool) string {
	value = app.EdgeBreaks(value)
	for _, r := range Refs(value) {
		if s := e.Shared(r); s != nil && (may == nil || may(s)) {
			value = strings.ReplaceAll(value, r.Text, s.Str("value"))
		}
	}
	return value
}

// Local returns the value with shared variables but without secrets of a secret manager. The second result is false
// for a variable without a value.
func (e *Env) Local(v *store.Row) (string, bool) {
	if v.Null("value") {
		return "", false
	}
	return e.Resolve(v.Str("value"), nil), true
}

// SameValue compares preview and production values after resolving shared references.
func (e *Env) SameValue(a, b *store.Row) bool {
	x, _ := e.Local(a)
	y, _ := e.Local(b)
	return x == y
}

// Real returns the value as API answers and the interface show it, or nil. A nil actor sees every shared variable;
// others see those that they can read and that are not locked.
func (e *Env) Real(v *store.Row, everything bool, actor *access.Actor) any {
	if v.Null("value") {
		return nil
	}
	var may func(*store.Row) bool
	if !everything {
		may = func(s *store.Row) bool {
			return !s.Bool("is_shown_once") && actor != nil && actor.Allow("viewSensitive", s)
		}
	}
	value := e.Resolve(v.Str("value"), may)
	if !v.Bool("uses_legacy_escaping") || e.Exact(v) {
		return value
	}
	return legacy(v, value)
}

// Value returns the value that the container gets, with secrets from the secret manager.
func (e *Env) Value(v *store.Row) (string, bool, error) {
	value, ok := e.Local(v)
	if !ok || !e.remote(v, value) {
		return value, ok, nil
	}
	secrets, err := e.Secrets()
	if err != nil {
		return "", false, err
	}
	value, missing := resolveSecrets(value, secrets)
	if missing != nil {
		return "", false, fmt.Errorf("Missing secret keys: %s (referenced by %s).", strings.Join(missing, ", "), v.Str("key"))
	}
	return value, true, nil
}

func resolveSecrets(value string, secrets map[string]string) (string, []string) {
	var missing []string
	value = secret.ReplaceAllStringFunc(value, func(m string) string {
		key := secret.FindStringSubmatch(m)[1]
		s, ok := secrets[key]
		if !ok {
			if !slices.Contains(missing, key) {
				missing = append(missing, key)
			}
			return m
		}
		return s
	})
	return value, missing
}

// HasSecretRef tells whether the text has a reference such as {{vault.KEY}}.
func HasSecretRef(value string) bool { return secret.MatchString(value) }

// Remote tells whether the value comes from the secret manager.
func (e *Env) Remote(v *store.Row) bool { value, _ := e.Local(v); return e.remote(v, value) }

// Without a source, a literal keeps "{{vault.KEY}}" as text. Other references fail.
func (e *Env) remote(v *store.Row, value string) bool {
	return HasSecretRef(value) && (!v.Bool("is_literal") || e.Link() != nil)
}

func (e *Env) Link() *store.Row {
	if !e.linked {
		e.linked = true
		e.link = e.DB.One("secret_manager_links", "resourceable_type = ? AND resourceable_id = ?", app.Class(e.Resource.T.Name), e.Resource.ID())
	}
	return e.link
}

// Secrets returns the values of the secret manager. It asks once.
func (e *Env) Secrets() (map[string]string, error) {
	if e.secrets != nil {
		return e.secrets, nil
	}
	if e.Link() == nil {
		return nil, fmt.Errorf("Environment variables reference remote secrets, but no secret manager source is configured.")
	}
	s, err := e.Fetch(e.link)
	if err != nil {
		return nil, fmt.Errorf("Could not fetch remote secrets: %w", err)
	}
	if s == nil {
		s = map[string]string{}
	}
	e.secrets = s
	return s, nil
}

// Fetched returns the secrets that were read so far, to hide them in logs.
func (e *Env) Fetched() map[string]string { return e.secrets }

// Check resolves every variable, so that a missing secret stops an operation before it stops the running resource.
func (e *Env) Check(vars []*store.Row) error {
	for _, v := range vars {
		if _, _, err := e.Value(v); err != nil {
			return err
		}
	}
	return nil
}

func isJSON(s string) bool {
	return (strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")) && json.Valid([]byte(s))
}

func quoted(v *store.Row) bool { return v.Bool("is_literal") || v.Bool("is_multiline") }

// Interpolates tells whether Docker Compose may replace $VAR in the value.
func (e *Env) Interpolates(v *store.Row, value string) bool {
	return !isJSON(strings.TrimLeft(value, " \t\n\r\x00\x0b")) && !quoted(v) && !e.Remote(v)
}

// Exact tells whether the container gets exactly the saved value. Variables saved before exact escaping keep the old
// escaping, so an upgrade does not change what a container gets, except where the old line was broken.
func (e *Env) Exact(v *store.Row) bool {
	raw := v.Str("value")
	if !v.Bool("uses_legacy_escaping") || !strings.Contains(raw, "\n") && raw != strings.Trim(raw, " \t\n\r\x00\x0b") {
		return true
	}
	t := e.Resource.T.Name
	if t != "services" && t != "applications" {
		return false
	}
	if value, ok := e.Local(v); ok {
		switch {
		case isJSON(value):
			if strings.Contains(value, "\n") {
				return true
			}
		case quoted(v):
			if strings.Contains(value, "'") {
				return true
			}
		case strings.Contains(strings.TrimRight(value, " \t\n\r\x00\x0b"), "\n"):
			return true
		}
	}
	if t == "applications" {
		s := e.DB.One("application_settings", "application_id = ?", e.Resource.ID())
		if e.Resource.Str("build_pack") != "dockercompose" || s != nil && s.Bool("is_raw_compose_deployment_enabled") {
			return false
		}
	}
	if e.exact == nil {
		e.exact = map[string]bool{}
		for _, key := range StoredInCompose(e.Resource.Str("docker_compose_raw")) {
			e.exact[key] = true
		}
	}
	return e.exact[v.Str("key")]
}

var oldEscapes = strings.NewReplacer(`\`, `\\`, "\r", `\r`, "\t", `\t`, "\x00", `\0`, `"`, `\"`, "'", `\'`)

// Escape is the escaping of plain values before exact escaping.
func Escape(value string) string { return oldEscapes.Replace(value) }

func legacy(v *store.Row, value string) string {
	switch {
	case isJSON(value):
		return value
	case quoted(v):
		return "'" + value + "'"
	}
	return Escape(value)
}

func dollars(s string) string { return strings.ReplaceAll(s, "$", "$$") }

// Bash quotes a value for a file that a shell sources.
func Bash(value string) string { return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'" }

// Dotenv quotes a value for a file that Docker Compose reads.
func Dotenv(value string, interpolate bool) string {
	value = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
	if !interpolate {
		value = strings.ReplaceAll(value, "$", `\$`)
	}
	return `"` + value + `"`
}

// ForDotenv returns the value for a line of the .env file of a service.
func (e *Env) ForDotenv(v *store.Row) (string, bool, error) {
	value, ok, err := e.Value(v)
	switch {
	case !ok || err != nil:
		return "", false, err
	case e.Remote(v):
		if !strings.Contains(value, "'") && !strings.HasSuffix(value, `\`) {
			return "'" + value + "'", true, nil
		}
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$").Replace(value) + `"`, true, nil
	case e.Exact(v):
		return Dotenv(value, e.Interpolates(v, value)), true, nil
	}
	return legacy(v, value), true, nil
}

// ForCompose returns the value for an environment entry of a generated Compose file.
func (e *Env) ForCompose(v *store.Row) (string, bool, error) {
	value, ok, err := e.Value(v)
	if !ok || err != nil {
		return "", false, err
	}
	return e.Compose(v, value), true, nil
}

// Compose formats a resolved value for an environment entry of a generated Compose file.
func (e *Env) Compose(v *store.Row, value string) string {
	switch {
	case e.Remote(v):
		return dollars(value)
	case !e.Exact(v):
		return legacy(v, value)
	case e.Interpolates(v, value):
		return value
	}
	return dollars(value)
}

// Command formats a resolved value for a command or a health check in a generated Compose file.
func (e *Env) Command(v *store.Row, value string) string {
	if e.Remote(v) {
		return dollars(value)
	}
	if !e.Exact(v) {
		return value
	}
	t := e.Resource.T.Name
	if v.Str("key") == "REDIS_PASSWORD" && (t == "standalone_redis" || t == "standalone_keydbs" || t == "standalone_dragonflies") || !e.Interpolates(v, value) {
		return dollars(value)
	}
	return value
}

// Register checks references when a user saves a variable.
func Register(a *app.App) {
	a.DB.On("environment_variables", forgetCompose)
	a.DB.On("shared_environment_variables", forgetCompose)
	a.DB.On("environment_variables", func(d *store.DB, e store.Event, r *store.Row) {
		if e == store.Saving && r.Dirty("value") {
			Authorize(d, app.Morph(d, r, "resourceable"), store.String(r.Original("value")), r.Str("value"), "value")
		}
	})
}

// A background checkout has no user to authorize new shared references.
// Compare decoded values too, since YAML escapes may hide either brace.
func CheckCompose(db *store.DB, resource *store.Row, before, after string, automatic bool) error {
	refs := func(raw string) []Ref {
		var root yaml.Node
		if yaml.Unmarshal([]byte(raw), &root) != nil {
			return Refs(raw)
		}
		var result []Ref
		var walk func(*yaml.Node)
		walk = func(n *yaml.Node) {
			if n.Kind == yaml.ScalarNode {
				result = append(result, Refs(n.Value)...)
			}
			for _, child := range n.Content {
				walk(child)
			}
		}
		walk(&root)
		return result
	}
	existing := map[[2]string]bool{}
	for _, ref := range refs(before) {
		existing[[2]string{ref.Type, ref.Key}] = true
	}
	by, _ := db.By.(*app.By)
	for _, ref := range refs(after) {
		key := [2]string{ref.Type, ref.Key}
		if existing[key] {
			continue
		}
		existing[key] = true
		if automatic || by == nil || by.Actor == nil || by.Actor.User == nil {
			return fmt.Errorf("The Docker Compose file adds a reference to the shared variable %s.%s. Load the file manually to authorize it.", ref.Type, ref.Key)
		}
		if why := New(db, resource).deny(by.Actor, ref); why != "" {
			return fmt.Errorf("%s", why)
		}
	}
	return nil
}

// Authorize stops a user who adds a reference to a shared variable that they cannot read, because the resource gets
// its value. References that were there before stay. Jobs have no user and pass.
func Authorize(db *store.DB, resource *store.Row, before, after, field string) {
	by, _ := db.By.(*app.By)
	if resource == nil || by == nil || by.Actor == nil || by.Actor.User == nil {
		return
	}
	e := New(db, resource)
	for _, r := range Refs(after) {
		if slices.ContainsFunc(Refs(before), func(old Ref) bool { return old.Type == r.Type && old.Key == r.Key }) {
			continue
		}
		if why := e.deny(by.Actor, r); why != "" {
			panic(app.Invalid(field, why))
		}
	}
}

func (e *Env) deny(actor *access.Actor, r Ref) string {
	ids := e.IDs()
	team, ok := ids["team"]
	name := r.Type + "." + r.Key
	// The policy looks at the scope, so a variable that does not exist yet is checked like one that does.
	scope := e.DB.New("shared_environment_variables", map[string]any{"type": r.Type, "team_id": team, "project_id": ids["project"], "environment_id": ids["environment"]})
	if ok && actor.Allow("viewSensitive", scope) {
		return ""
	}
	if ok && (r.Type == "team" || r.Type == "server") && actor.Token != nil && !actor.Token.Null("scopes") && actor.Admin(team) {
		return "This API token is limited to selected projects, environments, or resources, so it cannot reference the " + r.Type + " shared variable " + name + ". Use a token for the whole team."
	}
	return "You cannot reference the shared variable " + name + ", because you cannot read its value."
}

// A rendered Compose file may contain the old value, which redaction can no longer recognize.
// Save services through their model so legacy routing ports survive the next parse.
func forgetCompose(d *store.DB, event store.Event, v *store.Row) {
	if !v.Bool("is_shown_once") || event != store.Deleting && (event != store.Updated || !v.Dirty("key", "value", "is_shown_once")) {
		return
	}
	clear := func(table, where string, args ...any) {
		where = "docker_compose IS NOT NULL AND (" + where + ")"
		switch table {
		case "applications":
			d.Exec("UPDATE applications SET docker_compose=NULL WHERE "+where, args...)
		case "services":
			for _, r := range d.All(table, where, args...) {
				d.Update(r, map[string]any{"docker_compose": nil})
			}
		}
	}
	if v.T.Name == "environment_variables" {
		clear(app.TableOf(v.Str("resourceable_type")), "id=?", v.Int("resourceable_id"))
		return
	}
	for _, table := range []string{"applications", "services"} {
		switch v.Str("type") {
		case "server":
			if table == "services" {
				clear(table, "server_id=?", v.Get("server_id"))
				continue
			}
			for _, kind := range []string{"standalone_dockers", "swarm_dockers"} {
				clear(table, "destination_type=? AND destination_id IN (SELECT id FROM "+kind+" WHERE server_id=?)", app.Class(kind), v.Get("server_id"))
			}
		case "environment":
			clear(table, "environment_id=?", v.Get("environment_id"))
		case "project":
			clear(table, "environment_id IN (SELECT id FROM environments WHERE project_id=?)", v.Get("project_id"))
		case "team":
			clear(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?)", v.Get("team_id"))
		}
	}
}

// Ordered returns the variables in the order used by the editor and deployment files.
func Ordered(d *store.DB, r *store.Row, preview bool) []*store.Row {
	order := `"order",id`
	if r.T.Name == "applications" && d.Exists("application_settings", "application_id = ? AND is_env_sorting_enabled = 1", r.ID()) {
		order = "key"
	}
	return d.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = ? ORDER BY "+order, app.Class(r.T.Name), r.ID(), preview)
}

// Only expand ordinary shell parameters and Compose-style alternatives.
// Other braced operators can evaluate their operands as shell expressions.
const bashName = `[a-zA-Z_][a-zA-Z_0-9]*`

var bashReference = regexp.MustCompile(`^\$(?:[a-zA-Z_0-9]|\{` + bashName + `(?::?[-+?](?:[^\\'"$\x60{}<>]|\$[a-zA-Z_0-9]|\$\{` + bashName + `\})*)?\})`)

func BashExpanded(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i, c := range value {
		if c == '\\' || c == '"' || c == '\x60' || c == '$' && !bashReference.MatchString(value[i:]) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	b.WriteByte('"')
	return b.String()
}
