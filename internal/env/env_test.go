package env

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
)

func TestRedactText(t *testing.T) {
	const R = Redacted
	for _, prefix := range strings.Fields("ghp_ gho_ ghu_ ghs_ ghr_ glpat- glcbt- glrt-") {
		if got := RedactText("Token: "+prefix+strings.Repeat("a", 36), nil, nil); got != "Token: "+R {
			t.Error(prefix, got)
		}
	}
	for _, scheme := range strings.Fields("ftp sftp ssh amqp ldap s3") {
		if got := RedactText(scheme+"://user:private@host/path", nil, nil); got != scheme+"://user:"+R+"@host/path" {
			t.Error(scheme, got)
		}
	}
	large := "before password=abc\n-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("secret-key-line\n", 70000) + "tail"
	if got := RedactText(large, nil, nil); got != "before password="+R+"\n"+R {
		t.Error("unterminated private key", len(got))
	}

	for _, user := range []string{"oauth2", "x-access-token"} {
		token := strings.Repeat("x", 40)
		v := RedactText("git clone https://"+user+":"+token+"@example.com/repo", nil, nil)
		if strings.Contains(v, token) || !strings.Contains(v, user+":") {
			t.Error("missing redaction")
		}
	}
	if strings.Contains(RedactText("Authorization: Bearer glpat-"+strings.Repeat("a", 20), nil, nil), "glpat-") {
		t.Error("GitLab token")
	}

	for _, c := range []struct {
		text, want    string
		known, locked []string
	}{
		{`coolify-secret-longer coolify-secret secret%20with%20spaces quote\"secret`, R + " " + R + " " + R + " " + R, []string{"coolify-secret", "coolify-secret-longer", "secret with spaces", `quote"secret`}, nil},
		{"mode=dev enabled=yes count=1", "mode=dev enabled=yes count=1", []string{"dev", "yes", "1"}, nil},
		{"https://oauth2:fixture@git.example", "https://oauth2:" + R + "@git.example", nil, nil},
		{"https://x-access-token:fixture@git.example", "https://x-access-token:" + R + "@git.example", nil, nil},
		{"Authorization: Bearer canary\nstatus=ok", "Authorization: " + R + "\nstatus=ok", nil, nil},
		{"\x1b[31mhttps://user:password@example.com\x1b[0m Bearer aaa.bbb.ccc", "https://user:" + R + "@example.com Bearer " + R, nil, nil},
		{"pin 4821 mode dev", "pin " + R + " mode dev", []string{"dev"}, []string{"4821"}},
		{`password="first second" PASSWORD='third fourth' next=1`, `password="` + R + `" PASSWORD='` + R + `' next=1`, nil, nil},
		{`smtp_password=hunter2 "db-password": "p w" max_tokens=100`, `smtp_password=` + R + ` "db-password": "` + R + `" max_tokens=100`, nil, nil},
		{`{"token": "abc", "password": "a\"b", "name": "demo"}`, `{"token": "` + R + `", "password": "` + R + `", "name": "demo"}`, nil, nil},
		{"{'secret': 'abc'}", "{'secret': '" + R + "'}", nil, nil},
		{"Failed to refresh token: Connection refused", "Failed to refresh token: Connection refused", nil, nil},
		{"PWD=/artifacts/abc", "PWD=/artifacts/abc", nil, nil},
		{`"token": abc123,`, `"token": ` + R + `,`, nil, nil},
		{"POSTGRES_PASSWORD: abc next", "POSTGRES_PASSWORD: " + R + " next", nil, nil},
		{"password: correcthorse\nnext", "password: " + R + "\nnext", nil, nil},
		{"Password: hunter2 was set", "Password: " + R + " was set", nil, nil},
		{"database ab_c cab 9ab", "database ab_c cab 9ab", nil, []string{"ab"}},
		{`password xy user=xy "xy" postgres://u:xy@host`, `password ` + R + ` user=` + R + ` "` + R + `" postgres://u:` + R + `@host`, nil, []string{"xy"}},
		{"éxyé xy", "éxyé " + R, nil, []string{"xy"}},
		{`p%40s p\"s\"q long-locked-value long-locked-value-2 inside-long-locked-valueX`, R + " " + R + " " + R + " " + R + " inside-" + R + "X", nil, []string{"p@s", `p"s"q`, "long-locked-value", "long-locked-value-2"}},
		{"docker build --build-arg 'COOLIFY_BUILD_SECRETS_HASH=abc123def' --build-arg 'COOLIFY_URL'", "docker build --build-arg 'COOLIFY_BUILD_SECRETS_HASH=" + R + "' --build-arg 'COOLIFY_URL'", nil, nil},
		{`export "DB_PASSWORD=first second" && next`, `export "DB_PASSWORD=` + R + `" && next`, nil, nil},
		{"AKIAIOSFODNN7EXAMPLE", R, nil, nil},
		{"aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_access_key=" + R, nil, nil},
		{`{"dsn":"postgres://app:pass:wo/rd@db:5432/app"}` + "\n" + `{"email":"user@example.com"}`, `{"dsn":"postgres://app:` + R + `@db:5432/app"}` + "\n" + `{"email":"` + R + `"}`, nil, nil},
		{"https://example.org/test/\nuser@example.com", "https://example.org/test/\n" + R, nil, nil},
		{"mail admin@example.com", "mail " + R, nil, nil},
		{"git clone https://x-access-token:abc@github.com/a/b", "git clone https://x-access-token:" + R + "@github.com/a/b", nil, nil},
		{"a\n-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("key\n", 9) + "-----END PRIVATE KEY-----\nb", "a\n" + R + "\nb", nil, nil},
		{"a\n-----BEGIN PRIVATE KEY-----\nkey\n", "a\n" + R, nil, nil},
		{"valid\xc3\x28\x00\x07\nnext", "valid?(\nnext", nil, nil},
	} {
		if got := RedactText(c.text, c.known, c.locked); got != c.want {
			t.Errorf("%q\n got %q\nwant %q", c.text, got, c.want)
		}
	}
}

func setup(t *testing.T) (*app.App, *store.Row) {
	t.Helper()
	a := apptest.New(t)
	project := a.DB.Create("projects", map[string]any{"name": "p", "team_id": 0})
	environment := a.DB.One("environments", "project_id = ?", project.ID())
	destination := a.DB.One("standalone_dockers", "server_id = 0")
	for _, v := range [][3]any{{"team", "KEY", "from team"}, {"project", "KEY", "from project"}, {"environment", "KEY", "from environment"}, {"server", "KEY", "from server"}, {"team", "LOCKED", "hidden"}} {
		row := map[string]any{"type": v[0], "key": v[1], "value": v[2], "team_id": 0, "is_shown_once": v[1] == "LOCKED"}
		switch v[0] {
		case "project":
			row["project_id"] = project.ID()
		case "environment":
			row["environment_id"] = environment.ID()
		case "server":
			row["server_id"] = 0
		}
		a.DB.Create("shared_environment_variables", row)
	}
	return a, a.DB.Create("standalone_postgresqls", map[string]any{"name": "db", "environment_id": environment.ID(), "destination_id": destination.ID(),
		"destination_type": app.Class("standalone_dockers"), "postgres_password": "p"})
}

func variable(a *app.App, r *store.Row, key, value string, more ...string) *store.Row {
	row := map[string]any{"key": key, "value": value, "resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID()}
	for _, m := range more {
		row[m] = true
	}
	return a.DB.Create("environment_variables", row)
}

func TestValues(t *testing.T) {
	a, db := setup(t)
	e := New(a.DB, db)
	e.Fetch = func(*store.Row) (map[string]string, error) {
		return map[string]string{"ONE": "$1'", "JSON": `{"password":"$ecret"}`, "ARRAY": `["value # not a comment"]`, "QUOTE": `{"password":"it's $ecret"}`}, nil
	}
	for _, value := range []string{"", "{{team.KE\u200bY}}", "{{team.KE\x00Y}}", "{{te\u200bam.KEY}}"} {
		if e.Resolve(value, nil) != value {
			t.Error("invalid reference expanded")
		}
	}
	real := func(value string) any { return e.Real(variable(a, db, store.RandomString(9, "ABC"), value), true, nil) }
	for value, want := range map[string]string{
		"{{team.KEY}}/{{ project.KEY }}": "from team/from project", "{{environment.KEY}} {{server.KEY}}": "from environment from server",
		"{{team.NOPE}} {{other.KEY}}": "{{team.NOPE}} {{other.KEY}}", "\nline\n": "line", "a\nb\n": "a\nb\n", " x ": " x ",
	} {
		if got := real(value); got != want {
			t.Errorf("%q gives %q, want %q", value, got, want)
		}
	}
	if got := e.Real(variable(a, db, "HIDDEN", "{{team.LOCKED}}"), false, nil); got != "{{team.LOCKED}}" {
		t.Errorf("a locked shared variable is shown: %q", got)
	}
	compose := func(v *store.Row) string {
		s, _, err := e.ForCompose(v)
		if err != nil {
			return err.Error()
		}
		return s
	}
	if got := compose(variable(a, db, "V0", "{{vault.ONE}}")); got != "Environment variables reference remote secrets, but no secret manager source is configured." {
		t.Error(got)
	}
	if got := compose(variable(a, db, "V1", "{{vault.ONE}}", "is_literal")); got != "{{vault.ONE}}" {
		t.Error("without a source a literal keeps the reference:", got)
	}
	token := a.DB.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "v", "token": "t", "capabilities": []any{}})
	a.DB.Create("secret_manager_links", map[string]any{"resourceable_type": app.Class(db.T.Name), "resourceable_id": db.ID(), "integration_token_id": token.ID()})
	e.linked = false
	for i, c := range []struct {
		value string
		more  []string
		want  string
	}{
		{"{{vault.ONE}}", nil, "$$1'"}, {"{{vault.TWO}}", nil, "Missing secret keys: TWO (referenced by C1)."}, {"$HOME", nil, "$HOME"},
		{"$HOME", []string{"is_literal"}, "$$HOME"}, {`{"a":"$b"}`, nil, `{"a":"$$b"}`}, {`a"b`, []string{"uses_legacy_escaping"}, `a\"b`},
		{"a$b", []string{"uses_legacy_escaping", "is_literal"}, "'a$b'"},
	} {
		if got := compose(variable(a, db, "C"+string(rune('0'+i)), c.value, c.more...)); got != c.want {
			t.Errorf("%q gives %q, want %q", c.value, got, c.want)
		}
	}
	for key, want := range map[string]string{"JSON": `'{"password":"$ecret"}'`, "ARRAY": `'["value # not a comment"]'`, "QUOTE": `"{\"password\":\"it's $$ecret\"}"`} {
		if got, _, err := e.ForDotenv(variable(a, db, key, "{{vault."+key+"}}")); err != nil || got != want {
			t.Error(key, got, err)
		}
	}
	if got, _, _ := e.ForDotenv(variable(a, db, "D", "{{vault.ONE}}")); got != `"$$1'"` {
		t.Error(got)
	}
	if got, _, _ := e.ForDotenv(variable(a, db, "E", `a"$b`, "is_literal")); got != `"a\"\$b"` {
		t.Error(got)
	}
	known, locked := e.LogSecrets([]*store.Row{variable(a, db, "PORT", "8080"), variable(a, db, "NOTE", "it's"), variable(a, db, "L", "{{team.LOCKED}}")}, false)
	if strings.Join(known, "|") != `it\'s|it's|it'\''s|it'\''\'\'''\''s|it\'\''s|it\'\''\'\'''\''s` || strings.Join(locked, "|") != "p|hidden" {
		t.Errorf("known %q, locked %q", known, locked)
	}
}

func TestAuthorize(t *testing.T) {
	a, db := setup(t)
	Register(a)
	member := a.DB.Create("users", map[string]any{"name": "Member", "email": "member@example.com", "password": "x"})
	a.DB.Create("team_user", map[string]any{"team_id": 0, "user_id": member.ID(), "role": "member"})
	try := func(user *store.Row) (why string) {
		defer func() {
			if p, ok := recover().(*app.Problem); ok {
				why = fmt.Sprint(p.Body["errors"])
			}
		}()
		d := a.DB.As(&app.By{Actor: &access.Actor{DB: a.DB, User: user}})
		d.Update(a.DB.One("environment_variables", "key = 'A'"), map[string]any{"value": "{{team.KEY}} {{team.NEW}}"})
		return ""
	}
	for _, after := range []string{`key: "{{team.KEY}}"`, `key: "\u007b\u007bteam.KEY\u007d\u007d"`} {
		for _, user := range []*store.Row{nil, member, a.DB.Find("users", 0)} {
			d := a.DB.As(&app.By{Actor: &access.Actor{DB: a.DB, User: user}})
			err := CheckCompose(d, db, "", after, false)
			if (err == nil) != (user != nil && user.ID() == 0) {
				t.Error(after, user != nil, err)
			}
			if CheckCompose(d, db, "", after, true) == nil || CheckCompose(d, db, `key: "{{ team.KEY }}"`, after, true) != nil {
				t.Fatal("automatic reference check")
			}
		}
	}
	variable(a, db, "A", "{{team.KEY}}")
	if got := try(member); got != "map[value:[You cannot reference the shared variable team.NEW, because you cannot read its value.]]" {
		t.Error("member:", got)
	}
	if got := try(a.DB.Find("users", 0)); got != "" {
		t.Error("owner:", got)
	}
}

func TestStoredVariables(t *testing.T) {
	a, r := setup(t)
	e := New(a.DB, r)
	for i, tc := range []struct {
		value, stored, real string
		shared              bool
	}{
		{"  first\nsecond\n\n", "  first\nsecond\n\n", "  first\nsecond\n\n", false},
		{" pass word ", " pass word ", " pass word ", false}, {"\tvalue\t", "\tvalue\t", "\tvalue\t", false}, {"\n  value \r\n", "  value ", "  value ", false},
		{"{{ project.KEY }}", "{{ project.KEY }}", "from project", true}, {"{{team.KEY}}", "{{team.KEY}}", "from team", true}, {"   {{  project.KEY   }}   ", "   {{  project.KEY   }}   ", "   from project   ", true},
		{"{{ team.KEY }}/api", "{{ team.KEY }}/api", "from team/api", false}, {"prefix {{ project.KEY }} and {{team.KEY}}", "prefix {{ project.KEY }} and {{team.KEY}}", "prefix from project and from team", false},
		{"{{unsupported.KEY}}", "{{unsupported.KEY}}", "{{unsupported.KEY}}", false}, {"", "", "", false},
	} {
		v := variable(a, r, fmt.Sprintf("  KEY_%d  ", i), tc.value)
		v = a.DB.Find(v.T.Name, v.ID())
		got, _ := e.Local(v)
		if v.Str("key") != fmt.Sprintf("KEY_%d", i) || v.Str("value") != tc.stored || v.Bool("is_shared") != tc.shared || got != tc.real || v.Null("value") {
			t.Error(i, got)
		}
		if v.Bool("is_multiline") || v.Bool("is_preview") || v.Bool("is_shown_once") || !v.Bool("is_runtime") || !v.Bool("is_buildtime") {
			t.Error("wrong defaults")
		}
		if raw := a.DB.Value("SELECT value FROM environment_variables WHERE id=?", v.ID()); raw == nil || raw == tc.stored {
			t.Error("unencrypted value", i)
		}
	}
	v := variable(a, r, "EDGE", " secret", "uses_legacy_escaping")
	if !e.Exact(v) || Dotenv(v.Str("value"), false) != `" secret"` {
		t.Error("legacy edge spaces")
	}
	a.DB.Update(v, map[string]any{"value": nil})
	if !a.DB.Find(v.T.Name, v.ID()).Null("value") || a.DB.Value("SELECT value FROM environment_variables WHERE id=?", v.ID()) != nil {
		t.Fatal("null value changed")
	}
	for _, key := range []string{"BAD=KEY", "ONE TWO", "1BAD", "BAD-KEY", "BAD;KEY", "BAD$(id)"} {
		for _, table := range []string{"environment_variables", "shared_environment_variables"} {
			func() {
				defer func() {
					if p, ok := recover().(*app.Problem); !ok || p.Status != 422 {
						t.Error(table, key)
					}
				}()
				a.DB.Create(table, map[string]any{"key": key})
			}()
		}
	}
}
func TestComposeDotenv(t *testing.T) {
	for _, tc := range []struct {
		value  string
		expand bool
		want   string
	}{
		{"runtime-only-value", false, `"runtime-only-value"`},
		{"hello world; quotes\" '$`", false, "\"hello world; quotes\\\" '\\$`\""},
		{"$(command)", false, `"\$(command)"`},
		{"$BOTH_PHASES", true, `"$BOTH_PHASES"`},
		{"line one\nline two", false, "\"line one\nline two\""},
		{`C:\path\"quoted"`, false, `"C:\\path\\\"quoted\""`},
	} {
		if got := Dotenv(tc.value, tc.expand); got != tc.want {
			t.Error(tc.value, got)
		}
	}
}

func TestComposerAuth(t *testing.T) {
	a, r := setup(t)
	e := New(a.DB, r)
	v := variable(a, r, "COMPOSER_AUTH", "{}", "uses_legacy_escaping")
	for _, raw := range []string{`{"github-oauth":{"github.com":"fixture"}}`, `["one","two"]`} {
		for _, literal := range []bool{false, true} {
			v.Set("value", raw).Set("is_literal", literal)
			if out, err := exec.Command("bash", "-ec", "printf %s "+Bash(store.String(e.Real(v, true, nil)))).Output(); err != nil || string(out) != raw {
				t.Fatal("JSON shell round trip", err)
			}
			if got := e.Real(v, true, nil); got != raw {
				t.Error(got)
			}
		}
	}
	v.Set("is_literal", false).Set("value", `hello "world"`)
	if got := e.Real(v, true, nil); got != `hello \"world\"` {
		t.Error(got)
	}
}

func TestLogSecretSources(t *testing.T) {
	a, db := setup(t)
	d := a.DB
	token := d.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "vault", "token": "sample", "capabilities": []string{"secrets"}})
	var warnings strings.Builder
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&warnings, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	d.Update(db, map[string]any{"postgres_password": "stored-db-password"})
	for _, table := range []string{"applications", "services", db.T.Name} {
		fields := map[string]any{"environment_id": db.Get("environment_id"), "name": "resource", "destination_type": app.Class("standalone_dockers"), "destination_id": 0}
		if table == "applications" {
			fields["git_branch"] = ""
			fields["git_repository"] = ""
			fields["build_pack"] = "dockerimage"
		} else if table == "services" {
			fields["docker_compose_raw"] = "services: {}"
			fields["server_id"] = 0
		}
		r := db
		if table != db.T.Name {
			r = d.Create(table, fields)
		}
		d.Create("secret_manager_links", map[string]any{"resourceable_type": app.Class(table), "resourceable_id": r.ID(), "integration_token_id": token.ID()})
		vars := []*store.Row{variable(a, r, "A", "{{vault.ONE}}"), variable(a, r, "B", "{{vault.TWO}}", "is_preview")}
		plain := variable(a, r, "C", "plain-text-value")
		for _, mode := range []string{"normal", "off", "unused", "failed"} {
			e := New(d, r)
			calls := 0
			e.Fetch = func(*store.Row) (map[string]string, error) {
				calls++
				if mode == "failed" {
					return nil, fmt.Errorf("offline")
				}
				return map[string]string{"ONE": "first-value", "TWO": "second-value"}, nil
			}
			list := vars
			if mode == "unused" {
				list = []*store.Row{plain}
			}
			_, locked := e.LogSecrets(list, mode != "off")
			if mode == "failed" && strings.Contains(RedactText("booted {{vault.ONE}} {{vault.TWO}}", nil, locked), "vault") {
				t.Error(table, "unmasked reference")
			}
			if calls > 1 || (calls == 1) != (mode == "normal" || mode == "failed") {
				t.Fatal(mode, calls)
			}
			if mode == "normal" && strings.Contains(RedactText("first-value second-value", nil, locked), "value") {
				t.Error(table, mode)
			}
		}
		mixed := variable(a, r, "PARTIAL", "{{vault.ONE}}-{{vault.MISSING}}")
		missing := variable(a, r, "MISSING", "{{vault.MISSING}}")
		for _, mode := range []string{"partial", "offline", "unlinked"} {
			if mode == "unlinked" {
				d.Delete(New(d, r).Link())
			}
			e := New(d, r)
			e.Fetch = func(*store.Row) (map[string]string, error) {
				if mode == "offline" {
					return nil, fmt.Errorf("first-value")
				}
				return map[string]string{"ONE": "first-value", "TWO": "second-value"}, nil
			}
			warnings.Reset()
			_, locked := e.LogSecrets([]*store.Row{mixed, missing, vars[1]}, true)
			raw := "{{vault.ONE}}-{{vault.MISSING}} {{vault.MISSING}}"
			if mode == "partial" {
				raw += " first-value second-value"
			}
			if table == db.T.Name {
				raw += " stored-db-password"
			}
			if got := RedactText(raw, nil, locked); strings.ContainsAny(got, "{}") || strings.Contains(got, "value") || strings.Contains(got, "stored-db-password") {
				t.Fatal(table, mode, "unmasked secret")
			}
			if strings.Count(warnings.String(), "level=WARN") != 1 || strings.Contains(warnings.String(), "value") || strings.Contains(warnings.String(), "stored-db-password") {
				t.Fatal(table, mode, "unsafe or duplicate warning")
			}
		}
	}
}

func TestVaultReferences(t *testing.T) {
	for _, v := range []string{"", "plain", "{{secret.KEY}}", "{{doppler.KEY}}", "{{infisical.KEY}}", "{{team.KEY}}", "{{project.KEY}}", "$OTHER_VAR"} {
		if HasSecretRef(v) {
			t.Error(v)
		}
	}
	for _, tc := range []struct{ input, want, missing string }{
		{"{{ vault.A }}:{{vault.A}}", "a:a", ""},
		{"{{ vault.A }} {{ vault.B }}", "a {{ vault.B }}", "B"},
		{"{{vault.C}} {{vault.B}} {{vault.C}}", "{{vault.C}} {{vault.B}} {{vault.C}}", "C,B"},
		{"pre-{{vault.A}}-post", "pre-a-post", ""},
	} {
		got, keys := resolveSecrets(tc.input, map[string]string{"A": "a"})
		if !HasSecretRef(tc.input) || got != tc.want || strings.Join(keys, ",") != tc.missing {
			t.Error(tc, got, keys)
		}
	}
}

func TestLogSecretBatch(t *testing.T) {
	a, r := setup(t)
	d := a.DB
	e := New(d, r)
	var vars []*store.Row
	for i := range 30 {
		for k, v := range map[string]string{"NORMAL": "plain-sensitive", "SHARED": "{{team.KEY}}", "LOCKED": "{{team.LOCKED}}"} {
			vars = append(vars, variable(a, r, k+store.String(i), v))
		}
	}
	known, locked := e.LogSecrets(vars, false)
	if !strings.Contains(strings.Join(known, " "), "from team") || !strings.Contains(strings.Join(known, " "), "plain-sensitive") || !strings.Contains(strings.Join(locked, " "), "hidden") || e.shared != nil {
		t.Fatal("wrong scope or leaked cache")
	}
	if len(d.Rows("SELECT 1 FROM pragma_index_list('application_settings') l JOIN pragma_index_info(l.name) i WHERE i.name='application_id'")) == 0 {
		t.Error("application settings are not indexed")
	}
}

func TestExportedDatabaseLogs(t *testing.T) {
	a, db := setup(t)
	d := a.DB
	for table, cols := range map[string]string{
		"standalone_postgresqls": "postgres_password", "standalone_mysqls": "mysql_password mysql_root_password",
		"standalone_mariadbs": "mariadb_password mariadb_root_password", "standalone_mongodbs": "mongo_initdb_root_password",
		"standalone_clickhouses": "clickhouse_admin_password", "standalone_keydbs": "keydb_password", "standalone_dragonflies": "dragonfly_password",
	} {
		r := d.New(table, nil)
		for i, col := range strings.Fields(cols) {
			r.Set(col, []string{"xy", "zw"}[i])
		}
		known, locked := New(d, r).LogSecrets(nil, false)
		for i := range strings.Fields(cols) {
			if RedactText([]string{"xy", "zw"}[i], known, locked) != Redacted {
				t.Error(table, i)
			}
		}
	}
	for _, tc := range []struct {
		key, val     string
		locked, hide bool
	}{
		{"TELEGRAM_CHAT_ID", "1234567890", false, false}, {"LISTEN_ADDRESS", "127.0.0.1:3000", false, false}, {"NODE_ENV", "production", false, false},
		{"SERVICE_URL_APP", "https://app.example.com", false, false}, {"BOT_TOKEN", "1234567890", false, true}, {"CHAT_ID", "1234567890", true, true},
		{"SLACK_WEBHOOK", "https://hooks.slack.com/services/T0/B0/abcdefgh", false, true}, {"UPSTREAM_ID", "k3Jd9xQ2mZ7p", false, true},
	} {
		v := variable(a, db, tc.key, tc.val)
		if tc.locked {
			d.Update(v, map[string]any{"is_shown_once": true})
		}
		known, locked := New(d, db).LogSecrets([]*store.Row{v}, true)
		if got := RedactText(tc.val, known, locked); (got == Redacted) != tc.hide {
			t.Error(tc.key, got)
		}
	}
	d.Update(db, map[string]any{"postgres_password": "xy"})
	vars := []*store.Row{variable(a, db, "TZ", "UTC"), variable(a, db, "MODE", "production-database-mode"), variable(a, db, "PIN", "q7", "is_shown_once")}
	for _, all := range []bool{false, true} {
		d.Update(db, map[string]any{"redact_all_env_values_in_logs": all})
		known, locked := New(d, db).LogSecrets(vars, true)
		mode := "production-database-mode"
		if all {
			mode = Redacted
		}
		if got := RedactText("tz UTC mode production-database-mode locked q7 password xy", known, locked); got != "tz UTC mode "+mode+" locked "+Redacted+" password "+Redacted {
			t.Error(all, got)
		}
	}
}
func TestServiceValues(t *testing.T) {
	a, r := setup(t)
	e := New(a.DB, r)
	for i, tc := range []struct{ value, want, flag string }{
		{"it's", `"it's"`, ""},
		{"$SERVICE_USER:${SERVICE_PASSWORD}", `"$SERVICE_USER:${SERVICE_PASSWORD}"`, ""},
		{" {\"price\":\"$HOME\"}", `" {\"price\":\"\$HOME\"}"`, ""},
		{"line 'one'\nline $two", "\"line 'one'\nline \\$two\"", "is_multiline"},
		{"it's \"quoted\" $HOME `text`", "\"it's \\\"quoted\\\" \\$HOME `text`\"", "is_literal"},
	} {
		var flags []string
		if tc.flag != "" {
			flags = append(flags, tc.flag)
		}
		got, _, err := e.ForDotenv(variable(a, r, "TEST_"+store.String(i), tc.value, flags...))
		if err != nil || got != tc.want {
			t.Errorf("%d got %q, %v", i, got, err)
		}
	}
	for _, v := range []string{`{"http-basic":{"host":{"username":"user"}}}`, `["one","two"]`} {
		if got := e.Real(variable(a, r, store.RandomString(9, "ABC"), v, "is_literal"), true, nil); got != v {
			t.Fatal("JSON changed")
		}
	}
}

func TestBashValues(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"", ""}, {"plain", "plain"}, {"a 'quote'\nsecond line", "a 'quote'\nsecond line"},
		{"$A/${A}:$1-$2", "value/value:one-two"}, {"${UNSET:-$A}", "value"}, {"${A:+set}", "set"},
		{"${UNSET:-${A}}", "value"}, {"$& $# $$ $* $@ $!", "$& $# $$ $* $@ $!"},
		{"${A@P} ${!A} ${X[A]} ${A:1} ${X:-", "${A@P} ${!A} ${X[A]} ${A:1} ${X:-"},
		{"${X:=changed}", "${X:=changed}"}, {"${X:-<(printf text)}", "${X:-<(printf text)}"},
		{"a\"b\\c\x60printf test\x60 $(printf test)", "a\"b\\c\x60printf test\x60 $(printf test)"},
	} {
		for encoded, want := range map[string]string{Bash(tc.value): tc.value, BashExpanded(tc.value): tc.want} {
			cmd := exec.Command("bash", "-ec", `unset X UNSET; A=value; B=`+encoded+`; printf %s "$B"`, "test", "one", "two")
			if out, err := cmd.CombinedOutput(); err != nil || string(out) != want {
				t.Errorf("%s: %q want %q (%v)", encoded, out, want, err)
			}
		}
	}
}
