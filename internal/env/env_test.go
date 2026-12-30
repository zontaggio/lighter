package env

import (
	"fmt"
	"strings"
	"testing"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/store"
)

func TestRedactText(t *testing.T) {
	const R = Redacted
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
	variable(a, db, "A", "{{team.KEY}}")
	if got := try(member); got != "map[value:[You cannot reference the shared variable team.NEW, because you cannot read its value.]]" {
		t.Error("member:", got)
	}
	if got := try(a.DB.Find("users", 0)); got != "" {
		t.Error("owner:", got)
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
