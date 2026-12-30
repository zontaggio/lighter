package store

import (
	"strings"
	"testing"
)

func TestImport(t *testing.T) {
	crypt, _ := NewCrypt(testKey)
	// The tables come in the order of their names, so rows name others that come later.
	dump := strings.Join([]string{"-- PostgreSQL database dump", "SET row_security = off;",
		"COPY public.migrations (id, migration, batch) FROM stdin;", "1\t2026_12_05_095534_rename_default_personal_team_names\t1", `\.`,
		"COPY public.private_keys (id, uuid, name, private_key, is_git_related, team_id, created_at) FROM stdin;", "0\tkey1\tthe key\t" + crypt.Encrypt("secret\nkey") + "\tf\t0\t2026-12-30 01:02:03.5", `\.`,
		`COPY public.projects (id, uuid, name, description, team_id) FROM stdin;`, `7	abc	a\\b	two\nlines\tand ñ	0`, `8	def	plain	\N	0`, `\.`,
		"COPY public.servers (id, uuid, name, ip, port, \"user\", team_id, private_key_id, proxy, swarm_cluster, sentinel_updated_at) FROM stdin;", "0\ts1\tlocalhost\thost\t22\troot\t0\t0\t{\"type\": \"TRAEFIK\", \"n\": 1.5}\t\\N\t2026-12-30 00:00:00", `\.`,
		"COPY public.gitlab_apps (id, uuid, name, team_id, html_url, api_url, webhook_token) FROM stdin;", "1\tlab\tLab\t0\thttps://example.org\thttps://example.org\tlegacy", "2\tlab2\tLab2\t0\thttps://example.org\thttps://example.org\t" + crypt.Encrypt("current"), `\.`,
		"COPY public.tags (id, uuid, name, team_id) FROM stdin;", "1\tt1\tblue\t0", `\.`,
		"COPY public.teams (id, name, personal_team, show_boarding) FROM stdin;", "0\tRoot Team\tt\tf", `\.`,
		"COPY public.users (id, name, email) FROM stdin;", "0\tRoot\troot@example.com", `\.`, "-- PostgreSQL database dump complete", ""}, "\n")
	d := open(t)
	counts, err := d.Import(strings.NewReader(dump))
	if err != nil || counts["projects"] != 2 || counts["migrations"] != 0 {
		t.Fatal(counts, err)
	}
	for id, token := range map[int64]string{1: "legacy", 2: "current"} {
		if d.Find("gitlab_apps", id).Str("webhook_token") != token || d.Value("SELECT webhook_token FROM gitlab_apps WHERE id=?", id) == token {
			t.Error("failed GitLab token import", id)
		}
	}
	p, k, s := d.Find("projects", 7), d.Find("private_keys", 0), d.Find("servers", 0)
	if p.Str("name") != `a\b` || p.Str("description") != "two\nlines\tand ñ" || !d.Find("projects", 8).Null("description") {
		t.Error("the project came as", p.Str("name"), p.Str("description"))
	}
	if k.Str("private_key") != "secret\nkey" || k.Str("created_at") != "2026-12-30T01:02:03.500000Z" || k.Bool("is_git_related") {
		t.Error("the key came as", k.Str("private_key"), k.Str("created_at"))
	}
	if s.Map("proxy")["type"] != "TRAEFIK" || s.Int("port") != 22 || !d.Find("teams", 0).Bool("personal_team") {
		t.Error("the server came as", s.Get("proxy"))
	}
	if id := d.Create("projects", map[string]any{"name": "next", "team_id": 0}).ID(); id != 9 {
		t.Error("the next project got the id", id)
	}
	refuse := func(d *DB, dump, want string) {
		if _, err := d.Import(strings.NewReader(dump)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the error is %v, want %q", err, want)
		}
	}
	for _, bad := range []string{strings.Replace(dump, "2026_12_05", "2025_12_05", 1), strings.Replace(dump, "2026_12_05", "2027_01_01", 1), strings.Split(dump, "-- PostgreSQL database dump complete")[0], strings.Replace(dump, "8\tdef", "7\tdef", 1)} {
		empty := open(t)
		if _, err := empty.Import(strings.NewReader(bad)); err == nil || empty.Count("projects", "") != 0 {
			t.Fatal("failed import changed target", err)
		}
	}
	refuse(d, dump, "has data already")
	refuse(open(t), strings.Replace(dump, "the key\tey", "the key\tex", 1), "Use the APP_KEY of the Coolify")
	refuse(open(t), "hello", "no dump of a Coolify")
	refuse(open(t), "INSERT INTO public.teams VALUES (1);", "without --inserts")
	refuse(open(t), dump[:strings.Index(dump, "8\tdef")], "ends inside the table")
	refuse(open(t), "COPY public.pets (id) FROM stdin;\n", "must come from Coolify")
	refuse(open(t), strings.Replace(dump, "0\tRoot Team", "5\tRoot Team", 1), "is not in the dump")
}

func TestImportedVariables(t *testing.T) {
	d := open(t)
	for _, tc := range []struct {
		id      int
		preview bool
		value   string
		keep    bool
	}{
		{1, false, "old", false}, {1, false, "current", true}, {1, false, " ", false}, {1, true, "preview", true}, {2, false, "other", true}, {3, false, "", false}, {3, false, "", true},
	} {
		v := d.Create("environment_variables", map[string]any{"resourceable_type": "App\\Models\\StandaloneRedis", "resourceable_id": tc.id, "is_preview": tc.preview, "key": "REDIS_USERNAME", "value": tc.value, "uuid": NewID()})
		if tc.keep {
			d.Exec("UPDATE environment_variables SET comment='keep' WHERE id=?", v.ID())
		}
	}
	d.deduplicateVariables()
	if d.Count("environment_variables", "1") != 4 || d.Count("environment_variables", "comment='keep'") != 4 {
		t.Fatal("wrong copies retained")
	}
}

func TestImportedNodeVersions(t *testing.T) {
	d := open(t)
	for _, preview := range []bool{false, true} {
		for _, id := range []int{1, 2} {
			for _, v := range []string{"20", "22"} {
				if id == 2 && v == "20" {
					continue
				}
				row := d.Create("environment_variables", map[string]any{"resourceable_type": "App\\Models\\Application", "resourceable_id": id, "is_preview": preview, "key": "NIXPACKS_NODE_VERSION", "value": v, "uuid": NewID()})
				if v == "20" {
					d.Exec("UPDATE environment_variables SET updated_at='2099-01-01 00:00:00' WHERE id=?", row.ID())
				}
			}
		}
	}
	d.deduplicateVariables()
	if d.Count("environment_variables", "1") != 4 {
		t.Fatal("unexpected variable count")
	}
	for _, v := range d.All("environment_variables", "1") {
		if (v.Int("resourceable_id") == 1) != (v.Str("value") == "20") {
			t.Error("wrong Node version after import")
		}
	}
}
