package store

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var testKey = "base64:" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))

func open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "t.db"), testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// The value comes from Illuminate\Encryption\Encrypter with the same key.
func TestReadsLaravelEncryption(t *testing.T) {
	c, _ := NewCrypt(testKey)
	got, err := c.Decrypt("eyJpdiI6InVDOGZCNmVOVDFQWVVjL1RndnhyT0E9PSIsInZhbHVlIjoiM1NuMnpkUEhQclo0djdxSHNmeU5uZz09IiwibWFjIjoiMjdhMWVhOTlkNTg2OTYxYzFiNTcwYzlmZjMwMTg1N2ZmYmFmZmEyZTcwM2IzZTgwNmI1YTIxMjMzMWI3YTk3MiIsInRhZyI6IiJ9")
	if err != nil || got != "segredo é $1" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err = c.Decrypt(c.Encrypt(strings.Repeat("x", 16))); err != nil || got != strings.Repeat("x", 16) {
		t.Fatalf("%q %v", got, err)
	}
}

func TestRowRoundTrip(t *testing.T) {
	db := open(t)
	team := db.Create("teams", map[string]any{"name": "Time"})
	key := db.Create("private_keys", map[string]any{"name": "k", "private_key": "secret", "team_id": team.ID()})
	if raw := String(db.Value("SELECT private_key FROM private_keys")); strings.Contains(raw, "secret") {
		t.Fatal("the private key is in the file in plain text")
	}
	got := db.ByUUID("private_keys", key.UUID())
	if got.Str("private_key") != "secret" || got.Time("created_at").IsZero() {
		t.Fatal(got.Str("private_key"), got.Str("created_at"))
	}
	if json := string(AppendJSON(nil, got)); strings.Contains(json, "secret") || !strings.HasPrefix(json, `{"id":1,"uuid":"`) {
		t.Fatal(json)
	}
	if json := string(AppendJSON(nil, Show{Row: got, Secrets: true})); !strings.Contains(json, `"private_key":"secret"`) {
		t.Fatal(json)
	}
}

func TestSoftDeleteAndLists(t *testing.T) {
	db := open(t)
	var ids []int64
	for _, name := range []string{"a", "b", "c"} {
		ids = append(ids, db.Create("applications", map[string]any{"name": name, "git_repository": "r", "git_branch": "b", "build_pack": "static", "ports_exposes": "80", "environment_id": 1}).ID())
	}
	db.Delete(db.Find("applications", ids[1]))
	if rows := db.All("applications", "id IN (?) ORDER BY name DESC", ids); len(rows) != 2 || rows[0].Str("name") != "c" {
		t.Fatal(len(rows))
	}
	if db.Count("applications", "deleted_at IS NOT NULL") != 1 || db.Count("applications", "") != 2 || len(db.All("applications", "id IN (?)", []int64{})) != 0 {
		t.Fatal("counts")
	}
}

func TestTransactionRollsBackAndHooksSeeChanges(t *testing.T) {
	db := open(t)
	var old, now string
	db.On("tags", func(tx *DB, e Event, r *Row) {
		if e == Updated {
			old, now = String(r.Original("name")), r.Str("name")
		}
	})
	db.Create("teams", map[string]any{"id": 0, "name": "Root"})
	tag := db.Create("tags", map[string]any{"name": "one", "team_id": 0})
	db.Update(tag, map[string]any{"name": "two"})
	if old != "one" || now != "two" || tag.Dirty() {
		t.Fatal(old, now)
	}
	if db.Tx(func(tx *DB) error {
		tx.Update(tx.Find("tags", tag.ID()), map[string]any{"name": "three"})
		return errors.New("no")
	}) == nil {
		t.Fatal("no error")
	}
	if got := db.Find("tags", tag.ID()).Str("name"); got != "two" {
		t.Fatal(got)
	}
}

func TestReencrypt(t *testing.T) {
	d := open(t)
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	old, _ := NewCrypt(key)
	d.Exec("INSERT INTO users (id,email,name,two_factor_secret) VALUES (1,'a@example.com','a',?)", old.Encrypt("secret"))
	if n, err := d.Reencrypt(key, true); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := d.Reencrypt("", false); err == nil {
		t.Fatal("missing key")
	}
	if n, err := d.Reencrypt(key, false); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if plain, err := d.Crypt().Decrypt(d.Find("users", 1).Str("two_factor_secret")); err != nil || plain != "secret" {
		t.Fatal("changed secret")
	}
	if n, err := d.Reencrypt("", false); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestPublicIDs(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		for n, id := range map[int]string{24: NewID(), 32: RandomString(32, idLetters)} {
			if len(id) != n || seen[id] || strings.Trim(id, idLetters) != "" {
				t.Fatal(id)
			}
			seen[id] = true
		}
	}
}

// Both response encoders must omit encrypted values even when a new column
// wasn't explicitly marked hidden in the imported schema.
func TestEncryptedColumns(t *testing.T) {
	db := open(t)
	const marker = "private-column-fixture"
	for name, table := range db.tables {
		row := db.New(name)
		for _, col := range table.Cols {
			switch col.Kind {
			case Encrypted:
				row.Set(col.Name, marker)
			case EncryptedJSON:
				row.Set(col.Name, map[string]any{"secret": marker})
			default:
				continue
			}
			if !strings.Contains(string(AppendJSON(nil, row.Get(col.Name))), marker) {
				t.Fatal(name, col.Name)
			}
		}
		view := Show{Row: row}
		for _, v := range []any{view, view.ToMap()} {
			if strings.Contains(string(AppendJSON(nil, v)), marker) {
				t.Errorf("%s exposed an encrypted column", name)
			}
		}
	}
}

func TestBooleanColumns(t *testing.T) {
	for name, table := range loadSchema() {
		for _, col := range table.Cols {
			if col.Kind != Bool {
				continue
			}
			for _, n := range []int64{0, 1} {
				if got := col.convert(n); got != (n == 1) {
					t.Errorf("%s.%s = %#v", name, col.Name, got)
				}
			}
		}
	}
}

func TestSchema(t *testing.T) {
	db := open(t)
	if db.Value("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('users','teams','servers','applications')") != int64(4) {
		t.Fatal("missing tables")
	}
	indices := db.Rows(`SELECT i."unique" FROM pragma_index_list('secret_manager_links') i WHERE (SELECT group_concat(name) FROM pragma_index_info(i.name))='resourceable_type,resourceable_id'`)
	if len(indices) != 1 || ToInt(indices[0][0]) != 1 {
		t.Fatal(indices)
	}
	e := db.New("scheduled_database_backup_executions", map[string]any{"finished_at": "2026-01-02 15:04:05"})
	if e.Time("finished_at").Hour() != 15 {
		t.Error("backup finish time")
	}
}

// Relationship ids and secrets supplied on internal creation must survive
// a fresh read. One row per table also gives every foreign key a target.
func TestCreateFields(t *testing.T) {
	db := open(t)
	sample := map[Kind]any{Int: int64(1), Float: 1.75, Bool: true, Text: "sample", Time: "2025-03-01T00:00:00.000000Z", RawTime: "2025-03-01T00:00:00.000000Z", Date: "2025-03-01", Encrypted: "private", JSON: []any{"a"}, EncryptedJSON: []any{"b"}}
	if err := db.Tx(func(tx *DB) error {
		tx.Exec("PRAGMA defer_foreign_keys=1")
		for name, table := range db.tables {
			if !table.HasID {
				continue
			}
			fields := map[string]any{}
			for _, col := range table.Cols {
				switch col.Name {
				case "deleted_at", "updated_at":
					continue
				case "uuid":
					fields[col.Name] = NewID()
				default:
					fields[col.Name] = sample[col.Kind]
				}
			}
			row := tx.Create(name, fields)
			if name == "service_applications" {
				part := tx.Create(name, map[string]any{"name": "default-redirect", "service_id": 1})
				if !tx.Find(name, part.ID()).Bool("is_force_https_enabled") {
					t.Error("new service application has no HTTPS redirect")
				}
			}
			got := tx.Find(name, row.ID())
			for key, want := range fields {
				if !reflect.DeepEqual(got.Get(key), want) {
					t.Errorf("%s.%s: got %v, want %v", name, key, got.Get(key), want)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReencryptRecovery(t *testing.T) {
	d := open(t)
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 32)))
	old, _ := NewCrypt(key)
	codes := old.Encrypt(`["one","two"]`)
	d.Exec("INSERT INTO users(id,email,name,two_factor_recovery_codes) VALUES(1,'a@example.test','a',?),(2,'b@example.test','b',NULL)", codes)
	d.Create("gitlab_apps", map[string]any{"team_id": 0, "name": "legacy", "html_url": "https://git.example", "api_url": "https://git.example", "webhook_token": "plain"})
	d.Exec("UPDATE gitlab_apps SET webhook_token='plain'")
	read := func() string { return d.Find("users", 1).Str("two_factor_recovery_codes") }
	if n, err := d.Reencrypt(key, true); n != 1 || err != nil || read() != codes {
		t.Fatal(n, err)
	}
	d.Exec("UPDATE users SET two_factor_recovery_codes='invalid' WHERE id=2")
	if _, err := d.Reencrypt(key, false); err == nil || read() != codes {
		t.Fatal("expected atomic rollback")
	}
	d.Exec("UPDATE users SET two_factor_recovery_codes=NULL WHERE id=2")
	if n, err := d.Reencrypt(key, false); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if v, err := d.Crypt().Decrypt(read()); err != nil || v != `["one","two"]` || d.Value("SELECT webhook_token FROM gitlab_apps") != "plain" {
		t.Fatal("recovery or webhook value changed")
	}
}

func TestStoredSecrets(t *testing.T) {
	d := open(t)
	marker := strings.Repeat("secret", 64)
	for table, fields := range map[string]string{"github_apps": "client_secret webhook_secret", "gitlab_apps": "app_secret", "standalone_mariadbs": "mariadb_root_password", "standalone_mongodbs": "mongo_initdb_root_password", "server_settings": "logdrain_custom_config", "team_invitations": "link"} {
		r := d.New(table)
		for _, field := range strings.Fields(fields) {
			r.Set(field, marker)
			raw := r.stored(r.T.col(field)).(string)
			if plain, err := d.Crypt().Decrypt(raw); err != nil || plain != marker || strings.Contains(raw, marker) {
				t.Error(table, field, err)
			}
		}
	}
}
