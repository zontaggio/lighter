package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// notImported are tables of Coolify without a use here: the schema history, and records of its queue and browsers.
var notImported = strings.Fields("migrations failed_jobs jobs job_batches cache cache_locks sessions")

var unescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\b`, "\b", `\f`, "\f", `\v`, "\v")

// Import reads the data of a Coolify database, as "pg_dump --data-only" writes it, into a new database. It returns the
// number of rows of each table. The APP_KEY must be the one of that Coolify.
func (d *DB) Import(dump io.Reader) (counts map[string]int, err error) {
	defer func() {
		if recover() != nil {
			counts = nil
			err = errors.New("cannot import: invalid database or dump row (check constraints and duplicate keys)")
		}
	}()
	counts = map[string]int{}
	complete := false
	return counts, d.Tx(func(tx *DB) error {
		for name := range tx.tables {
			if tx.Value("SELECT 1 FROM "+name+" LIMIT 1") != nil {
				return errors.New("the database has data already: import into a new one")
			}
		}
		tx.Exec("PRAGMA defer_foreign_keys = 1") // the tables come in the order of their names
		in := bufio.NewReaderSize(dump, 1<<20)
		for {
			line, err := in.ReadString('\n')
			if line == "-- PostgreSQL database dump complete\n" {
				complete = true
			}
			if rest, ok := strings.CutPrefix(line, "COPY public."); ok {
				if complete {
					return errors.New("unexpected table after end of dump")
				}
				if err := tx.importTable(rest, in, counts); err != nil {
					return err
				}
			} else if strings.HasPrefix(line, "INSERT INTO ") {
				return errors.New("make the dump without --inserts")
			}
			if err == io.EOF {
				break
			} else if err != nil {
				return err
			}
		}
		if counts["users"] == 0 && counts["instance_settings"] == 0 {
			return errors.New("this is no dump of a Coolify database")
		}
		if !complete {
			return errors.New("truncated dump: missing PostgreSQL completion marker")
		}
		if counts["version"] != 1 {
			return errors.New("incompatible migrations: the dump must come from Coolify 4.7.13")
		}
		delete(counts, "version")
		tx.deduplicateVariables()
		if left := tx.Rows("PRAGMA foreign_key_check"); len(left) > 0 {
			return fmt.Errorf("%d rows name a record that is not in the dump, the first one in %v", len(left), left[0][0])
		}
		return nil
	})
}

// importTable reads the rows after a line such as `COPY public.teams (id, name) FROM stdin;`.
func (d *DB) importTable(head string, in *bufio.Reader, counts map[string]int) error {
	name, list, _ := strings.Cut(head, " (")
	list, _, _ = strings.Cut(list, ")")
	columns := strings.Split(strings.ReplaceAll(list, `"`, ""), ", ")
	t := d.tables[name]
	skip := slices.Contains(notImported, name)
	if t == nil && !skip {
		return fmt.Errorf("the table %s is unknown: the dump must come from Coolify 4.7.13", name)
	}
	var insert string
	kinds := make([]Column, len(columns))
	if !skip {
		for i, c := range columns {
			if !t.Has(c) {
				return fmt.Errorf("the column %s.%s is unknown: the dump must come from Coolify 4.7.13", name, c)
			}
			kinds[i] = t.Cols[t.col(c)]
		}
		insert = fmt.Sprintf(`INSERT INTO %s ("%s") VALUES (?%s)`, name, strings.Join(columns, `","`), strings.Repeat(",?", len(columns)-1))
	}
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return fmt.Errorf("the dump ends inside the table %s", name)
		}
		line = strings.TrimSuffix(line, "\n")
		if line == `\.` {
			return nil
		}
		if skip {
			if name == "migrations" {
				parts := strings.Split(line, "\t")
				if len(parts) != 3 {
					return errors.New("invalid migrations table")
				}
				m := parts[1]
				if m == "2026_12_05_095534_rename_default_personal_team_names" {
					counts["version"] = 1
				}
				if m > "2026_12_05_095534_rename_default_personal_team_names" {
					return errors.New("newer migrations: the dump must come from Coolify 4.7.13")
				}
			}
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != len(columns) {
			return fmt.Errorf("a row of the table %s has %d values for %d columns", name, len(fields), len(columns))
		}
		values := make([]any, len(fields))
		for i, f := range fields {
			if f == `\N` {
				continue
			}
			f = unescape.Replace(f)
			switch k := kinds[i]; k.Kind {
			case Bool:
				values[i] = f == "t"
			case Text, JSON:
				values[i] = f
			case Encrypted, EncryptedJSON:
				if f != "" {
					if name == "gitlab_apps" && k.Name == "webhook_token" && !strings.HasPrefix(f, "eyJpdiI6") {
						values[i] = d.crypt.Encrypt(f)
						continue
					}
					plain, err := d.crypt.Decrypt(f)
					if err != nil && (k.Kind != EncryptedJSON || !json.Valid([]byte(f))) {
						return fmt.Errorf("%s.%s: %w. Use the APP_KEY of the Coolify that the dump comes from", name, k.Name, err)
					}
					// The custom Laravel mutator calls encrypt(), which PHP-serializes strings first.
					if name == "environment_variables" && k.Name == "value" {
						if plain == "N;" {
							continue
						}
						if size, quoted, ok := strings.Cut(strings.TrimPrefix(plain, "s:"), ":"); ok && strings.HasPrefix(plain, "s:") && strings.HasPrefix(quoted, "\"") && strings.HasSuffix(quoted, "\";") && len(quoted) >= 3 && strconv.Itoa(len(quoted)-3) == size {
							f = d.crypt.Encrypt(quoted[1 : len(quoted)-2])
						}
					}
				}
				values[i] = f
			default:
				values[i] = k.convert(f)
			}
		}
		d.Exec(insert, values...)
		counts[name]++
	}
}

// Older compose parses sometimes appended a blank variable over an existing key.
// Compare decrypted values only in groups with duplicates.
func (d *DB) deduplicateVariables() {
	const group = "resourceable_type,resourceable_id,is_preview,key"
	rows := d.All("environment_variables", "("+group+") IN (SELECT "+group+" FROM environment_variables WHERE resourceable_type IS NOT NULL AND resourceable_id IS NOT NULL GROUP BY "+group+" HAVING count(*)>1) ORDER BY updated_at DESC,id DESC")
	type key struct {
		class   string
		id      int64
		preview bool
		name    string
	}
	kept := map[key]*Row{}
	for _, v := range rows {
		k := key{v.Str("resourceable_type"), v.Int("resourceable_id"), v.Bool("is_preview"), v.Str("key")}
		old := kept[k]
		if old == nil {
			kept[k] = v
			continue
		}
		if old.Blank("value") && !v.Blank("value") {
			kept[k], v = v, old
		}
		d.Exec("DELETE FROM environment_variables WHERE id=?", v.ID())
	}
}
