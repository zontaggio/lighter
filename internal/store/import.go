package store

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// notImported are tables of Coolify without a use here: the schema history, and records of its queue and browsers.
var notImported = strings.Fields("migrations failed_jobs jobs job_batches cache cache_locks sessions")

var unescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\b`, "\b", `\f`, "\f", `\v`, "\v")

// Import reads the data of a Coolify database, as "pg_dump --data-only" writes it, into a new database. It returns the
// number of rows of each table. Encrypted values stay as they are, so the APP_KEY must be the one of that Coolify.
func (d *DB) Import(dump io.Reader) (map[string]int, error) {
	for _, t := range []string{"users", "teams", "servers"} {
		if d.Exists(t, "1") {
			return nil, errors.New("the database has data already: import into a new one")
		}
	}
	counts := map[string]int{}
	return counts, d.Tx(func(tx *DB) error {
		tx.Exec("PRAGMA defer_foreign_keys = 1") // the tables come in the order of their names
		in := bufio.NewReaderSize(dump, 1<<20)
		for {
			line, err := in.ReadString('\n')
			if rest, ok := strings.CutPrefix(line, "COPY public."); ok {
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
				if counts[name] == 0 && f != "" {
					if _, err := d.crypt.Decrypt(f); err != nil && k.Kind == Encrypted {
						return fmt.Errorf("%s.%s: %w. Use the APP_KEY of the Coolify that the dump comes from", name, k.Name, err)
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
