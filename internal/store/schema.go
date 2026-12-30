// Package store is the data layer: one SQLite file, tables described by schema.json, and generic rows.
package store

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed schema.json
var schemaJSON []byte

// Kind says how a column is stored, read, and shown. See tools/schema/convert.py.
type Kind byte

const (
	Int           Kind = 'i'
	Float         Kind = 'f'
	Bool          Kind = 'b'
	Text          Kind = 's'
	JSON          Kind = 'j'
	Time          Kind = 't' // shown as ISO 8601 with microseconds
	RawTime       Kind = 'r' // shown as "Y-m-d H:i:s"
	Date          Kind = 'd'
	Encrypted     Kind = 'e'
	EncryptedJSON Kind = 'x'
)

type Column struct {
	Name     string
	Kind     Kind
	Nullable bool
	Default  any
	Hidden   bool // secret: shown only to readers of sensitive data
}

type Table struct {
	Name    string
	Cols    []Column
	Soft    bool // rows are deleted by setting deleted_at
	HasID   bool
	byName  map[string]int
	show    []int // column positions in the order of the API: id, uuid, description, name, the rest sorted, times
	columns string
	unique  [][]string
	index   [][]string
	fks     map[string][2]string
}

func (t *Table) Has(column string) bool { _, ok := t.byName[column]; return ok }

func (t *Table) col(name string) int {
	i, ok := t.byName[name]
	if !ok {
		panic(fmt.Sprintf("store: table %s has no column %s", t.Name, name))
	}
	return i
}

func loadSchema() map[string]*Table {
	var raw map[string]struct {
		Cols   [][5]any
		Soft   bool
		Unique [][]string
		Index  [][]string
		FKs    [][3]string
	}
	if err := json.Unmarshal(schemaJSON, &raw); err != nil {
		panic(err)
	}
	tables := make(map[string]*Table, len(raw))
	for name, r := range raw {
		t := &Table{Name: name, Soft: r.Soft, byName: map[string]int{}, unique: r.Unique, index: r.Index, fks: map[string][2]string{}}
		names := make([]string, len(r.Cols))
		for i, c := range r.Cols {
			col := Column{Name: c[0].(string), Kind: Kind(c[1].(string)[0]), Nullable: c[2].(bool), Default: c[3], Hidden: c[4].(bool)}
			col.Hidden = col.Hidden || col.Kind == Encrypted || col.Kind == EncryptedJSON
			if f, ok := col.Default.(float64); ok && col.Kind == Int {
				col.Default = int64(f)
			}
			t.Cols = append(t.Cols, col)
			t.byName[col.Name] = i
			names[i] = `"` + col.Name + `"`
			t.HasID = t.HasID || col.Name == "id" && col.Kind == Int
		}
		for _, fk := range r.FKs {
			t.fks[fk[0]] = [2]string{fk[1], fk[2]}
		}
		t.columns = strings.Join(names, ",")
		t.show = make([]int, len(t.Cols))
		for i := range t.show {
			t.show[i] = i
		}
		rank := map[string]int{"id": -4, "uuid": -3, "description": -2, "name": -1, "created_at": 1, "updated_at": 2}
		sort.Slice(t.show, func(a, b int) bool {
			x, y := t.Cols[t.show[a]].Name, t.Cols[t.show[b]].Name
			if rank[x] != rank[y] {
				return rank[x] < rank[y]
			}
			return x < y
		})
		tables[name] = t
	}
	return tables
}

func (c Column) ddl(t *Table) string {
	types := map[Kind]string{Int: "INTEGER", Bool: "INTEGER", Float: "REAL"}
	typ := types[c.Kind]
	if typ == "" {
		typ = "TEXT"
	}
	s := `"` + c.Name + `" ` + typ
	if c.Name == "id" && c.Kind == Int {
		return s + " PRIMARY KEY AUTOINCREMENT"
	}
	if !c.Nullable {
		s += " NOT NULL"
	}
	if c.Default != nil {
		switch v := c.Default.(type) {
		case bool:
			if v {
				s += " DEFAULT 1"
			} else {
				s += " DEFAULT 0"
			}
		case string:
			s += " DEFAULT '" + strings.ReplaceAll(v, "'", "''") + "'"
		default:
			s += fmt.Sprint(" DEFAULT ", v)
		}
	}
	if fk, ok := t.fks[c.Name]; ok {
		s += " REFERENCES " + fk[0] + "(id) ON DELETE " + fk[1]
	}
	return s
}

// ddl returns the statements that create the table. Opening an older file adds the columns that it misses.
func (t *Table) ddl() []string {
	cols := make([]string, len(t.Cols))
	for i, c := range t.Cols {
		cols[i] = c.ddl(t)
	}
	out := []string{fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (%s)", t.Name, strings.Join(cols, ", "))}
	add := func(kind string, defs [][]string) {
		for _, def := range defs {
			name := t.Name + "_" + strings.NewReplacer(", ", "_").Replace(def[0])
			s := fmt.Sprintf("CREATE %sINDEX IF NOT EXISTS %s ON %s (%s)", kind, name, t.Name, def[0])
			if len(def) > 1 {
				s += " WHERE " + def[1]
			}
			out = append(out, s)
		}
	}
	add("UNIQUE ", t.unique)
	add("", t.index)
	return out
}
