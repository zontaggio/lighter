package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

type core struct {
	Owner       any // application that opened this database, shared by transactions
	read, write *sql.DB
	crypt       *Crypt
	tables      map[string]*Table
	stmts       sync.Map // SQL text -> *sql.Stmt on the read pool
	hooks       map[string][]func(*DB, Event, *Row)
}

// DB runs queries. The methods panic when SQL fails, because that is a bug or a broken disk and no caller can
// repair it: the HTTP server and the job workers recover and report it. A record that is not there is a nil *Row.
type DB struct {
	*core
	tx       *sql.Tx
	after    *[]func()
	rollback *[]func()
	By       any // who makes the changes, for hooks. As sets it.
}

// As returns the same database for the changes of one actor.
func (d *DB) As(by any) *DB {
	return &DB{core: d.core, tx: d.tx, after: d.after, rollback: d.rollback, By: by}
}

// AfterCommit runs f when the open transaction is stored, or at once without one.
func (d *DB) AfterCommit(f func()) {
	if d.after == nil {
		f()
		return
	}
	*d.after = append(*d.after, f)
}

// OnRollback undoes a filesystem change made by a hook in this transaction.
func (d *DB) OnRollback(f func()) {
	if d.rollback != nil {
		*d.rollback = append(*d.rollback, f)
	}
}

type Event int

const (
	Saving Event = iota // before an insert or update: the hook can still set columns
	Created
	Updated  // Dirty and Original still give the changes
	Deleting // before a soft or real delete
	Purging  // before a real delete, after Deleting
)

func Open(path, appKey string) (*DB, error) {
	crypt, err := NewCrypt(appKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=cache_size(-2000)&_pragma=temp_store(MEMORY)"
	c := &core{crypt: crypt, tables: loadSchema(), hooks: map[string][]func(*DB, Event, *Row){}}
	if c.write, err = sql.Open("sqlite", dsn+"&_txlock=immediate"); err != nil {
		return nil, err
	}
	c.write.SetMaxOpenConns(1) // SQLite has one writer: waiting here is cheaper than SQLITE_BUSY
	if c.read, err = sql.Open("sqlite", dsn+"&_pragma=query_only(1)"); err != nil {
		return nil, err
	}
	readers := min(max(runtime.NumCPU(), 2), 8)
	c.read.SetMaxOpenConns(readers)
	c.read.SetMaxIdleConns(readers)
	c.read.SetConnMaxIdleTime(time.Minute)
	db := &DB{core: c}
	if err := db.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("prepare %s: %w", path, err)
	}
	return db, os.Chmod(path, 0o600)
}

func (d *DB) Close() error { d.read.Close(); return d.write.Close() }

// migrate creates missing tables and indexes and adds missing columns. schema.json is the only description.
func (d *DB) migrate() error {
	tx, err := d.write.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, name := range sortedKeys(d.tables) {
		t := d.tables[name]
		have := map[string]bool{}
		rows, err := tx.Query("SELECT name FROM pragma_table_info(?)", name)
		if err != nil {
			return err
		}
		for rows.Next() {
			var column string
			rows.Scan(&column)
			have[column] = true
		}
		rows.Close()
		ddl := t.ddl()
		if len(have) > 0 {
			for _, c := range t.Cols {
				if !have[c.Name] {
					if _, err := tx.Exec("ALTER TABLE " + name + " ADD COLUMN " + c.ddl(t)); err != nil {
						return err
					}
				}
			}
			ddl = ddl[1:]
		}
		for _, s := range ddl {
			if _, err := tx.Exec(s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
	}
	return tx.Commit()
}

func (d *DB) Crypt() *Crypt { return d.crypt }

func (d *DB) Table(name string) *Table {
	t := d.tables[name]
	if t == nil {
		panic("store: no table " + name)
	}
	return t
}

// On registers what must happen when rows of the table change. The hook runs in the same transaction.
func (d *DB) On(table string, hook func(*DB, Event, *Row)) {
	d.Table(table)
	d.hooks[table] = append(d.hooks[table], hook)
}

func (d *DB) fire(e Event, r *Row) {
	for _, hook := range d.hooks[r.T.Name] {
		hook(d, e, r)
	}
}

func check(err error, query string) {
	if err != nil {
		panic(fmt.Errorf("store: %w in %s", err, query))
	}
}

func (d *DB) query(q string, args []any) *sql.Rows {
	for i, a := range args {
		if t, ok := a.(time.Time); ok {
			args[i] = t.UTC().Format(isoFormat)
		}
	}
	if d.tx != nil {
		rows, err := d.tx.Query(q, args...)
		check(err, q)
		return rows
	}
	stmt, ok := d.stmts.Load(q)
	if !ok {
		prepared, err := d.read.Prepare(q)
		check(err, q)
		var raced bool
		if stmt, raced = d.stmts.LoadOrStore(q, prepared); raced {
			prepared.Close()
		}
	}
	rows, err := stmt.(*sql.Stmt).Query(args...)
	check(err, q)
	return rows
}

// expand replaces the "?" of a slice argument with one "?" for each element, for IN (?).
func expand(where string, args []any) (string, []any) {
	if !slices.ContainsFunc(args, isList) {
		return where, args
	}
	var b strings.Builder
	var out []any
	next := 0
	for _, c := range where {
		if c != '?' {
			b.WriteRune(c)
			continue
		}
		list := []any{args[next]}
		switch x := args[next].(type) {
		case []int64:
			list = toAny(x)
		case []string:
			list = toAny(x)
		case []any:
			list = x
		}
		next++
		if len(list) == 0 {
			b.WriteString("NULL")
			continue
		}
		b.WriteString("?" + strings.Repeat(",?", len(list)-1))
		out = append(out, list...)
	}
	return b.String(), out
}

func isList(v any) bool {
	switch v.(type) {
	case []int64, []string, []any:
		return true
	}
	return false
}

func toAny[T any](in []T) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// All returns the rows that match. where is SQL after WHERE and can end with ORDER BY and LIMIT; empty means every
// row. Rows of tables with soft deletes stay out unless where names deleted_at.
func (d *DB) All(table, where string, args ...any) []*Row {
	t := d.Table(table)
	where, args = expand(where, args)
	cond, tail := where, ""
	if i := indexTail(where); i >= 0 {
		cond, tail = strings.TrimSpace(where[:i]), " "+where[i:]
	}
	if t.Soft && !strings.Contains(where, "deleted_at") {
		if cond == "" {
			cond = "deleted_at IS NULL"
		} else {
			cond = "deleted_at IS NULL AND (" + cond + ")"
		}
	}
	q := "SELECT " + t.columns + " FROM " + table
	if cond != "" {
		q += " WHERE " + cond
	}
	rows := d.query(q+tail, args)
	defer rows.Close()
	var out []*Row
	raw := make([]any, len(t.Cols))
	ptr := make([]any, len(t.Cols))
	for i := range raw {
		ptr[i] = &raw[i]
	}
	for rows.Next() {
		check(rows.Scan(ptr...), q)
		r := &Row{T: t, db: d.core, v: make([]any, len(t.Cols)), Stored: true}
		for i, v := range raw {
			r.v[i] = t.Cols[i].load(v)
		}
		out = append(out, r)
	}
	check(rows.Err(), q)
	return out
}

func indexTail(where string) int {
	best := -1
	for _, word := range []string{"ORDER BY ", "LIMIT "} {
		if i := strings.Index(where, word); i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

func (c Column) load(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case int64:
		switch c.Kind {
		case Bool:
			return x != 0
		case Float:
			return float64(x)
		}
		return x
	case float64:
		return x
	case []byte:
		v = string(x)
	case time.Time:
		v = x.UTC().Format(isoFormat)
	}
	s := v.(string)
	switch c.Kind {
	case Encrypted, EncryptedJSON:
		return cipherText(s)
	case JSON:
		return json.RawMessage(s)
	}
	return s
}

// One returns the first row that matches, or nil.
func (d *DB) One(table, where string, args ...any) *Row {
	if !strings.Contains(where, "LIMIT ") {
		where += " LIMIT 1"
	}
	if rows := d.All(table, strings.TrimSpace(where), args...); len(rows) > 0 {
		return rows[0]
	}
	return nil
}

func (d *DB) Find(table string, id any) *Row     { return d.One(table, "id = ?", id) }
func (d *DB) ByUUID(table string, uuid any) *Row { return d.One(table, "uuid = ?", uuid) }
func (d *DB) Count(table, where string, args ...any) int64 {
	t := d.Table(table)
	where, args = expand(where, args)
	if t.Soft && !strings.Contains(where, "deleted_at") {
		if where == "" {
			where = "1"
		}
		where = "deleted_at IS NULL AND (" + where + ")"
	}
	q := "SELECT COUNT(*) FROM " + table
	if where != "" {
		q += " WHERE " + where
	}
	return ToInt(d.Value(q, args...))
}

func (d *DB) Exists(table, where string, args ...any) bool {
	return d.One(table, where, args...) != nil
}

// Value runs a query and returns the first column of the first row, or nil.
func (d *DB) Value(q string, args ...any) any {
	rows := d.Rows(q, args...)
	if len(rows) == 0 {
		return nil
	}
	return rows[0][0]
}

// Rows runs any SELECT, for joins and counts that All cannot express.
func (d *DB) Rows(q string, args ...any) [][]any {
	q, args = expand(q, args)
	rows := d.query(q, args)
	defer rows.Close()
	names, err := rows.Columns()
	check(err, q)
	var out [][]any
	for rows.Next() {
		v := make([]any, len(names))
		p := make([]any, len(names))
		for i := range v {
			p[i] = &v[i]
		}
		check(rows.Scan(p...), q)
		for i := range v {
			if raw, ok := v[i].([]byte); ok {
				v[i] = string(raw)
			}
		}
		out = append(out, v)
	}
	check(rows.Err(), q)
	return out
}

// Ints returns the first column of a query as integers, for IN (?).
func (d *DB) Ints(q string, args ...any) []int64 {
	out := []int64{}
	for _, r := range d.Rows(q, args...) {
		out = append(out, ToInt(r[0]))
	}
	return out
}

// Exec runs a statement that changes many rows. Hooks do not run.
func (d *DB) Exec(q string, args ...any) int64 {
	q, args = expand(q, args)
	for i, a := range args {
		switch x := a.(type) {
		case time.Time:
			args[i] = x.UTC().Format(isoFormat)
		case bool:
			args[i] = ToInt(x)
		}
	}
	var res sql.Result
	var err error
	if d.tx != nil {
		res, err = d.tx.Exec(q, args...)
	} else {
		res, err = d.write.Exec(q, args...)
	}
	check(err, q)
	n, _ := res.RowsAffected()
	return n
}

// Tx runs f in one transaction. An error or a panic rolls everything back. Inside f, use only the given DB.
func (d *DB) Tx(f func(*DB) error) error {
	if d.tx != nil {
		return f(d)
	}
	after, err := d.transact(f)
	for _, run := range after {
		run()
	}
	return err
}

// transact holds the only writer, so nothing slow may run in it. The tests look for its name in the stack.
func (d *DB) transact(f func(*DB) error) (after []func(), err error) {
	tx, err := d.write.BeginTx(context.Background(), nil)
	check(err, "BEGIN")
	defer tx.Rollback()
	var undo []func()
	defer func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}()
	if err := f(&DB{core: d.core, tx: tx, after: &after, rollback: &undo, By: d.By}); err != nil {
		return nil, err
	}
	check(tx.Commit(), "COMMIT")
	undo = nil
	return after, nil
}

// New returns a row with the defaults of the table. Save stores it.
func (d *DB) New(table string, values ...map[string]any) *Row {
	t := d.Table(table)
	r := &Row{T: t, db: d.core, v: make([]any, len(t.Cols)), dirty: map[int]any{}}
	for i, c := range t.Cols {
		r.v[i] = c.convert(c.Default)
	}
	for _, v := range values {
		for k, x := range v {
			r.Set(k, x)
		}
	}
	return r
}

// Create stores a new row and returns it.
func (d *DB) Create(table string, values map[string]any) *Row {
	r := d.New(table, values)
	d.Save(r)
	return r
}

func (r *Row) stored(i int) any {
	v := r.v[i]
	switch x := v.(type) {
	case nil:
		return nil
	case bool:
		return ToInt(x)
	case cipherText:
		return string(x)
	case json.RawMessage:
		return string(x)
	}
	switch r.T.Cols[i].Kind {
	case Encrypted:
		return r.db.crypt.Encrypt(v.(string))
	case JSON:
		return string(AppendJSON(nil, v))
	case EncryptedJSON:
		return r.db.crypt.Encrypt(string(AppendJSON(nil, v)))
	}
	return v
}

// Save inserts or updates the row, sets uuid and times, and runs the hooks of the table.
func (d *DB) Save(r *Row) {
	check(d.Tx(func(tx *DB) error { tx.save(r); return nil }), "save "+r.T.Name)
}

func (d *DB) save(r *Row) {
	if r.Stored && len(r.dirty) == 0 {
		return
	}
	d.fire(Saving, r)
	now := Now().UTC().Format(isoFormat)
	if r.Stored {
		if len(r.dirty) == 0 {
			return
		}
		if r.T.Has("updated_at") && !r.Dirty("updated_at") {
			r.Set("updated_at", now)
		}
		var sets []string
		var args []any
		for i := range r.T.Cols {
			if _, ok := r.dirty[i]; ok {
				sets = append(sets, `"`+r.T.Cols[i].Name+`"=?`)
				args = append(args, r.stored(i))
			}
		}
		d.Exec("UPDATE "+r.T.Name+" SET "+strings.Join(sets, ",")+" WHERE id=?", append(args, r.ID())...)
		d.fire(Updated, r)
		r.dirty = nil
		return
	}
	if i, ok := r.T.byName["uuid"]; ok && (r.v[i] == nil || r.v[i] == "") {
		r.v[i] = NewID()
	}
	for i, c := range r.T.Cols {
		if r.v[i] == nil && (c.Name == "created_at" || c.Name == "updated_at" || !c.Nullable && (c.Kind == Time || c.Kind == RawTime)) {
			r.v[i] = now
		}
	}
	var names, marks []string
	var args []any
	for i, c := range r.T.Cols {
		if r.v[i] == nil {
			continue
		}
		names, marks, args = append(names, `"`+c.Name+`"`), append(marks, "?"), append(args, r.stored(i))
	}
	q := "INSERT INTO " + r.T.Name + " (" + strings.Join(names, ",") + ") VALUES (" + strings.Join(marks, ",") + ")"
	res, err := d.tx.Exec(q, args...)
	check(err, q)
	if r.T.HasID && r.v[r.T.byName["id"]] == nil {
		r.v[r.T.byName["id"]], _ = res.LastInsertId()
	}
	r.Stored = true
	d.fire(Created, r)
	r.dirty = nil
}

// Update sets values and saves the row.
func (d *DB) Update(r *Row, values map[string]any) *Row {
	for k, v := range values {
		r.Set(k, v)
	}
	d.Save(r)
	return r
}

// Delete removes the row, or marks it as deleted when the table has soft deletes.
func (d *DB) Delete(r *Row) {
	d.Tx(func(tx *DB) error {
		tx.fire(Deleting, r)
		if r.T.Soft {
			tx.Exec("UPDATE "+r.T.Name+" SET deleted_at=? WHERE id=?", Now(), r.ID())
		} else {
			tx.fire(Purging, r)
			tx.Exec("DELETE FROM "+r.T.Name+" WHERE id=?", r.ID())
		}
		return nil
	})
}

// Purge removes the row also from a table with soft deletes.
func (d *DB) Purge(r *Row) {
	d.Tx(func(tx *DB) error {
		tx.fire(Deleting, r)
		tx.fire(Purging, r)
		tx.Exec("DELETE FROM "+r.T.Name+" WHERE id=?", r.ID())
		return nil
	})
}

// Now is the clock of every stored time. Tests replace it.
var Now = time.Now

const idLetters = "0123456789abcdefghijklmnopqrstuvwxyz"

// NewID returns a public id: 24 lower case letters and digits, as Coolify has. Tests replace it.
var NewID = func() string { return RandomString(24, idLetters) }

// RandomString is fit for secrets.
func RandomString(n int, letters string) string {
	out, b := make([]byte, 0, n), make([]byte, n+n/2)
	limit := 256 - 256%len(letters) // a byte above it would make the first letters more likely
	for len(out) < n {
		rand.Read(b)
		for _, c := range b {
			if int(c) < limit && len(out) < n {
				out = append(out, letters[int(c)%len(letters)])
			}
		}
	}
	return string(out)
}

func sortedKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func appendString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				b = append(append(b, s[start:i]...), `\ufffd`...)
				i++
				start = i
				continue
			}
			i += size
			continue
		}
		if c >= 0x20 && c != '"' && c != '\\' {
			i++
			continue
		}
		b = append(b, s[start:i]...)
		switch c {
		case '"', '\\':
			b = append(b, '\\', c)
		case '\n':
			b = append(b, '\\', 'n')
		case '\r':
			b = append(b, '\\', 'r')
		case '\t':
			b = append(b, '\\', 't')
		default:
			b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
		}
		i++
		start = i
	}
	return append(append(b, s[start:]...), '"')
}
