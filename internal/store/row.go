package store

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const isoFormat = "2006-01-02T15:04:05.000000Z"

// cipherText is an encrypted value as it is in the file. A Row decrypts it when it is read.
type cipherText string

// Row is one record. Values are nil, int64, float64, bool, string, or decoded JSON.
type Row struct {
	T      *Table
	db     *core
	v      []any
	dirty  map[int]any // changed columns with the earlier value
	Stored bool
	Local  any            `json:"-"` // temporary data for this instance only, never stored or shown
	Extra  map[string]any // values that are shown with the row but not stored, such as relations
}

func (r *Row) at(i int) any {
	switch v := r.v[i].(type) {
	case cipherText:
		plain, err := r.db.crypt.Decrypt(string(v))
		if err != nil {
			// Old GitLab installations stored webhook tokens in plaintext.
			legacyToken := r.T.Name == "gitlab_apps" && r.T.Cols[i].Name == "webhook_token" && !strings.HasPrefix(string(v), "eyJpdiI6")
			if r.T.Cols[i].Kind == EncryptedJSON || legacyToken {
				plain = string(v)
			} else {
				return nil
			}
		}
		if r.T.Cols[i].Kind == EncryptedJSON {
			r.v[i] = decodeJSON(plain)
		} else {
			r.v[i] = plain
		}
	case json.RawMessage:
		r.v[i] = decodeJSON(string(v))
	}
	return r.v[i]
}

func decodeJSON(s string) any {
	var out any
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	if d.Decode(&out) != nil {
		return nil
	}
	return Normalize(out)
}

// Normalize turns JSON numbers into int64 or float64, in place.
func Normalize(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = Normalize(e)
		}
	case []any:
		for i, e := range x {
			x[i] = Normalize(e)
		}
	}
	return v
}

func (r *Row) Get(column string) any {
	if i, ok := r.T.byName[column]; ok {
		return r.at(i)
	}
	if v, ok := r.Extra[column]; ok {
		return v
	}
	panic(fmt.Sprintf("store: table %s has no column %s", r.T.Name, column))
}

func (r *Row) Has(column string) bool   { return r.T.Has(column) }
func (r *Row) Null(column string) bool  { return r.Get(column) == nil }
func (r *Row) Blank(column string) bool { return strings.TrimSpace(r.Str(column)) == "" }
func (r *Row) ID() int64                { return r.Int("id") }
func (r *Row) UUID() string             { return r.Str("uuid") }

func (r *Row) Str(column string) string { return String(r.Get(column)) }

// String formats a value as PHP does when it casts to string.
func String(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		if x {
			return "1"
		}
		return ""
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func (r *Row) Int(column string) int64 { return ToInt(r.Get(column)) }

func ToInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	case string:
		i, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return i
	}
	return 0
}

func (r *Row) Bool(column string) bool { return ToBool(r.Get(column)) }

func ToBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x == "1" || x == "true" || x == "on" || x == "yes"
	}
	return false
}

func (r *Row) Map(column string) map[string]any { m, _ := r.Get(column).(map[string]any); return m }
func (r *Row) List(column string) []any         { l, _ := r.Get(column).([]any); return l }
func (r *Row) Time(column string) time.Time     { return ParseTime(r.Str(column)) }

// ParseTime reads the stored format and the formats that API clients send. Times without a zone are UTC.
func ParseTime(s string) time.Time {
	for _, layout := range []string{isoFormat, time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02 15:04:05Z07", "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// Set changes a value. The type follows the column, so a bool column takes 1, "1", or true.
func (r *Row) Set(column string, value any) *Row {
	i := r.T.col(column)
	value = r.T.Cols[i].convert(value)
	old := r.at(i)
	if same(old, value) {
		return r
	}
	if r.dirty == nil {
		r.dirty = map[int]any{}
	}
	if _, ok := r.dirty[i]; !ok {
		r.dirty[i] = old
	}
	r.v[i] = value
	return r
}

func same(a, b any) bool {
	switch a.(type) {
	case nil, string, int64, float64, bool:
		switch b.(type) {
		case nil, string, int64, float64, bool:
			return a == b
		}
		return false
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (c Column) convert(value any) any {
	if value == nil {
		return nil
	}
	switch c.Kind {
	case Int:
		if s, ok := value.(string); ok && strings.TrimSpace(s) == "" {
			return nil
		}
		return ToInt(value)
	case Bool:
		return ToBool(value)
	case Float:
		switch x := value.(type) {
		case float64:
			return x
		case string:
			f, _ := strconv.ParseFloat(x, 64)
			return f
		}
		return float64(ToInt(value))
	case Time, RawTime:
		t, ok := value.(time.Time)
		if !ok {
			t = ParseTime(String(value))
		}
		if t.IsZero() {
			return nil
		}
		return t.UTC().Format(isoFormat)
	case JSON, EncryptedJSON:
		if s, ok := value.(string); ok {
			return decodeJSON(s)
		}
		raw, _ := json.Marshal(value) // one shape for structs, typed maps, and slices
		return decodeJSON(string(raw))
	}
	if s, ok := value.(string); ok {
		return s
	}
	switch value.(type) {
	case []any, map[string]any:
		raw, _ := json.Marshal(value)
		return string(raw)
	}
	return String(value)
}

// Fill sets many columns and ignores names that are no columns.
func (r *Row) Fill(values map[string]any) *Row {
	for k, v := range values {
		if r.T.Has(k) {
			r.Set(k, v)
		}
	}
	return r
}

// Dirty tells whether one of the columns, or any column when none is given, has a change that is not saved.
func (r *Row) Dirty(columns ...string) bool {
	if len(columns) == 0 {
		return len(r.dirty) > 0
	}
	for _, c := range columns {
		if _, ok := r.dirty[r.T.col(c)]; ok {
			return true
		}
	}
	return false
}

// Take copies the stored value of a column from a newer copy of the same row.
func (r *Row) Take(from *Row, column string) {
	i := r.T.col(column)
	r.v[i] = from.v[i]
	delete(r.dirty, i)
}

// Original returns the value of the column before the changes that are not saved.
func (r *Row) Original(column string) any {
	i := r.T.col(column)
	if old, ok := r.dirty[i]; ok {
		return old
	}
	return r.at(i)
}

func (r *Row) With(key string, value any) *Row {
	if r.Extra == nil {
		r.Extra = map[string]any{}
	}
	r.Extra[key] = value
	return r
}

// Show is a row in a JSON response. Hidden columns need Secrets; Except names columns to leave out.
type Show struct {
	Row      *Row
	Secrets  bool
	Except   map[string]bool
	Only     map[string]bool
	Redacted map[string]string // replacements for visible columns only
}

// ToMap returns the shown values, for responses that change them before they are sent.
func (s Show) ToMap() map[string]any {
	out := make(map[string]any, len(s.Row.v)+len(s.Row.Extra))
	for i, c := range s.Row.T.Cols {
		if (!c.Hidden || s.Secrets) && !s.Except[c.Name] && (s.Only == nil || s.Only[c.Name]) {
			if value, ok := s.Redacted[c.Name]; ok {
				out[c.Name] = value
			} else {
				out[c.Name] = s.Row.shown(i)
			}
		}
	}
	for k, v := range s.Row.Extra {
		if !s.Except[k] {
			out[k] = v
		}
	}
	return out
}

func (r *Row) shown(i int) any {
	v := r.at(i)
	if s, ok := v.(string); ok && r.T.Cols[i].Kind == RawTime && len(s) >= 19 {
		return s[:10] + " " + s[11:19]
	}
	return v
}

// AppendJSON writes any value of a response. Rows go straight from their columns, without a map in between.
func AppendJSON(b []byte, v any) []byte {
	switch x := v.(type) {
	case nil:
		return append(b, "null"...)
	case bool:
		return strconv.AppendBool(b, x)
	case int:
		return strconv.AppendInt(b, int64(x), 10)
	case int64:
		return strconv.AppendInt(b, x, 10)
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.AppendInt(b, int64(x), 10)
		}
		return strconv.AppendFloat(b, x, 'g', -1, 64)
	case string:
		return appendString(b, x)
	case *Row:
		return Show{Row: x}.appendJSON(b)
	case Show:
		return x.appendJSON(b)
	case []*Row:
		b = append(b, '[')
		for i, r := range x {
			if i > 0 {
				b = append(b, ',')
			}
			b = Show{Row: r}.appendJSON(b)
		}
		return append(b, ']')
	case []Show:
		b = append(b, '[')
		for i, r := range x {
			if i > 0 {
				b = append(b, ',')
			}
			b = r.appendJSON(b)
		}
		return append(b, ']')
	case []any:
		b = append(b, '[')
		for i, e := range x {
			if i > 0 {
				b = append(b, ',')
			}
			b = AppendJSON(b, e)
		}
		return append(b, ']')
	case map[string]any:
		b = append(b, '{')
		first := true
		for _, k := range sortedKeys(x) {
			if !first {
				b = append(b, ',')
			}
			first = false
			b = append(appendString(b, k), ':')
			b = AppendJSON(b, x[k])
		}
		return append(b, '}')
	}
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append(b, raw...)
}

func (s Show) appendJSON(b []byte) []byte {
	if s.Row == nil {
		return append(b, "null"...)
	}
	b = append(b, '{')
	start := len(b)
	field := func(name string, v any) {
		if len(b) > start {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, name...)
		b = append(b, '"', ':')
		b = AppendJSON(b, v)
	}
	t := s.Row.T
	for _, i := range t.show {
		c := &t.Cols[i]
		if c.Hidden && !s.Secrets || s.Except[c.Name] || s.Only != nil && !s.Only[c.Name] {
			continue
		}
		if _, replaced := s.Row.Extra[c.Name]; replaced {
			continue
		}
		if value, ok := s.Redacted[c.Name]; ok {
			field(c.Name, value)
			continue
		}
		if raw, ok := s.Row.v[i].(json.RawMessage); ok { // JSON that nobody read goes out as it is
			field(c.Name, raw)
			continue
		}
		field(c.Name, s.Row.shown(i))
	}
	for _, k := range sortedKeys(s.Row.Extra) {
		if !s.Except[k] {
			field(k, s.Row.Extra[k])
		}
	}
	return append(b, '}')
}
