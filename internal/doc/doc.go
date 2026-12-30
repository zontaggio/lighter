// Package doc holds YAML and JSON documents with the order of their keys, and writes YAML exactly as Coolify does.
// The same bytes matter: a file with other text would look like a changed configuration on a managed server.
package doc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Map is an object with ordered keys. Values are nil, bool, int64, float64, string, []any, or *Map.
type Map struct {
	keys   []string
	values map[string]any
}

// New makes a map from keys and values in turn: New("image", "redis", "restart", "always").
func New(pairs ...any) *Map {
	m := &Map{values: map[string]any{}}
	for i := 0; i+1 < len(pairs); i += 2 {
		m.Set(pairs[i].(string), pairs[i+1])
	}
	return m
}

func (m *Map) Len() int {
	if m == nil {
		return 0
	}
	return len(m.keys)
}

// Keys returns a copy, so that the map can change in a loop.
func (m *Map) Keys() []string {
	if m == nil {
		return nil
	}
	return slices.Clone(m.keys)
}

func (m *Map) Has(key string) bool {
	if m == nil {
		return false
	}
	_, ok := m.values[key]
	return ok
}

// Get returns nil for a missing key.
func (m *Map) Get(key string) any {
	if m == nil {
		return nil
	}
	return m.values[key]
}

// Map returns the object under the key, or nil. A nil *Map can be read like an empty one.
func (m *Map) Map(key string) *Map   { v, _ := m.Get(key).(*Map); return v }
func (m *Map) List(key string) []any { v, _ := m.Get(key).([]any); return v }
func (m *Map) Str(key string) string { return Text(m.Get(key)) }

// Set keeps the position of a key that exists.
func (m *Map) Set(key string, value any) *Map {
	if _, ok := m.values[key]; !ok {
		m.keys = append(m.keys, key)
	}
	m.values[key] = plain(value)
	return m
}

func (m *Map) Delete(key string) {
	if m == nil {
		return
	}
	if _, ok := m.values[key]; ok {
		delete(m.values, key)
		m.keys = slices.DeleteFunc(m.keys, func(k string) bool { return k == key })
	}
}

// Clone copies the document below the map too.
func (m *Map) Clone() *Map { c, _ := Clone(m).(*Map); return c }

func Clone(v any) any {
	switch x := v.(type) {
	case *Map:
		if x == nil {
			return x
		}
		c := New()
		for _, k := range x.keys {
			c.Set(k, Clone(x.values[k]))
		}
		return c
	case []any:
		c := make([]any, len(x))
		for i := range x {
			c[i] = Clone(x[i])
		}
		return c
	}
	return v
}

func plain(v any) any {
	switch x := v.(type) {
	case int:
		return int64(x)
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	}
	return v
}

// Text turns a scalar into the text that PHP gives: true is "1", false and nil are "".
func Text(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "1"
		}
		return ""
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

// Parse reads one YAML document. Merge keys and aliases are resolved.
func Parse(text string) (any, error) {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(text), &n); err != nil {
		return nil, err
	}
	if len(n.Content) == 0 {
		return nil, nil
	}
	return convert(n.Content[0], 0, &yamlBudget{})
}

// ParseMap is Parse for a document that must be an object.
func ParseMap(text string) (*Map, error) {
	v, err := Parse(text)
	if err != nil {
		return nil, err
	}
	if m, ok := v.(*Map); ok {
		return m, nil
	}
	return nil, errors.New("the YAML document is not a mapping")
}

type yamlBudget struct{ nodes, aliases int }

func convert(n *yaml.Node, depth int, size *yamlBudget) (any, error) {
	if size.nodes++; depth > 100 || size.nodes > 1_000_000 {
		return nil, errors.New("the YAML document is too large")
	}
	switch n.Kind {
	case yaml.AliasNode:
		if n.Alias.Kind == yaml.MappingNode || n.Alias.Kind == yaml.SequenceNode {
			size.aliases++
			if size.aliases > 256 {
				return nil, errors.New("Maximum number of collection aliases (256) exceeded")
			}
		}
		return convert(n.Alias, depth+1, size)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := convert(c, depth+1, size)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		m := New()
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v, err := convert(n.Content[i+1], depth+1, size)
			if err != nil {
				return nil, err
			}
			if k.Tag == "!!merge" {
				list, ok := v.([]any)
				if !ok {
					list = []any{v}
				}
				for _, item := range list {
					if from, ok := item.(*Map); ok {
						for _, name := range from.keys {
							if !m.Has(name) {
								m.Set(name, Clone(from.values[name]))
							}
						}
					}
				}
				continue
			}
			m.Set(k.Value, v)
		}
		return m, nil
	}
	if n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 && n.Tag != "!!binary" {
		return n.Value, nil
	}
	switch n.Tag {
	case "!!null":
		return nil, nil
	case "!!bool":
		return strings.EqualFold(n.Value, "true"), nil
	case "!!int":
		if plainInt.MatchString(n.Value) { // PHP keeps 0755 and 0b11 as text
			return n.Value, nil
		}
		if i, err := strconv.ParseInt(strings.ReplaceAll(n.Value, "_", ""), 0, 64); err == nil {
			return i, nil
		}
	case "!!float":
		var f float64
		if n.Decode(&f) == nil {
			return f, nil
		}
	case "!!binary":
		if raw, err := base64.StdEncoding.DecodeString(n.Value); err == nil {
			return string(raw), nil
		}
	}
	return n.Value, nil
}

var plainInt = regexp.MustCompile(`^[+-]?0[0-9b]|^-0$`)

// ParseJSON reads JSON with the order of its keys.
func ParseJSON(text string) (any, error) {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	return readJSON(d)
}

func readJSON(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		if x == '[' {
			out := []any{}
			for d.More() {
				v, err := readJSON(d)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			_, err = d.Token()
			return out, err
		}
		m := New()
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			v, err := readJSON(d)
			if err != nil {
				return nil, err
			}
			m.Set(k.(string), v)
		}
		_, err = d.Token()
		return m, err
	case json.Number:
		if i, err := x.Int64(); err == nil && !strings.ContainsAny(x.String(), ".eE") {
			return i, nil
		}
		f, err := x.Float64()
		return f, err
	}
	return t, nil
}

func (m *Map) MarshalJSON() ([]byte, error) {
	if m == nil {
		return []byte("null"), nil
	}
	b := []byte{'{'}
	for i, k := range m.keys {
		if i > 0 {
			b = append(b, ',')
		}
		name, _ := json.Marshal(k)
		v, err := json.Marshal(m.values[k])
		if err != nil {
			return nil, err
		}
		b = append(append(append(b, name...), ':'), v...)
	}
	return append(b, '}'), nil
}

// Dump writes YAML as Symfony's Yaml::dump($v, $inline, $indent) does.
func Dump(v any, inline, indent int) string { return dump(v, inline, 0, indent) }

func empty(v any) bool {
	switch x := v.(type) {
	case *Map:
		return x.Len() == 0
	case []any:
		return len(x) == 0
	}
	return true
}

func dump(v any, inline, at, indent int) string {
	pad := strings.Repeat(" ", at)
	if inline <= 0 || empty(v) {
		return pad + Scalar(v)
	}
	var b strings.Builder
	item := func(name string, v any) {
		b.WriteString(pad + name)
		if inline-1 <= 0 || empty(v) {
			b.WriteString(" " + Scalar(v) + "\n")
		} else {
			b.WriteString("\n" + dump(v, inline-1, at+indent, indent))
		}
	}
	switch x := v.(type) {
	case *Map:
		for _, k := range x.keys {
			item(key(k)+":", x.values[k])
		}
	case []any:
		for _, e := range x {
			item("-", e)
		}
	}
	return b.String()
}

var intKey = regexp.MustCompile(`^(0|-?[1-9][0-9]{0,17})$`)

// key writes a key. PHP turns "80" into the number 80 when it is the key of an array.
func key(k string) string {
	if intKey.MatchString(k) {
		return k
	}
	return Scalar(k)
}

var (
	numeric     = regexp.MustCompile(`^[ \t\n\r\v\f]*[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?[ \t\n\r\v\f]*$`)
	mustEscape  = regexp.MustCompile(`[\x00-\x1f]|\x7f|\x{85}|\x{a0}|\x{2028}|\x{2029}`)
	mustQuote   = regexp.MustCompile("[\\s\\v\\x{85}\\p{Z}'\":{}\\[\\],&*#?]|\\A[\\-?|<>=!%@`\\p{Zs}\\x{FEFF}]")
	otherNumber = regexp.MustCompile(`^[+-]?[0-9][0-9_]*(\.[0-9_]+)?$|^[+-]?0o[0-7_]+$|^0x[0-9a-fA-F_]+$|^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(([Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(\.[0-9]*)?([ \t]*(Z|[-+][0-9]{1,2}(:[0-9]{2})?))?)?$`)
	reserved    = []string{"null", "~", "true", "false", "y", "n", "yes", "no", "on", "off", ".inf", ".nan", "..."}
)

// Scalar writes a value on one line.
func Scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		s := strconv.FormatFloat(x, 'g', -1, 64)
		switch {
		case math.IsNaN(x):
			return ".NaN"
		case math.IsInf(x, 0):
			return strings.Replace(strings.TrimPrefix(s, "+"), "Inf", ".Inf", 1)
		case x == math.Trunc(x) && math.Abs(x) < 1e15:
			return strconv.FormatFloat(x, 'f', 1, 64)
		}
		return s
	case *Map:
		if x.Len() == 0 {
			return "{}"
		}
		parts := make([]string, len(x.keys))
		for i, k := range x.keys {
			parts[i] = key(k) + ": " + Scalar(x.values[k])
		}
		return "{ " + strings.Join(parts, ", ") + " }"
	case []any:
		if len(x) == 0 {
			return "{}"
		}
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = Scalar(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	s := Text(v)
	single := "'" + strings.ReplaceAll(s, "'", "''") + "'"
	switch {
	case numeric.MatchString(s) && !strings.ContainsAny(s, "\f\n\r\t\v"), s == "":
		return "'" + s + "'"
	case !utf8.ValidString(s):
		return "!!binary " + base64.StdEncoding.EncodeToString([]byte(s))
	case mustEscape.MatchString(s):
		return double(s)
	case slices.Contains(reserved, strings.ToLower(s)) || mustQuote.MatchString(s):
		if d := double(s); strings.Contains(s, "'") && len(d) < len(single) {
			return d
		}
		return single
	case otherNumber.MatchString(s):
		return single
	}
	return s
}

func double(s string) string {
	b := []byte{'"'}
	for _, r := range s {
		switch r {
		case '\\':
			b = append(b, `\\`...)
		case '"':
			b = append(b, `\"`...)
		case 0:
			b = append(b, `\0`...)
		case 7:
			b = append(b, `\a`...)
		case 8:
			b = append(b, `\b`...)
		case '\t':
			b = append(b, `\t`...)
		case '\n':
			b = append(b, `\n`...)
		case 11:
			b = append(b, `\v`...)
		case 12:
			b = append(b, `\f`...)
		case '\r':
			b = append(b, `\r`...)
		case 27:
			b = append(b, `\e`...)
		case 0x85:
			b = append(b, `\N`...)
		case 0xa0:
			b = append(b, `\_`...)
		case 0x2028:
			b = append(b, `\L`...)
		case 0x2029:
			b = append(b, `\P`...)
		default:
			if r < 32 || r == 127 {
				b = fmt.Appendf(b, `\x%02x`, r)
			} else {
				b = utf8.AppendRune(b, r)
			}
		}
	}
	return string(append(b, '"'))
}
