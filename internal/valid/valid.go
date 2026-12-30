// Package valid checks request data with the rules and the messages of Laravel, so a rule of Coolify can be
// written the same way here: Rules{"name": {"required", "string", "min:3", NamePattern}}.
package valid

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Rules maps a field to its rules: a string such as "max:255", a pattern, Not(pattern), or a Func.
// A field can go into lists: "data.*.key".
type Rules map[string][]any

// Func returns the messages of the failures.
type Func func(value any) []string

type not struct{ *regexp.Regexp }

func Not(p *regexp.Regexp) any { return not{p} }

// Messages replaces a message: "name.regex" for one field, "regex" for all.
type Messages map[string]string

// Errors maps a field to its messages. A nil map means that everything is valid.
type Errors map[string][]string

func (e Errors) Add(field, message string) {
	if !slices.Contains(e[field], message) {
		e[field] = append(e[field], message)
	}
}

var messages = map[string]string{
	"required": "The :attribute field is required.", "string": "The :attribute field must be a string.",
	"integer": "The :attribute field must be an integer.", "numeric": "The :attribute field must be a number.",
	"boolean": "The :attribute field must be true or false.", "array": "The :attribute field must be an array.",
	"list": "The :attribute field must be a list.", "regex": "The :attribute field format is invalid.",
	"not_regex": "The :attribute field format is invalid.", "in": "The selected :attribute is invalid.",
	"not_in": "The selected :attribute is invalid.", "email": "The :attribute field must be a valid email address.",
	"url": "The :attribute field must be a valid URL.", "ip": "The :attribute field must be a valid IP address.",
	"ipv6": "The :attribute field must be a valid IPv6 address.",
	"ipv4": "The :attribute field must be a valid IPv4 address.", "date": "The :attribute field must be a valid date.",
	"after": "The :attribute field must be a date after :value.", "json": "The :attribute field must be a valid JSON string.",
	"timezone": "The :attribute field must be a valid timezone.", "distinct": "The :attribute field has a duplicate value.",
	"present": "The :attribute field must be present.", "filled": "The :attribute field must have a value.",
	"prohibited": "The :attribute field is prohibited.", "same": "The :attribute field must match :other.",
	"confirmed": "The :attribute field confirmation does not match.", "uuid": "The :attribute field must be a valid UUID.",
	"lowercase": "The :attribute field must be lowercase.", "date_format": "The :attribute field must match the format :value.",
	"starts_with": "The :attribute field must start with one of the following: :values.",
	"ends_with":   "The :attribute field must end with one of the following: :values.",
	"digits":      "The :attribute field must be :value digits.", "alpha_dash": "The :attribute field must only contain letters, numbers, dashes, and underscores.",
	"required_if": "The :attribute field is required when :other is :value.", "required_unless": "The :attribute field is required unless :other is in :values.",
	"required_with": "The :attribute field is required when :values is present.", "required_without": "The :attribute field is required when :values is not present.",
	"required_with_all": "The :attribute field is required when :values are present.", "required_without_all": "The :attribute field is required when none of :values are present.",
	"prohibited_if": "The :attribute field is prohibited when :other is :value.",
	"min.numeric":   "The :attribute field must be at least :min.", "min.string": "The :attribute field must be at least :min characters.", "min.array": "The :attribute field must have at least :min items.",
	"max.numeric": "The :attribute field must not be greater than :max.", "max.string": "The :attribute field must not be greater than :max characters.", "max.array": "The :attribute field must not have more than :max items.",
	"between.numeric": "The :attribute field must be between :min and :max.", "between.string": "The :attribute field must be between :min and :max characters.", "between.array": "The :attribute field must have between :min and :max items.",
	"size.numeric": "The :attribute field must be :size.", "size.string": "The :attribute field must be :size characters.", "size.array": "The :attribute field must contain :size items.",
	"gt.numeric": "The :attribute field must be greater than :value.", "gte.numeric": "The :attribute field must be greater than or equal to :value.",
	"lt.numeric": "The :attribute field must be less than :value.", "lte.numeric": "The :attribute field must be less than or equal to :value.",
}

// Check returns nil when data follows the rules.
func Check(data map[string]any, rules Rules, custom ...Messages) Errors {
	errs := Errors{}
	for field, list := range rules {
		for _, path := range expand(data, field) {
			checkField(errs, data, path, field, list, custom)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// Get reads a value by its path, for example "data.0.key".
func Get(data any, path string) (any, bool) {
	for _, part := range strings.Split(path, ".") {
		switch x := data.(type) {
		case map[string]any:
			v, ok := x[part]
			if !ok {
				return nil, false
			}
			data = v
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			data = x[i]
		default:
			return nil, false
		}
	}
	return data, true
}

func expand(data map[string]any, field string) []string {
	before, after, found := strings.Cut(field, ".*")
	if !found {
		return []string{field}
	}
	var out []string
	parent, _ := Get(data, before)
	add := func(key string) { out = append(out, expand(data, before+"."+key+after)...) }
	switch x := parent.(type) {
	case []any:
		for i := range x {
			add(strconv.Itoa(i))
		}
	case map[string]any:
		for k := range x {
			add(k)
		}
	}
	return out
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

func checkField(errs Errors, data map[string]any, path, field string, list []any, custom []Messages) {
	value, present := Get(data, path)
	numeric, nullable := false, false
	var rules []any
	for _, r := range list {
		if s, ok := r.(string); ok && !strings.HasPrefix(s, "regex:") {
			for _, one := range strings.Split(s, "|") {
				numeric = numeric || one == "integer" || one == "numeric"
				nullable = nullable || one == "nullable"
				rules = append(rules, one)
			}
			continue
		}
		rules = append(rules, r)
	}
	fail := func(rule string, replace ...string) {
		text := ""
		for _, m := range custom {
			for _, key := range []string{path + "." + rule, field + "." + rule, rule} {
				if text == "" {
					text = m[key]
				}
			}
		}
		if text == "" {
			text = messages[rule]
		}
		if text == "" {
			kind := "string"
			if _, isList := value.([]any); isList {
				kind = "array"
			} else if numeric {
				kind = "numeric"
			}
			text = messages[rule+"."+kind]
		}
		label := strings.ReplaceAll(path, "_", " ")
		errs.Add(path, strings.NewReplacer(append([]string{":attribute", label}, replace...)...).Replace(text))
	}
	for _, r := range rules {
		name, arg := "", ""
		if s, ok := r.(string); ok {
			name, arg, _ = strings.Cut(s, ":")
		}
		args := strings.Split(arg, ",")
		label := func(names []string) string { return strings.ReplaceAll(strings.Join(names, " / "), "_", " ") }
		has := func(name string) bool { v, ok := Get(data, name); return ok && !empty(v) }
		needs := false
		switch name {
		case "required":
			needs = true
		case "required_if", "required_unless":
			other, _ := Get(data, args[0])
			needs = slices.Contains(args[1:], text(other)) == (name == "required_if")
			if needs && empty(value) {
				fail(name, ":other", label(args[:1]), ":values", strings.Join(args[1:], ", "), ":value", text(other))
				return
			}
			continue
		case "required_with":
			needs = slices.ContainsFunc(args, has)
		case "required_with_all":
			needs = !slices.ContainsFunc(args, func(a string) bool { return !has(a) })
		case "required_without":
			needs = slices.ContainsFunc(args, func(a string) bool { return !has(a) })
		case "required_without_all":
			needs = !slices.ContainsFunc(args, has)
		case "present":
			if !present {
				fail(name)
				return
			}
			continue
		case "filled":
			if present && empty(value) {
				fail(name)
				return
			}
			continue
		case "prohibited":
			if !empty(value) {
				fail(name)
			}
			continue
		}
		if needs && empty(value) {
			fail(name, ":values", label(args))
			return
		}
		if s, isText := value.(string); !present || value == nil && nullable || isText && strings.TrimSpace(s) == "" {
			continue // Laravel runs only the "required" rules on a missing or empty value
		}
		switch rule := r.(type) {
		case *regexp.Regexp:
			if s, ok := scalar(value); !ok || !rule.MatchString(s) {
				fail("regex")
			}
		case not:
			if s, ok := scalar(value); !ok || rule.MatchString(s) {
				fail("not_regex")
			}
		case Func:
			for _, message := range rule(value) {
				errs.Add(path, message)
			}
		case func(any) []string:
			for _, message := range rule(value) {
				errs.Add(path, message)
			}
		case string:
			if !test(name, args, value, numeric, data, path) {
				min, max := arg, arg
				if name == "between" {
					min, max = args[0], args[len(args)-1]
				}
				fail(name, ":min", min, ":max", max, ":size", arg, ":values", strings.Join(args, ", "), ":value", arg, ":other", label(args[:1]))
			}
		default:
			panic(fmt.Sprintf("valid: unknown rule %T for %s", r, field))
		}
	}
}

func scalar(v any) (string, bool) {
	switch v.(type) {
	case string, int64, float64:
		return text(v), true
	}
	return "", false
}

func text(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

func number(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

func size(v any, numeric bool) (float64, bool) {
	if numeric {
		if f, ok := number(v); ok {
			return f, true
		}
	}
	switch x := v.(type) {
	case []any:
		return float64(len(x)), true
	case map[string]any:
		return float64(len(x)), true
	case string:
		return float64(utf8.RuneCountInString(x)), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case int64, float64:
		return float64(len(text(x))), true
	}
	return 0, false
}

func test(name string, args []string, v any, numeric bool, data map[string]any, path string) bool {
	limit := func(i int) float64 { f, _ := strconv.ParseFloat(args[i], 64); return f }
	s, isText := v.(string)
	switch name {
	case "nullable", "sometimes", "bail", "required", "required_with", "required_with_all", "required_without", "required_without_all":
		return true
	case "string":
		return isText
	case "integer":
		if f, ok := v.(float64); ok {
			return f == float64(int64(f))
		}
		if isText {
			_, err := strconv.ParseInt(s, 10, 64)
			return err == nil && (s == "0" || strings.TrimLeft(strings.TrimPrefix(s, "-"), "0") == strings.TrimPrefix(s, "-"))
		}
		_, ok := v.(int64)
		return ok
	case "numeric":
		_, ok := number(v)
		return ok
	case "boolean":
		switch x := v.(type) {
		case bool:
			return true
		case int64:
			return x == 0 || x == 1
		case string:
			return x == "0" || x == "1"
		}
		return false
	case "array", "list":
		_, list := v.([]any)
		_, object := v.(map[string]any)
		return list || object && name == "array"
	case "min":
		n, ok := size(v, numeric)
		return ok && n >= limit(0)
	case "max":
		n, ok := size(v, numeric)
		return ok && n <= limit(0)
	case "between":
		n, ok := size(v, numeric)
		return ok && n >= limit(0) && n <= limit(1)
	case "size":
		n, ok := size(v, numeric)
		return ok && n == limit(0)
	case "gt", "gte", "lt", "lte":
		bound := 0.0
		if other, ok := Get(data, args[0]); ok {
			bound, _ = number(other)
		} else {
			bound = limit(0)
		}
		n, ok := size(v, true)
		return ok && (name == "gt" && n > bound || name == "gte" && n >= bound || name == "lt" && n < bound || name == "lte" && n <= bound)
	case "in":
		got, ok := scalar(v)
		if b, isBool := v.(bool); isBool {
			got, ok = map[bool]string{true: "1", false: ""}[b], true
		}
		return ok && slices.Contains(args, got)
	case "not_in":
		got, ok := scalar(v)
		return !ok || !slices.Contains(args, got)
	case "email":
		a, err := mail.ParseAddress(s)
		return isText && err == nil && a.Address == s
	case "url":
		u, err := url.Parse(s)
		return isText && err == nil && u.Scheme != "" && u.Host != "" && !strings.ContainsAny(s, " \t\r\n") && (len(args[0]) == 0 || slices.Contains(args, u.Scheme))
	case "ip":
		_, err := netip.ParseAddr(s)
		return isText && err == nil
	case "ipv6":
		a, err := netip.ParseAddr(s)
		return isText && err == nil && a.Is6() && a.Zone() == ""
	case "ipv4":
		a, err := netip.ParseAddr(s)
		return isText && err == nil && a.Is4()
	case "uuid":
		return isText && uuidPattern.MatchString(s)
	case "json":
		return isText && json.Valid([]byte(s))
	case "timezone":
		_, err := time.LoadLocation(s)
		return isText && s != "" && s != "Local" && err == nil
	case "date":
		_, ok := parseDate(s)
		return isText && ok
	case "after":
		bound := time.Now()
		if t, ok := parseDate(args[0]); ok {
			bound = t
		}
		t, ok := parseDate(s)
		return ok && t.After(bound)
	case "date_format":
		layout := strings.NewReplacer("Y", "2006", "m", "01", "d", "02", "H", "15", "i", "04", "s", "05").Replace(strings.Join(args, ","))
		_, err := time.Parse(layout, s)
		return isText && err == nil
	case "distinct":
		return !duplicated(data, path, v)
	case "same":
		other, _ := Get(data, args[0])
		return text(other) == text(v)
	case "confirmed":
		other, _ := Get(data, path+"_confirmation")
		return text(other) == text(v)
	case "lowercase":
		return isText && strings.ToLower(s) == s
	case "starts_with":
		return slices.ContainsFunc(args, func(p string) bool { return strings.HasPrefix(s, p) })
	case "ends_with":
		return slices.ContainsFunc(args, func(p string) bool { return strings.HasSuffix(s, p) })
	case "digits":
		got := text(v)
		return strings.Trim(got, "0123456789") == "" && len(got) == int(limit(0))
	case "alpha_dash":
		return isText && alphaDash.MatchString(s)
	}
	panic("valid: unknown rule " + name)
}

var (
	uuidPattern = regexp.MustCompile(`(?i)^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$`)
	alphaDash   = regexp.MustCompile(`^[\pL\pM\pN_-]+$`)
)

func parseDate(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func duplicated(data map[string]any, path string, v any) bool {
	i := strings.LastIndexByte(path, '.')
	if i < 0 {
		return false
	}
	parent, _ := Get(data, path[:i])
	n := 0
	if list, ok := parent.([]any); ok {
		for _, e := range list {
			if text(e) == text(v) {
				n++
			}
		}
	}
	return n > 1
}
