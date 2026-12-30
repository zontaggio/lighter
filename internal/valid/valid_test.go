package valid

import (
	"reflect"
	"testing"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		rules []any
		value any
		want  []string
	}{
		{Name, nil, []string{"The name field is required."}},
		{Name, "", []string{"The name field is required."}},
		{Name, "ab", []string{"The name must be at least 3 characters."}},
		{Name, "ok;rm", []string{NameMessages["name.regex"]}},
		{Name, "Ação 1", nil},
		{OptionalName, nil, nil},
		{[]any{"integer", "min:1", "max:9"}, "10", []string{"The field field must not be greater than 9."}},
		{[]any{"integer"}, "1.5", []string{"The field field must be an integer."}},
		{[]any{"boolean"}, "true", []string{"The field field must be true or false."}},
		{[]any{"string"}, int64(3), []string{"The field field must be a string."}},
		{[]any{"string|in:a,b"}, "c", []string{"The selected field is invalid."}},
		{[]any{"array", "max:1"}, []any{int64(1), int64(2)}, []string{"The field field must not have more than 1 items."}},
		{ExposedPorts, "80,70000", []string{"Each exposed port must be between 1 and 65535."}},
		{ExposedPorts, "80,443", nil},
		{ImageTag, "${TAG:-1.2}", nil},
		{ImageTag, "a b", []string{"The field field format is invalid."}},
		{PortMappings, "127.0.0.1:8080:80/tcp,[::1]::80", nil},
		{PortMappings, "80", []string{"The field field format is invalid."}},
		{ShellSafe, "npm run build && echo 'a;b'", nil},
		{ShellSafe, "echo $(id)", []string{"The field field format is invalid."}},
		{Domains, "https://a.example.com,http://localhost", []string{"Invalid URL: http://localhost. The hostname must be a fully qualified domain name."}},
		{Domains, "ftp://a.example.com", []string{"Invalid URL scheme: ftp for URL: ftp://a.example.com. Only http and https are supported."}},
		{Domains, "https://a.example.com:99999", []string{"Invalid port for URL: https://a.example.com:99999. The port must be between 1 and 65535."}},
	}
	for _, c := range cases {
		field, data := "field", map[string]any{}
		if &c.rules[0] == &Name[0] {
			field = "name"
		}
		if c.value != nil {
			data[field] = c.value
		}
		if got := Check(data, Rules{field: c.rules}, NameMessages)[field]; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: got %q, want %q", c.value, got, c.want)
		}
	}
}

func TestNestedAndConditional(t *testing.T) {
	data := map[string]any{"data": []any{map[string]any{"key": "A"}, map[string]any{}}, "type": "s3"}
	got := Check(data, Rules{"data.*.key": {"required"}, "bucket": {"required_if:type,s3"}, "name": {"required_without:uuid"}})
	want := Errors{
		"data.1.key": {"The data.1.key field is required."},
		"bucket":     {"The bucket field is required when type is s3."},
		"name":       {"The name field is required when uuid is not present."},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestNormalizeDomains(t *testing.T) {
	if got := NormalizeDomains("HTTPS://User:Pw@App.Example.com:443/Path?Q=1, http://B.example.com"); got != "https://User:Pw@app.example.com:443/Path?Q=1,http://b.example.com" {
		t.Fatal(got)
	}
}

func TestVolumeNamesAndPaths(t *testing.T) {
	for _, name := range []string{"app", "app-1", "data_2", "cache.v1"} {
		if !VolumeNamePattern.MatchString(name) || !DirectoryPattern.MatchString("/data/"+name) {
			t.Error(name)
		}
	}
	for _, s := range []string{"a;b", "a|b", "a$(id)", "a`id`", "a b", "a&b", "a>b", "a\nb", "a'b"} {
		if VolumeNamePattern.MatchString(s) || DirectoryPattern.MatchString("/"+s) {
			t.Error(s)
		}
	}
	if !DirectoryPattern.MatchString("/") || DirectoryPattern.MatchString("../path") || VolumeNamePattern.MatchString("-flag") {
		t.Error("path or flag")
	}
}
