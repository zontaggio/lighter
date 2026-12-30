package doc

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// The expected texts come from Symfony's Yaml::dump in the official Coolify image.
func TestDumpMatchesSymfony(t *testing.T) {
	raw, err := os.ReadFile("testdata/symfony.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseJSON(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.(*Map).List("strings") {
		in, want := c.(*Map).Str("in"), c.(*Map).Str("out")
		if got := Dump(New("k", in), 10, 2); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		back, err := ParseMap(want)
		if err != nil || back.Get("k") != in {
			t.Errorf("%q does not survive: %v %v", in, back.Get("k"), err)
		}
	}
	for _, c := range v.(*Map).List("trees") {
		m := c.(*Map)
		if got := Dump(m.Get("in"), int(m.Get("inline").(int64)), int(m.Get("indent").(int64))); got != m.Str("out") {
			t.Errorf("got\n%s\nwant\n%s", got, m.Str("out"))
		}
	}
}

func TestParseKeepsOrderAndMerges(t *testing.T) {
	m, err := ParseMap("z: &d {a: 1, b: yes}\na:\n  <<: *d\n  b: 0755\n  c: 1.50\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := Dump(m, 10, 2); got != "z:\n  a: 1\n  b: 'yes'\na:\n  a: 1\n  b: '0755'\n  c: 1.5\n" {
		t.Error(got)
	}
}

func TestComposeAliases(t *testing.T) {
	var raw strings.Builder
	raw.WriteString("\ufeffx-defaults: &defaults\n  image: alpine\nservices:\n")
	for i := 1; i <= 257; i++ {
		fmt.Fprintf(&raw, "  web-%d:\n    <<: *defaults\n", i)
		if i != 129 && i != 256 && i != 257 {
			continue
		}
		m, err := ParseMap(raw.String())
		if i == 257 {
			if err == nil || !strings.Contains(err.Error(), "256") {
				t.Error("missing alias bound")
			}
			continue
		}
		if err != nil || m.Map("services").Len() != i || m.Map("services").Map("web-129").Str("image") != "alpine" {
			t.Fatal(i, err)
		}
	}
	m, err := ParseMap(`x-ports:
  &ports
  - '80:80'
x-defaults:
  &defaults
  # settings shared between services
  image: web
  environment:
    &env
    KEY: abc
services:
  web:
    <<: *defaults
    environment:
      <<: *env
      OTHER: def
    ports: *ports
    command: |
      key:
        &not-an-anchor
`)
	if err != nil {
		t.Fatal(err)
	}
	web := m.Map("services").Map("web")
	if web.Str("image") != "web" || web.Map("environment").Len() != 2 || web.List("ports")[0] != "80:80" || web.Str("command") != "key:\n  &not-an-anchor\n" {
		t.Fatal(web)
	}
	if _, err := ParseMap("services:\n  web:\n    &anchor\n    image: nginx\n    command: [unclosed\n"); err == nil {
		t.Fatal("invalid YAML accepted")
	}
}
