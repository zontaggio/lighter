package doc

import (
	"os"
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
