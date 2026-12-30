package store

import (
	"strings"
	"testing"
)

// Exercise both paths used by API handlers, including nested rows. Give
// every hidden column its own value so the privileged case tests the fixture.
func TestSchemaSecretVisibility(t *testing.T) {
	d := open(t)
	for name, table := range d.tables {
		r := d.New(name)
		var keys []string
		for _, c := range table.Cols {
			if !c.Hidden {
				continue
			}
			keys = append(keys, c.Name)
			marker := "marker_" + name + "_" + c.Name + "_end"
			switch c.Kind {
			case Bool:
				r.Set(c.Name, true)
			case JSON, EncryptedJSON:
				r.Set(c.Name, map[string]any{"value": marker})
			case Text, Encrypted:
				r.Set(c.Name, marker)
			default:
				t.Fatalf("need a fixture for %s.%s", name, c.Name)
			}
		}
		if len(keys) == 0 {
			continue
		}
		for _, allow := range []bool{false, true} {
			show := Show{Row: r, Secrets: allow}
			for _, v := range []any{show, show.ToMap()} {
				raw := string(AppendJSON(nil, v))
				for _, key := range keys {
					if strings.Contains(raw, "\""+key+"\":") != allow {
						t.Errorf("%s.%s visibility, secrets=%t", name, key, allow)
					}
					if table.Cols[table.col(key)].Kind != Bool && strings.Contains(raw, "marker_"+name+"_"+key+"_end") != allow {
						t.Errorf("%s.%s value, secrets=%t", name, key, allow)
					}
				}
			}
		}
	}
}
