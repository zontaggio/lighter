package dockeropts

import (
	"jangada/internal/doc"
	"reflect"
	"testing"
)

func TestGPU(t *testing.T) {
	for _, tc := range []struct {
		count, ids, opts string
		want             any
		devices          []any
		options          map[string]string
	}{
		{"all", "", "", "all", nil, nil},
		{"2", "0", "foo = a,b", int64(2), nil, map[string]string{"foo": "a,b"}},
		{"", "0, 2,", "v: false\nlevel: 2", nil, []any{"0", "2"}, map[string]string{"v": "false", "level": "2"}},
		{"", "", "not an option", nil, nil, nil},
	} {
		d := GPU("", tc.count, tc.ids, tc.opts).Map("resources").Map("reservations").List("devices")[0].(*doc.Map)
		ids, _ := d.Get("device_ids").([]any)
		var opts map[string]string
		if m := d.Map("options"); m != nil {
			opts = map[string]string{}
			for _, k := range m.Keys() {
				opts[k] = m.Str(k)
			}
		}
		if d.Get("driver") != nil || d.Get("count") != tc.want || !reflect.DeepEqual(ids, tc.devices) || !reflect.DeepEqual(opts, tc.options) {
			t.Error(tc, d)
		}
	}
}
