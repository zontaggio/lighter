package compose

import (
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/doc"
)

func TestRemovedMounts(t *testing.T) {
	const inspected = `{"name":"/db-abc","service":"db","imageVolumes":{"/data/":{}},"mounts":[{"Type":"volume","Name":"abc_old","Destination":"/data"}]}`
	for _, v := range []struct {
		line         string
		target       any
		keep, remove bool
	}{
		{inspected, nil, false, true}, {inspected, nil, true, false},
		{strings.Replace(inspected, "abc_old", "shared", 1), nil, false, false},
		{strings.Replace(inspected, "abc_old", strings.Repeat("a", 64), 1), nil, false, false},
		{strings.Replace(inspected, "volume", "bind", 1), nil, false, false},
		{strings.Replace(inspected, "/data/", "/other", 1), nil, false, false},
		{strings.Replace(inspected, `"db"`, `"old"`, 1), nil, false, false},
		{inspected, "abc_old:/data", false, false}, {inspected, "new:/data/:ro", false, false},
		{inspected, doc.New("target", "/data"), false, false}, {inspected, "web:${TARGET}", false, false},
		{inspected, "web:/${TARGET}", false, false}, {inspected, "web:/other", false, true},
	} {
		db := doc.New("image", "postgres")
		if v.target != nil {
			db.Set("volumes", []any{v.target})
		}
		got := RemovedMounts("Error: No such object\n"+v.line, "abc", doc.New("db", db), "", map[string]bool{"abc_old": v.keep})
		if (len(got) > 0) != v.remove || v.remove && got[0] != (RemovedMount{"db-abc", "abc_old"}) {
			t.Error(v, got)
		}
	}
}
