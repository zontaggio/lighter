package dockeropts

import (
	"github.com/zontaggio/jangada/internal/doc"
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

func TestCustomCommands(t *testing.T) {
	for _, text := range []string{"--hostname=my-host", "--hostname   my-host"} {
		v, unknown := ParseWithWarnings(text + ` --dns 1.1.1.1 --dns=8.8.8.8 --runtime runc --tmpfs /tmp --tmpfs /run:rw,size=64m --add-host=db:10.0.0.5 --read-only=false --init -it --ulimit bad --shm-size "" --device`)
		if len(unknown) != 0 || v.Str("hostname") != "my-host" || !reflect.DeepEqual(v.List("dns"), []any{"1.1.1.1", "8.8.8.8"}) || v.Str("runtime") != "runc" || len(v.List("tmpfs")) != 2 || len(v.List("extra_hosts")) != 1 || v.Get("read_only") != false || !v.Has("init") || v.Has("ulimits") || v.Has("shm_size") || v.Has("devices") {
			t.Fatal(v, unknown)
		}
	}
	v, w := ParseWithWarnings(`--network=host --name app -e FOO=bar -v /a:/b --entrypoint "sh -c 'run --verbose -it'" --cap-add NET_ADMIN --pids-limit -1 ---privileged --network bridge`)
	if !reflect.DeepEqual(w, []string{"network", "name", "-e", "-v"}) || v.Has("tty") || v.Has("privileged") || v.Str("entrypoint") != "sh -c 'run --verbose -it'" {
		t.Fatal(v, w)
	}
	if got := SeccompMounts(`--security-opt seccomp=/etc/docker/seccomp.json --security-opt "seccomp:/srv/app profile.json" --security-opt seccomp=/etc/../root/x.json --security-opt seccomp=unconfined --security-opt apparmor=unconfined`); got != "--mount 'type=bind,source=/etc/docker/seccomp.json,target=/etc/docker/seccomp.json,readonly' " {
		t.Fatal(got)
	}
}
