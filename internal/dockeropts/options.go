package dockeropts

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/doc"
	"go.yaml.in/yaml/v3"
)

var words = regexp.MustCompile(`(?:[^\s"'\\]+|\\.|"(?:\\.|[^"\\])*"|'[^']*')+`)
var quotedWord = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'[^']*'`)
var escapes = regexp.MustCompile("\\\\([\"$`\\\\])")
var shortFlags = regexp.MustCompile(`^-[dit]+$`)

func Parse(text string) *doc.Map { o, _ := ParseWithWarnings(text); return o }
func ParseWithWarnings(text string) (*doc.Map, []string) {
	var unknown []string
	opts := doc.New()
	keys := map[string]string{"add-host": "extra_hosts", "cap-add": "cap_add", "cap-drop": "cap_drop", "security-opt": "security_opt", "sysctl": "sysctls", "device": "devices", "ulimit": "ulimits", "shm-size": "shm_size", "pids-limit": "pids_limit", "read-only": "read_only"}
	args := words.FindAllString(text, -1)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if shortFlags.MatchString(arg) || arg == "--interactive" || arg == "--tty" {
			if arg == "--interactive" || strings.HasPrefix(arg, "-i") || shortFlags.MatchString(arg) && strings.Contains(arg, "i") {
				opts.Set("stdin_open", true)
			}
			if arg == "--tty" || shortFlags.MatchString(arg) && strings.Contains(arg, "t") {
				opts.Set("tty", true)
			}
			continue
		}
		if !strings.HasPrefix(arg, "--") || strings.HasPrefix(arg, "---") {
			if len(arg) == 2 && arg[0] == '-' && arg[1] >= 'A' && arg[1] <= 'z' && !slices.Contains(unknown, arg) {
				unknown = append(unknown, arg)
			}
			continue
		}
		key, value, inline := strings.Cut(arg[2:], "=")
		if mapped := keys[key]; mapped != "" {
			key = mapped
		}
		if key == "init" || key == "privileged" || key == "read_only" {
			opts.Set(key, !inline || !strings.EqualFold(value, "false"))
			continue
		}
		if !inline && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			i++
			value = args[i]
		}
		value = quotedWord.ReplaceAllStringFunc(value, func(word string) string {
			inner := word[1 : len(word)-1]
			if word[0] == '"' {
				return escapes.ReplaceAllString(inner, "$1")
			}
			return inner
		})
		if !slices.Contains([]string{"ulimits", "pids_limit", "hostname", "runtime", "entrypoint", "shm_size", "ip", "ip6", "gpus", "extra_hosts", "cap_add", "cap_drop", "security_opt", "sysctls", "devices", "dns", "tmpfs"}, key) {
			if !slices.Contains(unknown, key) && flagName.MatchString(key) {
				unknown = append(unknown, key)
			}
			continue
		}
		if strings.TrimSpace(value) == "" {
			continue
		}
		switch key {
		case "ulimits":
			name, v, ok := strings.Cut(value, "=")
			if !ok {
				continue
			}
			if !opts.Has(key) {
				opts.Set(key, doc.New())
			}
			if soft, hard, ok := strings.Cut(v, ":"); ok {
				opts.Map(key).Set(name, doc.New("soft", soft, "hard", hard))
			} else {
				opts.Map(key).Set(name, v)
			}
		case "pids_limit":
			if n, err := strconv.Atoi(value); err == nil {
				opts.Set(key, n)
			}
		case "hostname", "runtime", "entrypoint", "shm_size", "ip", "ip6":
			if !opts.Has(key) {
				opts.Set(key, value)
			}
		case "gpus":
			opts.Set("deploy", GPU("nvidia", strings.Trim(value, "\""), "", ""))
		case "extra_hosts", "cap_add", "cap_drop", "security_opt", "sysctls", "devices", "dns", "tmpfs":
			if !slices.Contains(opts.List(key), any(value)) {
				opts.Set(key, append(opts.List(key), value))
			}
		}
	}
	return opts, unknown
}

var flagName = regexp.MustCompile("^[a-zA-Z0-9_-]+$")

func GPUOptions(text string) map[string]string {
	opts := map[string]string{}
	if yaml.Unmarshal([]byte(text), &opts) == nil && len(opts) > 0 {
		return opts
	}
	opts = map[string]string{}
	for pair := range strings.SplitSeq(text, "\n") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil
		}
		opts[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return opts
}

func GPU(driver, value, ids, options string) *doc.Map {
	device := doc.New("capabilities", []string{"gpu"})
	if driver != "" {
		device.Set("driver", driver)
	}
	if strings.HasPrefix(value, "device=") {
		ids = strings.TrimPrefix(value, "device=")
		value = ""
	}
	if value == "all" {
		device.Set("count", "all")
	} else if n, err := strconv.Atoi(value); err == nil && n >= 0 {
		device.Set("count", n)
	} else if value == "" && ids != "" {
		var list []string
		for id := range strings.SplitSeq(ids, ",") {
			if id = strings.TrimSpace(id); id != "" {
				list = append(list, id)
			}
		}
		if len(list) > 0 {
			device.Set("device_ids", list)
		}
	}
	if opts := GPUOptions(options); len(opts) > 0 {
		m := doc.New()
		for _, k := range slices.Sorted(maps.Keys(opts)) {
			m.Set(k, opts[k])
		}
		device.Set("options", m)
	}
	return doc.New("resources", doc.New("reservations", doc.New("devices", []any{device})))
}

var profile = regexp.MustCompile(`^seccomp[=:](/[A-Za-z0-9._/-]+)$`)

func SeccompMounts(options string) string {
	var mounts []string
	for _, v := range Parse(options).List("security_opt") {
		m := profile.FindStringSubmatch(doc.Text(v))
		if m == nil || strings.Contains(m[1], "..") {
			continue
		}
		flag := "--mount 'type=bind,source=" + m[1] + ",target=" + m[1] + ",readonly' "
		if !slices.Contains(mounts, flag) {
			mounts = append(mounts, flag)
		}
	}
	return strings.Join(mounts, "")
}
