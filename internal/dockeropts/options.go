package dockeropts

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"jangada/internal/doc"
)

var words = regexp.MustCompile(`(?:[^\s"'\\]+|\\.|"(?:\\.|[^"\\])*"|'[^']*')+`)
var quotedWord = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'[^']*'`)
var escapes = regexp.MustCompile("\\\\([\"$`\\\\])")
var shortFlags = regexp.MustCompile(`^-[dit]+$`)

func Parse(text string) *doc.Map {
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
		if !strings.HasPrefix(arg, "--") {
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
			opts.Set("deploy", GPU("nvidia", strings.Trim(value, "\"")))
		case "extra_hosts", "cap_add", "cap_drop", "security_opt", "sysctls", "devices", "dns", "tmpfs":
			if !slices.Contains(opts.List(key), any(value)) {
				opts.Set(key, append(opts.List(key), value))
			}
		}
	}
	return opts
}

func GPU(driver, value string) *doc.Map {
	device := doc.New("driver", driver, "capabilities", []string{"gpu"})
	if ids, ok := strings.CutPrefix(value, "device="); ok {
		device.Set("device_ids", strings.Split(ids, ","))
	} else if n, err := strconv.Atoi(value); err == nil && n >= 0 {
		device.Set("count", n)
	}
	return doc.New("resources", doc.New("reservations", doc.New("devices", []any{device})))
}
