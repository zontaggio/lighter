package deploy

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"jangada/internal/doc"
)

type Image struct {
	Registry, Name, Tag string
	Digest              bool
}

var imageHash = regexp.MustCompile(`(?i)^[a-f0-9]{64}$`)

func ParseImage(raw string) Image {
	image := Image{Tag: "latest"}
	if name, hash, ok := strings.Cut(raw, "@sha256:"); ok && imageHash.MatchString(hash) {
		raw, image.Tag, image.Digest = name, hash, true
	} else {
		start := strings.LastIndexByte(raw, '/') + 1
		if name, tag, ok := strings.Cut(raw[start:], ":"); ok {
			raw, image.Tag, image.Digest = raw[:start]+name, tag, imageHash.MatchString(tag)
		}
	}
	image.Name = raw
	if registry, name, ok := strings.Cut(raw, "/"); ok && strings.ContainsAny(registry, ".:") {
		image.Registry, image.Name = registry, name
	}
	return image
}

func (i Image) Repository() string {
	if i.Registry != "" {
		return i.Registry + "/" + i.Name
	}
	return i.Name
}

var words = regexp.MustCompile(`(?:[^\s"'\\]+|\\.|"(?:\\.|[^"\\])*"|'[^']*')+`)
var quotedWord = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'[^']*'`)
var escapes = regexp.MustCompile("\\\\([\"$`\\\\])")
var shortFlags = regexp.MustCompile(`^-[dit]+$`)

func dockerOptions(text string) *doc.Map {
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
			opts.Set("deploy", gpu("nvidia", strings.Trim(value, "\"")))
		case "extra_hosts", "cap_add", "cap_drop", "security_opt", "sysctls", "devices", "dns", "tmpfs":
			if !slices.Contains(opts.List(key), any(value)) {
				opts.Set(key, append(opts.List(key), value))
			}
		}
	}
	return opts
}

func gpu(driver, value string) *doc.Map {
	device := doc.New("driver", driver, "capabilities", []string{"gpu"})
	if ids, ok := strings.CutPrefix(value, "device="); ok {
		device.Set("device_ids", strings.Split(ids, ","))
	} else if n, err := strconv.Atoi(value); err == nil && n >= 0 {
		device.Set("count", n)
	}
	return doc.New("resources", doc.New("reservations", doc.New("devices", []any{device})))
}

var heredoc = regexp.MustCompile(`<<-?['"]?([a-zA-Z_][a-zA-Z0-9_]*)['"]?`)

// Edit instructions only, keeping continuation lines and heredoc bodies intact.
func rewriteDockerfile(raw string, args, secrets []string) string {
	var out, ends []string
	if len(secrets) > 0 && !strings.HasPrefix(raw, "# syntax=") {
		out = append(out, "# syntax=docker/dockerfile:1")
	}
	var keyword string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if len(ends) > 0 {
			out = append(out, line)
			if trimmed == ends[0] {
				ends = ends[1:]
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if keyword == "" {
			keyword = strings.ToUpper(strings.Fields(trimmed)[0])
			if keyword == "RUN" && len(secrets) > 0 && !strings.Contains(line, "--mount=type=secret") {
				line = "RUN " + strings.Join(secrets, " ") + " " + strings.TrimSpace(trimmed[3:])
			}
		}
		out = append(out, line)
		if strings.HasSuffix(trimmed, "\\") {
			continue
		}
		if keyword == "FROM" {
			out = append(out, args...)
		}
		if keyword == "RUN" || keyword == "COPY" {
			for _, m := range heredoc.FindAllStringSubmatch(line, -1) {
				ends = append(ends, m[1])
			}
		}
		keyword = ""
	}
	return strings.Join(out, "\n")
}
