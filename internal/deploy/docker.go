package deploy

import (
	"regexp"
	"strings"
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

var heredoc = regexp.MustCompile(`(?:^|[^<])<<-?['"]?([a-zA-Z_][a-zA-Z0-9_]*)['"]?`)

// Edit instructions only, keeping continuation lines and heredoc bodies intact.
func rewriteDockerfile(raw string, args, secrets []string) string {
	var out, ends []string
	if len(secrets) > 0 && !strings.HasPrefix(raw, "# syntax=") {
		out = append(out, "# syntax=docker/dockerfile:1")
	}
	escape := "\\"
	directives := true
	var keyword string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if directives {
			key, val, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(trimmed, "#")), "=")
			directives = ok && strings.HasPrefix(trimmed, "#")
			if directives && strings.EqualFold(strings.TrimSpace(key), "escape") && strings.TrimSpace(val) == "`" {
				escape = "`"
			}
		}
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
		if strings.HasSuffix(trimmed, escape) {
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
