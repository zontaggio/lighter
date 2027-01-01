package imagescan

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/valid"
)

// Ref is an image reference by the rules of Docker: the first part of the name is a registry only when it looks like a
// host, and the official images of Docker Hub are below library/.
type Ref struct{ Registry, Repository, Tag, Digest string }

var (
	validTag  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	tagDigest = regexp.MustCompile(`^([^@]+):([^:/@]+)(@[^@]+)$`)
)

func ParseRef(raw string) (Ref, error) {
	bad := errors.New("invalid image reference")
	if m := tagDigest.FindStringSubmatch(raw); m != nil { // Docker reads only the digest then
		if !validTag.MatchString(m[2]) {
			return Ref{}, bad
		}
		raw = m[1] + m[3]
	}
	name, digest, pinned := strings.Cut(raw, "@")
	r := Ref{Registry: "docker.io", Digest: digest}
	if pinned && !imageID.MatchString(digest) {
		return Ref{}, bad
	}
	if at := strings.LastIndexByte(name, ':'); !pinned && at > strings.LastIndexByte(name, '/') {
		name, r.Tag = name[:at], name[at+1:]
		if !validTag.MatchString(r.Tag) {
			return Ref{}, bad
		}
	}
	if len(name) > 255 || !valid.ImageNamePattern.MatchString(name) || strings.Contains(name, "@") {
		return Ref{}, bad
	}
	r.Repository = name
	if host, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		r.Registry, r.Repository = host, rest
	}
	if r.Registry == "index.docker.io" {
		r.Registry = "docker.io"
	}
	if r.Registry == "docker.io" && !strings.Contains(r.Repository, "/") {
		r.Repository = "library/" + r.Repository
	}
	return r, nil
}

// Official tells whether Docker maintains the image.
func (r Ref) Official() bool {
	return r.Registry == "docker.io" && strings.HasPrefix(r.Repository, "library/") && strings.Count(r.Repository, "/") == 1
}

// Name is the full name without a tag, such as docker.io/library/nginx.
func (r Ref) Name() string { return r.Registry + "/" + r.Repository }

func (r Ref) WithTag(tag string) Ref {
	r.Tag, r.Digest = tag, ""
	return r
}

// String is the short form that Docker shows.
func (r Ref) String() string {
	name := r.Name()
	if r.Official() {
		name = strings.TrimPrefix(r.Repository, "library/")
	} else if r.Registry == "docker.io" {
		name = r.Repository
	}
	if r.Digest != "" {
		return name + "@" + r.Digest
	}
	if r.Tag != "" {
		return name + ":" + r.Tag
	}
	return name
}

var dependencyProxy = regexp.MustCompile(`^(?:[^/]+/)+dependency_proxy/containers/([^/]+(?:/[^/]+)*)$`)

// hub is the image behind the dependency proxy of GitLab, which has no list of tags itself.
func (r Ref) hub() (Ref, bool) {
	m := dependencyProxy.FindStringSubmatch(r.Repository)
	if r.Registry == "docker.io" || m == nil {
		return r, false
	}
	if !strings.Contains(m[1], "/") {
		m[1] = "library/" + m[1]
	}
	return Ref{Registry: "docker.io", Repository: m[1], Tag: r.Tag}, true
}

// imageName is a reference in lower case without tag and digest.
func imageName(ref string) string {
	name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(ref)), "@")
	return withoutTag(name)
}
func withoutTag(name string) string {
	if at := strings.LastIndexByte(name, ':'); at > strings.LastIndexByte(name, '/') {
		return name[:at]
	}
	return name
}

var (
	version    = regexp.MustCompile(`^([^0-9]*)([0-9]{1,9}(?:\.[0-9]{1,9})*)((?:[-_+].*)?)$`)
	notRelease = regexp.MustCompile(`(?i)(?:^|[._-])(?:rc|beta|alpha|dev|nightly|edge|preview|canary)\d*(?:$|[._-])|^sha256-|\.(?:sig|att|sbom)$`)
	separated  = regexp.MustCompile(`(?i)[-_.v]$`)
	commitTag  = regexp.MustCompile(`(?i)^sha[-_]?$`)
)

// versionOf splits a tag such as v15.3-alpine. A tag that names no release has no parts.
func versionOf(tag string) (kind string, parts []int) {
	m := version.FindStringSubmatch(tag)
	if m == nil || !validTag.MatchString(tag) || notRelease.MatchString(tag) || m[1] != "" && (!separated.MatchString(m[1]) || commitTag.MatchString(m[1])) {
		return "", nil
	}
	for p := range strings.SplitSeq(m[2], ".") {
		n, _ := strconv.Atoi(p)
		parts = append(parts, n)
	}
	return m[1] + "|" + m[3], parts
}

func compareVersions(a, b []int) int {
	n := max(len(a), len(b))
	pad := func(v []int) []int { return append(slices.Clone(v), make([]int, n-len(v))...) }
	return slices.Compare(pad(a), pad(b))
}

// newer has the tags that can replace one: of its major version, of its minor version, and of a higher major version.
// A floating tag such as 15 moves to each new release of its line, so it can be its own replacement.
type newer struct {
	line, patch, major string
	floating           bool
}

const maxTags = 10000

func newerTags(current string, tags []string) (n newer) {
	kind, now := versionOf(current)
	if now == nil {
		return n
	}
	var major []int // the best tag of a higher major version; one with as many parts as the current tag wins
	var line, patch []int
	for _, tag := range tags[:min(maxTags, len(tags))] {
		k, v := versionOf(tag)
		if v == nil || k != kind {
			continue
		}
		same := len(v) == len(now)
		if len(v) > len(now) && slices.Equal(v[:len(now)], now) {
			n.floating = true
		}
		if v[0] > now[0] && (major == nil || same && len(major) != len(now) || same == (len(major) == len(now)) && compareVersions(v, major) > 0) {
			n.major, major = tag, v
		}
		if !same || v[0] != now[0] {
			continue
		}
		if compareVersions(v, now) >= 0 && (line == nil || compareVersions(v, line) > 0) {
			n.line, line = tag, v
		}
		if len(v) >= 3 && v[1] == now[1] && compareVersions(v, now) > 0 && (patch == nil || compareVersions(v, patch) > 0) {
			n.patch, patch = tag, v
		}
	}
	if n.floating || n.patch == n.line {
		n.patch = ""
	}
	if n.line == current && !n.floating {
		n.line = ""
	}
	return n
}

var (
	heredocs  = regexp.MustCompile(`<<-?["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	directive = regexp.MustCompile(`^#\s*([A-Za-z]+)\s*=\s*(\S+)\s*$`)
)

// BaseImage returns the image that the final stage of a Dockerfile, or the target stage, builds on. It is "" when an
// argument decides it.
func BaseImage(dockerfile, target string) string {
	type stage struct{ name, image string }
	var stages []stage
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(dockerfile), "\n")
	escape := `\`
	for _, line := range lines {
		m := directive.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			break
		}
		if strings.EqualFold(m[1], "escape") && (m[2] == `\` || m[2] == "`") {
			escape = m[2]
			break
		}
	}
	var ends []string
	read := func(text string) {
		parts := strings.Fields(text)
		if len(parts) == 0 {
			return
		}
		if !strings.EqualFold(parts[0], "FROM") {
			for _, m := range heredocs.FindAllStringSubmatch(text, -1) {
				ends = append(ends, m[1])
			}
			return
		}
		parts = slices.DeleteFunc(parts[1:], func(p string) bool { return strings.HasPrefix(p, "--") })
		if len(parts) == 0 || len(stages) == 100 {
			return
		}
		s := stage{image: parts[0]}
		if len(parts) > 2 && strings.EqualFold(parts[1], "as") {
			s.name = strings.ToLower(parts[2])
		}
		stages = append(stages, s)
	}
	text := ""
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(ends) > 0 {
			if line == ends[0] {
				ends = ends[1:]
			}
			continue
		}
		if line == "" || line[0] == '#' {
			continue
		}
		if rest, ok := strings.CutSuffix(line, escape); ok {
			text += rest + " "
			continue
		}
		read(text + line)
		text = ""
	}
	read(text)
	at := len(stages) - 1
	if target = strings.ToLower(strings.TrimSpace(target)); target != "" {
		at = slices.IndexFunc(stages, func(s stage) bool { return s.name == target })
	}
	image := ""
	for at >= 0 {
		image = stages[at].image
		name := strings.ToLower(image)
		at--
		for at >= 0 && (stages[at].name == "" || stages[at].name != name) {
			at--
		}
	}
	if _, err := ParseRef(image); err != nil || strings.EqualFold(image, "scratch") {
		return ""
	}
	return image
}

const variablePattern = `\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`

var (
	variables     = regexp.MustCompile(`\$\$|` + variablePattern)
	wholeVariable = regexp.MustCompile(`^()(?:` + variablePattern + `)$`)
	tagVariable   = regexp.MustCompile(`^([^$:@\s]+(?::[0-9]+)?(?:/[^$:@\s]+)*):(?:` + variablePattern + `)$`)
)

// variable is an image of a Compose file that one variable sets, as a whole or only its tag. Prefix is "" for the
// whole image.
type variable struct {
	key, prefix, preset string
}

func variableOf(image string) (variable, bool) {
	image = strings.TrimSpace(image)
	m := wholeVariable.FindStringSubmatch(image)
	if m == nil {
		m = tagVariable.FindStringSubmatch(image)
	}
	if m == nil || strings.HasSuffix(m[3], "+") {
		return variable{}, false
	}
	v := variable{key: m[2] + m[5], prefix: m[1]}
	if strings.HasSuffix(m[3], "-") {
		v.preset = m[4]
	}
	return v, true
}

func (v variable) image(value string) string {
	if value == "" {
		value = v.preset
	}
	if value == "" || v.prefix == "" {
		return value
	}
	return v.prefix + ":" + value
}

// valueFor keeps the way in which the user wrote the name of the image.
func (v variable) valueFor(current, tag string) string {
	if v.prefix != "" {
		return tag
	}
	return withoutTag(current) + ":" + tag
}

func variableKeys(image string) (keys []string) {
	for _, m := range variables.FindAllStringSubmatch(image, -1) {
		if key := m[1] + m[4]; key != "" && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// interpolate fills in the variables as Compose does; it is "" when one has no value.
func interpolate(image string, values map[string]string) string {
	missing := false
	image = variables.ReplaceAllStringFunc(strings.TrimSpace(image), func(text string) string {
		if text == "$$" {
			return "$"
		}
		m := variables.FindStringSubmatch(text)
		value := values[m[1]+m[4]]
		switch {
		case strings.HasSuffix(m[2], "+"):
			if value == "" {
				return ""
			}
			return m[3]
		case value != "":
			return value
		case strings.HasSuffix(m[2], "-"):
			return m[3]
		}
		missing = true
		return ""
	})
	if missing {
		return ""
	}
	return image
}
