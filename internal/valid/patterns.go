package valid

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Patterns of app/Support/ValidationPatterns.php. Go has no lookahead, so a length limit is a separate rule.
var (
	HealthText          = regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)
	HealthPath          = regexp.MustCompile(`^[a-zA-Z0-9/_.~%,;-]+$`)
	HealthCommand       = regexp.MustCompile(`^[a-zA-Z0-9 _./:=@,+-]+$`)
	GitRefPattern       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]*$`)
	NamePattern         = regexp.MustCompile(`^[\p{L}\p{M}\p{N}\s\-_.@/&()#,:+]+$`)
	DescriptionPattern  = regexp.MustCompile(`^[\p{L}\p{M}\p{N}\s\-_.,!?()'"+=*@/&]+$`)
	FilePathPattern     = regexp.MustCompile(`^/[a-zA-Z0-9._\-/~@+]+$`)
	DirectoryPattern    = regexp.MustCompile(`^/([a-zA-Z0-9._\-/~@+]*)?$`)
	DockerTargetPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	ServerUserPattern   = regexp.MustCompile(`^[a-zA-Z0-9_.][a-zA-Z0-9._-]*$`)
	ShellSafePattern    = regexp.MustCompile("^(?:[ \\t]+|&&|\\|\\||\"[^\"$`\\\\\\n\\r]*\"|'[^'\\n\\r]*'|[a-zA-Z0-9._\\-/=:@,+\\[\\]{}#%^~*?!]+)+$")
	VolumeNamePattern   = DockerTargetPattern
	ContainerPattern    = DockerTargetPattern
	NetworkPattern      = DockerTargetPattern
	BucketPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{1,61}[A-Za-z0-9]$`)
	EnvKeyPattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)
	ShellEnvKeyPattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	DBIdentifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
	DBPasswordPattern   = regexp.MustCompile(`^[A-Za-z0-9!@#%^*()_+\-=\[\]{}:,.?/~]+$`)
	ImageNamePattern    = regexp.MustCompile(`^(?:(?:(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(?::[0-9]+)?/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*)(?:@sha256)?$`)
	ImageTagPattern     = regexp.MustCompile(`^(?:[A-Za-z0-9_]|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?::?-[A-Za-z0-9_.-]*)?\}))(?:[A-Za-z0-9_.-]|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?::?-[A-Za-z0-9_.-]*)?\}))*$`)
	PortMappingsPattern = regexp.MustCompile(`^` + portMapping + `(?:,` + portMapping + `)*$`)
	domainForbidden     = regexp.MustCompile("[`$;&|<>()\\\\\\r\\n]|\\{\\{|\\}\\}")
)

const (
	portIP      = `(?:(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[[\da-fA-F:]+\]):)?`
	portRange   = `\d+(?:-\d+)?(?:/(?:tcp|udp|sctp))?`
	portMapping = portIP + `(?:` + portRange + `)?:` + portIP + portRange
)

var NameMessages = Messages{
	"name.regex":        "The name may only contain letters (including Unicode), numbers, spaces, and these characters: - _ . / @ & ( ) # , : +",
	"name.min":          "The name must be at least :min characters.",
	"name.max":          "The name may not be greater than :max characters.",
	"description.regex": "The description may only contain letters (including Unicode), numbers, spaces, and common punctuation: - _ . , ! ? ( ) ' \" + = * / @ &",
	"description.max":   "The description may not be greater than :max characters.",
}

var (
	DBIdentifier  = []any{"nullable", "string", "min:1", "max:63", DBIdentifierPattern}
	DBPassword    = []any{"nullable", "string", "min:1", "max:128", DBPasswordPattern}
	Name          = []any{"required", "string", "min:3", "max:255", NamePattern}
	OptionalName  = []any{"nullable", "string", "min:3", "max:255", NamePattern}
	Description   = []any{"nullable", "string", "max:255", DescriptionPattern}
	FilePath      = []any{"nullable", "string", "max:255", FilePathPattern}
	DirectoryPath = []any{"nullable", "string", "max:255", DirectoryPattern}
	DockerTarget  = []any{"nullable", "string", "max:128", DockerTargetPattern}
	ShellSafe     = []any{"nullable", "string", "max:1000", ShellSafePattern}
	Container     = []any{"string", "max:255", ContainerPattern}
	PortMappings  = []any{"nullable", "string", PortMappingsPattern}
	ImageName     = []any{"nullable", "string", "max:255", ImageNamePattern}
	ImageTag      = []any{"nullable", "string", "max:128", ImageTagPattern}
	CPULimit      = []any{"string", regexp.MustCompile(`^\d*\.?\d+$`)}
	CPUSet        = []any{"string", regexp.MustCompile(`^\d+([,-]\d+)*$`)}
	Domains       = []any{"nullable", "string", "max:2048", Func(DomainErrors)}
	ExposedPorts  = []any{"string", regexp.MustCompile(`^(\d+)(,\d+)*$`), Func(func(v any) []string {
		for _, port := range strings.Split(text(v), ",") {
			if n, err := strconv.Atoi(port); err != nil && port != "" || n < 1 || n > 65535 {
				return []string{"Each exposed port must be between 1 and 65535."}
			}
		}
		return nil
	})}
)

// Require puts "required" before optional rules.
func Require(rules []any) []any {
	out := []any{"required"}
	for _, r := range rules {
		if r != "nullable" {
			out = append(out, r)
		}
	}
	return out
}

// DomainList splits a comma-separated list of URLs.
func DomainList(value string) []string {
	var out []string
	for _, u := range strings.Split(value, ",") {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	return out
}

func DomainErrors(value any) []string {
	s, ok := value.(string)
	if !ok {
		return []string{"The domains field must be a string."}
	}
	var errs []string
	for _, raw := range DomainList(s) {
		u, err := url.Parse(raw)
		if domainForbidden.MatchString(raw) || err != nil || u.Scheme == "" || strings.ContainsAny(raw, " \t") {
			errs = append(errs, "Invalid URL: "+raw)
			continue
		}
		if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
			errs = append(errs, fmt.Sprintf("Invalid URL scheme: %s for URL: %s. Only http and https are supported.", u.Scheme, raw))
			continue
		}
		if u.Hostname() == "" || strings.Contains(u.Hostname(), "*") {
			errs = append(errs, "Invalid URL: "+raw)
			continue
		}
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				errs = append(errs, fmt.Sprintf("Invalid port for URL: %s. The port must be between 1 and 65535.", raw))
				continue
			}
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil && !strings.Contains(u.Hostname(), ".") {
			errs = append(errs, fmt.Sprintf("Invalid URL: %s. The hostname must be a fully qualified domain name.", raw))
		}
	}
	return errs
}

// NormalizeDomains lowers the scheme and the host of each URL and joins the list again.
func NormalizeDomains(value string) string {
	list := DomainList(value)
	for i, raw := range list {
		if scheme, rest, ok := strings.Cut(raw, "://"); ok {
			end := strings.IndexAny(rest, "/?#")
			if end < 0 {
				end = len(rest)
			}
			at := strings.LastIndexByte(rest[:end], '@') + 1
			list[i] = strings.ToLower(scheme) + "://" + rest[:at] + strings.ToLower(rest[at:end]) + rest[end:]
		}
	}
	return strings.Join(list, ",")
}

// HealthCheckHost accepts a host name or an IP address.
var healthHostname = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func HealthCheckHost(v any) []string {
	s, _ := v.(string)
	if healthHostname.MatchString(s) {
		return nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if ip, err := netip.ParseAddr(s); err == nil && ip.Is6() && ip.Zone() == "" {
		return nil
	}
	return []string{"The health check host must be a hostname or an IP address."}
}

func Bucket(b string) bool {
	return BucketPattern.MatchString(b) && !strings.Contains(b, "..") && !strings.Contains(b, ".-") && !strings.Contains(b, "-.") && net.ParseIP(b) == nil
}

// ShellPath checks a path component before it becomes part of a remote command.
// Callers still quote each argument.
func ShellPath(p, label string) error {
	for _, bad := range [][2]string{{"\x60", "backtick (command substitution)"}, {"$(", "command substitution"}, {"${", "variable substitution with potential command injection"}, {"|", "pipe operator"}, {"&", "background/AND operator"}, {";", "command separator"}, {"\n", "newline (command separator)"}, {"\r", "carriage return"}, {"\t", "tab (token separator)"}, {">", "output redirection"}, {"<", "input redirection"}} {
		if strings.Contains(p, bad[0]) {
			return fmt.Errorf("Invalid %s: contains forbidden character '%s' (%s). Shell metacharacters are not allowed for security reasons.", label, bad[0], bad[1])
		}
	}
	return nil
}

func Filename(p, label string) error {
	if err := ShellPath(p, label); err != nil {
		return err
	}
	switch {
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("Invalid %s: contains null byte.", label)
	case strings.ContainsAny(p, "/\\"):
		return fmt.Errorf("Invalid %s: directory separators are not allowed.", label)
	case strings.Contains(p, ".."):
		return fmt.Errorf("Invalid %s: parent directory sequence ('..') is not allowed.", label)
	case strings.ContainsAny(p, " *?[]~\"'"):
		return fmt.Errorf("Invalid %s: whitespace, quotes and shell expansion characters are not allowed.", label)
	}
	return nil
}
