package deploy

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

var (
	fromStage = regexp.MustCompile(`(?i)^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?`)
	noCheck   = regexp.MustCompile(`(?i)^HEALTHCHECK(?:\s+--\S+)*\s+NONE$`)
)

// A FROM can inherit the check from an earlier named stage. A later
// HEALTHCHECK (including NONE) replaces the inherited one.
func dockerCheck(file, target string) string {
	escape := "\\"
	directives := true
	stages := map[string]string{}
	current, name, check := "", "", ""
	started := false
	for line := range strings.SplitSeq(file, "\n") {
		line = strings.TrimSpace(line)
		if directives {
			key, value, ok := strings.Cut(line, "=")
			directives = ok && strings.HasPrefix(key, "#")
			if directives && strings.EqualFold(strings.TrimSpace(key[1:]), "escape") && strings.TrimSpace(value) == "`" {
				escape = "`"
			}
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		current = strings.TrimSpace(current + " " + strings.TrimSuffix(line, escape))
		if strings.HasSuffix(line, escape) {
			continue
		}
		text := current
		current = ""
		if m := fromStage.FindStringSubmatch(text); m != nil {
			started = true
			name = strings.ToLower(m[2])
			check = stages[strings.ToLower(m[1])]
		} else if fields := strings.Fields(text); started && len(fields) > 0 && strings.EqualFold(fields[0], "HEALTHCHECK") {
			check = text
			if noCheck.MatchString(text) {
				check = ""
			}
		}
		if name != "" {
			stages[name] = check
		}
	}
	if target = strings.TrimSpace(target); target != "" {
		return stages[strings.ToLower(target)]
	}
	return check
}

func dockerSeconds(value string) int64 {
	if _, err := strconv.ParseUint(value, 10, 64); err == nil {
		value += "s"
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return -1
	}
	if d == 0 {
		return 0
	}
	return max(1, int64(d/time.Second))
}

// DockerHealth updates the timing fields used when waiting for a new container.
func DockerHealth(r *store.Row, file string) {
	instruction := dockerCheck(file, r.Str("dockerfile_target_build"))
	if instruction == "" {
		if r.Bool("custom_healthcheck_found") {
			r.Fill(map[string]any{"custom_healthcheck_found": false, "health_check_interval": 5, "health_check_timeout": 5, "health_check_start_period": 5, "health_check_retries": 10})
		}
		return
	}
	if r.Bool("health_check_enabled") {
		return
	}
	r.Set("custom_healthcheck_found", true)
	for _, flag := range strings.Fields(instruction)[1:] {
		if !strings.HasPrefix(flag, "--") {
			break
		}
		key, value, _ := strings.Cut(flag[2:], "=")
		value = strings.Trim(value, "'\"")
		var n int64
		switch key {
		case "interval", "timeout", "start-period":
			n = dockerSeconds(value)
			if n == 0 && key != "start-period" {
				n = 30
			}
		case "retries":
			retries, err := strconv.ParseInt(value, 10, 32)
			if err != nil {
				continue
			}
			n = retries
			if n == 0 {
				n = 3
			}
		default:
			continue
		}
		if n >= 0 {
			r.Set("health_check_"+strings.ReplaceAll(key, "-", "_"), n)
		}
	}
}

// Docker can report healthy before the start period ends. Count the
// inspection time too, and allow a probe that began in the grace period.
func waitHealthy(r *store.Row, now func() time.Time, sleep func(time.Duration), inspect func() string) bool {
	interval := max(1, r.Int("health_check_interval"))
	retries := max(1, r.Int("health_check_retries"))
	limit := max(0, r.Int("health_check_start_period")) + (retries+1)*(interval+max(0, r.Int("health_check_timeout")))
	start := now()
	for i := int64(0); i <= limit; i++ {
		switch inspect() {
		case "healthy":
			return true
		case "unhealthy":
			return false
		}
		remaining := limit - int64(now().Sub(start)/time.Second)
		if remaining <= 0 || i == limit {
			break
		}
		sleep(time.Duration(min(interval, remaining)) * time.Second)
	}
	return false
}

var portPrefix = regexp.MustCompile(`^[0-9]+`)
var httpMethod = regexp.MustCompile(`^[A-Z]+$`)

// Imported applications can predate validation. Only interpolate values
// that would also be accepted when configuring a check today.
func healthCommand(r *store.Row, port string, static bool) (string, string) {
	if r.Str("health_check_type") == "cmd" {
		cmd := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(r.Str("health_check_command"))
		if len(cmd) <= 1000 && strings.TrimSpace(cmd) != "" && valid.HealthCommand.MatchString(cmd) {
			return cmd, cmd
		}
	}
	if p := portPrefix.FindString(r.Str("health_check_port")); p != "" && p != "0" {
		port = p
	}
	if static || r.Str("build_pack") == "static" {
		port = "80"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", ""
	}
	host := r.Str("health_check_host")
	if len(valid.HealthCheckHost(host)) != 0 {
		host = "localhost"
	} else if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		host = ip.String()
	}
	path := r.Str("health_check_path")
	if !valid.HealthPath.MatchString(path) {
		path = "/"
	}
	method := r.Str("health_check_method")
	if !httpMethod.MatchString(method) {
		method = "GET"
	}
	curl, wget := " -X "+remote.Quote(method), ""
	if method == "HEAD" {
		curl = " -I"
	}
	scheme := "http"
	if r.Str("health_check_scheme") == "https" {
		scheme = "https"
		curl += " -k"
		wget = " --no-check-certificate"
	}
	target := scheme + "://" + net.JoinHostPort(host, port) + path
	description := method + ": " + target
	url := remote.Quote(target)
	status := "curl -s" + curl + " -f " + url + " > /dev/null || wget -q" + wget + " -O- " + url + " > /dev/null"
	code := r.Int("health_check_return_code")
	expectedError := code >= 400 && code <= 599
	if expectedError {
		c := strconv.FormatInt(code, 10)
		description += " (or HTTP " + c + ")"
		status = "curl -s -o /dev/null -w '%{http_code}'" + curl + " " + url + " | grep -qxE '[23][0-9][0-9]|" + c + "' || wget -S" + wget + " -O /dev/null " + url + " 2>&1 | grep -qE 'HTTP/[0-9.]+ (2[0-9][0-9]|" + c + ")'"
	}
	text := r.Str("health_check_response_text")
	if method == "HEAD" || text == "" || len(text) > 255 || !valid.HealthText.MatchString(text) {
		return status + " || exit 1", description
	}
	grep := " | grep -qF -- " + strings.ReplaceAll(remote.Quote(text), "$", "$$")
	body := "curl -s" + curl + " " + url + grep + " || wget -q" + wget + " -O- " + url + " 2>/dev/null" + grep
	if expectedError {
		body += " || wget -q" + wget + " --content-on-error -O- " + url + " 2>/dev/null" + grep
	}
	return "{ " + status + "; } && { " + body + "; } || exit 1", description + ", and the response must contain the expected text"
}
