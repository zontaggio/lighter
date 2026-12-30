package deploy

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"jangada/internal/store"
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
