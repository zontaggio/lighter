package env

import (
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

var (
	sensitiveKey = regexp.MustCompile(`(?i)PASS|SECRET|TOKEN|KEY|AUTH|CRED|PRIVATE|SALT|SIGN|CERT|DSN|PIN|OTP|SESSION|COOKIE`)
	plainNumber  = regexp.MustCompile(`^[0-9][0-9.:]*$`)
	lineBreak    = regexp.MustCompile(`\r\n|\r|\n`)
)

// plain values cannot be secrets, so hiding them only hides useful text.
func plain(key, value string) bool {
	if sensitiveKey.MatchString(key) {
		return false
	}
	return strings.HasPrefix(key, "SERVICE_URL_") || strings.HasPrefix(key, "SERVICE_FQDN_") || plainNumber.MatchString(value) ||
		slices.Contains([]string{"production", "development", "localhost"}, strings.ToLower(value))
}

// shellForms are the value inside the quotes of a command, and inside those of the command that runs it in the helper.
func shellForms(value string) []string {
	once := strings.ReplaceAll(value, "'", `'\''`)
	if once == value {
		return nil
	}
	return []string{once, strings.ReplaceAll(once, "'", `'\''`)}
}

func forms(value string, split bool) []string {
	out := append([]string{value, Bash(value)}, shellForms(value)...)
	out = append(out, lineBreak.ReplaceAllString(value, `\n`))
	if split {
		out = append(out, lineBreak.Split(value, -1)...)
	}
	return out
}

func distinct(in []string) []string {
	seen, out := map[string]bool{"": true}, []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// SecretForms lists how a secret of a secret manager can appear in a log.
func SecretForms(value string) []string {
	return distinct(append(forms(value, strings.ContainsAny(value, "\r\n")), dollars(value)))
}

// valueForms lists how the value of the variable can appear in a log.
func (e *Env) valueForms(v *store.Row) []string {
	value, _ := e.Local(v)
	if value == "" {
		return nil
	}
	old := legacy(v, value)
	out := append(append([]string{old, value}, shellForms(value)...), shellForms(old)...)
	if quoted(v) {
		inner := old
		if len(old) > 1 && old[0] == '\'' && old[len(old)-1] == '\'' {
			inner = old[1 : len(old)-1]
		}
		out = append(out, forms(inner, v.Bool("is_multiline"))...)
	}
	return distinct(out)
}

// Locked tells whether the variable, or a shared variable in its value, is locked.
func (e *Env) Locked(v *store.Row) bool {
	if v.Bool("is_shown_once") {
		return true
	}
	for _, r := range Refs(v.Str("value")) {
		if s := e.Shared(r); s != nil && s.Bool("is_shown_once") {
			return true
		}
	}
	return false
}

// Secrets to hide in the logs of the resource. Known are the values of variables that the team can read, which only
// matter for longer texts; locked values are always hidden. With fetch, the secret manager is asked too.
func (e *Env) LogSecrets(vars []*store.Row, fetch bool) (known, locked []string) {
	// Collect all references before expanding variants so each scope costs one query at most.
	for _, v := range vars {
		if len(Refs(v.Str("value"))) > 0 {
			e.shared = map[string]*store.Row{}
			defer func() { e.shared = nil }()
			for _, item := range e.scopedVariables() {
				e.shared[item.Str("type")+"."+item.Str("key")] = item
			}
			break
		}
	}
	r := e.Resource
	all := true
	switch r.T.Name {
	case "applications":
		if s := e.DB.One("application_settings", "application_id = ?", r.ID()); s != nil {
			all = s.Bool("redact_all_env_values_in_logs")
		}
		if p := r.Str("git_https_password"); p != "" {
			locked = append(locked, p, app.GitBasic(r))
		}
	case "services":
		all = r.Bool("redact_all_env_values_in_logs")
	default:
		all = !r.Has("redact_all_env_values_in_logs") || r.Bool("redact_all_env_values_in_logs")
		for _, c := range r.T.Cols {
			if strings.Contains(c.Name, "password") && r.Str(c.Name) != "" {
				locked = append(locked, r.Str(c.Name))
			}
		}
	}
	warned := false
	for _, v := range vars {
		if e.Remote(v) {
			// A failed fetch disables further network calls for this batch. Keep
			// protecting every reference even when no resolved value is available.
			locked = append(locked, e.valueForms(v)...)
			if !fetch {
				continue
			}
			secrets, err := e.Secrets()
			value, _ := e.Local(v)
			for _, match := range secret.FindAllStringSubmatch(value, -1) {
				if found, ok := secrets[match[1]]; ok {
					locked = append(locked, SecretForms(found)...)
				}
			}
			resolved, missing := resolveSecrets(value, secrets)
			if err == nil && len(missing) == 0 {
				locked = append(locked, SecretForms(resolved)...)
			} else if !warned {
				slog.Warn("cannot hide all secrets of a secret manager in logs", "resource", r.UUID())
				warned = true
			}
			if err != nil {
				fetch = false
			}
			continue
		}
		if e.Locked(v) {
			locked = append(locked, e.valueForms(v)...)
		} else if all {
			for _, f := range e.valueForms(v) {
				if !plain(v.Str("key"), f) {
					known = append(known, f)
				}
			}
		}
	}
	return distinct(known), distinct(locked)
}

// DisplayCompose masks the generated copy only. Shared values may have been substituted directly
// in the Compose file, with no corresponding resource variable.
func (e *Env) DisplayCompose(actor *access.Actor) string {
	text := e.Resource.Str("docker_compose")
	var values []string
	for _, v := range e.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_shown_once=1", app.Class(e.Resource.T.Name), e.Resource.ID()) {
		values = append(values, e.valueForms(v)...)
	}
	for _, v := range e.scopedVariables() {
		if v.Bool("is_shown_once") || actor == nil || !actor.Allow("viewSensitive", v) {
			values = append(values, SecretForms(v.Str("value"))...)
		}
	}
	// Mask the union of matches. Replacing in sequence exposes suffixes of overlapping values.
	var hidden []bool
	for _, value := range distinct(values) {
		for start := 0; start < len(text); {
			i := strings.Index(text[start:], value)
			if i < 0 {
				break
			}
			if hidden == nil {
				hidden = make([]bool, len(text))
			}
			start += i
			for j := start; j < start+len(value); j++ {
				hidden[j] = true
			}
			start++
		}
	}
	if hidden == nil {
		return text
	}
	var out strings.Builder
	for i, hide := range hidden {
		if !hide {
			out.WriteByte(text[i])
		} else if i == 0 || !hidden[i-1] {
			out.WriteString("<locked>")
		}
	}
	return out.String()
}

func (e *Env) scopedVariables() []*store.Row {
	ids := e.IDs()
	var out []*store.Row
	for _, kind := range types {
		if id, ok := ids[kind]; ok {
			out = append(out, e.DB.All("shared_environment_variables", "type=? AND team_id=? AND "+kind+"_id=?", kind, ids["team"], id)...)
		}
	}
	return out
}
