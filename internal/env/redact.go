package env

import (
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/store"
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
	for _, v := range vars {
		if fetch && e.Remote(v) {
			value, _, err := e.Value(v)
			if err != nil {
				slog.Warn("cannot hide the secrets of a secret manager in logs", "resource", r.UUID(), "variable", v.Str("key"), "error", err)
				fetch = false
				locked = append(locked, e.valueForms(v)...)
			} else {
				locked = append(locked, SecretForms(value)...)
			}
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
