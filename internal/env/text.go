package env

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Redacted stands for a hidden value.
const Redacted = "<REDACTED>"

const keyNames = `password|passwd|secret|client_secret|api_key|apikey|access_key|private_key|token|access_token|refresh_token|auth_token|cookie|set_cookie|webhook_secret|signing_secret|credential|credentials|connection_string|database_url`

const assigned = `((?i:(?:[a-z0-9]+[_-])*(?:` + keyNames + `))|[A-Z][A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)`

type rule struct {
	pattern *regexp.Regexp
	with    string
}

var (
	ansi     = regexp.MustCompile(`\x1B(?:[@-Z\\\-_]|\[[0-?]*[ -/]*[@-~])`)
	controls = regexp.MustCompile(`[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]`)
	rules    = []rule{
		{regexp.MustCompile(`(?i)((?:Authorization|Proxy-Authorization)\s*:\s*)[^\r\n]+`), "${1}" + Redacted},
		{regexp.MustCompile(`x-access-token:[^\n]*?@`), "x-access-token:" + Redacted + "@"},
		{regexp.MustCompile(`oauth2:[^\n]*?@`), "oauth2:" + Redacted + "@"},
		{regexp.MustCompile(`(?i)((?:https?|postgres|mysql|mongodb|rediss?|mariadb|ftp|sftp|ssh|amqp|amqps|ldap|ldaps|s3)://[^:\s@/]+:)[^@\s]+@`), "${1}" + Redacted + "@"},
		{regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`), Redacted},
		{regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+`), "Bearer " + Redacted},
		{regexp.MustCompile(`(?i)Bearer\s+[^\s,;]+`), "Bearer " + Redacted},
		{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9.\-_]{36,}`), Redacted},
		{regexp.MustCompile(`\bgl(?:pat|cbt|rt)-[A-Za-z0-9\-_]{20,}\b`), Redacted},
		{regexp.MustCompile(`\bA(?:KIA|BIA|CCA|SIA)[A-Z0-9]{16}\b`), Redacted},
		{regexp.MustCompile(`(?i)(aws_secret_access_key)[=:]\s*['"]?[A-Za-z0-9/+=]{40}['"]?`), "${1}=" + Redacted},
		{regexp.MustCompile(`(?i)(api[_-]?key|apikey|api[_-]?secret|secret[_-]?key)[=:]\s*['"]?[A-Za-z0-9\-_]{16,}['"]?`), "${1}=" + Redacted},
		{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`), Redacted},
	}
	wrapped    = regexp.MustCompile(`["']` + assigned + `\s*=\s*`)
	assignment = regexp.MustCompile(`["']?` + assigned + `["']?\s*([=:])\s*`)
	oneValue   = regexp.MustCompile(`^(?:"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^\s,;}\]]+)`)
	endsValue  = regexp.MustCompile(`^[^\S\r\n]*(?:$|[\r\n,;}\]])`)
	plainKey   = regexp.MustCompile(`^[A-Za-z][a-z]*$`)
	letters    = regexp.MustCompile(`^[A-Za-z]+$`)
)

// RedactText hides secrets in log text before it is stored or leaves the program. Known values are hidden when they
// are long enough to be safe to match, locked values always.
func RedactText(text string, known, locked []string) string {
	text = strings.ToValidUTF8(text, "?")
	text = controls.ReplaceAllString(ansi.ReplaceAllString(text, ""), "")
	text = hide(text, known, locked)
	for _, r := range rules {
		text = r.pattern.ReplaceAllString(text, r.with)
	}
	return assignments(quotedAssignments(text))
}

func hide(text string, known, locked []string) string {
	var long, short []string
	add := func(s string, always bool) {
		if strings.TrimSpace(s) == "" || !always && len(s) < 8 {
			return
		}
		inJSON, _ := json.Marshal(s)
		variants := []string{s, strings.ReplaceAll(url.QueryEscape(s), "+", "%20"), string(inJSON[1 : len(inJSON)-1]), strings.ReplaceAll(string(inJSON[1:len(inJSON)-1]), "/", `\/`)}
		if len(s) < 8 {
			short = append(short, variants...)
		} else {
			long = append(long, variants...)
		}
	}
	for _, s := range known {
		add(s, false)
	}
	for _, s := range locked {
		add(s, true)
	}
	longest := func(a, b string) int { return len(b) - len(a) }
	slices.SortStableFunc(long, longest)
	for _, s := range long {
		text = strings.ReplaceAll(text, s, Redacted)
	}
	// Short values such as "ab" are inside many words, so only a whole word counts.
	slices.SortStableFunc(short, longest)
	for _, s := range slices.Compact(short) {
		text = replaceWord(text, s)
	}
	return text
}

func wordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r)
}

func replaceWord(text, word string) string {
	var b strings.Builder
	for from := 0; ; {
		i := strings.Index(text[from:], word)
		if i < 0 {
			b.WriteString(text[from:])
			return b.String()
		}
		at, end := from+i, from+i+len(word)
		before, _ := utf8.DecodeLastRuneInString(text[:at])
		after, _ := utf8.DecodeRuneInString(text[end:])
		b.WriteString(text[from:at])
		if at > 0 && wordRune(before) || end < len(text) && wordRune(after) {
			_, size := utf8.DecodeRuneInString(word)
			b.WriteString(word[:size])
			from = at + size
			continue
		}
		b.WriteString(Redacted)
		from = end
	}
}

// each calls f for every match that does not start inside a word. f returns the text that replaces the match and
// where to go on, or -1 to leave the match alone.
func each(text string, pattern *regexp.Regexp, f func(m []int) (string, int)) string {
	var b strings.Builder
	done, from := 0, 0
	for from < len(text) {
		m := pattern.FindStringSubmatchIndex(text[from:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += from
			}
		}
		if m[0] > 0 {
			if c := text[m[0]-1]; c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				from = m[0] + 1
				continue
			}
		}
		with, end := f(m)
		if end < 0 {
			from = m[0] + 1
			continue
		}
		b.WriteString(text[done:m[0]])
		b.WriteString(with)
		done, from = end, end
	}
	b.WriteString(text[done:])
	return b.String()
}

// quotedAssignments hides the values of arguments such as 'DB_PASSWORD=a b' up to the closing quote.
func quotedAssignments(text string) string {
	return each(text, wrapped, func(m []int) (string, int) {
		rest := text[m[1]:]
		if strings.HasPrefix(rest, Redacted) {
			return "", -1
		}
		end := strings.IndexAny(rest, text[m[0]:m[0]+1]+"\r\n")
		if end < 0 || rest[end] != text[m[0]] {
			return "", -1
		}
		return text[m[0]:m[1]] + Redacted + rest[end:end+1], m[1] + end + 1
	})
}

func assignments(text string) string {
	return each(text, assignment, func(m []int) (string, int) {
		rest := text[m[1]:]
		value := oneValue.FindString(rest)
		if value == "" || strings.HasPrefix(rest, Redacted) {
			return "", -1
		}
		end := m[1] + len(value)
		quote := ""
		if c := value[0]; len(value) > 1 && (c == '"' || c == '\'') && value[len(value)-1] == c {
			quote = value[:1]
		}
		// "Failed to refresh token: Connection refused" is not an assignment.
		if quote == "" && text[m[4]] == ':' && text[m[0]] != '"' && text[m[0]] != '\'' && plainKey.MatchString(text[m[2]:m[3]]) &&
			letters.MatchString(value) && !endsValue.MatchString(rest[len(value):]) {
			return text[m[0]:end], end
		}
		return text[m[0]:m[1]] + quote + Redacted + quote, end
	})
}

// PrivateKeyFilter consumes complete lines from one output stream. Remember
// whether the previous batch ended inside a key without retaining its body.
type PrivateKeyFilter struct{ inside bool }

var keyBoundary = regexp.MustCompile(`-----(BEGIN|END) [A-Z ]*PRIVATE KEY-----`)

func (f *PrivateKeyFilter) Filter(text string) string {
	if !f.inside && !strings.Contains(text, "-----BEGIN ") {
		return text
	}
	var out strings.Builder
	for {
		m := keyBoundary.FindStringSubmatchIndex(text)
		if m == nil {
			if !f.inside {
				out.WriteString(text)
			}
			return out.String()
		}
		if !f.inside {
			out.WriteString(text[:m[0]])
		}
		begin := text[m[2]:m[3]] == "BEGIN"
		if begin && !f.inside {
			out.WriteString(Redacted)
		}
		f.inside = begin
		text = text[m[1]:]
	}
}
