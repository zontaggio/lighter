package env

import (
	"github.com/zontaggio/jangada/internal/app"
	"regexp"
	"strings"
)

const Redacted = app.Redacted

func RedactText(text string, known, locked []string) string {
	return app.RedactText(text, known, locked)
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
