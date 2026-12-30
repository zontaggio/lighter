package app

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

// Logger filters messages and attributes before the process writes to stderr.
// Audit records keep email addresses and always go through Redact.
func Logger(out io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{}
	if enabled, err := strconv.ParseBool(os.Getenv("LOG_REDACTION_ENABLED")); err != nil || enabled {
		opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
			if sensitiveName.MatchString(a.Key) || sensitiveName.MatchString(strings.Join(groups, ".")) {
				return slog.String(a.Key, Redacted)
			}
			switch a.Value.Kind() {
			case slog.KindString:
				a.Value = slog.StringValue(RedactText(a.Value.String(), nil, nil))
			case slog.KindAny:
				if _, ok := a.Value.Any().(slog.Level); !ok {
					a.Value = slog.StringValue(RedactText(fmt.Sprint(Redact(a.Value.Any(), a.Key)), nil, nil))
				}
			}
			return a
		}
	}
	return slog.New(slog.NewTextHandler(out, opts))
}
