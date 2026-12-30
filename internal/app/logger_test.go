package app

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestProcessLogs(t *testing.T) {
	const secret = "canary-value"
	const email = "user@example.org"
	for _, setting := range []string{"", "true", "false", "unknown"} {
		t.Setenv("LOG_REDACTION_ENABLED", setting)
		var out strings.Builder
		Logger(&out).With("token", secret).Error("failure password="+secret, "user_email", email, "headers", map[string]any{"Authorization": "Bearer " + secret}, "error", fmt.Errorf("outer: %w", fmt.Errorf("token=%s", secret)), slog.Group("request", "password", secret), "stack", "trace line 1")
		line := out.String()
		if strings.Contains(line, secret) != (setting == "false") || strings.Contains(line, email) != (setting == "false") || !strings.Contains(line, "outer:") || !strings.Contains(line, "trace line 1") {
			t.Error(setting, line)
		}
		audit := Redact(map[string]any{"message": "password=" + secret, "user_email": email, "token": secret}, "").(map[string]any)
		if audit["user_email"] != email || strings.Contains(fmt.Sprint(audit), secret) {
			t.Error(audit)
		}
	}
}
