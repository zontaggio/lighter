package api

import (
	"jangada/internal/app"
	"testing"
)

func TestServiceLogCommand(t *testing.T) {
	for _, tc := range []struct{ lines, since, until, want string }{
		{"", "", "", "docker logs -n 100 'web' 2>&1"},
		{"0", "", "", "docker logs -n 0 'web' 2>&1"},
		{"20000", "1h30m", "", "docker logs -n 10000 --since '1h30m' 'web' 2>&1"},
		{"-1", "1734567890.123", "", "docker logs -n all --since '1734567890.123' 'web' 2>&1"},
		{"all", "", "2026-12-17", "docker logs --until '2026-12-17' 'web' 2>&1"},
		{"30", "2h", "2026-12-17T19:15:00Z", "docker logs --since '2h' --until '2026-12-17T19:15:00Z' 'web' 2>&1 | tail -n 30"},
	} {
		if got := serviceLogCommand("web", tc.lines, tc.since, tc.until, false, false); got != tc.want {
			t.Errorf("got %s want %s", got, tc.want)
		}
	}
	defer func() {
		p, ok := recover().(*app.Problem)
		if !ok || p.Status != 422 {
			t.Fatal("invalid time bounds were not rejected")
		}
	}()
	serviceLogCommand("web", "10", "yesterday", "--help", false, false)
}
