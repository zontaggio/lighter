package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

type UnmanagedContainer struct{ ID, Names, Image, State, Status string }

func Unmanaged(ctx context.Context, a *app.App, h *store.Row) ([]UnmanagedContainer, error) {
	if !app.Functional(a.DB, h) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	raw, err := remote.Run(ctx, a.Remote, h, "docker ps -a --format '{{json .}}'")
	if err != nil {
		return nil, err
	}
	var out []UnmanagedContainer
	for line := range strings.SplitSeq(raw, "\n") {
		var row struct {
			UnmanagedContainer
			Labels string
		}
		if json.Unmarshal([]byte(line), &row) != nil || !valid.ContainerPattern.MatchString(row.ID) || strings.Contains(row.Labels, "coolify.managed") {
			continue
		}
		if row.State == "" {
			row.State = "unknown"
		}
		for _, health := range []string{"healthy", "unhealthy"} {
			if strings.Contains(row.Status, "("+health+")") {
				row.State += ":" + health
			}
		}
		out = append(out, row.UnmanagedContainer)
	}
	slices.SortFunc(out, func(a, b UnmanagedContainer) int { return strings.Compare(a.Names, b.Names) })
	return out, nil
}
