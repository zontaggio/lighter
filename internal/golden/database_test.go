package golden

import (
	"context"
	"jangada/internal/app"
	"jangada/internal/database"
	"jangada/internal/store"
)

func init() {
	operations["database.start"] = func(a *app.App, r *store.Row) string {
		if err := database.Start(context.Background(), a, r); err != nil {
			return err.Error()
		}
		return ""
	}
}
