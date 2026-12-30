package golden

import (
	"context"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/store"
)

func init() {
	operations["database.start"] = func(a *app.App, r *store.Row) string {
		if err := database.Start(context.Background(), a, r); err != nil {
			return err.Error()
		}
		return ""
	}
}
