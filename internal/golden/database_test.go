package golden

import (
	"context"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/store"
)

func init() {
	operations["database.start"] = func(a *app.App, r *store.Row) string {
		if err := database.Start(context.Background(), a, r); err != nil {
			return err.Error()
		}
		return ""
	}
}
