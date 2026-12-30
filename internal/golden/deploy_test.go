package golden

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/store"
)

func init() {
	operations["application.deploy"] = func(a *app.App, q *store.Row) string {
		// Railpack signs its build cache input with the public test key from Coolify's .env.testing.
		a.AppKey = "base64:8VEfVNVkXQ9mH2L33WBWNMF4eQ0BWD5CTzB8mIxcl+k="
		return deploy.Run(a, q)
	}
}
