package api

import (
	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/app"

	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/githubrunner"

	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/service"
)

// register adds the jobs and hooks of the features, and then the routes. The first route that fits a request wins, so
// fixed paths come before {parameters}.
func (s *Server) register() {
	env.Register(s.App)
	resource.Register(s.App)
	database.Register(s.App)
	service.Register(s.App)
	githubrunner.Register(s.App)
	deploy.Register(s.App)
	server.Register(s.App)

	notify.Register(s.App)
	schedule.Register(s.App)
	s.Jobs.Register("cleanup_instance_stuffs", app.Kind{Run: func(app.Job) error { return account.Cleanup(s.App) }})

	s.deployRoutes()
	s.otherRoutes()
	s.teamRoutes()
	s.commonRoutes()
	s.projectRoutes()
	s.databaseRoutes()
	s.sourceRoutes()
	s.applicationRoutes()
	s.serviceRoutes()
	s.keyRoutes()
	s.serverRoutes()
	s.destinationRoutes()
	s.proxyRoutes()
	s.serverSettingsRoutes()
	s.registryRoutes()
	s.sentinelRoutes()
	s.cloudRoutes()
	s.transferRoutes()
	s.backupRoutes()
	s.notificationRoutes()
	s.integrationRoutes()
	s.operationsRoutes()
	s.vulnerabilityRoutes()
}
