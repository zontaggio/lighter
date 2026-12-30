package api

import (
	"jangada/internal/account"
	"jangada/internal/app"

	"jangada/internal/database"
	"jangada/internal/deploy"
	"jangada/internal/env"
	"jangada/internal/githubrunner"

	"jangada/internal/notify"
	"jangada/internal/resource"
	"jangada/internal/schedule"
	"jangada/internal/server"
	"jangada/internal/service"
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
