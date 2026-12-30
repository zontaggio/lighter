package api

import (
	"jangada/internal/database"
	"jangada/internal/env"
	"jangada/internal/service"
)

// register adds the jobs and hooks of the features, and then the routes. The first route that fits a request wins, so
// fixed paths come before {parameters}.
func (s *Server) register() {
	env.Register(s.App)
	database.Register(s.App)
	service.Register(s.App)

	s.otherRoutes()
	s.teamRoutes()
	s.commonRoutes()
	s.projectRoutes()
	s.databaseRoutes()
	s.serviceRoutes()
}
