package api

import "jangada/internal/env"

// register adds the jobs and hooks of the features, and then the routes. The first route that fits a request wins, so
// fixed paths come before {parameters}.
func (s *Server) register() {
	env.Register(s.App)

	s.otherRoutes()
	s.teamRoutes()
	s.projectRoutes()
}
