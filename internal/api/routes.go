package api

// register adds the routes. The first route that fits a request wins, so fixed paths come before {parameters}.
func (s *Server) register() {
	s.otherRoutes()
	s.teamRoutes()
	s.projectRoutes()
}
