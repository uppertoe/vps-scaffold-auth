// The session's workspace (tenant): the standard build's side.

package server

// warnTenantRows says once, at start, that the database holds sessions with
// a workspace, which only a demonstration build writes. loadSessions has
// deleted them, so the people they belong to are signed out; the warning
// tells the operator why. Only the count is logged, never a workspace or an
// address.
func (s *Server) warnTenantRows(logf func(string, ...any)) {
	if n := s.live.tenantRows; n > 0 {
		logf("WARNING: sessions: %d stored sessions belong to a demonstration workspace, which this build does not serve, so they were deleted and their browsers are signed out. A demonstration gateway's database appears to have reached a standard gateway; restore this gateway's own database", n)
	}
}
