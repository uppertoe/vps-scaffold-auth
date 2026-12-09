// The session's team (team): the standard build's side.

package server

// warnTeamRows says once, at start, that the database holds sessions with
// a team, which only a demonstration build writes. loadSessions has
// deleted them, so the people they belong to are signed out; the warning
// tells the operator why. Only the count is logged, never a team or an
// address.
func (s *Server) warnTeamRows(logf func(string, ...any)) {
	if n := s.live.teamRows; n > 0 {
		logf("WARNING: sessions: %d stored sessions belong to a demonstration team, which this build does not serve, so they were deleted and their browsers are signed out. A demonstration gateway's database appears to have reached a standard gateway; restore this gateway's own database", n)
	}
}
