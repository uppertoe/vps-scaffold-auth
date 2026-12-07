//go:build !demo

package server

import "context"

// adminPages is true in the standard build: the admin pages and the admin
// door (/admin/, /totp) are served. A demonstration build has no gateway
// administrators and serves neither (build_demo.go).
const adminPages = true

// tenantSessions is false in the standard build: a stored session with a
// workspace is refused and deleted at load (loadSessions, G94).
const tenantSessions = false

// personasField is empty in the standard build, which has no personas.
type personasField = struct{}

// personaSignInAllowed allows every sign-in in the standard build, which
// has no personas.
func (s *Server) personaSignInAllowed(context.Context, string) error {
	_ = s.personas
	return nil
}
