//go:build demo

package server

import (
	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// adminPages is false in a demonstration build, which has no gateway
// administrators: /admin/, /admin and the admin door (/totp and its setup)
// are not routed, so they answer as an unknown path does, and no step of the
// admin second factor exists to be skipped.
const adminPages = false

// tenantSessions is true in a demonstration build, whose sessions belong to
// a visit's workspace: they are loaded as any other session, and never
// deleted at load.
const tenantSessions = true

// personasField is the personas API, set by NewPersonas, which a sign-in
// consults (personaSignInAllowed).
type personasField = *Personas

// tenantFor is the tenant an admission's notes carry in a demonstration
// build: the persona session's own workspace, stamped on its row at sign-in
// (sessionTenant), unchanged.
func (s *Server) tenantFor(_ policy.Decision, id *session.Identity) string {
	return id.Tenant
}
