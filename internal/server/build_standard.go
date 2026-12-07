//go:build !demo

package server

import (
	"context"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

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

// tenantFor is the tenant an admission's notes carry in the standard build:
// the workspace policy.Decide admitted the person within, and only when the
// app declares @tenant and the session is a person's own (staff, a member or
// a guest). A card, a network reader, the deploy check and an app that has
// not opted in never carry one. The session's stored tenant, which only a
// demonstration build writes, is never read here (G94).
func (s *Server) tenantFor(d policy.Decision, id *session.Identity) string {
	if !s.appRoles.Tenant(d.App) || !workspacePerson(id) || d.Reader != policy.ReaderPerson {
		return ""
	}
	return d.Tenant
}

// refuseTenantApps accepts every manifest in the standard build, whose
// workspaces serve @tenant apps (workspaces.go).
func refuseTenantApps(roles.Manifest) error { return nil }
