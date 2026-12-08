//go:build demo

package server

import (
	"fmt"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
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

// refuseTenantApps refuses a manifest that declares a @tenant app. A
// demonstration build signs the tenant of the visit its persona belongs to
// (G94); a workspace's roles there would be decided apart from that
// tenant, so the two are never mixed and the gateway does not start.
func refuseTenantApps(m roles.Manifest) error {
	for _, a := range m.Sorted() {
		if a.Tenant {
			//lint:ignore ST1005 the message is a full sentence, as the other start-up refusals are
			return fmt.Errorf("%s declares @tenant, and a demonstration build does not serve workspaces, so the gateway does not start. Remove the @tenant line from the demonstration manifest.", a.Name)
		}
	}
	return nil
}
