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

// teamSessions is true in a demonstration build, whose sessions belong to
// a visit's team: they are loaded as any other session, and never
// deleted at load.
const teamSessions = true

// personasField is the personas API, set by NewPersonas, which a sign-in
// consults (personaSignInAllowed).
type personasField = *Personas

// teamFor is the team an admission's notes carry in a demonstration
// build: the persona session's own team, stamped on its row at sign-in
// (sessionTeam), unchanged.
func (s *Server) teamFor(_ policy.Decision, id *session.Identity) string {
	return id.Team
}

// refuseTeamApps refuses a manifest that declares a @team app. A
// demonstration build signs the team of the visit its persona belongs to
// (G94); a team's roles there would be decided apart from that
// team, so the two are never mixed and the gateway does not start.
func refuseTeamApps(m roles.Manifest) error {
	for _, a := range m.Sorted() {
		if a.Team {
			//lint:ignore ST1005 the message is a full sentence, as the other start-up refusals are
			return fmt.Errorf("%s declares @team, and a demonstration build does not serve teams, so the gateway does not start. Remove the @team line from the demonstration manifest.", a.Name)
		}
	}
	return nil
}
