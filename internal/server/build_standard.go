//go:build !demo

package server

import (
	"context"
	"html/template"
	"net/http"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// adminPages is true in the standard build: the admin pages and the admin
// door (/admin/, /totp) are served. A demonstration build has no gateway
// administrators and serves neither (build_demo.go).
const adminPages = true

// teamSessions is false in the standard build: a stored session with a
// team is refused and deleted at load (loadSessions, G94).
const teamSessions = false

// personasField is empty in the standard build, which has no personas.
type personasField = struct{}

// personaSignInAllowed allows every sign-in in the standard build, which
// has no personas.
func (s *Server) personaSignInAllowed(context.Context, string) error {
	_ = s.personas
	return nil
}

// The standard build's side of the demonstration sign-in's hooks: each does
// nothing, and the standard build's routes, headers and pages are as they
// were.

func (s *Server) demoRoutes(*http.ServeMux)                            {}
func (s *Server) demoFilter(next http.Handler) http.Handler            { return next }
func (s *Server) demoPage(page string, _ *pageData) string             { return page }
func (s *Server) demoScripts(pageData) []string                        { return nil }
func loadDemoTemplates(pages, *template.Template) error                { return nil }
func (s *Server) sessionTeam(context.Context, *session.Identity) error { return nil }

// frameHeaders keeps every response out of any frame.
func (s *Server) frameHeaders(w http.ResponseWriter, _ *http.Request) http.ResponseWriter {
	w.Header().Set("X-Frame-Options", "DENY")
	return w
}

// demoRedact leaves every value as it is in the standard build.
func demoRedact(v string) string { return v }

// teamFor is the team an admission's notes carry in the standard build:
// the team policy.Decide admitted the person within, and only when the
// app declares @team and the session is a person's own (staff, a member or
// a guest). A card, a network reader, the deploy check and an app that has
// not opted in never carry one. The session's stored team, which only a
// demonstration build writes, is never read here (G94).
func (s *Server) teamFor(d policy.Decision, id *session.Identity) string {
	if !s.appRoles.Team(d.App) || !teamPerson(id) || d.Reader != policy.ReaderPerson {
		return ""
	}
	return d.Team
}

// refuseTeamApps accepts every manifest in the standard build, whose
// teams serve @team apps (teams.go).
func refuseTeamApps(roles.Manifest) error { return nil }
