//go:build !demo

package server

import (
	"context"
	"html/template"
	"net/http"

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

// The standard build's side of the demonstration sign-in's hooks: each does
// nothing, and the standard build's routes, headers and pages are as they
// were.

func (s *Server) demoRoutes(*http.ServeMux)                              {}
func (s *Server) demoFilter(next http.Handler) http.Handler              { return next }
func (s *Server) demoPage(page string, _ *pageData) string               { return page }
func (s *Server) demoScripts(pageData) []string                          { return nil }
func loadDemoTemplates(pages, *template.Template) error                  { return nil }
func (s *Server) sessionTenant(context.Context, *session.Identity) error { return nil }

// frameHeaders keeps every response out of any frame.
func (s *Server) frameHeaders(w http.ResponseWriter, _ *http.Request) http.ResponseWriter {
	w.Header().Set("X-Frame-Options", "DENY")
	return w
}

// demoRedact leaves every value as it is in the standard build.
func demoRedact(v string) string { return v }
