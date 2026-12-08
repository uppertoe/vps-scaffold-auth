//go:build demo

// The demonstration build's sign-in: the Front desk hands a browser a
// single-use handoff for one persona, the browser carries it in a POST body
// to /demo/start, and Interlock shows that persona's sign-in page. No
// address is ever typed: /demo/send sends the code to the persona the
// server has recorded, under exactly /request's limits, and the ordinary
// /verify-code signs the persona in, with its workspace as the session's
// tenant. The sign-in pages may be framed by the Front desk's exact origin,
// and by nothing else.

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/demo"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

//go:embed templates_demo/*.html
var demoTemplatesFS embed.FS

//go:embed static_demo/frame.js
var demoFrameJS []byte

// demoFrameSRI is frame.js's Subresource Integrity value.
var demoFrameSRI = func() string {
	sum := sha256.Sum256(demoFrameJS)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

// demoView is a demonstration page's text and its frame script's settings.
type demoView struct {
	Title, Label, Button, Note, Body, Stay, Late, Other string
	ScriptSRI, FrameOrigin, FrameTitle                  string
}

// loadDemoTemplates adds the demonstration pages, each on a clone of base.
func loadDemoTemplates(out pages, base *template.Template) error {
	for _, name := range []string{"demo_start", "demo_switch", "demo_code", "demo_login"} {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		if _, err := t.ParseFS(demoTemplatesFS, "templates_demo/"+name+".html", "templates_demo/demo_frame.html"); err != nil {
			return err
		}
		out[name] = t
	}
	return nil
}

// view fills a page's frame settings.
func (s *Server) view(v demoView) *demoView {
	v.ScriptSRI, v.FrameOrigin, v.FrameTitle = demoFrameSRI, s.cfg.DemoFrameOrigin, demoFrameTitle
	return &v
}

// demoPage draws the demonstration's code page in place of the standard one.
func (s *Server) demoPage(page string, data *pageData) string {
	if page == "code" {
		if data.Demo == nil {
			data.Demo = s.view(demoView{Late: msgDemoCodeLate, Other: msgDemoCodeOther})
		}
		return "demo_code"
	}
	return page
}

// demoScripts lets a demonstration page load frame.js.
func (s *Server) demoScripts(data pageData) []string {
	if data.Demo == nil {
		return nil
	}
	return []string{s.publicOrigin() + "/demo/frame.js"}
}

// The routes the demonstration build closes: every page that takes a typed
// address or enrols a credential, and the choice of workspace, since the
// build refuses every @tenant app (refuseTenantApps). Each answers as an
// unknown path does.
var demoClosedExact = map[string]bool{
	"/request": true, "/passkey/login": true, "/passkey.js": true, "/passkeys": true,
	"/break": true, "/account/delete": true, "/totp": true, "/admin": true,
	"/workspace": true,
}

var demoClosedPrefixes = []string{"/invite/", "/passkeys/", "/break/", "/totp/", "/admin/", "/card-logo/"}

// demoClosed reports whether the demonstration build closes path.
func demoClosed(path string) bool {
	if demoClosedExact[path] {
		return true
	}
	for _, p := range demoClosedPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// demoFilter answers a closed route as an unknown path, and the sign-in
// page with the demonstration's own, which asks for no address.
func (s *Server) demoFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case demoClosed(r.URL.Path):
			http.NotFound(w, r)
		case r.URL.Path == "/login":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.NotFound(w, r)
				return
			}
			s.render(w, http.StatusOK, "demo_login", pageData{Demo: s.view(demoView{Title: msgDemoLoginTitle, Body: msgDemoLoginBody})})
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// demoFramable are the paths the Front desk may frame: the sign-in pages.
var demoFramable = map[string]bool{
	"/login": true, "/demo/start": true, "/demo/send": true, "/demo/code": true, "/demo/switch": true,
	"/verify-code": true, "/resend-code": true,
}

// frameHeaders sends no X-Frame-Options, and on the sign-in pages names the
// Front desk's exact origin in frame-ancestors in place of 'none'. Every
// other page keeps frame-ancestors 'none'.
func (s *Server) frameHeaders(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	if !demoFramable[r.URL.Path] {
		return w
	}
	return &framingWriter{ResponseWriter: w, origin: s.cfg.DemoFrameOrigin}
}

// framingWriter rewrites the policy's frame-ancestors when the headers are
// written, after the handler has set its own policy.
type framingWriter struct {
	http.ResponseWriter
	origin string
	done   bool
}

func (f *framingWriter) rewrite() {
	if f.done {
		return
	}
	f.done = true
	h := f.Header()
	if csp := h.Get("Content-Security-Policy"); csp != "" {
		h.Set("Content-Security-Policy", strings.ReplaceAll(csp, noFraming, "frame-ancestors "+f.origin))
	}
}

func (f *framingWriter) WriteHeader(code int) { f.rewrite(); f.ResponseWriter.WriteHeader(code) }
func (f *framingWriter) Write(b []byte) (int, error) {
	f.rewrite()
	return f.ResponseWriter.Write(b)
}
func (f *framingWriter) Unwrap() http.ResponseWriter { return f.ResponseWriter }

// demoRoutes adds the demonstration sign-in's routes.
func (s *Server) demoRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /demo/frame.js", s.handleDemoFrameJS)
	mux.HandleFunc("POST /demo/start", s.handleDemoStart)
	mux.HandleFunc("POST /demo/send", s.handleDemoSend)
	mux.HandleFunc("POST /demo/switch", s.handleDemoSwitch)
	mux.HandleFunc("GET /demo/code", s.handleDemoCode)
}

func (s *Server) handleDemoFrameJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(demoFrameJS)
}

// demoStateTTL is how long a persona's sign-in state lasts before the code
// is sent: as long as a code.
func (s *Server) demoStateTTL() time.Duration { return s.cfg.OTPTTL }

// handoffStarted reports whether the sign-in state was begun by a handoff
// the server recorded as used with the state's nonce, for the state's
// address, within the life of a state.
func (s *Server) handoffStarted(ctx context.Context, st *session.State, now time.Time) bool {
	if s.personas == nil || st.Handoff == "" {
		return false
	}
	ok, err := s.personas.st.DemoHandoffStarted(ctx, st.Handoff, st.Email, now.Add(-s.cfg.OTPTTL))
	if err != nil {
		slog.Error("demo: a handoff could not be checked", "err", logErr(err))
	}
	return ok && err == nil
}

// frontDeskOrigin reports whether the request came from the Front desk's
// own page: an Origin header exactly equal to its origin. A missing Origin,
// or Origin: null, is refused, which also refuses a sign-in a third site
// tries to start in the visitor's browser.
func (s *Server) frontDeskOrigin(r *http.Request) bool {
	o := r.Header.Values("Origin")
	return len(o) == 1 && o[0] == s.cfg.DemoFrameOrigin
}

func (s *Server) demoRefusal(w http.ResponseWriter, status int, title, body string) {
	s.render(w, status, "message", pageData{Title: title, Message: body, LinkHref: "/login", LinkText: msgDemoBackToFrontDesk})
}

// handleDemoStart takes a handoff from the Front desk: once, and only from
// the Front desk's page.
func (s *Server) handleDemoStart(w http.ResponseWriter, r *http.Request) {
	if !s.frontDeskOrigin(r) || r.URL.RawQuery != "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if !s.ipLimiter.Allow(clientKey(r)) {
		s.render(w, http.StatusTooManyRequests, "message", pageData{Title: "Too many requests", Message: "Please wait a little while and try again."})
		return
	}
	now := s.now()
	tok := r.PostFormValue("h")
	if s.personas == nil || len(tok) < 32 || len(tok) > 64 {
		s.demoRefusal(w, http.StatusGone, msgDemoHandoffGoneTitle, msgDemoHandoffGone)
		return
	}
	sum := sha256.Sum256([]byte(tok))
	// The state names this handoff by a fresh nonce, recorded on the
	// handoff as it is used, so /demo/send and the code page accept only a
	// state this handoff began.
	var raw [16]byte
	rand.Read(raw[:])
	nonce := base64.RawURLEncoding.EncodeToString(raw[:])
	h, p, ok, err := s.personas.st.ConsumeDemoHandoff(r.Context(), sum[:], nonce, now)
	switch {
	case err != nil:
		slog.Error("demo: a handoff could not be read", "err", logErr(err))
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	case h.UID == "" || !now.Before(h.Expires):
		s.demoRefusal(w, http.StatusGone, msgDemoHandoffGoneTitle, msgDemoHandoffGone)
		return
	case !ok:
		s.demoRefusal(w, http.StatusGone, msgDemoVisitEndedTitle, msgDemoVisitEnded)
		return
	}
	if err := s.sessions.SetState(w, session.State{Email: p.Address, Redirect: h.Redirect, Handoff: nonce}, s.demoStateTTL(), now); err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	if id, signedIn := s.readSession(r, now); signedIn {
		if id.Email == p.Address {
			http.Redirect(w, r, h.Redirect, http.StatusSeeOther)
			return
		}
		csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, now)
		if err != nil {
			s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
			return
		}
		cur := s.personaName(r.Context(), id.Email)
		s.render(w, http.StatusOK, "demo_switch", pageData{Redirect: h.Redirect, CSRF: csrf, Demo: s.view(demoView{
			Title:  fmt.Sprintf(msgDemoSwitchTitle, p.Name),
			Body:   fmt.Sprintf(msgDemoSwitchBody, cur, cur, p.Name),
			Button: fmt.Sprintf(msgDemoSwitchGo, p.Name),
			Stay:   fmt.Sprintf(msgDemoSwitchStay, cur),
		})})
		return
	}
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, now)
	if err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	s.render(w, http.StatusOK, "demo_start", pageData{Email: p.Address, CSRF: csrf, PoW: s.powFor(r, p.Address, now, false), Demo: s.view(demoView{
		Title:  fmt.Sprintf(msgDemoStartTitle, p.Name),
		Label:  fmt.Sprintf(msgDemoStartLabel, p.Name),
		Button: msgDemoStartButton,
		Note:   msgDemoStartNote,
	})})
}

// personaName is the display name of the persona holding an address, or
// the address itself for any other.
func (s *Server) personaName(ctx context.Context, address string) string {
	if s.personas != nil {
		if p, _, ok, err := s.personas.st.DemoPersonaByAddress(ctx, address); err == nil && ok {
			return p.Name
		}
	}
	return address
}

// handleDemoSend sends the persona's code, from this browser's sign-in
// state, under /request's limits, and goes to the code page.
func (s *Server) handleDemoSend(w http.ResponseWriter, r *http.Request) {
	if !s.requireSameOrigin(w, r) {
		return
	}
	// The form token as well: requireSameOrigin lets through a request
	// that carries neither Origin nor Sec-Fetch-Site.
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), s.now()) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	s.demoSend(w, r)
}

// handleDemoSwitch signs the current member out, by a POST with the form
// token from this browser's own page, then sends the new persona's code. A
// GET never ends a session.
func (s *Server) handleDemoSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.requireSameOrigin(w, r) {
		return
	}
	now := s.now()
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if id, ok := s.readSession(r, now); ok {
		if err := s.endOwnSession(r, id); err != nil {
			slog.Error("demo: the current member could not be signed out", "err", logErr(err))
			s.render(w, http.StatusServiceUnavailable, "message", pageData{Title: msgSignOutFailedTitle, Message: msgSignOutFailed})
			return
		}
		s.sessions.ClearSession(w)
	}
	s.demoSend(w, r)
}

func (s *Server) demoSend(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if !s.ipLimiter.Allow(clientKey(r)) {
		s.render(w, http.StatusTooManyRequests, "message", pageData{Title: "Too many requests", Message: "Please wait a little while and try again."})
		return
	}
	st, ok := s.sessions.ReadState(r, now)
	if !ok || !demo.ValidAddress(st.Email) || !s.handoffStarted(r.Context(), st, now) {
		if ok && demo.ValidAddress(st.Email) && s.personaSignInAllowed(r.Context(), st.Email) != nil {
			s.demoRefusal(w, http.StatusGone, msgDemoVisitEndedTitle, msgDemoVisitEnded)
			return
		}
		s.demoRefusal(w, http.StatusGone, msgDemoHandoffGoneTitle, msgDemoHandoffGone)
		return
	}
	// A retired persona fails the handoff check above: retiring deletes
	// the workspace's handoffs and the persona's row, which the check
	// joins.
	if err := s.store.DeleteExpiredCodes(r.Context(), now); err != nil {
		slog.Error("prune expired codes", "err", logErr(err))
	}
	held := s.issueCode(r, st.Email, true, s.powSolved(r, st.Email, now), now)
	sent := now.Unix()
	if held {
		sent = 0
	}
	st.Sent = sent
	if err := s.sessions.SetState(w, *st, s.cfg.OTPTTL, now); err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	http.Redirect(w, r, "/demo/code", http.StatusSeeOther)
}

// handleDemoCode is the code page as a GET, so that a refresh or Back shows
// the pending code without sending another. A visitor already signed in is
// sent on to the app.
func (s *Server) handleDemoCode(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	st, ok := s.sessions.ReadState(r, now)
	if _, signedIn := s.readSession(r, now); signedIn {
		rd := ""
		if ok {
			rd = st.Redirect
		}
		http.Redirect(w, r, authz.SafeRedirect(rd, s.cfg.Domain, s.cfg.DefaultRedirect), http.StatusSeeOther)
		return
	}
	if !ok || !demo.ValidAddress(st.Email) || !s.handoffStarted(r.Context(), st, now) {
		s.demoRefusal(w, http.StatusGone, msgDemoHandoffGoneTitle, msgDemoHandoffGone)
		return
	}
	s.render(w, http.StatusOK, "code", pageData{Email: st.Email, Redirect: st.Redirect,
		ResendWait: s.resendWait(st.Sent, now), PoW: s.powFor(r, st.Email, now, false)})
}

// sessionTenant gives a persona's session its workspace as its tenant. Any
// other address keeps none.
func (s *Server) sessionTenant(ctx context.Context, id *session.Identity) error {
	if !strings.HasSuffix(id.Email, "@"+demo.AddressDomain) {
		return nil
	}
	if s.personas == nil {
		return errGrantGone
	}
	_, ws, ok, err := s.personas.st.DemoPersonaByAddress(ctx, id.Email)
	if err != nil {
		return err
	}
	if !ok {
		return errGrantGone
	}
	id.Tenant = ws
	return nil
}

// demoHandoffTTL is how long a handoff lasts, and demoMaxHandoffs how many
// unused ones a workspace may hold.
const (
	demoHandoffTTL  = 2 * time.Minute
	demoMaxHandoffs = 10
)

// demoRedact keeps a persona's address out of the log: the log names it as
// a persona and no more.
func demoRedact(v string) string {
	if strings.HasSuffix(strings.ToLower(v), "@"+demo.AddressDomain) {
		return "(a persona)"
	}
	return v
}
