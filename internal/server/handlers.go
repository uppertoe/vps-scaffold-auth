package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// handleRoot handles a bare hit to the auth host. An already-signed-in visitor
// (no app destination — they just typed the host) is sent to the signed-in
// /welcome landing rather than the login form, which would be confusing to show
// to someone already authenticated; everyone else goes to /login. Anything other
// than "/" is a 404.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if _, ok := s.readSession(r, s.now()); ok {
		http.Redirect(w, r, "/welcome", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// requireSameOrigin refuses a login-flow POST that a browser reports as coming
// from another origin, and writes the refusal. The sign-in forms carry no CSRF
// token (there is no session to bind one to), and SameSite=Lax does not help
// against a sibling host on the same site: the session cookie is shared across
// *.DOMAIN precisely so that every app can use it, which also means any app on
// the domain could drive a visitor's browser through /request and /verify-code
// with a code the app's operator requested for an address of their choosing,
// leaving that browser signed in as someone else. Browsers send Origin on every
// cross-origin form POST and Sec-Fetch-Site on every request, so a value that
// is not this host is refused; a request carrying neither header (an old client,
// a script) is let through, since those are not the browsers this protects.
//
// Origin: null is NOT a foreign origin. Under the sign-in page's no-referrer
// policy, browsers (mobile Safari, Chrome and Firefox consistently) serialise
// the Origin of a same-origin navigation POST as the literal "null" rather than
// omitting it, so the literal must fall through to the Sec-Fetch-Site test,
// which is the reliable signal: same-origin and none pass, same-site and
// cross-site are refused. A sibling host's form post still arrives as
// same-site, so the protection holds. Refusing "null" took every mobile
// sign-in down on 2026-10-11.
//
// Accepted residual: a browser that sends Origin: null but no Sec-Fetch-Site
// at all (Safari and iOS WebKit up to 16.3, older WebViews) passes a
// cross-site top-level POST from a no-referrer page. Against /logout that
// forces a sign-out and nothing more; against /request it lands the visitor
// on a code page for the poster's address; /verify-code and /totp cannot
// complete because the host-only SameSite=Lax state and pending cookies are
// not sent on a cross-site POST in any browser that enforces SameSite.
//
// The sign-in forms themselves use requireSignInOrigin, which applies this
// test but sends a browser that is already signed in on instead of refusing
// it (the Back button after a sign-in).
func (s *Server) requireSameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if s.sameOrigin(r) {
		return true
	}
	s.refuseCrossOrigin(w, r)
	return false
}

// sameOrigin is requireSameOrigin's test, without the refusal.
func (s *Server) sameOrigin(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "null" && !strings.EqualFold(strings.TrimRight(origin, "/"), s.publicOrigin()) {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	}
	return false
}

// requireSignInOrigin is requireSameOrigin for the sign-in forms (/request,
// /verify-code, /totp, /passkey/login), with one difference: a browser that
// already holds a session is sent on to onward(session) with a 303 instead
// of being shown the refusal. The form is never acted on either way.
//
// This is the Back button. Once a sign-in ends on an app, the entry before it
// in the tab's history is the result of a sign-in POST, and going Back
// re-sends that POST. WebKit builds the re-sent request's Origin from the
// history entry's referrer, which the sign-in page's no-referrer policy left
// empty, so it is "null"; and it computes Sec-Fetch-Site against the page
// being left, the app, so it is "same-site". That is exactly the shape of a
// sibling host's forged post, and was refused with "Please start from the
// sign-in page" (iPhone Safari, December 2026). The two cannot be told
// apart by their headers, so they are told apart by what is done: nothing
// is posted, issued or changed, and a signed-in browser is only sent where
// a signed-in browser could go anyway.
//
// A break-glass card's session is shown the refusal as before: a card never
// signs in through these forms, so a re-sent form in its browser was not
// its own sign-in.
func (s *Server) requireSignInOrigin(w http.ResponseWriter, r *http.Request, onward func(*session.Identity) string) bool {
	if s.sameOrigin(r) {
		return true
	}
	if id, ok := s.readSession(r, s.now()); ok && id.Kind != session.KindBreakGlass {
		http.Redirect(w, r, onward(id), http.StatusSeeOther)
		return false
	}
	s.refuseCrossOrigin(w, r)
	return false
}

// signInRD is the destination a sign-in form carried, from the posted field
// or else the query, validated as handleLogin validates it ("" when unusable).
// It is read only to send a signed-in browser on (requireSignInOrigin).
func (s *Server) signInRD(r *http.Request) string {
	rd := r.PostFormValue("rd")
	if rd == "" {
		rd = r.URL.Query().Get("rd")
	}
	return authz.SafeRedirect(rd, s.cfg.Domain, "")
}

// onwardFromSignIn is where a signed-in browser re-sending a sign-in form is
// sent: the form's destination when the gateway serves it, else the
// signed-in landing page (loginRedirect).
func (s *Server) onwardFromSignIn(r *http.Request) func(*session.Identity) string {
	return func(*session.Identity) string { return s.loginRedirect(s.signInRD(r)) }
}

// publicOrigin is the gateway's own origin (originOf AUTH_PUBLIC_URL), the
// only origin the sign-in forms are served from. The origin check, the
// passkey check, the pages' script sources and the admin pages' policy all
// use this one value.
func (s *Server) publicOrigin() string { return s.origin }

// originOf is scheme://host[:port] of AUTH_PUBLIC_URL, written as a browser
// writes an Origin, or empty when config.ValidPublicURL refuses the URL: one
// that is not http or https, has no host, or has a wildcard, a user name or a
// character that would end a source of the Content-Security-Policy.
func originOf(public string) string {
	u, err := url.Parse(public)
	if err != nil || config.ValidPublicURL(public) != nil {
		return ""
	}
	// A browser's Origin omits the scheme's default port, so an explicit
	// ":443" or ":80" in AUTH_PUBLIC_URL must not make every sign-in post
	// look cross-origin.
	host := u.Host
	if p := u.Port(); (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") {
		host = strings.TrimSuffix(u.Host, ":"+p) // keeps an IPv6 literal's brackets
	}
	// Lower case, as a browser writes an origin: the passkey check compares
	// origins exactly, so a capital in AUTH_PUBLIC_URL would otherwise refuse
	// every passkey.
	return strings.ToLower(u.Scheme + "://" + host)
}

func (s *Server) refuseCrossOrigin(w http.ResponseWriter, r *http.Request) {
	s.logCrossOrigin(refusedOrigin, r)
	s.render(w, http.StatusForbidden, "message", pageData{
		Title:   "Please start from the sign-in page",
		Message: "This request did not come from the sign-in page, so it has not been acted on. Open the sign-in page and try again.",
	})
}

// logCrossOrigin logs, as kind, a post refused for its origin: the route,
// and the Origin and Sec-Fetch-Site the browser sent.
func (s *Server) logCrossOrigin(kind string, r *http.Request) {
	s.logRefusal(kind, r, "a post from another origin", "route", route(r), "origin", r.Header.Get("Origin"), "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
}

// servedTarget validates rawURL as a post-login destination the gateway can
// actually serve: an absolute https URL on a SUBDOMAIN of the server domain.
// The bare apex is rejected by default — this gateway usually serves
// subdomains (auth.<domain>, app.<domain>), and a bare apex commonly has no
// TLS certificate, so sending a freshly signed-in user there strands them on
// a browser security error. Deployments whose apex IS a real gated site opt
// in with ALLOW_APEX_REDIRECT=true. Returns the normalised URL and true when
// usable.
func (s *Server) servedTarget(rawURL string) (string, bool) {
	target, ok := authz.ValidateRedirect(rawURL, s.cfg.Domain)
	if !ok {
		return "", false
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", false
	}
	if !s.cfg.AllowApexRedirect &&
		strings.EqualFold(u.Hostname(), strings.TrimPrefix(s.cfg.Domain, ".")) {
		return "", false // bare apex: not a host this gateway serves
	}
	return target, true
}

// loginRedirect is where to send a user after a successful login or break-glass
// grant: the requested destination when it is a servable subdomain URL, otherwise
// the auth host's own signed-in page — which always has a valid certificate,
// since it just served the login page. This makes a missing or misconfigured
// destination land safely instead of on a TLS error.
func (s *Server) loginRedirect(rd string) string {
	// An invitation's code step ends on the auth host's own page for it.
	if strings.HasPrefix(rd, s.cfg.PublicURL+inviteDonePath) {
		return rd
	}
	if target, ok := s.servedTarget(rd); ok {
		return target
	}
	return s.cfg.PublicURL + "/welcome"
}

// authHost is the gateway's own host, from AUTH_PUBLIC_URL.
func (s *Server) authHost() string { return hostOf(s.cfg.PublicURL) }

// hostOf is a URL's host, in lower case, without a port.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// computeGroups returns a session's comma-separated groups for an email: the
// base role plus the lists the address belongs to, less any staff-only list for
// an outsider.
func (s *Server) computeGroups(ctx context.Context, emailAddr, role string) string {
	dbGroups, err := s.store.GroupsForEmail(ctx, emailAddr)
	if err != nil {
		slog.Error("groups", "email", logValue(emailAddr), "err", logErr(err))
	}
	return authz.BuildGroups(role, s.withoutStaffOnlyListsForOutsider(ctx, emailAddr, role, dbGroups))
}

// loginURL is the login page, carrying rd when there is one so the person
// returns to the app they came from after signing in.
func (s *Server) loginURL(rd string) string {
	if rd == "" {
		return s.cfg.PublicURL + "/login"
	}
	return s.cfg.PublicURL + "/login?rd=" + url.QueryEscape(rd)
}

// logoutURL is the sign-out confirmation page, carrying rd so that after signing
// out the person lands on the login page for the app they were trying to reach.
func (s *Server) logoutURL(rd string) string {
	if rd == "" {
		return s.cfg.PublicURL + "/logout"
	}
	return s.cfg.PublicURL + "/logout?rd=" + url.QueryEscape(rd)
}

// handleLogoutConfirm renders a sign-out confirmation for GET /logout (a typed
// or clicked URL). The logout itself is POST-only (handleLogout), so it can't be
// triggered by a cross-site GET, link, or redirect; this page just gives that
// POST a button instead of a 404. A request without a session has nothing to
// confirm, so it's sent to the login page.
//
// An app may pass rd, validated like the login page's, so that after signing
// out the person lands back on that app's login rather than the bare login
// page: an applicant who wrote from one address and wants to sign in with
// another goes straight back to where they were.
func (s *Server) handleLogoutConfirm(w http.ResponseWriter, r *http.Request) {
	rd := authz.SafeRedirect(r.URL.Query().Get("rd"), s.cfg.Domain, "")
	id, ok := s.readSession(r, s.now())
	if !ok {
		http.Redirect(w, r, s.loginURL(rd), http.StatusFound)
		return
	}
	data := pageData{Redirect: rd}
	if id.Kind == session.KindBreakGlass {
		data.BreakGlass = true
		data.Identity = strings.TrimPrefix(id.Email, "breakglass:")
	} else {
		data.Identity = id.Email
	}
	s.render(w, http.StatusOK, "logout", data)
}

// The page shown when the gateway could not end the session being signed
// out (owner's wording, 2026-12-06).
const (
	msgSignOutFailedTitle = "We have not signed you out"
	msgSignOutFailed      = "We have not been able to sign you out. Please try again in a moment."
)

// handleLogout ends the session. POST-only (see handleLogoutConfirm) so a
// cross-site GET cannot force a logout. The confirmation form re-carries rd,
// so the login page it lands on knows where to return to.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.requireSameOrigin(w, r) {
		return
	}
	rd := authz.SafeRedirect(r.PostFormValue("rd"), s.cfg.Domain, "")
	// "Sign out on every device" ends every session this person has, here
	// and on any other device, including one someone else may hold. A
	// break-glass session belongs to a card, not a person, and only signs
	// out here.
	now := s.now()
	id, ok := s.readSession(r, now)
	everywhere := ok && r.PostFormValue("everywhere") == "1" && id.Kind != session.KindBreakGlass
	// Signing out on every device needs a recent sign-in (fresh_auth.go).
	// Without one, only this browser is signed out, as by "Sign out", and the
	// sign-in page returns to the sign-out page, where the person can choose
	// every device once signed in again. A browser left signed in behind the
	// sign-in page would look signed out on a shared computer.
	stale := everywhere && !s.recentSignIn(id)
	if everywhere && !stale {
		if err := s.endSessions(r.Context(), id.Email, now); err != nil {
			slog.Error("sign out everywhere", "email", logValue(id.Email), "err", logErr(err))
			s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
			return
		}
		s.recordAuth(r, id.Email, store.AuthEventSessionsEnd, store.AuthOutcomeOK)
	}
	// Signing out ends this session on the gateway, not only in this
	// browser. If the gateway cannot end it, the person is told so and keeps
	// the cookie, with a button to try again, rather than be shown as signed
	// out while the session goes on.
	if ok {
		if err := s.endOwnSession(r, id); err != nil {
			slog.Error("sign out", "email", logValue(id.Email), "err", logErr(err))
			s.render(w, http.StatusServiceUnavailable, "message", pageData{
				Title: msgSignOutFailedTitle, Message: msgSignOutFailed, Redirect: rd, SignOutAgain: true,
			})
			return
		}
	}
	s.sessions.ClearSession(w)
	// The sites on the cookie domain learn of the sign-out from this mark and
	// delete what they kept on this device for the reader (staff pages saved
	// for offline use, recently viewed). Only the person's own sign-out in
	// this browser sets it.
	// TODO: a revoked session (ended by an administrator, by "sign out on
	// every device" on another device, by removing a passkey or withdrawing a
	// card) does not set it in this browser: the owner has yet to decide
	// whether such sessions should be marked.
	s.sessions.MarkSignedOut(w, now)
	// A pending admin notice belongs to the person signing out; on a shared
	// browser the next admin must not see it.
	s.clearNotice(w)
	if stale {
		http.Redirect(w, r, s.loginURL(s.logoutURL(rd))+"&why="+whyEverywhere, http.StatusFound)
		return
	}
	http.Redirect(w, r, s.loginURL(rd), http.StatusFound)
}

// handleLogo serves the global branding logo for the public login pages, at
// /logo.img and as the favicon at /favicon.ico. Returns 404 when no logo is
// configured, so a browser shows its default icon rather than an empty one.
func (s *Server) handleLogo(w http.ResponseWriter, r *http.Request) {
	logo, mime, v, err := s.siteLogo(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if len(logo) == 0 {
		http.NotFound(w, r)
		return
	}
	// The sign-in pages link the logo as /logo.img?v=<version of its bytes>,
	// so that URL names one exact image and can be cached for a year without a
	// round trip. Any other request (no v, or a v from a replaced logo)
	// revalidates by ETag, so an out-of-date or invented v can never pin a
	// stale logo. The logo is shown to anyone on the public sign-in pages, so
	// shared caches may keep it.
	etag := `"` + v + `"`
	w.Header().Set("ETag", etag)
	if r.URL.Query().Get("v") == v {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	// The image headers go on the 304 too: a browser refreshes its stored
	// copy's headers from a 304, which must not drop the sandbox policy.
	setImageHeaders(w, mime)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(logo)
}

// logoVersion names one exact logo: the first 16 hex digits of its SHA-256.
func logoVersion(logo []byte) string {
	sum := sha256.Sum256(logo)
	return hex.EncodeToString(sum[:8])
}

// writeImage serves stored image bytes (logos, glyphs, QR PNGs). It overrides
// the page CSP with a locked-down, sandboxed policy so that an admin-uploaded
// SVG served inline can never execute script or act as an active document,
// independent of its declared content type.
func writeImage(w http.ResponseWriter, mime string, data []byte) {
	setImageHeaders(w, mime)
	w.Write(data)
}

// svgContentType is the Content-Type an SVG is served with: it is XML text,
// so it names its charset (ASVS V4.1.1).
const svgContentType = "image/svg+xml; charset=utf-8"

// setImageHeaders sets the headers writeImage sends, for a handler that may
// answer 304 instead of writing the bytes.
func setImageHeaders(w http.ResponseWriter, mime string) {
	switch mime {
	case "":
		mime = "application/octet-stream"
	case "image/svg+xml":
		// An SVG is XML text, so it names its charset (ASVS V4.1.1). The
		// stored type stays bare, since the card code reads it.
		mime = svgContentType
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; "+noFraming)
	w.Header().Set("Content-Disposition", "inline")
}

// handleHealthz is a liveness probe. It never touches the mail backend so a
// transient email outage can't fail the container healthcheck.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

// reconstructOriginalURL rebuilds the URL the user was trying to reach from the
// forward_auth headers Caddy sets.
func (s *Server) reconstructOriginalURL(r *http.Request) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		proto = "https"
	}
	host := r.Header.Get("X-Forwarded-Host")
	uri := r.Header.Get("X-Forwarded-Uri")
	if host == "" {
		return s.cfg.DefaultRedirect
	}
	return proto + "://" + host + uri
}

// clientIP returns the connecting client's IP, used as a rate-limit key. Caddy
// is the only host that can reach this service and it APPENDS the real peer
// address as the last X-Forwarded-For element, so the trustworthy value is the
// RIGHTMOST entry. Taking the leftmost would trust a client-supplied value
// (Caddy preserves any inbound X-Forwarded-For), letting an attacker rotate the
// header to mint a fresh "IP" per request and defeat every per-IP limit.
//
// This assumes a single trusted proxy — the scaffold's edge Caddy facing
// clients directly. The auth host's Caddy block also overwrites X-Forwarded-For
// with the true peer as defense-in-depth (see deploy/auth.caddy); if another
// proxy is ever placed in front of Caddy, configure trusted_proxies there.
func clientIP(r *http.Request) string {
	return clientIPFrom(r.Header.Get("X-Forwarded-For"), r.RemoteAddr)
}

// clientIPFrom is clientIP from the request's X-Forwarded-For and
// RemoteAddr, so the decision log's writer can work it out off /verify.
func clientIPFrom(forwardedFor, remoteAddr string) string {
	if forwardedFor != "" {
		candidate := forwardedFor
		if i := strings.LastIndexByte(forwardedFor, ','); i >= 0 {
			candidate = forwardedFor[i+1:]
		}
		// Honor the forwarded value only when it is a well-formed IP. Caddy always
		// writes a bare peer address here; a malformed value means the trusted-proxy
		// contract was broken, so fall back to RemoteAddr rather than letting an
		// attacker-shaped string become its own rate-limit key (defeating per-IP
		// limits by rotating the header).
		if ip := net.ParseIP(strings.TrimSpace(candidate)); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// ipv6LimitPrefix is the length of the IPv6 prefix that the per-client
// rate limits and counters are keyed by. A host picks new addresses inside
// its /64 at will, so keying by the whole IPv6 address would give one client
// an unbounded supply of fresh allowances. A /64 is usually one subscriber's,
// but some hosting providers hand their customers single addresses (/128s)
// from one shared /64, and Teredo puts many clients behind one prefix: such
// neighbours share one allowance, as clients behind one IPv4 NAT already do.
// A wider prefix would make more neighbours share one.
const ipv6LimitPrefix = 64

// limitKey is the key that the per-client rate limits and counters use for
// the client address ip (clientIP): an IPv4 address as it is, an
// IPv4-mapped IPv6 address as its IPv4 address, and any other IPv6 address
// as its ipv6LimitPrefix network, such as "2001:db8:1:2::/64". A value that
// is not an address is returned as it is. The full address is still what
// the logs, the audit rows and the Audit page show, and what the listed
// networks and the known-device check compare.
func limitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr.WithZone(""), ipv6LimitPrefix).Masked().String()
}

// clientKey is limitKey of the request's client address.
func clientKey(r *http.Request) string {
	return limitKey(clientIP(r))
}

// maxUserAgentLen bounds the User-Agent we store in the audit log and carry into
// a break-glass notification, so an oversized header can't bloat either. The
// notification email is also protected from MIME injection by a random boundary
// (see email.buildMIME); this is defense-in-depth and storage hygiene.
const maxUserAgentLen = 512

func clampUserAgent(ua string) string {
	if len(ua) > maxUserAgentLen {
		return ua[:maxUserAgentLen]
	}
	return ua
}

func normalizeEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func validEmail(s string) bool {
	if s == "" || len(s) > 254 {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil {
		return false
	}
	// ParseAddress accepts display names; require the bare address to match.
	return strings.EqualFold(addr.Address, s) && strings.Contains(s, "@")
}
