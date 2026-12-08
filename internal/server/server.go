// Package server wires the HTTP endpoints that implement the email-OTP
// forward_auth flow: the /verify endpoint Caddy calls on every request, and the
// login pages users interact with.
package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	texttemplate "text/template"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/ntfy"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Server holds the dependencies shared by all handlers.
type Server struct {
	cfg           *config.Config
	store         store.Store
	sender        email.Sender
	sessions      *session.Manager
	policy        *authz.Policy
	secrets       *secretbox.Keyring
	emailLimiter  *ratelimit.Limiter // codes sent, per (address, client IP)
	emailCeiling  *ratelimit.Limiter // codes sent, per address from all IPs
	emailDaily    *ratelimit.Limiter // the same, over a day
	codeAlerts    dailyOnce          // administrator alerts about an address's codes
	alertsPerDay  dailyCount         // administrator alerts, all addresses together
	sendsPerIP    *ratelimit.Limiter // codes sent, per client IP across all addresses
	ipLimiter     *ratelimit.Limiter // code requests, per client IP
	wrongCodes    *ratelimit.Limiter // wrong email or TOTP codes, per client IP
	breakLimiter  *ratelimit.Limiter // per-IP limiter for break-glass grants
	viewLimiter   *ratelimit.Limiter // per-IP limiter for the scan's page, so one use spends one grant token
	logoLimiter   *ratelimit.Limiter // per-IP limiter for a card design's logo (card_scan.go)
	refusals      *refusalLog        // bounds the refused requests logged (refusal_log.go)
	decisions     *decisionLog       // every /verify decision, when LOG_DECISIONS=all (decision_log.go)
	cardLogos     cardLogoCache
	inviteLimiter *ratelimit.Limiter // per-IP limiter for an invitation's page (invite_public.go)
	totpReplay    *totpReplay
	// passkeyChallenges makes each passkey challenge single-use (passkeys.go).
	passkeyChallenges *challengeGuard
	// powUsed makes each proof-of-work challenge single-use (pow.go).
	powUsed *powGuard
	access  *accessAudit
	roleUse *roleUseLog // each person's last admission to each app (access_review.go)
	// wsUse is each person's last admission to each workspace
	// (workspaces.go), for the access review.
	wsUse   workspaceUseLog
	members *membersAPI   // the members endpoint (see members_api.go)
	live    *liveSessions // the signed-in sessions (see sessions.go)
	// personas is a demonstration build's personas API (personas_demo.go);
	// an empty struct in the standard build.
	personas     personasField
	mailSlots    chan struct{}  // emails being sent (see sendMail)
	noticeSlots  chan struct{}  // security notices being sent (see sendNotice)
	renders      *renderLimiter // drawing slots, renderSlots outside tests (render_slots.go)
	renderWait   time.Duration  // how long a drawing waits for a slot (renderWait)
	groupRecheck *groupRecheck  // refusal-path group re-reads (group_recheck.go)
	feeds        *feedSyncer    // groups filled from endpoints (group_feeds.go)
	ops          *ntfy.Client   // every alert for an operator (NTFY_URL)
	csp          string         // precomputed Content-Security-Policy (see cspPolicy)
	origin       string         // AUTH_PUBLIC_URL's origin (publicOrigin)
	pages        pages
	adminPages   pages
	emailTmpl    *texttemplate.Template
	handler      http.Handler
	now          func() time.Time
	loc          *time.Location    // timezone for rendering timestamps in the admin UI
	branding     brandingCache     // public branding snapshot (see logo_cache.go)
	appRoles     roles.Manifest    // each app's roles (APP_ROLES_FILE, see app_roles.go)
	signer       *assertion.Signer // signs Remote-Assertion; nil without AUTH_SIGNING_KEY (signed_identity.go)
	// mldsa signs Remote-Assertion-ML-DSA-87 through its note cache; nil
	// without AUTH_SIGNING_KEY_ML_DSA_87 (signed_identity.go).
	mldsa     *assertion.NoteCache
	roleCache roleCache // role assignments as /verify reads them
	// guestsReleasedAt is when the release that retired the allow-list first
	// ran on this database (carriedOverAsGuest). Remove after 1 March 2027.
	guestsReleasedAt time.Time
	// reviewSince is when the access review first ran on this database; no
	// grant's clock starts before it (access_review.go).
	reviewSince time.Time
	// lostApps are the apps the previous start's manifest declared and this
	// one does not (guestsStranded).
	lostApps map[string]bool
	// plainWebhookWarned is set once the warning about an http card-use
	// webhook has been logged, so it is logged once per process start.
	plainWebhookWarned atomic.Bool
}

// New constructs a Server from its dependencies.
func New(cfg *config.Config, st store.Store, sender email.Sender) (*Server, error) {
	// Each manifest line the parser skips is a fault in the manifest, so it
	// is logged as an error.
	p, err := prepare(cfg, proclog.Errorf)
	if err != nil {
		return nil, err
	}
	logCardRoles(p.appRoles, logPrintf)
	// A start never refuses an older guard contract: -check-config is where
	// a deploy stops for it.
	if line := guardContractShortfall(p.appRoles); line != "" {
		slog.Warn(line)
	}
	// Before anything is served, so that no request reads a secret the
	// re-seal is about to rewrite.
	if err := resealDerived(context.Background(), st, cfg.SessionSecret, p.secrets, logPrintf); err != nil {
		return nil, err
	}
	if err := rotateSealed(context.Background(), st, p.secrets, time.Now(), logPrintf); err != nil {
		return nil, err
	}
	live, err := loadSessions(context.Background(), st, time.Now())
	if err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	config.FillRateLimits(cfg)
	s := &Server{
		cfg:           cfg,
		store:         st,
		sender:        sender,
		sessions:      session.NewManager(cfg.SessionSecret, cfg.SessionTTL, cfg.SessionRenew, cfg.CookieDomain, !cfg.CookieInsecure),
		policy:        authz.NewPolicy(cfg.AdminEmails),
		secrets:       p.secrets,
		emailLimiter:  limiter("per_email", cfg.RateLimitPerEmail),
		emailCeiling:  limiter("per_email_ceiling", cfg.RateLimitPerEmailCeiling),
		emailDaily:    limiter("per_email_daily", cfg.RateLimitPerEmailDaily),
		sendsPerIP:    limiter("sends_per_ip", cfg.RateLimitSendsPerIP),
		ipLimiter:     limiter("per_ip", cfg.RateLimitPerIP),
		wrongCodes:    limiter("wrong_codes_per_ip", cfg.RateLimitWrongCodesPerIP),
		breakLimiter:  limiter("break_glass_per_ip", cfg.RateLimitBreakGlassPerIP),
		viewLimiter:   limiter("card_view_per_ip", cfg.RateLimitBreakGlassPerIP),
		logoLimiter:   limiter("card_logo_per_ip", cfg.RateLimitBreakGlassPerIP),
		refusals:      newRefusalLog(),
		inviteLimiter: limiter("invite_per_ip", cfg.RateLimitPerIP),
		access:        newAccessAudit(st, cfg.AuditRetention),
		roleUse:       newRoleUseLog(st),
		members:       newMembersAPI(cfg.MemberReaders),
		groupRecheck:  newGroupRecheck(),
		live:          live,
		mailSlots:     make(chan struct{}, maxMailSends),
		noticeSlots:   make(chan struct{}, maxMailSends),
		renders:       renderSlots,
		renderWait:    renderWait,
		feeds:         newFeedSyncer(cfg.GroupFeeds),
		ops:           ntfy.New(cfg.NtfyURL, cfg.NtfyToken),
		csp:           cspPolicy(cfg.Domain, cfg.AllowApexRedirect),
		origin:        p.origin,
		pages:         p.pages,
		adminPages:    p.adminPages,
		emailTmpl:     p.emailTmpl,
		now:           time.Now,
		loc:           p.loc,
		appRoles:      p.appRoles,
		signer:        p.signer,
		mldsa:         p.mldsa,
	}
	// Anti-replay reads the clock through s.now so tests sharing a fake clock stay
	// consistent with the rest of the server.
	s.totpReplay = newTOTPReplay(func() time.Time { return s.now() })
	// A form token is bound to the session row that asked for it, not to
	// its address, so a token that leaks dies with its session: when the
	// session is signed out, ended from "Sign out on every device" or the
	// Sessions page, or given a new token (which makes a new row: the admin
	// step, and the acting person's own session when they sign out
	// everywhere else). Row IDs are never reused (AUTOINCREMENT), so no later
	// session can match an old token. A page with no session binds to ""
	// as before; break-glass activation refuses that case itself.
	s.sessions.Subject = func(r *http.Request, now time.Time) string {
		if x, _, _, err := s.resolveSession(r, now); err == nil && x != nil && x.Kind != session.KindSmoke {
			return "session:" + strconv.FormatInt(x.ID, 10)
		}
		return ""
	}
	s.passkeyChallenges = newChallengeGuard(st, func() time.Time { return s.now() })
	s.powUsed = newPowGuard()
	if s.lostApps, err = s.recordDeclaredApps(context.Background()); err != nil {
		return nil, fmt.Errorf("recording the declared apps: %w", err)
	}
	if s.guestsReleasedAt, err = st.FirstRun(context.Background(), guestsFromRolesRelease, time.Now()); err != nil {
		return nil, fmt.Errorf("recording the release: %w", err)
	}
	if s.reviewSince, err = st.FirstRun(context.Background(), accessReviewRelease, time.Now()); err != nil {
		return nil, fmt.Errorf("recording the release: %w", err)
	}
	s.logWhoSignsIn(context.Background())
	s.warnCardRoleAssignments(context.Background(), logPrintf)
	s.logFirstCode(context.Background())
	s.warnPlainWebhookAtStart(context.Background())
	s.logRetiredSettings(logPrintf)
	s.logSigner(logPrintf)
	s.warnTenantRows(logPrintf)
	s.warnWorkspaces(context.Background(), logPrintf)
	s.logDomainGroupReads(context.Background())
	s.clearStaleReaderApprovals(context.Background())
	if cfg.LogDecisions {
		s.decisions = newDecisionLog(subjectKey(cfg.SessionSecret), os.Stderr)
		slog.Info("decision log: every /verify decision is logged (LOG_DECISIONS=all)")
	}
	s.handler = s.routes()
	return s, nil
}

// hostCookie is the name a host-only cookie of the server's is set under
// (session.HostCookie).
func (s *Server) hostCookie(base string) string {
	return session.HostCookie(!s.cfg.CookieInsecure, base)
}

// setHostCookie writes a host-only cookie of the server's
// (session.SetHostCookie); a maxAge below zero deletes it.
func (s *Server) setHostCookie(w http.ResponseWriter, name, value string, maxAge int, sameSite http.SameSite) {
	session.SetHostCookie(w, !s.cfg.CookieInsecure, name, value, maxAge, sameSite)
}

// logRetiredSettings warns at start about each retired setting that is still
// set (config.RetiredSettings). The gateway ignores the setting and starts.
func (s *Server) logRetiredSettings(logf func(string, ...any)) {
	for _, r := range config.RetiredSettings {
		if slices.Contains(s.cfg.RetiredSet, r.Name) {
			logf("config: WARNING: %s", r.Warning)
		}
	}
}

// limiter builds a limiter, named for its warnings, from a rate limit of the
// configuration (config.FillRateLimits has given every one a value). Every
// limiter holds at most ratelimit.DefaultMaxKeys buckets. Each is keyed by
// something a client chooses without bound: an address it types, an address
// with its client key (limitKey), or a client key alone, which over IPv6 is a
// /64 that a holder of a larger prefix can vary freely. The bound, not the key
// space, caps their memory.
func limiter(name string, rl config.RateLimit) *ratelimit.Limiter {
	return ratelimit.New(rl.Count, rl.Window, ratelimit.WithName(name))
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /verify", s.handleVerify)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("POST /request", s.handleRequest)
	mux.HandleFunc("POST /verify-code", s.handleVerifyCode)
	mux.HandleFunc("POST /resend-code", s.handleResendCode)
	mux.HandleFunc("GET /code.js", s.handleCodeScript)
	mux.HandleFunc("GET /pow-worker.js", s.handlePowWorker)
	if adminPages {
		mux.HandleFunc("GET /totp", s.handleStepUp)
		mux.HandleFunc("POST /totp", s.handleTOTP)
		// Setting up an authenticator at the admin door (totp_setup.go).
		mux.HandleFunc("POST /totp/setup", s.handleTOTPSetup)
		mux.HandleFunc("POST /totp/setup/confirm", s.handleTOTPSetupConfirm)
	}
	mux.HandleFunc("GET /logout", s.handleLogoutConfirm)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	// The deploy check's session (smoke.go): every method, so that any
	// request it refuses is answered 404, as an absent route is.
	mux.HandleFunc("/smoke-session", s.handleSmokeSession)
	mux.HandleFunc("GET /denied", s.handleDenied)
	mux.HandleFunc("GET /welcome", s.handleWelcome)
	mux.HandleFunc("GET "+signedInPath, s.handleSignedIn)
	mux.HandleFunc("GET /break/{token}", s.handleBreakGlassScan)
	mux.HandleFunc("POST /break", s.handleBreakGlass)
	mux.HandleFunc("POST /break/activate", s.handleBreakGlassActivate)
	mux.HandleFunc("GET /card-logo/{id}", s.handleCardLogo)
	mux.HandleFunc("GET /logo.img", s.handleLogo)
	// The logo is also the favicon. Browsers ask for /favicon.ico on pages
	// that link no icon (the admin pages, and anything a browser fetches
	// before a page), and accept any image type there.
	mux.HandleFunc("GET /favicon.ico", s.handleLogo)
	// Passkeys (passkeys.go). Each handler answers 404 unless PASSKEYS_ENABLED.
	mux.HandleFunc("GET /invite/{token}", s.handleInviteLink)
	mux.HandleFunc("POST /invite/send", s.handleInviteSend)
	mux.HandleFunc("GET /invite/done", s.handleInviteDone)
	mux.HandleFunc("GET /passkey.js", s.handlePasskeyScript)
	mux.HandleFunc("POST /passkey/login", s.handlePasskeyLogin)
	mux.HandleFunc("GET /passkeys", s.handlePasskeys)
	mux.HandleFunc("GET /passkeys/confirm", s.handlePasskeyConfirm)
	mux.HandleFunc("POST /passkeys/confirm", s.handlePasskeyConfirmCode)
	mux.HandleFunc("POST /passkeys/register", s.handlePasskeyRegister)
	mux.HandleFunc("POST /passkeys/{id}/remove", s.handlePasskeyRemove)
	// Your sessions (own_sessions.go), on whether passkeys are on or not.
	mux.HandleFunc("GET /sessions", s.handleOwnSessions)
	mux.HandleFunc("POST /sessions/end-one", s.handleOwnEndSession)
	mux.HandleFunc("POST /sessions/end-others", s.handleOwnEndOtherSessions)
	// A guest deletes their own account (account_delete.go).
	mux.HandleFunc("GET /account/delete", s.handleAccountDeletePage)
	mux.HandleFunc("POST /account/delete", s.handleAccountDelete)
	// The choice of workspace in a @tenant app (workspaces.go).
	mux.HandleFunc("GET /workspace", s.handleWorkspace) // workspacePath
	mux.HandleFunc("POST /workspace", s.handleWorkspaceChoose)

	// Admin subtree: one gate wraps the whole /admin/ tree. The inner mux
	// matches on the full path, so no prefix stripping is needed.
	if adminPages {
		admin := http.NewServeMux()
		s.adminRoutes(admin)
		mux.Handle("/admin/", s.requireAdmin(admin))
		// Bare /admin (no trailing slash) redirects into the gated subtree.
		mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/admin/", http.StatusFound)
		})
	}

	// Catch-all (all methods) so it doesn't conflict with the /admin/ subtree
	// pattern under the Go 1.22 mux precedence rules.
	mux.HandleFunc("/", s.handleRoot)
	// A demonstration build's own routes, and the routes it closes
	// (signin_demo.go); nothing in the standard build.
	s.demoRoutes(mux)
	return s.securityHeaders(s.demoFilter(limitBodies(mux)))
}

// Request-body ceilings. A sign-in form is a few hundred bytes; the admin
// subtree's largest form is a branding upload (admin.go caps it at
// maxBrandingUpload plus room for the other fields).
const (
	maxPublicBody = 64 << 10
	maxAdminBody  = maxBrandingUpload + 64<<10
)

// limitBodies caps every request body before any handler reads it. Without
// it, r.PostFormValue on a public form parses a multipart body of any size,
// holding up to 32 MiB in memory and spooling the rest to /tmp (a tmpfs, so
// also memory), before the handler has checked anything: a few anonymous
// requests could exhaust the container and take down forward_auth for every
// gated site. On a public route, a body that declares a larger size is refused
// at once with 413; one that grows past the cap while being read fails to
// parse, and the handler sees empty fields, as for any malformed form. The
// /admin/ subtree gets the larger ceiling and no early refusal, so an
// over-size branding upload reaches the handler's own "Upload too large" page;
// requireAdmin still runs before any admin handler reads.
func limitBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxPublicBody)
		admin := strings.HasPrefix(r.URL.Path, "/admin/")
		if admin {
			limit = maxAdminBody
		}
		if !admin && r.ContentLength > limit {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// cspPolicy builds the single Content-Security-Policy applied to every HTML
// response (login and admin alike). It allows same-origin images (the optional
// branding logo and admin QR previews) and inline styles, but forbids scripts
// and all other resource types. Served images override this with an even
// stricter sandbox policy (see writeImage).
//
// form-action permits 'self' plus the deployment's own app subdomains
// (https://*.<domain>). A successful login POST 302-redirects to the destination
// app, which is always a *different* subdomain than the auth host — and Chrome,
// Safari, and newer Firefox silently refuse to follow a form-submission redirect
// whose target isn't listed in form-action, stranding a freshly-authenticated
// user on the auth host. The permitted set mirrors exactly what servedTarget
// already allows as a post-login destination: subdomains of cfg.Domain, plus
// the bare apex when ALLOW_APEX_REDIRECT is on — https://*.<domain> does not
// match <domain> itself, and Safari enforces form-action on the redirect, so
// an apex destination the policy omits fails silently there (2026-09-21). An
// off-domain form post stays blocked.
func cspPolicy(domain string, allowApex bool) string {
	formAction := "'self'"
	if d := strings.TrimPrefix(domain, "."); d != "" {
		if allowApex {
			formAction += " https://" + d
		}
		formAction += " https://*." + d
	}
	return "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action " + formAction + "; base-uri 'none'; " + noFraming
}

// noFraming is the directive that keeps every response out of another
// page's frame (ASVS V3.4.6). Each response that replaces the site-wide
// policy (setImageHeaders, writeSVG, handlePowWorker) carries it too.
const noFraming = "frame-ancestors 'none'"

// securityHeaders applies conservative defaults to every response. The pages
// use only inline styles and no scripts, so the CSP can be very tight.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// X-Frame-Options: DENY in the standard build; a demonstration build
		// sends none and lets the Front desk frame its sign-in pages
		// (frameHeaders, signin_demo.go).
		w = s.frameHeaders(w, r)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", s.csp)
		// Pin HTTPS for the auth host and the whole subdomain estate it sits over.
		// Skipped in dev (CookieInsecure: plain HTTP), where an HSTS pin would make
		// the host unreachable without TLS.
		if !s.cfg.CookieInsecure {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}
