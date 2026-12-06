package server

import (
	"context"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
)

// brandingCacheTTL bounds how often the public sign-in pages, /logo.img and
// code emails read branding from the store. A read loads the site logo and
// the card designs, and the store has one connection shared with /verify, so
// a flood of anonymous logo, login-page or code requests must not reach the
// database on every hit. Saving branding clears the cache at once, so the TTL only matters
// for changes made outside the admin UI.
const brandingCacheTTL = 30 * time.Second

// brandingSnapshot is the part of the branding the public pages and code
// emails use.
type brandingSnapshot struct {
	logo                     []byte // shared and never modified: callers must not write to it
	logoType, logoVersion    string
	headerColor, accentColor string
}

type brandingCache struct {
	mu     sync.Mutex
	loaded bool
	at     time.Time
	snap   brandingSnapshot
}

// publicBranding returns the cached snapshot, reading the store when it is
// older than brandingCacheTTL. The lock is held across the read, so a flood
// causes one read, not many. If the read fails, the previous snapshot is kept
// and served for another TTL, so a slow or failing store is not retried by
// every waiting request; with no previous snapshot the error is returned.
func (s *Server) publicBranding(ctx context.Context) (brandingSnapshot, error) {
	return s.publicBrandingAt(ctx, s.now())
}

// publicBrandingAt is publicBranding at a given time, for a goroutine that
// must not read s.now itself (the detached code-email sender: tests swap the
// clock between requests, and production code never reads it off the request
// goroutine).
func (s *Server) publicBrandingAt(ctx context.Context, now time.Time) (brandingSnapshot, error) {
	c := &s.branding
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded && now.Sub(c.at) < brandingCacheTTL {
		return c.snap, nil
	}
	b, ok, err := s.store.GetBranding(ctx)
	if err != nil {
		if c.loaded {
			c.at = now
			return c.snap, nil
		}
		return brandingSnapshot{}, err
	}
	var snap brandingSnapshot
	// Emails take their colours from the first card design, which is the
	// department's. The store keeps at least one design.
	if ds, err := s.store.ListCardDesigns(ctx); err == nil && len(ds) > 0 {
		snap.headerColor, snap.accentColor = ds[0].Header, ds[0].Accent
	}
	if ok && len(b.Logo) > 0 && servableLogo(b.Logo, b.LogoType) {
		snap.logo, snap.logoType, snap.logoVersion = b.Logo, b.LogoType, logoVersion(b.Logo)
	}
	c.snap, c.loaded, c.at = snap, true, now
	return snap, nil
}

// siteLogo returns the sign-in logo, its type and its version (see
// logoVersion). An empty logo means none is set. The bytes are the cache's own,
// not a copy, so that serving them costs no allocation: callers only write
// them to a response.
func (s *Server) siteLogo(ctx context.Context) (logo []byte, mime, version string, err error) {
	snap, err := s.publicBranding(ctx)
	if err != nil || len(snap.logo) == 0 {
		return nil, "", "", err
	}
	return snap.logo, snap.logoType, snap.logoVersion, nil
}

// servableLogo reports whether a stored logo may be served or drawn. An SVG
// stored before CheckSVG refused script and external references is treated
// as no logo: the sign-in pages show none and /logo.img answers 404, as the
// cards draw without one (breakglass.pdfImage).
func servableLogo(data []byte, mime string) bool {
	return breakglass.ImageKind(data, mime) != "svg" || breakglass.CheckSVG(data) == nil
}

// forgetBranding drops the cached snapshot, so the next request reads the
// store.
func (s *Server) forgetBranding() {
	s.branding.mu.Lock()
	s.branding.loaded = false
	s.branding.mu.Unlock()
}
