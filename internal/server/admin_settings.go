// The admin branding and settings pages, and image uploads.

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// maxBrandingUpload caps logo upload size.
const maxBrandingUpload = 2 << 20 // 2 MiB

// maxBreakGlassTTL caps how long an emergency session may last, regardless of
// the source (admin-saved setting or BREAKGLASS_SESSION_TTL env default). It is
// the only real bound on a leaked or misused card: break-glass sessions are
// never renewed AND cannot be revoked once issued — the stateless model has no
// per-session kill switch, so revoking a code only blocks *new* grants. Keep it
// short so an abused card self-expires quickly.
const maxBreakGlassTTL = 12 * time.Hour

// effectiveSettings resolves the break-glass session TTL, notification email
// recipients, and webhook URL from the admin-saved settings. Until settings are
// saved, the TTL is BREAKGLASS_SESSION_TTL, the recipients are the
// administrators and there is no webhook. The resolved TTL is clamped
// to maxBreakGlassTTL on every path (env or DB), so no configuration can mint a
// longer-lived emergency session than the model allows.
func (s *Server) effectiveSettings(ctx context.Context) (ttl time.Duration, notifyEmails []string, webhookURL string) {
	defer func() {
		if ttl > maxBreakGlassTTL {
			ttl = maxBreakGlassTTL
		}
	}()
	ttl = s.cfg.BreakGlassSessionTTL
	notifyEmails = s.cfg.AdminEmails

	as, err := s.store.GetAppSettings(ctx)
	if err != nil {
		slog.Error("load app settings", "err", logErr(err))
		return
	}
	if !as.Exists {
		return
	}
	// Once saved, the DB row fully governs (an empty value means "disabled").
	if as.BreakGlassSecs > 0 {
		ttl = time.Duration(as.BreakGlassSecs) * time.Second
	}
	notifyEmails = splitEmails(as.NotifyEmails)
	webhookURL = trimField(as.WebhookURL)
	return
}

// msgPlainWebhook is the operator's warning about a card-use webhook saved
// with an http address. The webhook is still called, so a live server keeps
// its notifications, but each card use is then sent unencrypted (ASVS
// V12.3.1). The URL is never logged: it may carry a token.
const msgPlainWebhook = "the card-use webhook is an http:// address, so each card-use notification is sent to it unencrypted. Change it to an https:// address on Admin, Settings."

// warnPlainWebhookAtStart logs msgPlainWebhook at start-up if the saved
// webhook is an http address.
func (s *Server) warnPlainWebhookAtStart(ctx context.Context) {
	_, _, webhookURL := s.effectiveSettings(ctx)
	s.warnPlainWebhook(webhookURL)
}

// warnPlainWebhook logs msgPlainWebhook the first time, in this process, that
// webhookURL is an http address: at start-up, or when a card is used after
// an http webhook was saved.
func (s *Server) warnPlainWebhook(webhookURL string) {
	u, err := url.Parse(webhookURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return
	}
	if s.plainWebhookWarned.CompareAndSwap(false, true) {
		slog.Warn(msgPlainWebhook)
	}
}

// --- The site logo ---

// handleAdminBranding sends the old branding page to Settings, where the site
// logo is now set. The card's colours, wording and logo are set by card
// designs (admin_designs.go).
func (s *Server) handleAdminBranding(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/admin/settings#logo", http.StatusSeeOther)
}

// handleAdminSaveBranding stores or removes the site logo, which the sign-in
// pages, the favicon and cards whose design uses the site logo all show.
func (s *Server) handleAdminSaveBranding(w http.ResponseWriter, r *http.Request) {
	allowSlowUpload(w)
	// Whatever this request changes, the sign-in pages and emails read the
	// branding afresh.
	defer s.forgetBranding()
	r.Body = http.MaxBytesReader(w, r.Body, maxBrandingUpload+64<<10)
	if err := r.ParseMultipartForm(maxBrandingUpload); err != nil {
		s.renderAdmin(w, r, http.StatusRequestEntityTooLarge, "admin_message", adminData{
			Title: "Upload too large", Message: "The images in one upload must total less than 2 MB.",
		})
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	if err := s.applyImageField(r, store.BrandingLogo, "logo"); errors.Is(err, errRenderBusy) {
		s.renderBusy(w, r)
		return
	} else if err != nil {
		s.brandingUploadError(w, r)
		return
	}
	s.auditAdmin(r, store.AdminActionBrandingUpdate, "global", "site logo")
	s.redirectDone(w, r, "/admin/settings", "branding-saved", "")
}

// allowSlowUpload gives an admin's branding upload two minutes to arrive. The
// server's 15-second read and write timeouts would otherwise cut off a 2 MB
// upload on a link slower than about 1 Mbit/s: the write deadline also runs
// from when the request began, so it is extended past the read deadline or
// the admin would see an error after the upload had in fact been saved. Only
// admin routes call it, after requireAdmin, so an anonymous client cannot use
// it to hold connections open.
func allowSlowUpload(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(2 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(2*time.Minute + 15*time.Second))
}

// applyImageField stores an uploaded global-branding image, or clears it when
// the matching remove checkbox is ticked. A missing file with no remove flag is
// a no-op.
func (s *Server) applyImageField(r *http.Request, which store.BrandingImage, field string) error {
	if r.PostFormValue("remove_"+field) != "" {
		return s.store.ClearBrandingImage(r.Context(), which)
	}
	data, mime, present, err := s.readUploadedImage(r, field)
	if err != nil || !present {
		return err
	}
	// The scan page's logo of each design that uses the site logo is drawn
	// before the logo is stored (storeScanLogo).
	if which == store.BrandingLogo {
		if ds, err := s.store.ListCardDesigns(r.Context()); err == nil {
			for _, d := range ds {
				if d.LogoSource == store.DesignLogoSite {
					s.storeScanLogo(r.Context(), drawnAtSave, data, mime, d.LogoMode)
				}
			}
		}
	}
	return s.store.SetBrandingImage(r.Context(), which, data, mime)
}

// readUploadedImage reads and validates an uploaded image from a multipart
// field. present is false (with nil error) when no file was supplied.
func (s *Server) readUploadedImage(r *http.Request, field string) (data []byte, mime string, present bool, err error) {
	file, hdr, err := r.FormFile(field)
	if err != nil {
		return nil, "", false, nil // no file uploaded
	}
	defer file.Close()
	data = make([]byte, 0, hdr.Size)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := file.Read(buf)
		data = append(data, buf[:n]...)
		if rerr != nil {
			break
		}
		if len(data) > maxBrandingUpload {
			return nil, "", false, errUploadTooLarge
		}
	}
	mime = hdr.Header.Get("Content-Type")
	kind := breakglass.ImageKind(data, mime)
	if kind == "" {
		return nil, "", false, errUnsupportedImage
	}
	// The stored type follows what the bytes are, not what the browser said,
	// so /logo.img always serves the right Content-Type.
	mime = map[string]string{"png": "image/png", "jpeg": "image/jpeg", "svg": "image/svg+xml"}[kind]
	// Checking and re-encoding decode the image, so they hold a drawing slot
	// (render_slots.go).
	var verr error
	if !s.renderDraw(r.Context(), func() { data, verr = vetUpload(kind, data) }) {
		return nil, "", false, errRenderBusy
	}
	if verr != nil {
		return nil, "", false, verr
	}
	return data, mime, true, nil
}

// vetUpload checks an uploaded image of kind ("png", "jpeg" or "svg") and
// returns the bytes to store. Raster images are checked for dimensions and
// bit depth (see breakglass.CheckRaster). A PNG is stored as Go re-encoded
// it, so the stored bytes never carry chunks that the PDF library would read
// differently (see breakglass.CanonicalPNG). It is a variable so tests can
// make it panic.
var vetUpload = func(kind string, data []byte) ([]byte, error) {
	if kind == "svg" {
		if err := breakglass.CheckSVGDraws(data); err != nil {
			return nil, errUnsupportedImage
		}
		return data, nil
	}
	if err := breakglass.CheckRaster(data); errors.Is(err, breakglass.ErrImageTooLarge) {
		return nil, errImageTooLarge
	} else if err != nil {
		return nil, errUnsupportedImage
	}
	if kind == "png" {
		canon, err := breakglass.CanonicalPNG(data)
		if err != nil {
			return nil, errUnsupportedImage
		}
		return canon, nil
	}
	return data, nil
}

var (
	errUploadTooLarge   = &uploadErr{"too large"}
	errUnsupportedImage = &uploadErr{"unsupported type"}
	errImageTooLarge    = &uploadErr{"dimensions too large"}
	errRenderBusy       = &uploadErr{"no drawing slot came free"}
)

type uploadErr struct{ msg string }

func (e *uploadErr) Error() string { return e.msg }

func (s *Server) brandingUploadError(w http.ResponseWriter, r *http.Request) {
	s.renderAdmin(w, r, http.StatusBadRequest, "admin_message", adminData{
		Title:   "Could not save image",
		Message: "Logos and glyphs must be PNG, JPEG or SVG files under 2 MB, and no more than 1,000 pixels wide or high.",
	})
}

// --- Runtime settings (break-glass TTL + notifications) ---

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	ttl, emails, webhook := s.effectiveSettings(r.Context())
	s.renderAdmin(w, r, http.StatusOK, "admin_settings", adminData{
		Title: "Settings",
		Settings: settingsView{
			BreakGlassHours: strconv.FormatFloat(ttl.Hours(), 'g', -1, 64),
			NotifyEmails:    strings.Join(emails, ", "),
			WebhookURL:      webhook,
			WebhookTimeout:  webhookWait(s.cfg.BreakGlassWebhookTimeout),
			HasLogo:         s.hasSiteLogo(r.Context()),
			CardsUsed:       s.cardsUsed(r.Context()),
		},
	})
}

// cardsUsed reports whether any card has been made, whatever its state, or
// the manifest declares a card role or a page a card opens. A failed read
// counts as used, so the settings are never hidden by an error.
func (s *Server) cardsUsed(ctx context.Context) bool {
	if cardsDeclared(s.appRoles) {
		return true
	}
	codes, err := s.store.ListBreakGlassCodes(ctx)
	return err != nil || len(codes) > 0
}

func (s *Server) hasSiteLogo(ctx context.Context) bool {
	logo, _, _, err := s.siteLogo(ctx)
	return err == nil && len(logo) > 0
}

func (s *Server) handleAdminSaveSettings(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	hours, err := strconv.ParseFloat(trimField(r.PostFormValue("hours")), 64)
	if err != nil || hours <= 0 || hours > maxBreakGlassTTL.Hours() {
		s.settingsError(w, r, "Session duration must be a number of hours between 0 and 12.")
		return
	}
	emails := splitEmails(r.PostFormValue("emails"))
	for _, e := range emails {
		if !validEmail(e) {
			s.settingsError(w, r, "One of the notification emails is not a valid address.")
			return
		}
	}
	webhook := trimField(r.PostFormValue("webhook"))
	if webhook != "" {
		u, err := url.Parse(webhook)
		// Only https: the notification carries the card, place and client
		// address, which must not cross the network unencrypted (ASVS V12.3.1).
		// An http webhook saved before this check is still called, with a
		// warning in the log once per start (warnPlainWebhook).
		if err != nil || u.Scheme != "https" || u.Host == "" {
			s.settingsError(w, r, msgWebhookNotHTTPS)
			return
		}
		// Block the SSRF vector a compromised admin could point the notification
		// POST at: cloud metadata (link-local 169.254/16, fe80::/10) and loopback.
		// Private ranges (10/8, 192.168/16, 172.16/12) are intentionally allowed —
		// notifications legitimately target internal services on this stack.
		// The notifier re-checks the RESOLVED address at connection time (and
		// follows no redirects), so a hostname pointing at one of these is
		// refused there; this literal check only gives the admin an early answer.
		if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()) {
			s.settingsError(w, r, "The webhook host may not be a loopback or link-local address.")
			return
		}
	}
	secs := int(hours * 3600)
	if err := s.store.SaveAppSettings(r.Context(), secs, strings.Join(emails, ","), webhook); err != nil {
		s.adminError(w, r)
		return
	}
	// Record whether a webhook is set, not the URL itself (it may carry a token).
	s.auditAdmin(r, store.AdminActionSettingsUpdate, "break_glass",
		fmt.Sprintf("ttl=%gh notify_emails=%d webhook=%t", hours, len(emails), webhook != ""))
	s.redirectDone(w, r, "/admin/settings", "settings-saved", "")
}

func (s *Server) settingsError(w http.ResponseWriter, r *http.Request, msg string) {
	s.renderAdmin(w, r, http.StatusBadRequest, "admin_message", adminData{
		Title: "Could not save settings", Message: msg,
	})
}

// handleAdminBrandingImage serves the stored site logo for preview.
func (s *Server) handleAdminBrandingImage(w http.ResponseWriter, r *http.Request) {
	b, ok, err := s.store.GetBranding(r.Context())
	if err != nil {
		s.adminError(w, r)
		return
	}
	var data []byte
	var mime string
	switch r.PathValue("which") {
	case "logo":
		data, mime = b.Logo, b.LogoType
	default:
		http.NotFound(w, r)
		return
	}
	if !ok || len(data) == 0 || !servableLogo(data, mime) {
		http.NotFound(w, r)
		return
	}
	writeImage(w, mime, data)
}

// webhookWait is how long the gateway waits for the webhook, in words: the
// notifier's own default (5 seconds) when the setting is zero or less, as
// breakglass.NewNotifier applies it.
func webhookWait(d time.Duration) string {
	if d <= 0 {
		d = 5 * time.Second
	}
	if d >= time.Minute && d%time.Minute == 0 {
		return counted(int(d/time.Minute), "1 minute", "%d minutes")
	}
	return counted(int((d+time.Second/2)/time.Second), "1 second", "%d seconds")
}

// msgWebhookNotHTTPS is the owner's approved wording for a webhook address
// that is not an absolute https URL.
const msgWebhookNotHTTPS = "The webhook URL must be an absolute https URL, or left blank."
