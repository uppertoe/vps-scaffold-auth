// Gateway branding and app settings.

package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// --- PDF branding (singleton row id=1) ---

// GetBranding returns the stored branding row, if any.
func (s *SQLite) GetBranding(ctx context.Context) (Branding, bool, error) {
	var b Branding
	var updated int64
	err := s.db.QueryRowContext(ctx,
		`SELECT logo, logo_type, updated_at FROM pdf_branding WHERE id = 1`).
		Scan(&b.Logo, &b.LogoType, &updated)
	if err == sql.ErrNoRows {
		return Branding{}, false, nil
	}
	if err != nil {
		return Branding{}, false, err
	}
	b.UpdatedAt = time.Unix(updated, 0)
	return b, true, nil
}

// GetAppSettings returns the runtime settings row, if saved.
func (s *SQLite) GetAppSettings(ctx context.Context) (AppSettings, error) {
	var a AppSettings
	var updated int64
	err := s.db.QueryRowContext(ctx,
		`SELECT breakglass_secs, notify_emails, webhook_url, updated_at FROM app_settings WHERE id = 1`).
		Scan(&a.BreakGlassSecs, &a.NotifyEmails, &a.WebhookURL, &updated)
	if err == sql.ErrNoRows {
		return AppSettings{}, nil
	}
	if err != nil {
		return AppSettings{}, err
	}
	a.Exists = true
	a.UpdatedAt = time.Unix(updated, 0)
	return a, nil
}

// SaveAppSettings upserts the runtime settings.
func (s *SQLite) SaveAppSettings(ctx context.Context, breakglassSecs int, notifyEmails, webhookURL string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO app_settings (id, breakglass_secs, notify_emails, webhook_url, updated_at)
		 VALUES (1, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
			breakglass_secs = excluded.breakglass_secs, notify_emails = excluded.notify_emails,
			webhook_url = excluded.webhook_url, updated_at = excluded.updated_at`,
		breakglassSecs, notifyEmails, webhookURL, time.Now().Unix())
	return err
}

// SetBrandingImage stores or replaces the site logo.
func (s *SQLite) SetBrandingImage(ctx context.Context, which BrandingImage, data []byte, mime string) error {
	col, typeCol := brandingImageColumns(which)
	if col == "" {
		return fmt.Errorf("store: unknown branding image %q", which)
	}
	// Ensure the singleton row exists, then update the targeted columns.
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO pdf_branding (id, updated_at) VALUES (1, ?) ON CONFLICT(id) DO NOTHING`,
		time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE pdf_branding SET `+col+` = ?, `+typeCol+` = ?, updated_at = ? WHERE id = 1`,
		data, mime, time.Now().Unix())
	return err
}

// ClearBrandingImage removes the site logo.
func (s *SQLite) ClearBrandingImage(ctx context.Context, which BrandingImage) error {
	col, typeCol := brandingImageColumns(which)
	if col == "" {
		return fmt.Errorf("store: unknown branding image %q", which)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE pdf_branding SET `+col+` = NULL, `+typeCol+` = '', updated_at = ? WHERE id = 1`,
		time.Now().Unix())
	return err
}

// brandingImageColumns maps an image slot to its (blob, mime) column names.
// Returning fixed literals keeps these out of user-influenced SQL.
func brandingImageColumns(which BrandingImage) (blobCol, typeCol string) {
	switch which {
	case BrandingLogo:
		return "logo", "logo_type"
	default:
		return "", ""
	}
}
