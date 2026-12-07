// The scan page's logo, drawn when an administrator saves a design or the
// site logo, or at start, and served from here, so that no public request
// draws.

package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// scanLogoSchema is a table added after the baseline, made at every open
// like totpSetupSchema; a release from before it ignores it. Each row is one
// drawing of a logo as a card's scan page shows it, named by a key the
// server derives from everything the drawing is made from (the logo's bytes,
// its type, the treatment and the drawing's version), so a row never goes
// stale: a changed logo has a new key. A row whose png is NULL records a
// logo that could not be drawn, so it is not tried again.
const scanLogoSchema = `
CREATE TABLE IF NOT EXISTS card_scan_logos (
	key      TEXT PRIMARY KEY,
	png      BLOB,
	drawn_at INTEGER NOT NULL
);`

// GetScanLogo returns the drawing stored under key. found with a nil png
// means the logo could not be drawn (MarkScanLogoFailed).
func (s *SQLite) GetScanLogo(ctx context.Context, key string) ([]byte, bool, error) {
	var png []byte
	err := s.db.QueryRowContext(ctx, `SELECT png FROM card_scan_logos WHERE key = ?`, key).Scan(&png)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return png, true, nil
}

// PutScanLogo stores a drawing under key, replacing any already there.
func (s *SQLite) PutScanLogo(ctx context.Context, key string, png []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO card_scan_logos (key, png, drawn_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET png = excluded.png, drawn_at = excluded.drawn_at`, key, png, time.Now().Unix())
	return err
}

// MarkScanLogoFailed records that the logo under key could not be drawn.
func (s *SQLite) MarkScanLogoFailed(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO card_scan_logos (key, png, drawn_at) VALUES (?, NULL, ?)
		ON CONFLICT(key) DO UPDATE SET png = NULL, drawn_at = excluded.drawn_at`, key, time.Now().Unix())
	return err
}

// PruneScanLogos deletes every row written before before whose key is not
// in keep. A row written since is kept, since an administrator's save draws
// before it writes the design that uses the drawing.
func (s *SQLite) PruneScanLogos(ctx context.Context, keep []string, before time.Time) error {
	args := []any{before.Unix()}
	q := `DELETE FROM card_scan_logos WHERE drawn_at < ?`
	if len(keep) > 0 {
		q += ` AND key NOT IN (?` + strings.Repeat(", ?", len(keep)-1) + `)`
		for _, k := range keep {
			args = append(args, k)
		}
	}
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}
