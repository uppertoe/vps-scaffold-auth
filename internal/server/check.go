package server

import (
	"fmt"
	texttemplate "text/template"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
)

// prepared is what New builds from the configuration alone, before it reads
// the store.
type prepared struct {
	loc        *time.Location
	pages      pages
	adminPages pages
	emailTmpl  *texttemplate.Template
	secrets    *secretbox.Keyring
	origin     string
	appRoles   roles.Manifest
	signer     *assertion.Signer    // nil without AUTH_SIGNING_KEY
	mldsa      *assertion.NoteCache // nil without AUTH_SIGNING_KEY_ML_DSA_87
}

// prepare makes every check New makes before it reads the store: the
// templates, the at-rest key, the auth origin, the app-roles manifest, and the
// signing key with the published key set.
// It neither reads nor writes the store, so -check-config runs it as it is.
// Each manifest line the parser skips is passed to skipped.
func prepare(cfg *config.Config, skipped func(string, ...any)) (*prepared, error) {
	p := &prepared{loc: cfg.DisplayLocation}
	if p.loc == nil {
		p.loc = time.UTC
	}
	var err error
	if p.pages, err = loadTemplates(); err != nil {
		return nil, err
	}
	if p.adminPages, err = loadAdminTemplates(); err != nil {
		return nil, err
	}
	if p.emailTmpl, err = loadEmailTemplate(); err != nil {
		return nil, err
	}
	if p.secrets, err = secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious); err != nil {
		return nil, err
	}
	// The gateway's origin, worked out once; config.Validate refuses a URL
	// without a usable one, and so does New, for a config built otherwise.
	if p.origin = originOf(cfg.PublicURL); p.origin == "" {
		return nil, fmt.Errorf("AUTH_PUBLIC_URL must be an absolute http or https URL with a host, such as https://auth.example.org")
	}
	if p.appRoles, err = loadAppRoles(cfg.AppRolesFile, cfg.Domain, skipped); err != nil {
		return nil, err
	}
	if err := refuseAuthHostApps(cfg.PublicURL, p.appRoles); err != nil {
		return nil, err
	}
	if p.signer, err = loadSigner(cfg, p.origin); err != nil {
		return nil, err
	}
	if p.mldsa, err = loadMLDSASigner(cfg, p.origin, p.appRoles.Contract); err != nil {
		return nil, err
	}
	return p, nil
}

// refuseAuthHostApps refuses a manifest that gives an app the auth host. The
// auth host serves the sign-in and admin pages, never an app, so a guard
// there would let an app's roles, and a Guests assignment's open sign-in,
// reach those pages.
func refuseAuthHostApps(publicURL string, m roles.Manifest) error {
	host := hostOf(publicURL)
	if host == "" {
		return fmt.Errorf("AUTH_PUBLIC_URL: no host in %q", publicURL)
	}
	for _, a := range m.Sorted() {
		if a.ServesHost(host) {
			return fmt.Errorf("APP_ROLES_FILE: app %q names the auth host %s as one of its hosts; the auth host serves no app", a.Name, host)
		}
	}
	return nil
}

// CheckConfig makes the checks New makes on a loaded configuration without
// reading or writing a store (see prepare). It returns the error that would
// stop New, and passes each skipped manifest line to skipped. It also
// compares the manifest's guard contract with the one the gateway needs:
// under GUARD_CONTRACT=enforce an older one is an error, which stops a
// deploy that runs the check, although a start only logs it; under warn, guard is the line a
// start would log, or "".
func CheckConfig(cfg *config.Config, skipped func(string, ...any)) (guard string, err error) {
	p, err := prepare(cfg, skipped)
	if err != nil {
		return "", err
	}
	guard = guardContractShortfall(p.appRoles)
	if guard != "" && cfg.GuardContract == config.GuardContractEnforce {
		return "", fmt.Errorf("%s (GUARD_CONTRACT=enforce)", guard)
	}
	return guard, nil
}

// CheckManifest reads the app-roles manifest as New does, for -check-config
// when the rest of the configuration did not load. guard is as for
// CheckConfig.
func CheckManifest(path, domain string, skipped func(string, ...any)) (guard string, err error) {
	m, err := loadAppRoles(path, domain, skipped)
	if err != nil {
		return "", err
	}
	return guardContractShortfall(m), nil
}
