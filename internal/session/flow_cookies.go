// The short-lived cookies of the sign-in flow: state, break-glass offer and passkey challenge.

package session

import (
	"net/http"
	"time"
)

// --- Flow cookies: names ---

// flowName is the name a flow cookie (state, offer, form token) is set
// under. Under TLS it carries the __Host- prefix, which a browser accepts
// only from this host, with Secure, no Domain and Path=/, as the passkey
// challenge cookies do (pkCookie). Without it a sibling app on the domain
// could set a Domain cookie of the same name that the browser sends beside,
// or ahead of, the gateway's own, and r.Cookie reads whichever comes first.
// Without TLS (development) the prefix would make the browser refuse the
// cookie, so it is left off.
func (m *Manager) flowName(base string) string {
	if m.secure {
		return "__Host-" + base
	}
	return base
}

// flowCookie returns the flow cookie by its current name.
//
// Transitional, to be removed after 31 January 2027: under TLS a cookie set
// by the release before the prefix, under the old name, is read when there
// is none under the new name, so a sign-in, an offer or a form already under
// way when the release starts is not broken. The new name always wins, so a
// sibling's cookie under the old name is read only by a browser that holds
// no cookie of the gateway's own. Remove the fallback, and the old names in
// clearFlow, after that date.
func (m *Manager) flowCookie(r *http.Request, base string) (*http.Cookie, error) {
	c, err := r.Cookie(m.flowName(base))
	if err == nil || !m.secure {
		return c, err
	}
	return r.Cookie(base)
}

// clearFlow expires the flow cookie under its current name and, while the
// fallback in flowCookie lasts, under the old one.
func (m *Manager) clearFlow(w http.ResponseWriter, base string) {
	m.clearCookie(w, m.flowName(base), "")
	if m.secure {
		m.clearCookie(w, base, "")
	}
}

// --- State (host-only cookie) ---

// SetState writes the login-progress cookie, valid for ttl.
func (m *Manager) SetState(w http.ResponseWriter, st State, ttl time.Duration, now time.Time) error {
	tok, err := m.encode(typState, st, now.Add(ttl))
	if err != nil {
		return err
	}
	m.setCookie(w, m.flowName(StateCookie), tok, "", ttl)
	return nil
}

// ReadState returns the login-progress cookie if present and valid.
func (m *Manager) ReadState(r *http.Request, now time.Time) (*State, bool) {
	c, err := m.flowCookie(r, StateCookie)
	if err != nil {
		return nil, false
	}
	var st State
	if err := m.decode(typState, c.Value, now, &st); err != nil {
		return nil, false
	}
	return &st, true
}

// ClearState expires the state cookie.
func (m *Manager) ClearState(w http.ResponseWriter) {
	m.clearFlow(w, StateCookie)
}

// --- Pending TOTP (retired) ---

// ClearPending expires the pending-TOTP cookie, which no release sets any
// longer, so that one left in a browser goes. Nothing reads it.
func (m *Manager) ClearPending(w http.ResponseWriter) {
	m.clearCookie(w, PendingCookie, "")
}

// --- Break-glass offer (host-only cookie) ---

// SetOffer writes the break-glass offer cookie, valid for ttl. Host-only (like
// State) so it is scoped to the auth host, where both the denial page and the
// activation endpoint live.
func (m *Manager) SetOffer(w http.ResponseWriter, o Offer, ttl time.Duration, now time.Time) error {
	tok, err := m.encode(typOffer, o, now.Add(ttl))
	if err != nil {
		return err
	}
	m.setCookie(w, m.flowName(OfferCookie), tok, "", ttl)
	return nil
}

// ReadOffer returns the break-glass offer cookie if present and valid.
func (m *Manager) ReadOffer(r *http.Request, now time.Time) (*Offer, bool) {
	c, err := m.flowCookie(r, OfferCookie)
	if err != nil {
		return nil, false
	}
	var o Offer
	if err := m.decode(typOffer, c.Value, now, &o); err != nil {
		return nil, false
	}
	return &o, true
}

// ClearOffer expires the break-glass offer cookie.
func (m *Manager) ClearOffer(w http.ResponseWriter) {
	m.clearFlow(w, OfferCookie)
}

// --- Passkey challenges (host-only cookies) ---

// pkCookie names the challenge cookie. Under TLS the name carries the
// __Host- prefix, which a browser accepts only from this host, with Secure, no
// Domain and Path=/: a sibling app on the domain cannot plant a challenge of
// its own to spoil a person's passkey sign-in. Without TLS (development) the
// prefix would make the browser refuse the cookie, so it is left off.
func (m *Manager) pkCookie(register bool) (name, typ string) {
	name, typ = PasskeyLoginCookie, typPKLogin
	if register {
		name, typ = PasskeyRegCookie, typPKReg
	}
	if m.secure {
		name = "__Host-" + name
	}
	return name, typ
}

// SetPasskeyChallenge writes the challenge for a passkey sign-in or, when
// register is true, for adding a passkey.
func (m *Manager) SetPasskeyChallenge(w http.ResponseWriter, register bool, c PasskeyChallenge, ttl time.Duration, now time.Time) error {
	name, typ := m.pkCookie(register)
	tok, err := m.encode(typ, c, now.Add(ttl))
	if err != nil {
		return err
	}
	m.setCookie(w, name, tok, "", ttl)
	return nil
}

// ReadPasskeyChallenge returns the challenge cookie if present and valid.
func (m *Manager) ReadPasskeyChallenge(r *http.Request, register bool, now time.Time) (*PasskeyChallenge, bool) {
	name, typ := m.pkCookie(register)
	c, err := r.Cookie(name)
	if err != nil {
		return nil, false
	}
	var pc PasskeyChallenge
	if err := m.decode(typ, c.Value, now, &pc); err != nil || len(pc.Challenge) == 0 {
		return nil, false
	}
	return &pc, true
}

// ClearPasskeyChallenge expires the challenge cookie.
func (m *Manager) ClearPasskeyChallenge(w http.ResponseWriter, register bool) {
	name, _ := m.pkCookie(register)
	m.clearCookie(w, name, "")
}
