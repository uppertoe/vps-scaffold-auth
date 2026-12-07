# Session lifetimes

This page records how long a session lasts, why, and how that compares with
NIST SP 800-63B-4. The settings are described in the README under "Staying
signed in".

## The settings

| Setting | Default | What it does |
|---|---|---|
| `SESSION_TTL` | 1 hour | A session ends this long after its last renewal, so it is the inactivity timeout |
| `SESSION_RENEW_AFTER` | 30 minutes | A session in use is renewed once this has passed |
| `SESSION_REMEMBER_TTL` | 24 hours | The inactivity timeout when "Keep me signed in" is ticked |
| `SESSION_MAX_AGE` | The longer of `SESSION_REMEMBER_TTL` and 7 days | No session lasts longer than this from sign-in |
| Admin step | 12 hours | The admin pages need the second step again after this |
| Break-glass session | 8 hours, at most 12 | A card's session is never renewed |

Each deployment sets its own values. The deployments' chosen caps range up to
30 days of inactivity and 90 days overall.

## Against NIST SP 800-63B-4

Section 2.2 says that an AAL2 session SHOULD end after at most 24 hours
overall and one hour of inactivity. The default inactivity timeout of one hour
meets that limit. The default overall cap of seven days does not, because two
live servers rely on it, and the deployments' chosen caps are longer than both
limits.
The emailed code meets no NIST assurance level in any case (see
[the NIST mapping](../nist/authentication-profiles.md)).

## Rationale

The lifetimes are the owner's decision, and they are offset by these controls:

- The gateway keeps every session and checks it at every request, so ending
  one takes effect at once, from Your sessions, from the admin Sessions page,
  or by "Sign out on every device" (G37, G39).
- Each renewal recalculates the person's roles, and a change to their access
  reaches the session at its next request (G12, G23).
- The admin pages need a second step that lapses after 12 hours, whatever the
  session's lifetime (G5).
- A break-glass session lasts at most 12 hours and is never renewed (G7).
- No session outlives `SESSION_MAX_AGE`, however often it renews.
- A role given to one person that the person has not used for 180 days
  (`ACCESS_REVIEW_UNUSED`) is removed after an emailed notice, and the
  removal reaches a live session at its next request. Administrators are
  sent a weekly summary of who holds each role, what was removed and what is
  due, in place of a manual access review (G86).

This rationale answers ASVS V7.1.1. A deployment that needs AAL2 must set an
inactivity timeout of one hour and an overall limit of 24 hours.
