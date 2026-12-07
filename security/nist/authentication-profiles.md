# Authentication profiles against NIST SP 800-63B-4

This page maps each way of signing in to the gateway against NIST SP 800-63B-4,
*Digital Identity Guidelines: Authentication and Authenticator Management*
(final, August 2025, <https://pages.nist.gov/800-63-4/sp800-63b.html>). Section
numbers are the document's own. The mapping describes what the gateway does
today and what each method would need. It is not an assessment, and it does
not claim that any method meets an authenticator assurance level (AAL).

The gateway does no identity proofing. An AAL describes the strength of
authentication only, so every conclusion below is about authentication
strength, never about who a person is.

## Summary

| Way of signing in | What NIST calls it | Highest AAL it could reach | Where it stands today |
|---|---|---|---|
| Emailed code | Email used as an out-of-band authenticator | None | Meets no AAL (Sec. 3.1.3.1) |
| Passkey | Multi-factor cryptographic authenticator, usually syncable | AAL2; AAL3 only with device-bound keys | Its binding rests on an emailed code, so it falls short of AAL2 |
| Admin step with an authenticator app | Single-factor OTP device | AAL1 on its own; AAL2 only beside a password or biometric | AAL1 at most; throttling falls short of Sec. 3.2.2 |
| Admin step with an admin passkey | Multi-factor cryptographic authenticator | As for a passkey | As for a passkey |
| Break-glass card | A shared bearer token bound to no subscriber | None | Outside SP 800-63B |
| Network reader | Admission by client address | None | Outside SP 800-63B |
| Guest | An emailed code or a guest's passkey for an unproofed account | As for the emailed code or the passkey | As for the emailed code or the passkey |

## Emailed code

A person types their address, the gateway emails a six-digit code, and the
person types the code back.

SP 800-63B-4 does not accept email as an out-of-band authenticator. Section
3.1.3.1 says: "Email SHALL NOT be used for out-of-band authentication",
because a mailbox may be reached with a password alone, mail may be
intercepted, and its delivery may be rerouted. Signing in with an emailed code
therefore meets no NIST authenticator assurance level, whatever the code's
length, lifetime or rate limits. The exemptions in that section, confirming an
email address and sending a recovery code, do not cover routine sign-in.

The code's other properties match what Section 3.1.3 asks of an out-of-band
secret: it is six random digits from a cryptographic generator, it lasts 10
minutes at most (the gateway refuses a longer `OTP_TTL`), and it is accepted
once. One difference remains. A new code resets the per-code attempt counts,
although the daily cap per address (G10) is not reset; Section 3.1.3 says
that a new secret SHALL NOT reset the failed-attempt count.

Nothing short of another authenticator lifts this method to an AAL.

## Passkey

A passkey is a WebAuthn credential, made on the person's phone or computer,
signed for the sign-in host only and checked with user verification required
(G17). Most passkeys are synced by Apple, Google or a password manager.

**What it is.** With user verification required, a passkey is a multi-factor
cryptographic authenticator (Sec. 3.1.7). The challenge is 32 random bytes and
is used once, which meets the 64-bit nonce of Sec. 3.1.6.2 and the replay
resistance of Sec. 3.2.7. The relying-party ID and origin are checked exactly,
which is the verifier name binding that Sec. 3.2.5 accepts as phishing
resistance. User verification on each use establishes intent (Sec. 3.2.8).

**AAL2.** A synced passkey is a syncable authenticator, and Appendix B allows
syncable authenticators at AAL2 provided that the sync fabric stores keys only
encrypted, that access to the synced keys is protected by multi-factor
authentication equivalent to AAL2, and that the relying party documents its
reliance on them. The gateway cannot see the sync fabric, and it asks for no
attestation, so it cannot tell a synced key from a device-bound one.

**AAL3.** Section 2.3 says that syncable authenticators "SHALL NOT be used at
AAL3", and AAL3 needs a non-exportable private key. A passkey could reach AAL3
only if the gateway required attestation and accepted only device-bound
hardware keys.

**Where it falls short.**

- *Binding.* Section 4.1.2.1 requires a new authenticator to be bound after
  authentication at the lower of the account's highest AAL and the new
  authenticator's. The gateway binds a passkey after an emailed-code sign-in
  within 15 minutes (G18). An emailed code meets no AAL, so the passkey's
  assurance can be no higher than the email that bound it. Binding a later
  passkey from a session that started with a passkey is refused, which is
  stricter than NIST needs; allowing it would let an account that already
  holds an AAL2 passkey bind another without email.
- *Notification.* The holder is emailed when a passkey is added and when they
  remove one (G26), as Sec. 4.1.2.1 requires. Section 4.6 asks for at least two
  notification addresses; the gateway has one, the sign-in address. When an
  administrator removes a person's passkeys, the person is not emailed.
- *Recovery.* A person who loses every passkey signs in again by email. Under
  Sec. 4.2 that is recovery, and email alone does not meet the AAL2 recovery
  rules there.
- *Reauthentication.* Section 2.2 says an AAL2 session SHOULD end after at
  most 24 hours overall and one hour of inactivity. The gateway's defaults are
  one hour of inactivity (`SESSION_TTL`), which meets that limit, 24 hours when
  kept signed in, and an overall ceiling (`SESSION_MAX_AGE`) of seven days,
  which does not. A passkey sign-in on a
  person's own phone is kept as if "Keep me signed in" were ticked (G26b).
  The owner's reasons and the offsetting controls are in
  [session-lifetimes.md](../policies/session-lifetimes.md).
- *Throttling.* Section 3.2.2 requires an authenticator to be disabled after at
  most 100 consecutive failed attempts. A failed passkey assertion is limited
  per network but never disables the passkey. Since a passkey cannot be
  guessed, the practical gap is small.

## Admin step with an authenticator app

An administrator who has signed in passes a second step at the admin door,
either with a six-digit code from an authenticator app (TOTP) or with an admin
passkey. The step lasts 12 hours (G5, G6).

**What it is.** An authenticator app on a phone, with no activation factor
that the gateway can see, is a single-factor OTP device (Sec. 3.1.4). The key
is 160 bits, above the 112 bits Section 3.1.4 requires; the code changes every
30 seconds; and each code is accepted once (G6).

**What it reaches.** The emailed code meets no AAL, so it adds nothing beside
the authenticator code. The admin step with an authenticator app is therefore
single-factor, and at most AAL1. Section 2.2 allows a single-factor OTP device
at AAL2 only beside a password or a biometric, neither of which the gateway
has. The way to AAL2 is the admin passkey, under the conditions in the
previous section.

**Where it falls short.**

- *Throttling.* The code is under 64 bits, so Section 3.1.4 requires rate
  limiting, and Section 3.2.2 requires the authenticator to be disabled after
  at most 100 consecutive failures. The gateway allows `OTP_MAX_ATTEMPTS`
  (five by default) wrong codes per account in 15 minutes, and per network
  (G6, G44), but never disables the authenticator, so about 480 wrong codes a
  day remain possible.
- *Code lifetime.* Section 3.1.4 asks for a lifetime that allows for clock
  drift and entry. The gateway accepts one step either side of now, so a code
  is good for up to 90 seconds.
- *Binding.* An authenticator is set up only with a setup code from another
  administrator, or the first administrator's `TOTP_SETUP_CODE` (G44). The
  holder and the other administrators are emailed (G47). That process is sound
  in itself, but it binds an AAL1 authenticator to an account whose sign-in is
  by email.
- *Phishing.* A typed code is not phishing-resistant (Sec. 3.2.5).

## Break-glass card

A card carries a QR code holding a 128-bit token. Scanning it and pressing the
button starts a session of up to 12 hours, for one app's role, that is not
renewed (G7, G25).

The card is bound to no subscriber: anyone holding it, or a photograph of it,
uses it, and it names nobody. SP 800-63B is about authenticating a subscriber,
so a card is outside it and meets no AAL. The card is closest to a shared
bearer secret. Its 128 bits make guessing infeasible, which is why the per-network
limit (60 scans in five minutes) is generous; Sec. 3.2.2's throttling concerns
an account and does not apply. A card is withdrawn by an administrator, which
ends its sessions at once (G23), and each scan is recorded and notified.

## Network reader

A role given to a network admits a request from an address inside that
network, with no sign-in (C11). This is admission by network location, not
authentication: it identifies nobody and meets no AAL. SP 800-63B does not
treat network location as an authenticator. The gateway limits such a role to
an app's User role (G31) and sends the app no identity (C12).

## Guest

A guest is a stranger who signs in towards an app that gives guests a role,
with an emailed code or with a passkey they added as a guest (G40). The guest
has no proofed identity, and the authentication is exactly that of the method
used: an emailed code meets no AAL, and a guest's passkey stands where any
passkey stands, bound by email. A guest may delete their own account (G63).

## What the gateway would need

- **For AAL2 for staff:** sign-in by passkey only, with the passkey bound
  after an authentication of AAL2 strength rather than by email; an inactivity
  timeout of one hour and an overall limit of 24 hours (Sec. 2.2); a second
  notification address (Sec. 4.6); a recovery route that meets Sec. 4.2; and a
  record of the reliance on syncable authenticators (Appendix B).
- **For AAL2 at the admin door:** the admin passkey alone, or an authenticator
  code beside a password; the authenticator disabled after at most 100
  consecutive failures (Sec. 3.2.2).
- **For AAL3:** device-bound hardware keys with attestation, an overall limit
  of 12 hours and an inactivity limit of 15 minutes (Sec. 2.3).

## Sessions and cookies

Section 5.1 asks for a session secret of at least 64 bits from an approved
generator, made at authentication and erased at sign-out. The gateway's
session token is 256 bits from `crypto/rand`, made at every sign-in and admin
step, and deleted at sign-out (G36, G37). Section 5.1.1 requires cookies to be
sent over HTTPS only and to reach the fewest practical hosts, and recommends
HttpOnly, the `__Host-` prefix and SameSite. The session cookie is Secure,
HttpOnly and SameSite=Lax, but it is scoped to the whole cookie domain, so
that one sign-in serves every app, and so it cannot carry `__Host-`. The
gateway enforces every timeout on the server, never by the cookie's expiry,
as Sec. 5.1.1 requires.
