# ASVS 5.0.0 register: summary

This file is generated from `register.yaml` by `go test ./security/asvs -run TestReportIsCurrent -update`.
Do not edit it by hand: the test fails when it differs from the register.

The register records what the evidence shows for each requirement. It is not a certification
and does not claim compliance. The statuses are counted separately and are not combined into a score.

The source is OWASP ASVS 5.0.0 (`requirements-5.0.0.json`, sha256 `bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35`).
The target is Level 2 in every chapter and Level 3 in V6, V7, V8, V9, V11 and V16.

## Counts by status

| Status | Within the target | All requirements |
|---|---:|---:|
| automated | 77 | 77 |
| reviewed | 94 | 94 |
| excepted | 8 | 8 |
| not-applicable | 91 | 153 |
| fail | 10 | 10 |
| unverified | 3 | 3 |

Of the 345 requirements, 283 are within the target. Every requirement outside it is not-applicable with the note "Outside target level."

## Counts by chapter, within the target

| Chapter | automated | reviewed | excepted | not-applicable | fail | unverified |
|---|---:|---:|---:|---:|---:|---:|
| V1 Encoding and Sanitization | 6 | 13 | 0 | 7 | 0 | 1 |
| V2 Validation and Business Logic | 7 | 4 | 0 | 0 | 0 | 0 |
| V3 Web Frontend Security | 10 | 7 | 0 | 1 | 1 | 0 |
| V4 API and Web Service | 1 | 1 | 0 | 7 | 1 | 0 |
| V5 File Handling | 2 | 5 | 0 | 1 | 1 | 0 |
| V6 Authentication | 11 | 10 | 3 | 23 | 0 | 0 |
| V7 Session Management | 13 | 3 | 1 | 0 | 1 | 1 |
| V8 Authorization | 7 | 4 | 1 | 1 | 0 | 0 |
| V9 Self-contained Tokens | 4 | 3 | 0 | 0 | 0 | 0 |
| V10 OAuth and OIDC | 0 | 0 | 0 | 29 | 0 | 0 |
| V11 Cryptography | 3 | 15 | 1 | 3 | 2 | 0 |
| V12 Secure Communication | 0 | 1 | 1 | 6 | 1 | 0 |
| V13 Configuration | 2 | 6 | 0 | 4 | 1 | 0 |
| V14 Data Protection | 1 | 7 | 1 | 0 | 0 | 0 |
| V15 Secure Coding and Architecture | 4 | 9 | 0 | 0 | 0 | 0 |
| V16 Security Logging and Error Handling | 6 | 6 | 0 | 2 | 2 | 1 |
| V17 WebRTC | 0 | 0 | 0 | 7 | 0 | 0 |

## Fails

The gateway does not meet these requirements. Each note gives the reason and, where known, the smallest fix.

| Requirement | Level | Reason |
|---|---:|---|
| V3.3.1 | 1 | Every cookie is Secure under TLS, but the shared session cookie vps_auth_session and the sign-out mark vps_signed_out carry neither the __Host- nor the __Secure- prefix. Smallest fix: rename both with __Secure-, reading the old names for one release so that nobody is signed out. |
| V4.1.1 | 1 | Pages and search.json carry a charset, but /healthz answers text/plain without one. Smallest fix: add charset=utf-8 there. |
| V5.4.3 | 2 | No antivirus scanner checks uploads. Raster logos are re-encoded and SVG logos must pass the allowlist in G64, so nothing active is stored or served, but that is validation rather than scanning. The owner may record it as an exception on that basis. |
| V7.5.2 | 2 | People can view and end their sessions on Your sessions, but ending them needs no fresh authentication. Smallest fix: require a sign-in within 15 minutes, as adding a passkey does. |
| V11.2.2 | 2 | Sealed values carry a v1: prefix and the signing key can be rotated through AUTH_SIGNING_KEYS_FILE, but DATA_ENCRYPTION_KEY cannot be changed while secrets are stored, as the key-management page records. Smallest fix: accept a previous data key at start and seal again with the new one, as resealDerived does for the derived key. |
| V11.5.1 | 2 | Session, card and invitation tokens are 256 or 128 bits from crypto/rand, and TOTP_SETUP_CODE must now carry 128 bits (G46). The setup code one administrator creates for another on Admin 2FA is still 16 Crockford characters, 80 bits (G44). Smallest fix: lengthen it to 26 characters (130 bits). Emailed codes are governed by V6.5.4. |
| V12.3.1 | 2 | SMTP requires TLS and the feeds require https, but the card webhook accepts an http address. Smallest fix: refuse an http webhook. The plain HTTP between Caddy and the gateway is a documented exception under V12.3.3. |
| V13.2.1 | 2 | Caddy's calls to /verify carry no credential and rely on the private network, and apps read members with long-lived static tokens. Meeting this needs short-lived or certificate-based credentials. |
| V16.2.4 | 2 | Process log lines are free text from log.Printf, not a common format. Smallest fix: switch to slog's JSON handler. |
| V16.3.2 | 2 | A role guard's refusal of a signed-in reader is now logged, within a per-kind allowance, which meets the Level 2 text. The Level 3 clause, which the target includes for V16, asks for every authorisation decision: admissions are recorded once per person, app and hour, and refusals past the allowance are counted rather than written. |

## Exceptions

Each of these is a deliberate, documented deviation.

| Requirement | Level | Reason |
|---|---:|---|
| V6.3.3 | 2 | Sign-in by emailed code alone is the owner's deliberate primary method. The apps are of low risk, the gateway holds no passwords, passkeys are offered as a phishing-resistant way in, and administrators always need an authenticator code or an admin passkey for the admin pages. |
| V6.3.6 | 3 | Email is the owner's deliberate primary sign-in factor, for the reasons recorded under V6.3.3: low-risk apps, no passwords, passkeys offered for phishing resistance, and a second step always required of administrators. |
| V6.5.5 | 2 | The gateway refuses OTP_TTL above 10 minutes, so an emailed code lives at most 10 minutes. An authenticator code is accepted one 30-second step either side of now, for up to 90 seconds; the owner keeps that window for clock skew, as a documented exception. |
| V7.1.1 | 2 | The session lifetimes are the owner's decision, and the deployments' chosen caps exceed NIST's AAL2 limits. security/policies/session-lifetimes.md records the settings, the comparison with SP 800-63B-4 and the controls that offset them. |
| V8.4.2 | 3 | The admin pages need a session, a second step within 12 hours, a form token and a same-origin post. A device-posture layer and contextual risk analysis are outside the gateway's scope, by the owner's decision. |
| V11.7.1 | 3 | Memory encryption is outside the gateway's scope, by the owner's decision; the gateway runs on an ordinary virtual server. |
| V12.3.3 | 2 | Caddy and the gateway, and an app and the members endpoint, talk plain HTTP over private Docker networks that publish no ports, by the owner's decision. The compensating controls are the internal-only networks (C9), the public auth host answering 404 for /verify and /healthz, the members listener closed to the public port (G27), and Caddy stripping every client copy of the identity headers (C1, C2). |
| V14.2.1 | 1 | A break-glass card's token and an invitation's token are carried in the URL path, because a printed QR code and an emailed link must hold them. The auth host keeps those paths out of Caddy's access log, and the gateway never logs them. |

## Unverified

The evidence for these is outside this repository or has not been reviewed.

| Requirement | Level | Reason |
|---|---:|---|
| V1.4.2 | 2 | Go integers wrap silently. Ranges are checked for settings, SVG sizes and form lengths, but no review has covered every arithmetic use of input. |
| V7.4.4 | 2 | The gateway's pages link to sign-out, but the apps' pages are outside this repository. |
| V16.4.1 | 2 | Refusal lines pass every request value through logValue, which turns control, line-separator and bidirectional characters into spaces. About 40 other log lines still write values with %s, mostly addresses that net/mail has validated, and no review has confirmed each of them. |
