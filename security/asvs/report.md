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
| automated | 69 | 69 |
| reviewed | 88 | 88 |
| excepted | 1 | 1 |
| not-applicable | 80 | 142 |
| fail | 32 | 32 |
| unverified | 13 | 13 |

Of the 345 requirements, 283 are within the target. Every requirement outside it is not-applicable with the note "Outside target level."

## Counts by chapter, within the target

| Chapter | automated | reviewed | excepted | not-applicable | fail | unverified |
|---|---:|---:|---:|---:|---:|---:|
| V1 Encoding and Sanitization | 5 | 13 | 0 | 7 | 1 | 1 |
| V2 Validation and Business Logic | 7 | 4 | 0 | 0 | 0 | 0 |
| V3 Web Frontend Security | 9 | 7 | 0 | 1 | 2 | 0 |
| V4 API and Web Service | 1 | 1 | 0 | 6 | 1 | 1 |
| V5 File Handling | 2 | 5 | 0 | 1 | 1 | 0 |
| V6 Authentication | 9 | 10 | 0 | 23 | 5 | 0 |
| V7 Session Management | 13 | 3 | 0 | 0 | 2 | 1 |
| V8 Authorization | 7 | 4 | 0 | 1 | 1 | 0 |
| V9 Self-contained Tokens | 4 | 3 | 0 | 0 | 0 | 0 |
| V10 OAuth and OIDC | 0 | 0 | 0 | 29 | 0 | 0 |
| V11 Cryptography | 2 | 12 | 0 | 3 | 7 | 0 |
| V12 Secure Communication | 0 | 1 | 0 | 2 | 2 | 4 |
| V13 Configuration | 2 | 6 | 0 | 0 | 1 | 4 |
| V14 Data Protection | 1 | 7 | 1 | 0 | 0 | 0 |
| V15 Secure Coding and Architecture | 4 | 7 | 0 | 0 | 1 | 1 |
| V16 Security Logging and Error Handling | 3 | 5 | 0 | 0 | 8 | 1 |
| V17 WebRTC | 0 | 0 | 0 | 7 | 0 | 0 |

## Fails

The gateway does not meet these requirements. Each note gives the reason and, where known, the smallest fix.

| Requirement | Level | Reason |
|---|---:|---|
| V1.3.4 | 2 | CheckSVG bounds an uploaded SVG's size and refuses DOCTYPE, use and dashes, but it does not refuse script, foreignObject, event attributes or external references. The stored logo is served as uploaded, under a sandboxing Content-Security-Policy. Smallest fix: refuse those elements and attributes in CheckSVG. |
| V3.3.1 | 1 | Every cookie is Secure under TLS, but the shared session cookie vps_auth_session and the sign-out mark vps_signed_out carry neither the __Host- nor the __Secure- prefix. Smallest fix: rename both with __Secure-, reading the old names for one release so that nobody is signed out. |
| V3.4.6 | 2 | Pages carry frame-ancestors 'none', but images, card drawings and the proof-of-work worker replace the policy with one that has no frame-ancestors; only the obsolete X-Frame-Options covers them. Smallest fix: add frame-ancestors 'none' to those three policies. |
| V4.1.1 | 1 | Pages and search.json carry a charset, but /healthz answers text/plain without one. Smallest fix: add charset=utf-8 there. |
| V5.4.3 | 2 | Uploaded logos are not scanned. Raster images are re-encoded, but an SVG is stored and served as uploaded. Smallest fix: sanitise SVGs as V1.3.4 describes, or draw them to PNG before storing. |
| V6.3.3 | 2 | Staff, members and guests can sign in with an emailed code alone, which is a single factor; only the admin pages require a second step. The ASVS allows this only with a fully documented rationale and mitigating controls, which the repository does not yet have. Smallest fix: write that rationale, or require a passkey with user verification for roles that need more. |
| V6.3.5 | 3 | A person is emailed every code requested for their address, and administrators are told when an address reaches a cap, but nobody is told when a session starts on a new browser or after failed attempts, as the assumptions register accepts. Smallest fix: email the person when a sign-in succeeds from a browser without a known-device entry. |
| V6.3.6 | 3 | The emailed code is the main way to sign in, so email is used as an authentication factor. Meeting this would mean passkeys or another factor for everyone. |
| V6.3.7 | 3 | The holder is emailed when a passkey is added, when they remove one and when their authenticator is set up or replaced. When an administrator removes all of a person's passkeys, only the other administrators are emailed. Smallest fix: email the holder in handleAdminRemovePasskeys. |
| V6.5.5 | 2 | An emailed code lasts 10 minutes by default, but OTP_TTL may be set longer. An authenticator code is accepted one 30-second step either side of now, so for up to 90 seconds. Smallest fix: refuse OTP_TTL above 10 minutes, and accept the current step only, at some cost to phones whose clocks drift. |
| V7.1.1 | 2 | The README documents SESSION_TTL, SESSION_REMEMBER_TTL and SESSION_MAX_AGE, but no document justifies them against NIST SP 800-63B, and the default seven-day ceiling exceeds AAL2's 24 hours. Smallest fix: record the owner's reasons beside the NIST mapping. |
| V7.5.2 | 2 | People can view and end their sessions on Your sessions, but ending them needs no fresh authentication. Smallest fix: require a sign-in within 15 minutes, as adding a passkey does. |
| V8.4.2 | 3 | The admin pages need a session, a second step within 12 hours, a form token and a same-origin post, but there is no device posture check or contextual risk analysis. Meeting this needs a design decision, not a small fix. |
| V11.1.1 | 2 | The settings describe each key and how to make it, but there is no key-management policy or key lifecycle. Smallest fix: write one page naming each key's owner, storage, rotation and destruction. |
| V11.1.2 | 2 | There is no cryptographic inventory of keys, algorithms and where each may be used. Smallest fix: one table listing SESSION_SECRET, DATA_ENCRYPTION_KEY, AUTH_SIGNING_KEY and the member-reader tokens with their algorithms and uses. |
| V11.1.3 | 3 | No discovery mechanism identifies the uses of cryptography; they are known only by reading the code. |
| V11.1.4 | 3 | There is no maintained inventory and no plan for migrating to post-quantum algorithms. |
| V11.2.2 | 2 | Sealed values carry a v1: prefix and the signing key can be rotated through AUTH_SIGNING_KEYS_FILE, but DATA_ENCRYPTION_KEY cannot be changed while secrets are stored, as .env.example says. Smallest fix: accept a previous data key at start and seal again with the new one, as resealDerived does for the derived key. |
| V11.5.1 | 2 | Session, card and invitation tokens are 256 or 128 bits from crypto/rand, but an authenticator setup code is 80 bits. It is capped per address and lasts 24 hours. Smallest fix: lengthen the setup code to 26 Crockford characters (130 bits). Emailed codes are governed by V6.5.4. |
| V11.7.1 | 3 | Nothing in the repository or its deployment notes asks for memory encryption, and an ordinary virtual server does not provide it. |
| V12.3.1 | 2 | SMTP requires TLS and the feeds require https, but Caddy reaches the gateway by plain HTTP on a private Docker network, and the card webhook accepts an http address. Smallest fix: refuse an http webhook, and either put TLS on the internal hop or record it as an exception. |
| V12.3.3 | 2 | Caddy and the gateway, and an app and the members endpoint, talk plain HTTP over host-local Docker networks. Smallest fix: record this as a deliberate exception with its reasons, or add TLS between them. |
| V13.2.1 | 2 | Caddy's calls to /verify carry no credential and rely on the private network, and apps read members with long-lived static tokens. Meeting this needs short-lived or certificate-based credentials. |
| V15.1.1 | 1 | Renovate proposes updates and govulncheck runs in CI, but no document sets a time frame for fixing a vulnerable component. Smallest fix: state one in the README. |
| V16.1.1 | 2 | The design docs list the sign-in log, access log, list reads and admin audit with their access and retention, but not the gateway's process log, its format or where it is kept. Smallest fix: add the process log to that table. |
| V16.2.2 | 2 | Audit rows are stored as instants, but process log lines use Go's default timestamp, which has no time zone. Smallest fix: log.SetFlags with log.LUTC, or slog with RFC 3339 times. |
| V16.2.4 | 2 | Process log lines are free text from log.Printf, not a common format. Smallest fix: switch to slog's JSON handler. |
| V16.3.2 | 2 | Admissions are recorded once per person, app and hour, but a signed-in person refused by a role guard is not recorded. Smallest fix: record refusals in the access log beside admissions. |
| V16.3.3 | 2 | Misconfigured guards are logged, but a refused cross-origin post, a failed form token or a dot-segment path is refused without a record. Smallest fix: log each refusal once with its address and reason. |
| V16.4.2 | 2 | The audit tables are readable only on the admin pages, but they live in the database the gateway writes, so a compromised gateway can change them. Smallest fix: ship the records off the server as they are written. |
| V16.4.3 | 2 | Nothing in this repository sends logs to a separate system; they stay on the server. |
| V16.5.4 | 3 | net/http recovers a panic in a request, and the drawing code recovers its own, but a panic in a background goroutine (mail sending, feed sync, audit pruning) would stop the process. Smallest fix: a recover-and-log wrapper for those goroutines. |

## Exceptions

Each of these is a deliberate, documented deviation.

| Requirement | Level | Reason |
|---|---:|---|
| V14.2.1 | 1 | A break-glass card's token and an invitation's token are carried in the URL path, because a printed QR code and an emailed link must hold them. The auth host keeps those paths out of Caddy's access log, and the gateway never logs them. |

## Unverified

The evidence for these is outside this repository or has not been reviewed.

| Requirement | Level | Reason |
|---|---:|---|
| V1.4.2 | 2 | Go integers wrap silently. Ranges are checked for settings, SVG sizes and form lengths, but no review has covered every arithmetic use of input. |
| V4.1.2 | 2 | Redirects from http to https are made by each server's Caddy, whose configuration lives outside this repository. |
| V7.4.4 | 2 | The gateway's pages link to sign-out, but the apps' pages are outside this repository. |
| V12.1.1 | 1 | TLS is ended by Caddy. The standalone Caddyfile keeps Caddy's defaults (TLS 1.2 and 1.3), but each server's own Caddy configuration lives outside this repository. |
| V12.1.2 | 2 | Cipher suites are Caddy's defaults, set in each server's configuration outside this repository. |
| V12.2.1 | 1 | The gateway sends HSTS for its host and subdomains, but whether every external service is reached only over TLS is decided by each server's Caddy. |
| V12.2.2 | 1 | Certificates are issued by Caddy's ACME configuration on each server, outside this repository. |
| V13.2.4 | 2 | Feed addresses are listed in the settings, but the webhook may name any public host. Any egress allowlist would be on the server, outside this repository. |
| V13.2.5 | 2 | The webhook refuses private and metadata addresses, but no allowlist of permitted hosts is set in this repository. |
| V13.3.1 | 2 | No secret is in the source or the image. The settings point to a sops-encrypted environment on each server, which is outside this repository. |
| V13.3.2 | 2 | Access to the secrets is decided on each server. |
| V15.2.1 | 1 | govulncheck must pass before an image is published, but without a documented time frame (V15.1.1) there is nothing to measure against. |
| V16.4.1 | 2 | Some log lines quote values with %q, but most write addresses with %s. Addresses pass net/mail, and no review has confirmed that every logged value is free of line breaks. |
