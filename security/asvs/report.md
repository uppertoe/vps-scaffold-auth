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
| automated | 80 | 80 |
| reviewed | 96 | 96 |
| excepted | 10 | 10 |
| not-applicable | 91 | 153 |
| fail | 4 | 4 |
| unverified | 2 | 2 |

Of the 345 requirements, 283 are within the target. Every requirement outside it is not-applicable with the note "Outside target level."

## Counts by chapter, within the target

| Chapter | automated | reviewed | excepted | not-applicable | fail | unverified |
|---|---:|---:|---:|---:|---:|---:|
| V1 Encoding and Sanitization | 6 | 13 | 0 | 7 | 0 | 1 |
| V2 Validation and Business Logic | 7 | 4 | 0 | 0 | 0 | 0 |
| V3 Web Frontend Security | 10 | 7 | 0 | 1 | 1 | 0 |
| V4 API and Web Service | 2 | 1 | 0 | 7 | 0 | 0 |
| V5 File Handling | 2 | 5 | 1 | 1 | 0 | 0 |
| V6 Authentication | 11 | 10 | 3 | 23 | 0 | 0 |
| V7 Session Management | 13 | 3 | 1 | 0 | 1 | 1 |
| V8 Authorization | 7 | 4 | 1 | 1 | 0 | 0 |
| V9 Self-contained Tokens | 4 | 3 | 0 | 0 | 0 | 0 |
| V10 OAuth and OIDC | 0 | 0 | 0 | 29 | 0 | 0 |
| V11 Cryptography | 4 | 16 | 1 | 3 | 0 | 0 |
| V12 Secure Communication | 1 | 1 | 1 | 6 | 0 | 0 |
| V13 Configuration | 2 | 6 | 1 | 4 | 0 | 0 |
| V14 Data Protection | 1 | 7 | 1 | 0 | 0 | 0 |
| V15 Secure Coding and Architecture | 4 | 9 | 0 | 0 | 0 | 0 |
| V16 Security Logging and Error Handling | 6 | 7 | 0 | 2 | 2 | 0 |
| V17 WebRTC | 0 | 0 | 0 | 7 | 0 | 0 |

## Fails

The gateway does not meet these requirements. Each note gives the reason and, where known, the smallest fix.

| Requirement | Level | Reason |
|---|---:|---|
| V3.3.1 | 1 | Under TLS every cookie is Secure, every host-only cookie is __Host-, and the shared session cookie and sign-out mark are __Secure-vps_auth_session and __Secure-vps_signed_out. Until 30 June 2027 the gateway also sets the sign-out mark under its old name, vps_signed_out, because the sites read only that name, and reads a session cookie under the old name vps_auth_session when there is none under the new one, so that nobody is signed out. That copy of the mark is the remaining failure. Smallest fix: once every site reads __Secure-vps_signed_out, and after that date, remove the old names (TestOldCookieNamesAreRemovedAfter30June2027 fails then, as a reminder). |
| V7.5.2 | 2 | People can view and end their sessions on Your sessions, but ending them needs no fresh authentication. Smallest fix: require a sign-in within 15 minutes, as adding a passkey does. |
| V16.2.4 | 2 | Process log lines are free text from log.Printf, not a common format. Smallest fix: switch to slog's JSON handler. |
| V16.3.2 | 2 | A role guard's refusal of a signed-in reader is now logged, within a per-kind allowance, which meets the Level 2 text. The Level 3 clause, which the target includes for V16, asks for every authorisation decision: admissions are recorded once per person, app and hour, and refusals past the allowance are counted rather than written. |

## Exceptions

Each of these is a deliberate, documented deviation.

| Requirement | Level | Reason |
|---|---:|---|
| V5.4.3 | 2 | The owner's decision (6 December 2026): no antivirus scanner checks uploads. The only uploads are logos, which only administrators can upload; raster logos are re-encoded and SVG logos must pass the allowlist in G64, so nothing active is stored or served. Validation stands in for scanning. |
| V6.3.3 | 2 | Sign-in by emailed code alone is the owner's deliberate primary method. The apps are of low risk, the gateway holds no passwords, passkeys are offered as a phishing-resistant way in, and administrators always need an authenticator code or an admin passkey for the admin pages. A passkey does not meet the Level 3 clause on a hardware-based factor: the gateway requests attestation "none" and ignores any attestation statement it receives, so it cannot show that a key is held in hardware, and registration is only as strong as the signed-in session that asks for it (G18). |
| V6.3.6 | 3 | Email is the owner's deliberate primary sign-in factor, for the reasons recorded under V6.3.3: low-risk apps, no passwords, passkeys offered for phishing resistance, and a second step always required of administrators. |
| V6.5.5 | 2 | The gateway refuses OTP_TTL above 10 minutes, so an emailed code lives at most 10 minutes. An authenticator code is accepted one 30-second step either side of now, for up to 90 seconds; the owner keeps that window for clock skew, as a documented exception. |
| V7.1.1 | 2 | The session lifetimes are the owner's decision, and the deployments' chosen caps exceed NIST's AAL2 limits. security/policies/session-lifetimes.md records the settings, the comparison with SP 800-63B-4 and the controls that offset them. |
| V8.4.2 | 3 | The admin pages need a session, a second step within 12 hours, a form token and a same-origin post. A device-posture layer and contextual risk analysis are outside the gateway's scope, by the owner's decision. |
| V11.7.1 | 3 | Memory encryption is outside the gateway's scope, by the owner's decision; the gateway runs on an ordinary virtual server. |
| V12.3.3 | 2 | Caddy and the gateway, and an app and the members endpoint, talk plain HTTP over private Docker networks that publish no ports, by the owner's decision. The compensating controls are the internal-only networks (C9), the public auth host answering 404 for /verify and /healthz, the members listener closed to the public port (G27), and Caddy stripping every client copy of the identity headers (C1, C2). |
| V13.2.1 | 2 | Apps read members with their own token, and each token can be replaced without a gap: the gateway accepts a next token beside the current one, under the same checks, and logs which one each app reads with, so the old token is removed once it is no longer used (G78). Caddy's calls to /verify carry no credential by design, which is the owner's documented exception: only Caddy can reach the gateway, over a network no app or published port shares (C9); the public auth host answers 404 for /verify (deploy/auth.caddy, tested end to end); Caddy strips every client copy of the identity headers before the gateway's answer is copied to the app (C2); and, with AUTH_SIGNING_KEY set, each admission carries a signed assertion bound to its app (C16), so a credential between Caddy and the gateway would add little. |
| V14.2.1 | 1 | A break-glass card's token and an invitation's token are carried in the URL path, because a printed QR code and an emailed link must hold them. The auth host keeps those paths out of Caddy's access log, and the gateway never logs them. |

## Unverified

The evidence for these is outside this repository or has not been reviewed.

| Requirement | Level | Reason |
|---|---:|---|
| V1.4.2 | 2 | Go integers wrap silently. Ranges are checked for settings, SVG sizes and form lengths, but no review has covered every arithmetic use of input. |
| V7.4.4 | 2 | The gateway's pages link to sign-out, but the apps' pages are outside this repository. |
