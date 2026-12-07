# Assurance case

This page argues, claim by claim, why the gateway can be relied on, and says
plainly where it cannot. Each top-level claim is broken into sub-claims, and
each sub-claim points to its evidence: a row of the
[security assumptions](../docs/security-assumptions.md), an entry of the
[ASVS register](asvs/register.yaml) (summarised in [report.md](asvs/report.md)),
a section of the [NIST mapping](nist/authentication-profiles.md), a named
test, a scan, or a policy under [policies/](policies/). Each claim then
states what it assumes and what risk remains.

The gateway has not been certified against any standard, and no independent
party has audited it or this case. The evidence is the repository's own
tests, scans and reviews, written and checked by the project. A reader should
weigh the case accordingly.

`TestAssuranceDocsCiteWhatExists` (in `security/asvs`) fails when a row,
ASVS requirement, test or file this page cites no longer exists, or when an
ASVS status quoted here differs from the register, so the case cannot
silently fall behind the code.

## The evidence

| Kind | Where | What it shows |
|---|---|---|
| Assumption rows | [docs/security-assumptions.md](../docs/security-assumptions.md) | What each part of the chain relies on, what enforces it, and the test that proves it (rows C1 to C16 and G1 to G92) |
| ASVS register | [security/asvs/register.yaml](asvs/register.yaml), [report.md](asvs/report.md) | The evidence for each of the 345 ASVS 5.0.0 requirements, with its status. The fails, exceptions and unverified entries are listed in the report |
| NIST mapping | [security/nist/authentication-profiles.md](nist/authentication-profiles.md) | Each way of signing in set against SP 800-63B-4 |
| Unit and fuzz tests | `go test ./...`, with the race detector in CI ([ci.yml](../.github/workflows/ci.yml)) | The gateway's decisions. The access decisions and the passkey verifier are also fuzzed in CI |
| End-to-end suite | [scripts/e2e.sh](../scripts/e2e.sh), [e2e/chain_test.go](../e2e/chain_test.go) | What the production Caddy, the guard snippets and the built image deliver to a browser and to an app |
| Passkey vectors and differential test | `TestW3CVectors`, `TestDifferentialAgainstGoWebAuthn`, `FuzzDifferentialSignIn` | The verifier accepts the W3C specification's vectors, and agrees with go-webauthn except in the four documented ways that grant nothing |
| ZAP scan | [scripts/zap.sh](../scripts/zap.sh), [zap.yml](../.github/workflows/zap.yml), [security/zap/rules.tsv](zap/rules.tsv) | A weekly passive and active scan of the sign-in host, the admin pages and a guarded app, which fails on any High alert and any untriaged Medium alert |
| OpenSSF Scorecard | [scorecard.yml](../.github/workflows/scorecard.yml) | A weekly check of the repository's own practices |
| Benchmarks | [docs/benchmarks.md](../docs/benchmarks.md) | What the gateway costs to run under the production limits, and what one small server answers through Caddy and over TLS |
| Scaling decision | [docs/scaling.md](../docs/scaling.md) | Why each organisation has one gateway, and how it grows |
| Policies | [key management](policies/key-management.md), [cryptographic inventory](policies/crypto-inventory.md), [session lifetimes](policies/session-lifetimes.md), [log inventory](policies/log-inventory.md), [vulnerability remediation](policies/vulnerability-remediation.md) | How keys, algorithms, lifetimes, logs and vulnerabilities are managed |
| Defaults | [security/defaults.md](defaults.md) | Each security setting's default, whether it is conservative, and how each failure is handled |
| App identity contract | [security/app-identity-contract.md](app-identity-contract.md) | What an app receives and must check |

## Assumptions that every claim shares

- **A1. Only Caddy reaches the gateway and the apps.** No port is published,
  and each app shares a network only with Caddy (C9). This repository cannot
  prove it; each server's CI and compose audit do.
- **A2. Every site on the cookie domain is trusted.** The session cookie is
  scoped to the whole domain, so any site there can overwrite it. An
  untrusted app belongs on its own domain with its own gateway.
- **A3. The apps enforce the signed identity.** Verifying `Remote-Assertion`
  belongs to the apps' kit (its phase 2), not to the gateway. The case
  assumes that each app verifies it in enforce mode, as the
  [app identity contract](app-identity-contract.md) describes. Until an app
  does, that app relies on the proxy alone: on the strips (C1, C2), on A1,
  and on the gateway being reachable only from Caddy. Every claim below
  holds without the assertion except where it says otherwise, and each
  residual risk that the assertion would close is marked as such.
- **A4. The server's settings stay secret.** The attacker may hold a copy of
  the database but not the settings or keys, and cannot break TLS (the
  attacker model in the assumptions register).
- **A5. A person's mailbox is theirs.** An emailed code proves control of the
  mailbox, nothing more.

## Claim 1: only the right person reaches an app, with the right role

**1.1 Nobody is admitted without signing in, a card or a network the
administrator chose.** A guard sends a request with no session to sign in
(C5), and no setting admits anyone on its own (see
[defaults.md](defaults.md)). Evidence: C5, C11, G31, G40; V8.2.1 (automated),
V8.3.1 (automated).

**1.2 Signing in proves control of the address, or holds a passkey bound to
it.** An emailed code is random, single-use, lives at most 10 minutes, and
guessing is bounded per code, per network, per address each day and across
the site (G10, G28, G59, G60). A passkey must pass a fresh challenge with
user verification on the sign-in host (G17, G18). Evidence: V6.3.1
(automated), V6.5.1 (automated), `TestDailyWrongCodeCapAcrossCodesNetworksAndRestarts`,
`TestSiteWrongCodeBudget`, `TestW3CVectors`,
`TestDifferentialAgainstGoWebAuthn`.

**1.3 The sign-in flow does not reveal who may sign in.** Evidence: G11;
V6.3.8 (automated).

**1.4 A person holds only the roles an administrator gave, for the app the
guard names.** The app and role come from the guard, never the client, and a
guard admits only on its own app's hosts (C4, C10). Roles come from domain
groups, lists, named people, networks and guests, through one test of who is
staff and one test for every way of giving a role (G33, G34, G55). An
assignment the manifest no longer declares gives nothing (G43). Evidence:
C4, C10, G9, G29, G33, G34, G43, G55; V8.2.2 (automated), V8.2.3
(automated).

**1.5 Guests, networks and cards hold the least.** A guest, a network and a
card hold only an app's User role, or a card its one card role, and never
the admin tier (G7, G8, G31, G48, G49). Evidence: G7, G8, G31, G48, G49,
G50, G51.

**1.6 The admin pages need a second factor.** The gateway refuses to start
without TOTP, and the admin pages need an authenticator code or an admin
passkey within 12 hours, a form token bound to the session and a same-origin
post (G4, G5, G6). An authenticator is set up only with a code that reached
the administrator outside their inbox (G44). Evidence: G4, G5, G6, G19,
G44, G47; V7.5.3 (automated).

**1.7 A path cannot be dressed up to reach another route.** Evidence: G56,
C7.

**Assumptions:** A1, A2, A5.

**Residual risks:**

- **Email is the lower-assurance method.** Signing in with an emailed code
  proves only control of the mailbox. NIST SP 800-63B-4 does not accept email
  as an out-of-band authenticator, so this method meets no authenticator
  assurance level ([NIST mapping](nist/authentication-profiles.md), "Emailed
  code"). It is the owner's deliberate primary method: V6.3.3 (excepted),
  V6.3.6 (excepted). Anyone who controls a person's mailbox can sign in as
  that person. Passkeys are the stronger method, but a passkey is added after
  an emailed-code sign-in, so its binding is no stronger than the email
  (G18).
- A break-glass card is a bearer secret: anyone who photographs one reaches
  its one app with its one role until it is withdrawn (G7, G25).
- A network role admits by client address. It is only as sound as the
  network and as A1 (C11).
- A guest is an unproofed stranger who confirmed an address (G40).
- The apps' own pages are outside this repository: V7.4.4 (unverified).

## Claim 2: a credential that is withdrawn stops working within a stated time

| What is withdrawn | How | Stops working | Evidence |
|---|---|---|---|
| One session | Sign out, Your sessions, or the admin Sessions page | At once: the row is deleted and any copy of the cookie admits nothing | G37, G39; V7.4.1 (automated) |
| All of a person's sessions | "Sign out on every device", or an administrator for that person | At once | G23, G37 |
| Everyone's sessions | "Sign out everyone" on the admin Sessions page | At once | G37; V7.4.5 (automated) |
| A passkey | The person or an administrator removes it | At once, for every session it started | G20 |
| An authenticator | Replaced or removed | At once, for that administrator's stepped-up sessions | G23, G47 |
| A break-glass card | Withdrawn or replaced | At once, for its scans and its sessions | G7, G23 |
| A role, list membership or domain group | Changed on the admin pages | At the person's next request | G12, G23; V7.4.2 (automated) |
| An administrator | Removed from `ADMIN_EMAILS` | At the next request once the gateway has restarted with the new setting | G23 |
| The admin step | Lapses on its own | 12 hours after it was passed | G5 |
| An emailed code | Used, or replaced by a new code | At once; otherwise 10 minutes after it was sent | G10; V6.5.1 (automated) |
| A member reader's token | Replaced as SECURITY.md describes | When the gateway is recreated without it | G78 |
| The signing key | Rotated in three deploys | When the third deploy removes its public key; an assertion already issued lasts 60 seconds | C16 |
| Any session | Lapses on its own | `SESSION_MAX_AGE` after sign-in, however often it renews | G23; V7.3.2 (automated) |

**Assumptions:** the database can be read and written. A3 for the signing
key, since an app that does not verify the assertion never consults the key.

**Residual risks:**

- While the gateway cannot read the role data, a withdrawn role, domain rule,
  card role or invitation stays applied for at most 15 minutes after the last
  successful read, and then every admission is refused (G61).
- An ending that cannot be written to the database is reported and can be
  retried, but the session stays live until it expires (G61).
- A stolen session works until it expires or is ended. Ending it needs
  someone to notice; the person is emailed when a browser new to them signs
  in (G70), but a stolen cookie used elsewhere is not a new sign-in.
- The session lifetimes exceed NIST's AAL2 limits by the owner's decision:
  V7.1.1 (excepted), [session lifetimes](policies/session-lifetimes.md).

## Claim 3: a compromised app cannot impersonate anyone to another app

**3.1 An app never receives the session cookie.** Every guard and public
route deletes it before the request reaches the app, and the cookie is
HttpOnly, so an app's pages cannot read it in the browser either. Evidence:
C3, G73.

**3.2 An app cannot hand another app an identity.** Caddy deletes every
client copy of the identity headers on every route, and an app can reach
another app only through Caddy (A1). Evidence: C1, C2, C9, C12, C13.

**3.3 An assertion is bound to its app.** Each assertion's `aud` is the
guard's app, so an assertion one app received is refused by any other app
that verifies it. Evidence: C16, `TestAssertionForAPersonAndANetwork`,
`TestAssertionForACard`, `TestAssertionForAGuest`; V9.2.4 (automated).

**3.4 An app cannot take over the gateway's own state.** The sign-in state,
the break-glass offer and the form token are `__Host-` cookies that a
sibling cannot set, and every public form refuses a post from a sibling host
(G3, G58). A passkey is bound to the sign-in host, so a sibling cannot ask
for it (G17). An app reads group members only with its own token, for the
groups an administrator approved, on a port Caddy never proxies (G22, G27,
G32). Evidence: G3, G17, G22, G27, G32, G58; V8.4.1 (automated).

**Assumptions:** A1, A2. A3 for 3.3.

**Residual risks:**

- **The shared cookie domain.** A sibling app can overwrite the session
  cookie outright, which can sign a visitor out or sign them in as someone
  else; it cannot read the cookie (A2, and "Accepted, and why" in the
  assumptions register). A host on the cookie domain that is not behind this
  gateway's Caddy receives the cookie with every request.
- Until the apps enforce the assertion (A3), an attacker who could reach an
  app's network without passing Caddy could send that app any identity. A1
  is then the only control. Caddy talks to the gateway and the apps in plain
  HTTP over private networks: V12.3.3 (excepted). Caddy's calls to `/verify`
  carry no credential: V13.2.1 (excepted).

## Claim 4: secrets at rest are protected

**4.1 The database holds no usable session, code or token.** A session is
stored as the SHA-256 hash of its token (G36). An emailed code is stored as
a keyed HMAC, an invitation token and an authenticator setup code as SHA-256
hashes (G30). Evidence: G30, G36; V7.2.3 (automated), V6.4.1 (automated).

**4.2 The two secrets the gateway must read back are sealed.** An
administrator's authenticator secret and a card's code are sealed with
AES-256-GCM under `DATA_ENCRYPTION_KEY`, and a value that is not sealed is
refused, never used (G42). A new authenticator secret is kept sealed and
server-side until a right code confirms it (G45). Evidence: G42, G45,
`TestUnsealedTOTPSecretFailsClosed`; V11.3.2 (reviewed), V11.3.3 (automated).

**4.3 The data key can be rotated, and a wrong key stops the start.**
Evidence: G77; V11.2.2 (automated); [key management](policies/key-management.md).

**4.4 Weak or shared secrets are refused at start.** Evidence: G32, G46;
V13.2.3 (automated).

**4.5 No secret reaches a log.** Evidence: G13, `TestSecretsNeverReachTheLog`;
V16.2.5 (automated).

**Assumptions:** A4. The keys are held only in the server's encrypted
secrets and the running gateway.

**Residual risks:**

- Anyone who holds both the database and the settings holds every secret.
  After such an exposure, every authenticator must be set up again and every
  card replaced ([key management](policies/key-management.md)).
- `SESSION_SECRET` keys the emailed codes' HMAC, so with a copy of the
  database it allows a live code to be found offline. Until the old session
  format is retired, it can also sign an old-format session cookie that the
  gateway would convert into a session (G38). SECURITY.md says what to do if
  it leaks.
- Memory is not encrypted: V11.7.1 (excepted). Passkey public keys are stored
  without a MAC: V6.7.1 (reviewed).
- Addresses are stored and logged in the clear, by design.

## Claim 5: the gateway fails closed

**5.1 A configuration it cannot trust stops the start.** An unsafe or
malformed setting, a missing or empty manifest, a data key that does not
open the key check, and a signing key the published set does not list each
stop the start, and `-check-config` reports the same refusal before a
deploy. Evidence: G6, G14, G77, C16, `TestCheckConfigBad`,
`TestManifestUnreadableOrEmptyRefusesStart`, `TestSigningKeyAtStartUp`,
`TestMalformedBooleanRefused`.

**5.2 An outage refuses rather than admits.** While the role data cannot be
read, the gateway decides from its last good copy for at most 15 minutes,
then refuses every admission and sign-in until a read succeeds. A write that
fails changes nothing, and no session is renewed past its expiry. Evidence:
G36, G61, `TestOutageCeiling`; V16.5.2 (automated), V16.5.3 (automated).

**5.3 Anything unknown is refused.** An undeclared app or role, a second
session cookie, a token for another purpose and a second gateway process on
the same database are each refused. Evidence: C5, G1, G2, G43,
`TestOneGatewayPerDatabase`; V9.2.2 (automated).

**5.4 A background failure does not stop the gateway or leak what it
holds.** Evidence: G65; V16.5.4 (automated).

The defaults and each failure's handling are tabulated in
[defaults.md](defaults.md).

**Assumptions:** none beyond the shared assumptions.

**Residual risks:**

- For up to 15 minutes of an outage, a withdrawal made during the outage is
  not yet applied (G61).
- A failed or empty group feed keeps the group's current members, so a
  removal at the source waits until the feed recovers (README, "Group
  members for apps").
- A card's notification never delays its grant, so a failed notification
  leaves only the log and the audit to show the scan (G25).

## Claim 6: abuse is bounded

**6.1 Guessing is bounded.** Per code, per network, per address each day and
across the site, with a proof of work for new devices while the site's
budget is spent. Evidence: G10, G28, G59, G60; V2.4.1 (automated), V6.3.1
(automated).

**6.2 Mail cannot be used to flood a person or the mail account.** Sends are
limited per address and network, per address, and per network, and only a
fixed number run at once. Evidence: G24, `TestMailSendsAreBounded`.

**6.3 One visitor cannot exhaust the gateway.** Bodies, headers and uploads
are capped, drawings are limited to two at once, and the image's memory
limit sits under the container's. Evidence: G15, G62,
[benchmarks](../docs/benchmarks.md).

**6.4 A flood of refusals cannot fill the disk or hide another refusal.**
Evidence: G68.

**6.5 The scans find nothing untriaged.** The weekly ZAP scan fails on any
High alert and any Medium alert not triaged in
[rules.tsv](zap/rules.tsv).

**Assumptions:** A1, so that limits keyed on the client address see the real
address (C8).

**Residual risks:**

- An attacker can trigger one address's daily lockout and the site's pause
  each day. Neither touches passkeys, authenticator codes or cards.
- The proof of work raises the cost of mass guessing but does not stop a
  well-funded attacker; the per-address cap is then the bound (G60).
- The send limits are held in memory and reset when the gateway restarts.
- There is no cap on the number of sessions one person may hold: V7.1.2
  (reviewed).

## Claim 7: what the gateway records is enough to investigate

**7.1 Every sign-in event, admin change, card scan and list read is
recorded.** The sign-in log, the access log (one row per person, app and
hour), the admin audit and the list reads are kept for a year, and card
scans indefinitely. Evidence: [log inventory](policies/log-inventory.md);
V16.3.1 (reviewed), V16.1.1 (reviewed).

**7.2 People and administrators are told of what matters.** A person is
emailed when a browser new to them signs in, when a passkey is added or
removed, and when their authenticator changes; administrators are emailed
about every admin change, each card scan, and an address that reaches its
daily cap. Evidence: G26, G28, G69, G70; V6.3.5 (automated), V6.3.7
(automated).

**7.3 Refusals are logged within a bound.** Evidence: G68; V16.3.3
(automated).

**7.4 Every log record is in one format, with the time in UTC.** Evidence:
G67, G75; V16.2.2 (automated), V16.2.4 (automated).

**7.5 Every decision can be logged when a deployment needs it.** With
`LOG_DECISIONS=all`, each `/verify` decision is one record with a keyed
pseudonym for the reader (G76). Evidence: G76; V16.3.2 (automated).

**Assumptions:** the server's journal keeps the process log for as long as an
investigation needs, and the server protects it.

**Residual risks:**

- The decision log is off by default. Without it, an admission is recorded
  only as one access-log row per person, app and hour, so an investigation
  cannot see each request.
- The logs live on the server they describe. Anyone who controls the server
  or can write the database can alter them, and this repository ships no
  log off the host. The retention of the process log and of Caddy's access
  log belongs to the server.
- The decision log's pseudonyms are keyed by `SESSION_SECRET`, so one
  person's records before and after a rotation do not link.

## What this case does not claim

- It does not claim certification, compliance with any standard, or an
  authenticator assurance level. The ASVS register and the NIST mapping are
  working records, not attestations.
- It does not rest on any independent audit or third-party penetration test,
  because there has been none.
- It does not cover the server's own controls: reachability (A1), the
  server's copy of the guard snippets, the host's patching and access, and
  the retention of its logs. The assumptions register lists what this
  repository cannot prove.
- It does not cover the apps, beyond what the
  [app identity contract](app-identity-contract.md) requires of them.
- It does not claim high availability. Each organisation has one gateway,
  and recovery on another host signs everyone out
  ([scaling](../docs/scaling.md)).
