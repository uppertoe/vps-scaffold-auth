# App identity contract, version 1

This page is the exact interface an app behind the gateway relies on: the
headers the app receives, the signed assertion that repeats them, what the
proxy and the gateway guarantee, and what the app must check for itself. It
names no product as required. Any identity provider that satisfies this
contract, behind a proxy that does what Caddy does here, can replace the
gateway without a change to the apps.

This is version 1 of the contract. A change that an app written to version 1
would misread (a header or claim removed or redefined, or a new check the app
must make) is a new version. Adding a claim is not, because an app ignores a
claim it does not know.

The contract describes what the gateway does today. Its evidence is in the
[security assumptions](../docs/security-assumptions.md) (rows C1 to C16) and
the [ASVS register](asvs/register.yaml). There has been no independent audit
of the contract or of its implementation.

## The parties

- **The proxy** (Caddy with the guard snippets in
  [`deploy/auth.caddy`](../deploy/auth.caddy)) faces every client. Before
  each request to a guarded route, it asks the identity provider whether the
  request is admitted, and copies the provider's answer to the app.
- **The identity provider** (the gateway) answers `GET /verify` for the app
  and role the guard names, from the request's session, network or card.
- **The app** receives the request only from the proxy, over a network that
  no client and no other app can reach (C9).

## The headers

On an admitted request to a guarded route, the app receives exactly these
headers from the proxy, and the proxy deletes any copy a client sent:

| Header | Value |
|---|---|
| `Remote-User` | The person's email address in lower case, `breakglass:<label>` for a break-glass card, or empty for a request admitted by its network |
| `Remote-Email` | The same value as `Remote-User` |
| `Remote-Roles` | The roles the reader holds in this app, comma-separated with no spaces (`user,admin`), and only roles the app's manifest declares |
| `Remote-Assertion` | The signed assertion described below, or empty when the provider does not sign |

These headers are never sent to an app, and the proxy deletes any copy a
client sends:

- `Remote-Groups`. The provider sends none, so an app never learns a
  person's lists or domain groups (C12).
- `Remote-Reader`. The provider sends it to the proxy, which does not copy it
  to the app. The kind of reader reaches the app only as the assertion's
  `reader` claim (C14).
- `Remote-Name`, `X-Reader`, `X-Auth-App`, `X-Auth-Role` and
  `X-Auth-Require` (C2, C4, C14).

`X-Reader` is a response header for the browser, not the app. The
`role_gate` and `role_gate_person` guards set it to `person`, `network` or
`card` so that a page can adapt to the kind of reader (C14).

A public route (`strip_public`) deletes every header in both lists, so an app
that reads `Remote-User` on a public route sees nothing a client wrote (C2).
The session cookie never reaches an app on any route (C3).

## The signed assertion

When the provider has a signing key, every admission carries one
`Remote-Assertion`: a JWS in compact serialisation, signed with Ed25519
(RFC 8032), whose claims repeat the headers of the same answer. A refusal
carries none (C16).

**The protected header** is fixed:

```json
{"alg":"EdDSA","typ":"JWT","kid":"<RFC 7638 thumbprint of the public key>"}
```

**The claims:**

| Claim | Value |
|---|---|
| `iss` | The provider's origin, such as `https://auth.example.org`, with no trailing slash |
| `aud` | The app's name, as the guard names it and the manifest declares it |
| `sub` | The same value as `Remote-User` and `Remote-Email`, empty for a network reader |
| `roles` | The same value as `Remote-Roles` |
| `reader` | `person`, `network` or `card` |
| `iat` | The time of signing, in seconds since the epoch |
| `exp` | `iat` plus 60 seconds |
| `jti` | 96 random bits in base64url |

Two names are reserved and are not sent today:

- `uid`, for a stable user identifier that survives a change of address. The
  provider does not hold one yet, and `sub` remains the address.
- `tenant`, for a future tenancy, which would be bound to a `Remote-Tenant`
  header. The proxy does not yet strip a client's `Remote-Tenant`, so an app
  must not read that header until it is added to every strip list.

An app ignores any claim it does not know, so a claim can be added without
breaking an app.

**Keys.** The key set is published as a text file, `signing-keys.pub`, with
one key on each line: the `kid`, a space, and the 32-byte public key in
base64url without padding. Blank lines and lines starting with `#` are
skipped. The `kid` must be the RFC 7638 thumbprint of the key as an OKP JWK,
so that anyone can recompute it from the key. The server repo commits the
file in the clear, the route renderer copies it into each app, and the
gateway refuses to start when the file is set and does not list its own key.
A key is rotated in three deploys: publish the new key beside the old, switch
the signing key, then remove the old key (README, "Signed identity for
apps").

The provider refuses, and an app must refuse, a published key that is of
small order under either sign, has a non-canonical encoding, or is not a
point on the curve (`ParseKeySet`, `TestParseKeySetRefusesWeakKeys`,
`TestParseKeySetRefusesPointsOffTheCurve`). Go's `ed25519.Verify` accepts a
forged signature under a small-order key
(`TestSmallOrderKeyAcceptsAForgery`).

## What the proxy and the provider guarantee

- Every client copy of the headers above is deleted before the provider's
  answer is copied, on guarded and public routes alike (C1, C2).
- The app and role a request is judged by are the guard's, never the
  client's, and a guard admits only on its own app's hosts (C4, C10).
- `Remote-Roles` holds only roles the app's manifest declares, and only the
  roles the reader holds in that app (G43, C10).
- The assertion and the headers are written in one place, `admit`, so they
  cannot differ (C16).
- The assertion's `aud` is the guard's app, so an assertion one app receives
  is refused by any other app that checks `aud`.
- When the provider does not sign, `Remote-Assertion` is sent empty, so the
  guard's copy is empty rather than absent.

## What an app must check

The apps' kit (v0.13 and later, `gateway/assertion.go`) is the reference
verifier. An app that verifies the assertion by other means must make the
same checks:

1. **The header.** Exactly one `Remote-Assertion`. An empty value, or the
   proxy's placeholder text for a missing header, counts as no assertion.
2. **The algorithm.** `alg` must be `EdDSA`, and a header with `crit` is
   refused. The algorithm is never taken from the token.
3. **The key.** `kid` is looked up in the published key set. A key of small
   order or with a non-canonical encoding is refused when the set is loaded.
4. **Audience and timing.** `aud` equals the app's own name exactly. `exp`,
   `iat` and an optional `nbf` are checked with 30 seconds of leeway, and
   `exp` minus `iat` is at most 5 minutes. An app may pin `iss` to the
   provider's origin, and should.
5. **Parsing.** The parse is strict. A duplicate key, trailing data, a JSON
   `null`, invalid UTF-8 and a token longer than 8 KiB are refused. A claim
   the app does not know is ignored.
6. **Binding.** `sub` equals `Remote-User` and `Remote-Email`, and `roles`
   equals `Remote-Roles`, byte for byte as UTF-8. A claim the assertion lacks
   requires its header to be empty. The kind of reader is taken from the
   `reader` claim, never from a header.
7. **Modes.** The verifier runs off, in warn mode or in enforce mode. In
   enforce mode a request without a valid assertion is refused with 401. In
   warn mode the failure is logged at most once a minute for each reason.
8. **Key reloads.** The key set is read again every 5 seconds, and 1 second
   after an unknown `kid`. A key file that does not parse keeps the previous
   keys and reports the app as not ready.
9. **Routes.** Public and webhook routes delete `Remote-Assertion` and
   `Remote-Reader` before the app's own code reads the request.

The kit does not keep `jti` to refuse a replay. An assertion is bound to its
app by `aud` and lasts 60 seconds, and it only repeats what the proxy already
delivered on the same request, so a replay within that time gives an app
nothing it did not have.

**Until an app enforces the assertion,** the assertion protects nothing, and
the app relies on the proxy alone: on the strips (C1, C2), on the app's
network being reachable only from the proxy (C9), and on the provider being
reachable only from the proxy. The [assurance case](assurance-case.md)
states this assumption for each claim that depends on it.

## How another provider satisfies this contract

An identity provider other than the gateway, such as any OpenID Connect
provider behind a forward-auth proxy, satisfies version 1 when all of these
hold:

- The proxy deletes every client copy of the headers listed above on every
  route, and copies the provider's values only on an admission.
- The provider decides each request for the app and role the guard names,
  and sends `Remote-User`, `Remote-Email` and `Remote-Roles` with the values
  defined above. An OIDC provider maps its own subject, verified email and
  group or role claims onto these values; `Remote-Roles` must hold only the
  roles the app declares.
- The provider signs an assertion with exactly the header and claims above,
  with Ed25519, `iss` its own origin and `aud` the app's name, lasting at
  most 5 minutes, and publishes its keys in the `signing-keys.pub` format
  with RFC 7638 thumbprints as `kid`.
- The provider and the app are reachable only from the proxy.

An OIDC ID token is not a substitute for the assertion. It is issued to the
provider's client (the proxy), not to each app, and its `aud` is that
client, so it does not bind an admission to one app. The provider must mint
the assertion per app as described here.

## Seeding a test or lab deployment

A lab can set up administrators, people, roles and a passkey without a
person at a keyboard, exactly as the end-to-end suite does
([`scripts/e2e.sh`](../scripts/e2e.sh), [`e2e/compose.yml`](../e2e/compose.yml),
[`e2e/chain_test.go`](../e2e/chain_test.go)). Each step goes through the
gateway's own pages, so the lab exercises the same checks production does.

**Settings.** Give the gateway fresh secrets for every run:

- `SESSION_SECRET` and `DATA_ENCRYPTION_KEY` from `openssl rand -hex 32`.
- `AUTH_SIGNING_KEY` and the line for `signing-keys.pub` from the gateway's
  `-gen-signing-key`, with `AUTH_SIGNING_KEYS_FILE` pointing at the file.
- `ADMIN_EMAILS` naming the lab's administrators, `TOTP_ENABLED=true`, and
  `TOTP_SETUP_CODE` from `openssl rand -hex 16`.
- `EMAIL_BACKEND=log` with `COOKIE_INSECURE=true`. The gateway then writes
  each email to its process log as JSON instead of sending it, and a sign-in
  code can be read from the record whose `to` is the address and whose
  `subject` is `<code> is your sign-in code`. The gateway refuses the log
  backend without the insecure-cookie mode, so a lab set up this way cannot
  be mistaken for production.
- `PASSKEYS_ENABLED=true` to seed a passkey, and `APP_ROLES_FILE` pointing at
  the lab's manifest ([`e2e/app-roles.tsv`](../e2e/app-roles.tsv) is an
  example with ordinary roles, a card role and card pages).

**Signing in by code.** Request a guarded page without a session, follow the
redirect to `/login`, and post the page's hidden fields with `email` to
`/request`. Read the code from the log, then post the code page's hidden
fields with `code` to `/verify-code`.

**The first administrator.** After signing in by code, `GET /admin/`
redirects to the admin door, `/totp`. Post `code` set to `TOTP_SETUP_CODE`
to `/totp/setup`. The door then shows the setup key in
`<p class="setup-key">`. Generate a code from that key (RFC 6238, SHA-1, six
digits, 30 seconds) and post it to `/totp/setup/confirm`. The session then
holds the admin tier. Keep the setup key to pass the admin step again later.

**Further administrators.** As an administrator holding the tier, post to
`/admin/totp/code` for another address in `ADMIN_EMAILS`. The page shows a
setup code in `<p class="totp-code">`, which that administrator uses at
`/totp/setup` in place of `TOTP_SETUP_CODE`.

**Roles.** Every admin post carries the `csrf` value from any admin page's
hidden fields, with `Origin` set to the gateway's origin and
`Sec-Fetch-Site: same-origin`:

- A domain group: `POST /admin/groups` with `from=new`, `kind=domain`,
  `label` and `domains` (separated by spaces).
- A list: `POST /admin/groups` with `from=new`, `kind=list` and `label`, and
  a member: `POST /admin/groups/<list>/members` with `email`.
- A role: `POST /admin/apps/<app>/save` with `c` set to
  `give|<role>|<kind>|<holder>|0`, where `<kind>` is `domain_group`, `list`,
  `person`, `network` or `guests`, `<holder>` is the group, address or
  network (empty for guests), and the last field is an expiry in seconds
  since the epoch, or `0` for none. A network or guests holds only `user`
  (G31).

A person then signs in by code and holds the role at once.

**A passkey.** Sign in by code with a phone's `User-Agent` and
`Sec-Fetch-Site: same-origin`. The page that follows offers a passkey and
carries `data-challenge` and `data-userid`. The software authenticator in
`internal/passkey/passkeytest` makes the registration (`Register`) and later
the sign-in (`SignIn`) that a phone would make. Post the registration to
`/passkeys/register`, and a sign-in, made from the `data-challenge` of a
fresh sign-in page, to `/passkey/login`. The relying-party ID is the host of
`AUTH_PUBLIC_URL`, and a ceremony for any other host is refused. A browser's
own virtual authenticator, such as the WebAuthn virtual authenticator in
Chrome's developer tools, works the same way through a real browser.

**Cards.** An administrator creates a card with `POST /admin/break`. The
gateway shows a card's code only in its printed drawing, so the suite reads
it from a copy of the database, opened with the run's `DATA_ENCRYPTION_KEY`.

Two limits apply to a lab outside this repository. `passkeytest` is an
internal package, so another Go module cannot import it and must copy it or
drive a browser's virtual authenticator. There is no command that writes
groups or roles directly, so every seed goes through the admin pages as
described.
