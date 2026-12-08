# Security defaults

This page records, for every security-relevant setting the gateway reads
(`internal/config`), its default when the setting is unset and whether that
default is the conservative choice. It was last checked against the code on
7 December 2026. The settings are described in the README under
"Configuration" and in `deploy/.env.example`.

A default marked "no" is not changed here, because live servers rely on it.
Each one is listed under [Defaults that are not conservative](#defaults-that-are-not-conservative)
with a proposed change and its effect on a server that does not set the
setting, for the owner to decide.

## Settings

| Setting | Default when unset | Conservative | Notes |
|---|---|---|---|
| `ADMIN_EMAILS` | None; the gateway refuses to start | Yes | Administrators are only the addresses listed (V6.3.2) |
| `TOTP_ENABLED` | Off, but the gateway refuses to start while it is off | Yes, in effect | `ADMIN_EMAILS` is required, so every gateway runs with TOTP on (G6) |
| `TOTP_SETUP_CODE` | Unset; no first-administrator code | Yes | When set, it must carry 128 bits and is spent once (G44, G46) |
| `APP_ROLES_FILE` | None; the gateway refuses to start | Yes | A manifest that cannot be read or declares no app also stops the start (G14) |
| `SESSION_SECRET` | None; the gateway refuses to start | Yes | At least 32 bytes with at least 10 distinct bytes |
| `DATA_ENCRYPTION_KEY` | None; the gateway refuses to start | Yes | A key check that opens with no key also stops the start (G77) |
| `DATA_ENCRYPTION_KEY_PREVIOUS` | Unset | Yes | Set only during a rotation; a value equal to the current key is refused |
| `AUTH_SIGNING_KEY` | Unset; `/verify` sends `Remote-Assertion` empty | No | See below. The standalone `-init` sets it on every new deployment |
| `AUTH_SIGNING_KEYS_FILE` | Unset; the gateway does not check that the apps hold its key | No | See below. When set, a missing or unlisted key stops the start (C16) |
| `AUTH_SIGNING_KEY_ML_DSA_87` | Unset; `/verify` sends `Remote-Assertion-ML-DSA-87` empty | Yes | Contract version 2 is opt-in. When set, the gateway refuses to start unless `AUTH_SIGNING_KEYS_FILE_ML_DSA_87` lists the key, and refuses the same seed as `AUTH_SIGNING_KEY` (G90) |
| `AUTH_SIGNING_KEYS_FILE_ML_DSA_87` | Unset; nothing is signed with ML-DSA-87 | Yes | Set without `AUTH_SIGNING_KEY_ML_DSA_87`, it stops the start (G90) |
| `EMAIL_BACKEND` | `log`, which the gateway refuses unless `COOKIE_INSECURE=true` | Yes | A production server that forgets the setting does not start, rather than writing codes to its log |
| `SMTP_PORT` | 587, with STARTTLS required | Yes | Mail is never sent unencrypted (G16) |
| `COOKIE_INSECURE` | Off | Yes | Development only |
| `COOKIE_DOMAIN` | `.` followed by `DOMAIN`, which the start log and `-check-config` name | No | See below |
| `ALLOW_APEX_REDIRECT` | Off | Yes | |
| `DEFAULT_REDIRECT` | Unset; a sign-in with no destination lands on the auth host | Yes | It also decides where a sign-in with no destination counts as going for guests (G40) |
| `PASSKEYS_ENABLED` | Off | Yes | The only setting that adds a script to the sign-in pages (G21) |
| `NETWORK_RANGES` | Empty; no request is admitted by its address | Yes | A network admits only once an administrator gives it a role, and only the User role (G31, C11) |
| `SESSION_TTL` | 1 hour of inactivity | Yes | NIST SP 800-63B-4's AAL2 limit |
| `SESSION_RENEW_AFTER` | 30 minutes | Yes | Must be less than `SESSION_TTL` |
| `SESSION_REMEMBER_TTL` | 24 hours of inactivity | No | See below |
| `SESSION_MAX_AGE` | The longer of `SESSION_REMEMBER_TTL` and 7 days | No | See below |
| `BREAKGLASS_SESSION_TTL` | 8 hours, never renewed | Yes | The admin Settings page may set it, to at most 12 hours (G7) |
| `BREAKGLASS_WEBHOOK_TIMEOUT` | 5 seconds | Yes | A notification never delays the grant |
| `OTP_TTL` | 10 minutes, which is also the most allowed | Yes | ASVS V6.5.5 |
| `OTP_LENGTH` | 6 digits, and fewer are refused | Yes | |
| `OTP_MAX_ATTEMPTS` | 5 wrong codes per code from one network | Yes | |
| `OTP_MAX_TOTAL_ATTEMPTS` | Ten times `OTP_MAX_ATTEMPTS` (50) per code | Yes | The fixed daily cap of 20 wrong codes per address is the tighter bound (G10) |
| `RATELIMIT_PER_EMAIL` | 5 codes in 15 minutes per address and network | Yes | |
| `RATELIMIT_PER_EMAIL_CEILING` | 12 codes an hour per address | Yes | |
| `RATELIMIT_PER_IP` | 60 code requests in 15 minutes per network | Yes | Generous by design, for many people behind one address; wrong codes have their own fixed limit |
| `RATELIMIT_SENDS_PER_IP` | 60 code emails an hour per network | Yes | |
| `ACCESS_REVIEW_UNUSED` | 180 days; a role given to one person and unused for that long is removed after a notice | Yes | From 30 to 365 days, or `off`. Nothing is removed until the period has passed since the upgrade, and only person grants are removed (G86) |
| `ACCESS_REVIEW_NOTICE` | 14 days | Yes | At most half of `ACCESS_REVIEW_UNUSED`; a removal always waits the whole notice (G86) |
| `RESTORE_GUARD_DIR` | Unset; a restore is detected only when the restore runs `-after-restore` | No | The reference compose file sets `/guard` on a volume of its own, which the backups must leave out (G87) |
| `LOG_DECISIONS` | Off | Yes | The access log and the refusal log still record each person's admissions and refusals (G68, G76) |
| `MEMBER_READERS_FILE` | Unset; no members endpoint | Yes | An app reads a group only once an administrator approves it (G22, G32) |
| `MEMBER_READER_TOKEN_<APP>` | Unset; that app's reads are refused | Yes | Weak or shared tokens are refused (G32) |
| `GROUP_FEEDS` | Empty | Yes | |
| `GROUP_FEED_AUTO_APPLY_AFTER` | Unset; every held change waits for an administrator | Yes | When set, at least an hour |
| `NTFY_URL` | Unset; the gateway starts only under `COOKIE_INSECURE` (dev), and logs each alert at error level | Yes | The ntfy topic for every alert for an operator; it must be https. Replaces `GROUP_FEED_ALERT_URL` |
| `NTFY_TOKEN` | Unset | Yes | Bearer token for the topic; needs `NTFY_URL` and no whitespace |
| `LISTEN_ADDR` | `:8080` | Yes | Reachable only by Caddy (C9); the members port is refused here (G27) |
| `OTP_EMAIL_SUBJECT` | `{code} is your sign-in code` | No | See below |
| `GUARD_CONTRACT` | `warn`: `-check-config` warns of a manifest whose guard contract is missing or older than the gateway needs, and passes | No, for one release | See [Settings in transition](#settings-in-transition). `enforce` makes the check fail, which stops a deploy only where the deploy runs the check; a start only logs it under either, and an unknown value is logged as an error and read as `warn` (G92) |
| `AUTH_PUBLIC_URL`, `DOMAIN` | None; the gateway refuses to start | Yes | `AUTH_PUBLIC_URL` must be a bare origin |

The remaining settings (`BRAND_NAME`, `LOGIN_NOTICE`, `DISPLAY_TIMEZONE`,
`ROUTE_ACCESS_FILE`, `SQLITE_PATH`, `EMAIL_FROM`, the mail credentials,
`TOTP_ISSUER` and the group feeds' tokens) change wording, display or
location and carry no security choice of their own. A malformed boolean,
number, duration or rate is refused at start, never read as its default
(`TestMalformedBooleanRefused`).

## Settings in transition

`GUARD_CONTRACT` is temporary. Its plan, with the reminder in
`TestGuardContractTransitionReminder`, depends on two pieces of platform work
that are not done yet:

- the scaffold's renderer must write the manifest's `@contract` line from the
  catalogue's `# guard-contract: N` marker;
- each server's deploy must run `-check-config` with the new image before it
  recreates the container, and stop when the check fails;
- each server's CI and pre-deploy check must run `-check-guards` on
  `apps/auth/auth.caddy` with the new image, since `-check-config` sees only
  the declared number and not the catalogue's content.

Until all three are in place, `enforce` stops no deploy, because nothing runs the
check and no manifest declares a contract. An older gateway's `-check-config`
refuses the `@contract` line as an unknown keyword, so a server renders it
only once it has pinned this release or a later one.

1. **This release** reads `@contract` and defaults to `warn`, so a server
   whose catalogue has no marker yet still passes the check, with a warning.
2. **The platform** releases the renderer change and makes each server's
   deploy run `-check-config`, and its CI and deploy run `-check-guards`.
3. **The servers** pin this release, copy the new catalogue and render, in
   batches that start with the least-used server. The pin, the catalogue and
   the manifest may change in the same pull request.
4. **The next release, by 1 March 2027,** defaults to `enforce`, once steps 2
   and 3 are done and every server's `-check-config` prints no guard contract
   warning. `warn` stays available for that release as an escape. If the
   platform work is not done by then, the date moves.
5. **The release after, by 1 June 2027,** removes the setting, and a missing
   or older contract always fails the check.

**Rolling back by pin.** An older gateway starts and serves with `@contract`
in its manifest, and only logs the line as one it skips; only its
`-check-config` objects. To go back to an older pin, either deploy it without
the check, or revert the server pull request that added the pin, the
catalogue and the manifest together.

Raising the contract the gateway needs follows the same order: every
server's catalogue declares the new version first, and a later release
raises `guardContractMin`.

## What holds without any setting

- **There is no public self-registration.** Nobody signs in unless an
  administrator has given them, their domain, a list they are in or a network
  a role. A stranger can sign in only as a guest, and only towards an app
  whose role an administrator has given to guests (G40). Guests and networks
  hold only an app's User role (G31).
- **Network access is off** until `NETWORK_RANGES` names a network and an
  administrator gives that network a role (C11, G31).
- **Break-glass cards are off** until an administrator creates one. No setting
  creates a card, and a card holds one role in one app (G7, G48).
- **Administrators need a second step.** The gateway refuses to start with
  `TOTP_ENABLED` off, and the admin pages need an authenticator code or an
  admin passkey within the last 12 hours (G5, G6).
- **Passkeys are off** until `PASSKEYS_ENABLED=true`.
- **Signing is on whenever `AUTH_SIGNING_KEY` is set.** Every admission then
  carries a signed assertion (C16).

## How each failure is handled

| Failure | What the gateway does | Evidence |
|---|---|---|
| The role data cannot be read | It decides from the last good copy for at most 15 minutes, then answers 503 to every admission and sign-in until a read succeeds. The 15 minutes is a constant, not a setting | G61, `TestOutageCeiling` |
| The database cannot be written | A sign-in, renewal or ending that cannot be written changes nothing, and no session is renewed past its expiry. An ending that fails is reported and can be tried again, and the session stays live until it expires | G36, G61 |
| A second process opens the same database | The second process refuses to start | `TestOneGatewayPerDatabase` |
| The manifest is missing, unreadable or empty | The gateway refuses to start | G14, `TestManifestUnreadableOrEmptyRefusesStart` |
| An app or role the manifest does not declare | The request is refused | G43, C5 |
| The at-rest key does not open the key check | The gateway refuses to start | G77 |
| A stored secret does not open | It is refused where it is used: the admin step fails and the card draws no code | G42, `TestUnsealedTOTPSecretFailsClosed` |
| The signing key is not in the published key set, or the set is unreadable | The gateway refuses to start | C16, `TestSigningKeyAtStartUp` |
| A setting is unsafe or malformed | The gateway refuses to start, and `-check-config` reports the same refusal | G14, `TestCheckConfigBad` |

## Defaults that are not conservative

These are listed for the owner to decide.

1. **Session lifetimes** (`SESSION_REMEMBER_TTL`, `SESSION_MAX_AGE`).
   `SESSION_TTL` now defaults to one hour and `SESSION_RENEW_AFTER` to 30
   minutes, which every live server sets for itself. The default overall cap,
   the longer of `SESSION_REMEMBER_TTL` and 7 days, exceeds NIST SP
   800-63B-4's AAL2 limit of 24 hours. ASVS V7.1.1 records this as an
   exception, and [session-lifetimes.md](policies/session-lifetimes.md) gives
   the rationale. **Proposed:** a default `SESSION_MAX_AGE` of 24 hours.
   **Not changed**, because two of the live gateways leave `SESSION_MAX_AGE`
   unset and rely on this default; each must set it first, or the owner must
   accept the shorter cap there. **Effect on a server that does not
   set it:** a session older than the new cap would end at its next request.
2. **Unsigned identity** (`AUTH_SIGNING_KEY`, `AUTH_SIGNING_KEYS_FILE`). A
   gateway without a key starts and sends no assertion, so an app has only
   the proxy's word. **Later step, not taken now:** once every server signs
   and the apps' kit enforces the assertion, `AUTH_SIGNING_KEY` and
   `AUTH_SIGNING_KEYS_FILE` become required, and the gateway refuses to start
   without both. **Effect on a server that does not set them:** it would stop
   starting until the operator generates a key and publishes its line. No
   such change should precede enforcement in the apps.
3. **The shared cookie domain** (`COOKIE_DOMAIN`). The default scopes the
   session cookie to every host under `DOMAIN`, which is what lets one
   sign-in serve every app. Any host on that domain that is not behind the
   gateway's Caddy receives the cookie, and any host can overwrite it.
   **Done:** the behaviour is kept, and when the setting is unset the start
   log and `-check-config` each write one INFO line naming the domain the
   cookie covers (`TestCookieDomainIsNamedWhenUnset`). **Effect on a server
   that does not set it:** one more log line, and no change in behaviour.
4. **The code in the email's subject** (`OTP_EMAIL_SUBJECT`). The default
   puts the code in the subject, where a phone's lock screen and a mail
   client's preview show it. **Proposed:** no change, because the subject is
   what lets a phone offer the code for autofill. If the owner prefers the
   conservative choice, the default would become a subject without the code.
   **Effect on a server that does not set it:** codes would no longer appear
   in previews or be offered for autofill.

These fixed behaviours are also less than the most conservative choice. They
are not settings, and each is documented where it is enforced:

- A failed or empty group feed keeps the group's current members, so a
  person removed at the source keeps the group until the feed recovers or an
  administrator acts (README, "Group members for apps").
- While the site's daily budget of wrong codes is spent, a new device can
  still sign in after a proof of work, rather than being refused (G60).
- A card-use webhook saved with an `http://` address is still called, with
  a warning in the log (G71).
- Until the old session format is retired, the gateway still converts a
  validly signed old-format cookie into a session (G38). During that time
  `SESSION_SECRET` can sign a session as well as the short-lived cookies, so
  it must be treated as a session-signing key (see SECURITY.md).
