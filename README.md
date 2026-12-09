# vps-scaffold-auth

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/uppertoe/vps-scaffold-auth/badge)](https://scorecard.dev/viewer/?uri=github.com/uppertoe/vps-scaffold-auth)

vps-scaffold-auth is Interlock, the component of Backbar that handles sign-in
and access. Backbar is a platform that lets small organisations run small, secure and inexpensive apps built largely with AI help;
[How it fits together](https://github.com/uppertoe/vps-base-template/blob/main/design-docs/how-it-fits-together.md) describes the whole platform. Interlock is a
sign-in gateway for web apps behind Caddy.
For each request to an app, Caddy first asks the gateway whether the person
may reach that app. A person signs in with their email address and a one-time
code sent to it, so the gateway stores no passwords and needs no outside
identity provider. Passkeys on phones can be switched on as a quicker way to
sign in again.

Each app declares its roles, such as User or Administrator. On the gateway's
admin pages, an administrator gives each role to the people who should hold
it: everyone at an email domain, a list, named people, or anyone who confirms
an email address. The gateway keeps its state in one SQLite file.

The quickest way to start is the standalone compose in
[`deploy/standalone/`](deploy/standalone/), which brings its own Caddy and a
demo app. Three starting configurations suit it:

- [Personal](deploy/standalone/examples/personal.env) is one app for one
  administrator, and nobody else signs in.
- [Public](deploy/standalone/examples/public.env) is one app that anyone can
  sign in to with their email address.
- [Organisation](deploy/standalone/examples/organisation.env) is several apps,
  with roles given to everyone at the organisation's email domains, to lists
  and to people, and the organisation's name on the sign-in email.

The gateway's `-init` flag writes a new `.env` from any of them, with new
secrets; [Starting standalone](#starting-standalone) gives the command. In a
server repo, the gateway runs as the app `apps/auth/`, from the prebuilt image
on GHCR.

## Why this exists

The apps are browser apps behind a single Caddy reverse proxy on a small VPS.
The access rule is simply *"controls an email at an allowed domain"* (regular
user) or *"is on the admin whitelist"* (admin). No off-the-shelf tool fits that
with a low footprint — the lightweight proxies don't do email login, and the
ones that do are heavyweight identity providers whose OIDC we don't need. An
email-code flow is a small, auditable surface: no password storage and no
federation protocol, just a one-time code and a session the gateway keeps.

## How it works

```
browser ──▶ Caddy (app.example.com)
               │  import role "app" "user" ─▶ GET auth:8080/verify
               │                          ├─ holds the role → 200 + Remote-User/Email/Roles → upstream app
               │                          └─ no session    → 302 to auth.example.com/login
               ▼
            auth.example.com  ── login page → email → one-time code → session
```

1. Caddy calls `GET /verify` on every request to a protected app.
2. No/invalid session → `/verify` returns a 302 to the login page.
3. User enters email → a one-time code (`OTP_LENGTH` digits, six by default) is emailed (single-use, ~10 min).
4. User types the code → the gateway starts a session, and a cookie carrying
   its random token is set on `.example.com` (shared across all app subdomains).
5. `/verify` now returns 200 when the person holds the role the guard names,
   plus `Remote-User`, `Remote-Email` and `Remote-Roles`, which Caddy
   forwards to the app.

An emailed code is the lower-assurance way to sign in, because it proves only
that the person can read the mailbox. NIST SP 800-63B-4 does not accept email
as an out-of-band authenticator, so this method meets no authenticator
assurance level (see the [NIST mapping](security/nist/authentication-profiles.md)).
Passkeys are the stronger way in, and the admin pages always need an
authenticator code or an admin passkey as well.

`Remote-Roles` is a **comma-separated set** of the roles the person holds in
that app (e.g. `user,admin`), and only roles the app's snippet declares: an
assignment left behind for a retired role is neither sent nor admits anyone,
and stays listed on the app's admin page until it is removed. The session carries the person's groups, which
decide the roles held through lists; they are computed at login and again when
a session renews, and at a session's next request after any membership change,
so a change (an addition or a removal) takes effect at the person's next
request. Apps decide by `Remote-Roles` and never see the groups: the gateway
sends no `Remote-Groups`, and every guard strips any a client sends.

**Staff-only lists.** A list that holds any app role other than User (an
app's Administrator or Board owner, say) is staff only; any other list takes
any address. Someone the gateway does not count as staff (a guest, a member
who is not staff, or a card) is never added to a staff-only list, and never
counted as its member, in a session or by the members endpoint; a role held
only through one is no reason for them to sign in. The admin pages refuse to
add someone who is not staff to a staff-only list, or to any group it
includes, by hand, in bulk or through an include. The rule is read from the role assignments, so a list becomes staff
only as soon as it is given such a role. While the gateway cannot read the
role data, it treats every list as staff only.

Sessions are kept by the gateway: the cookie carries a random token, and the
sessions table holds only the token's hash with the session itself. Persisted
state (sessions, single-use OTP codes, admin TOTP secrets, DB-managed groups,
and break-glass codes + their audit log) lives in a small **SQLite** file. No Postgres, no Redis.
One gateway serves each organisation, with its sessions in memory and its
database locked to that one process; [Scaling](docs/scaling.md) explains why,
how far one small server goes, and what comes next.
Reversible secrets in that file (break-glass tokens, TOTP seeds) are **encrypted
at rest** with AES-256-GCM.

The SQLite file records its schema version. The gateway creates a new file at
version 1. A file made by an earlier release is accepted only if it holds every
table and column of version 1, which every file opened by release
`sha-eb8fe04` does. The gateway refuses to start on a file that lacks part of
the schema or that a later release has written, and the refusal names the
release to start first. The start log records `store: schema 1`. Version 1
keeps every column that earlier releases read, so an earlier release still
starts on the file. A column added since version 1, such as a
domain group's expected address form, is added at start without a new version,
so the release before it still starts on the file and ignores the column.

## Starting standalone

The standalone compose in [`deploy/standalone/`](deploy/standalone/) runs
Caddy, the gateway and a demo app. The `-init` flag writes its `.env` from one
of the three starting configurations, with a new `SESSION_SECRET`,
`DATA_ENCRYPTION_KEY`, `AUTH_SIGNING_KEY` and `TOTP_SETUP_CODE`, and adds the
signing key's public line to `signing-keys.pub` beside the `.env`, where the
compose mounts it. Run it from `deploy/standalone/`:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/uppertoe/vps-scaffold-auth:<tag> -init /work/.env -init-profile personal
```

`-init-profile` takes `personal`, `public` or `organisation`, and is
`personal` when it is left out. `-init` refuses to replace an existing file,
writes the `.env` with mode 0600, and uses neither the network nor the
database. With a file path, it never prints a secret: it prints the path it
has written and the empty settings, which the command lists. Fill those in,
then run `docker compose up -d`. Each example's comments give the step to take
on the admin pages once the gateway is running.

With `-` as the path, `-init` writes the `.env` to standard output and the
public key's line to standard error as `signing-keys.pub: <kid> <key>`, and
prints nothing else. Send standard output straight to a consumer, such as an
encrypted secrets file, or to a file:

```bash
docker run --rm ghcr.io/uppertoe/vps-scaffold-auth:<tag> -init - -init-profile personal \
  | sops --encrypt --input-type dotenv --output-type dotenv /dev/stdin > secrets.enc.env
```

`-init` refuses when it can tell that standard output is a terminal. It
cannot tell when the terminal is at the far end of a pipe, as it is under
`docker run` without `-t` or over `ssh`, so the secrets are shown on screen
unless the output goes to a consumer or a file. A shell redirect such as
`> .env` replaces an existing file, because the shell empties the file before
`-init` runs.

## Using it in a server repo

Want to try it standalone first? [`deploy/standalone/`](deploy/standalone/) is a
complete, runnable example (Caddy + this image from GHCR + a demo protected app)
— `cp .env.example .env && docker compose up -d`.

The `server-instance-template` ships the wiring under `apps/auth/`
(`docker-compose.yml`, `auth.caddy`, `.env.example`) — reference copies live in
[`deploy/`](deploy/). To enable it:

1. Add the include to the server's root `docker-compose.yml`:
   ```yaml
   include:
     - scaffold/docker/caddy.base.yml
     - apps/auth/docker-compose.yml
   ```
2. Create `apps/auth/.env` from the example and fill it in (see config below).
3. Deploy. The image is pulled from `ghcr.io/uppertoe/vps-scaffold-auth`.
   Check the configuration with the new image before each recreate; see
   [Checking the configuration before a deploy](#checking-the-configuration-before-a-deploy).

### Protecting an app

Each app declares its roles in its Caddy snippet, and the gateway's admin pages
decide who holds them: domain groups, lists, named people, break-glass cards, a
network or guests. The scaffold renders the declarations into the app-roles
manifest (`.generated/caddy/app-roles.tsv`), which the gateway reads from
`APP_ROLES_FILE`; scaffold docs/07 "Protecting an app with roles" describes the
markers. Add one `import` line to the app's Caddy snippet, naming the app and
the role the path needs. The last argument is the app's upstream address. The
guard runs the auth gate and proxies to the upstream, so there is no separate
`reverse_proxy` line:

```caddyfile
# apps/dashboard/dashboard.caddy
# scaffold-app: dashboard
dashboard.{$DOMAIN} {
    import role "dashboard" "user" dashboard:3000
}
```

Each guarded site must also name the gateway its guard asks, with
`vars scaffold_gateway auth:8080` at the top of the site block. A server repo's
route renderer writes that line into every site, so an app snippet never
carries it. A hand-written Caddyfile must write it itself, or every guarded site
answers 502. The value must be a literal address, never one built from a
request placeholder.

The app reads identity from the `Remote-User` and `Remote-Email` request
headers, and the roles the person holds in that app from `Remote-Roles`, and
does its own per-feature authorization from them.

> **Trust model:** apps trust these headers because **only Caddy can reach
> them** — they publish no host ports, and Caddy strips any client-supplied
> `Remote-*` before injecting its own. Never expose a protected app directly,
> and never put two apps on one Docker network: on the scaffold's servers each
> app has its own `<app>_proxy` network shared only with Caddy, and the compose
> audit refuses a shared one. The single `caddy` network in `deploy/` is a
> shortened sample, not that layout.
>
> **The session cookie never reaches the app.** It's scoped to `.<domain>`, so
> the browser sends it to every app subdomain, and the gate would otherwise
> pass it through to the backend. Since the cookie is an estate-wide bearer
> credential (ended only by signing out on every device), an app that received it
> could replay it against every other app. Each guard therefore strips the
> session cookie from the upstream request automatically, under its name under
> TLS, `__Secure-vps_auth_session`, and its plain name `vps_auth_session` (via the
> `strip_auth_cookie` snippet folded into it), leaving the app's own cookies
> intact. Apps take identity from the `Remote-*` headers, never the cookie. If you
> hand-roll a guarded `reverse_proxy`, `import strip_auth_cookie` inside it; for a
> public route, import `strip_public` instead (below).

#### Per-app access

Any ordinary role in an app admits that app's User paths, and a path may need
one role in particular, with no hierarchy between roles. Put a guard inside a
`handle` block to give a path its own role:

```caddyfile
# scaffold-app: enquiries
# scaffold-roles: admin "Administrator"
enquiries.{$DOMAIN} {
    handle /admin* {
        import role "enquiries" "admin" enquiries:8080
    }
    handle {
        import role "enquiries" "user" enquiries:8080
    }
}
```

Guard summary (`<up>` is the app's upstream `host:port`, always the **last**
argument):

| Snippet | Grants access to |
|---|---|
| `import role "<app>" "<role>" <up>` | a person who holds the role in the app; `user`, and a role kept for cards, are also admitted by any ordinary role in the app |
| `import role_gate "<app>" "<role>"` | the same, for a site with no upstream, such as a static `file_server` |
| `import role_gate_person "<app>" "<role>"` | `role_gate` for a person signed in as themselves: never a network the role is given to, and never a break-glass card |
| `import role_redir "<app>" "<role>" "<url>"` | the same, for a site that only redirects |

The two static-site gates, `role_gate` and `role_gate_person`, also tell
the browser which kind of reader they let in, in a response header:
`X-Reader: person` for someone signed in as themselves (a guest included),
`network` for a request let in by a network with nobody named (and a
break-glass card answered in an app other than its own), and `card` for a
break-glass card in its own app. The gateway decides the value and sends it to
Caddy as `Remote-Reader`; every guard deletes a client's copy of either name.
The gates send `X-Reader` only when the gateway's value is one of those three,
so in front of an older gateway it is absent, which a site reads as unknown. A
static site reads it in its service worker to decide what it may keep on the
device. The header names nobody, but it does tell the browser how its request
was let in: a deliberate, minor disclosure.

`role_gate_person` sends the gateway `X-Auth-Require: person`, which every
guard deletes from the client first. With it, the gateway never admits a
request through a network, judges a signed-in person only by the roles they
hold themselves (never one the network they are inside holds), and sends a
break-glass card to the no-access page, which tells the holder to sign in. Use
it for pages that a shared computer nobody has signed in to must not show,
such as rosters or staff phone numbers. The gate opens only when the gateway
answers `Remote-Reader: person`, so in front of an older gateway it stays
shut. **Release order:** ship the gateway before any server's `auth.caddy`
uses `role_gate_person`.

When a person signs out, the gateway also sets `__Secure-vps_signed_out`
(`vps_signed_out` without TLS), a cookie on the shared cookie domain that holds only the time of the sign-out (Unix
seconds) and lasts 30 days. Unlike the gateway's other cookies it is not
HttpOnly, because a static site's own script reads it to delete the staff
pages it saved for offline use and its list of pages recently viewed. A
sign-out in that browser sets it at once. A session ended elsewhere, by an
administrator, by "Sign out on every device" on another device, or by the
removal of the passkey or card behind it, sets it with the time of the ending
the next time that browser is sent to sign in, as does a session the gateway
ends because the person no longer holds a role. A session that simply expires
never sets it, so the saved pages stay readable offline. Any host or script on
the cookie domain can set or overwrite it, so a site takes the latest of every
value it sees. Until 30 June 2027 the gateway also sets the mark under its old
name, `vps_signed_out`, for the sites that read only that name; a site should
read both names and take the latest. That date, like the session cookie's
below, must be at least the last server's pin of the release plus
`SESSION_MAX_AGE` plus 30 days, and is checked again at each pin.

An app may also keep a role for break-glass cards, so that a card can open a
few emergency pages without the rest of the app (see
[Break-the-glass QR codes](#break-the-glass-qr-codes)):

```caddyfile
# scaffold-app: warehouse
# scaffold-roles: emergency "Emergency"
# scaffold-card-roles: emergency
warehouse.{$DOMAIN} {
    handle /emergency* {
        import role "warehouse" "emergency" warehouse:8080
    }
    handle {
        import role "warehouse" "user" warehouse:8080
    }
}
```

Only a card can hold a role kept for cards. Every other role is ordinary. The
gateway decides each path by this ladder:

| The path is guarded by | It admits |
|---|---|
| `user` | anyone who holds an ordinary role in the app, and a card that holds `user` |
| a role kept for cards | a card that holds that role, and anyone who holds an ordinary role in the app |
| any other role | only those who hold that role |

A role kept for cards never stands in for another role, so a card that holds
one reaches only the paths that role guards. Staff, named people and a network
given `user` reach those paths as well.

The app and role must be declared in the manifest, and the guard's host must be
one of the app's hosts there; otherwise every request is refused. A guard that
names no app, such as a hand-rolled `forward_auth`, is refused as well: the
gateway sends every signed-in person to the "no access" page. A signed-in person
who holds no role in an app is **not** bounced to login (they *are*
authenticated); they see a "no access to this page" page with a sign-in link, and
their session is left intact, so the apps they can reach keep working.

Always use these snippets rather than hand-rolling the gate. Each one names its
app and role in `X-Auth-App` and `X-Auth-Role`, set with `header_up`, which
**replaces** any client-sent value, so a client cannot choose the app or role it
is judged by. Each guard also owns the `reverse_proxy` to the upstream and strips
the session cookie there (see the trust-model note above). The gate is written
out in full rather than as `forward_auth` because of one thing `forward_auth`
cannot do: when `/verify` renews the session it answers 2xx with a `Set-Cookie`,
and `forward_auth`'s `copy_headers` only copies into the upstream request, so
the renewed cookie would never reach the browser and every session would run
out at its original expiry. The gate adds the gateway's own cookie (matched by
name, under either name) to the response the browser receives, alongside any
cookie the app sets.

**Release order for the `__Secure-` session cookie.** Under TLS the session
cookie is `__Secure-vps_auth_session`. Each server's copy of `auth.caddy`
must match and strip that name, as `deploy/auth.caddy` does, before the
server takes a gateway release that sets it: otherwise the guards drop every
renewal, so sessions end at their first expiry, and pass the cookie to the
apps. The new lines also work with an older gateway, so ship them first. A
server's CI that runs `scripts/e2e.sh` against its copy fails until it has
them.

**Early hint and decline.** When a role is held only by domain groups, the
login page shows their domains ("This page is for `example.org` email
addresses"), and an address at none of them is declined *before* a code is
sent. When anyone else can hold the role, the page neither hints nor declines.
This is a courtesy, **not** the security boundary: the hint rides in the
(client-modifiable) login URL, and the authoritative check always happens at
`/verify`. Because anyone can write such a link, the page names only domains
that belong to a domain group, and drops anything else in the hint.

The renderer also writes `route-access.tsv` (`ROUTE_ACCESS_FILE`), each site's
paths that are open by design and the roles that guard the rest, which the
overview shows as a "who can reach what" table.

##### Guest sign-in for one app

Some apps are meant for people the department does not yet know, such as an
applicant portal. Give the app's User role to **Guests** on its admin page:

```caddyfile
apply.{$DOMAIN} { import role "apply" "user" apply:3000 }
```

A role held by guests opens guest sign-in on that app's hosts. When someone
signs in on the way to one of them and their address is not staff and holds no
app role, the gateway sends them a code as usual and, once they enter it, signs
them in as a **guest**. A sign-in that names no destination (a direct visit to
the sign-in page), or names any other page on the auth host, is decided as one
to `DEFAULT_REDIRECT`, so where that is not on a host open to guests (the apex,
say) a stranger cannot sign up from the bare sign-in page. A sign-in towards
Your sessions, Your passkeys, the sign-out page or the page that deletes a
guest's account is open to guests while any app gives guests a role, wherever
`DEFAULT_REDIRECT` points, so a guest who is asked to sign in again (to end a
session, sign out on every device, delete their account or add a passkey)
comes straight back. This gives nothing a guest could not get by signing in on
that app's host. Once no app gives guests a role, such a sign-in sends a
stranger no code. A member of staff,
an administrator or a member signs in with their usual role on such a host as
anywhere else. The review step on the app's page says that saving opens
sign-in on the app's hosts, and saving emails the other administrators.

A guest holds only the roles given to guests, and those given to a list an
admin has placed the guest in, never a staff-only list. A role held by guests is
the User role only, and a guest is never an admin and never sees the TOTP step.
A guest may add a passkey on their own phone, or on a computer under the
computer's rules, and has Your sessions; a guest's passkey is never admin grade
and signs in as a guest only where an emailed code would.

Guest sessions renew like ordinary ones, keeping their guest kind, but a guest
never receives the remember-me lifetime, which bounds how long an unwanted guest
holds a session that nobody has ended. If a guest reaches a page they cannot open,
the "no access" page tells them they are signed in as a guest and offers to sign
them out, so they can sign in again with an approved address. Guest visits
appear as `guest` in the admin access log. Taking guests off every app ends
every guest session at its next request.

The host check decides only where the gateway offers a guest sign-in; it is not
the boundary. The destination rides in the login URL, so anyone who can receive
mail can obtain a guest session once any app's role is held by guests. What
keeps guests contained is that only roles given to guests, or to a list a guest
is in, admit them. The auth host is never an app's host: the gateway refuses to
start with a manifest that names it.

Giving guests a role also gives effect to list memberships that were previously
inert. A membership for an address that is not staff used to do nothing,
because that address could never sign in. Once any app's role is held by
guests, the same address can sign in as a guest and hold every role given to
that list. Before giving guests a role, review the admin groups page, which
marks each member who is not staff, and remove any membership that should have
ended with the person's access. Removing a domain from a domain group does not
remove list memberships.

#### Mixing public and protected routes

Not every route needs a login. A webhook receiver, a health check, or a public
landing page can sit on the same host as a protected app. Give the public paths
a plain `reverse_proxy` (no guard), mark them as open by design for the
renderer, and let a fallback `handle` protect the rest:

```caddyfile
app.{$DOMAIN} {
    # Public: no login, no session (e.g. a webhook receiver and health check).
    @public path /webhooks/* /healthz
    handle @public {
        # scaffold-lint: open-path -- /webhooks/* /healthz: the sender signs each webhook delivery
        reverse_proxy app:3000 {
            import strip_public   # no login, but strip the cookie and forged identity
        }
    }
    # Everything else needs the app's User role.
    handle {
        import role "app" "user" app:3000
    }
}
```

A fully public app is just a host with no guard at all:
`public.{$DOMAIN} { reverse_proxy public:3000 { import strip_public } }`.

> **Strip the cookie and forged identity on public routes too.** The session
> cookie is scoped to `.<domain>`, so the browser sends it to **every** subdomain
> and every path — public ones included. A guard strips it automatically, but a
> plain `reverse_proxy` does not, so a public backend would receive the
> estate-wide bearer token that protected routes carefully withhold. A public
> route also has no guard to remove the `Remote-*` headers a client sends, so an
> app that reads `Remote-User` anywhere (a mixed host whose webhook path shares
> the app's middleware) would believe a forged identity there. `import
> strip_public` inside any public backend's `reverse_proxy` removes both. It only
> scrubs the request Caddy forwards upstream — it sends nothing to the browser, so
> it does **not** log the user out. Never use it inside a guard, where the
> `Remote-*` headers are the gateway's own; there, `strip_auth_cookie` is the
> right snippet.

## Configuration

All settings come from the environment; see [`deploy/.env.example`](deploy/.env.example)
for the annotated list. Key ones:

| Variable | Purpose |
|---|---|
| `AUTH_PUBLIC_URL` | Base URL of the `auth.<domain>` site |
| `ADMIN_EMAILS` | CSV of explicit admin addresses. Required |
| `APP_ROLES_FILE` | The scaffold-rendered app-roles manifest. Required; see [Who is staff](#who-is-staff) |
| `SESSION_SECRET` | 32+ random bytes (`openssl rand -hex 32`) |
| `DATA_ENCRYPTION_KEY` | Required. The key that seals the secrets kept at rest, 32 bytes in hex (`openssl rand -hex 32`). A gateway that ran without it seals its stored secrets again with it at the first start that has it |
| `DATA_ENCRYPTION_KEY_PREVIOUS` | Set only while `DATA_ENCRYPTION_KEY` is being replaced: the key being replaced. See [Rotating the data key](#rotating-the-data-key) |
| `COOKIE_DOMAIN` | Leading-dot domain for the shared session cookie. Unset, it is `.` followed by `DOMAIN`, and the start log and `-check-config` name that domain |
| `SESSION_TTL` | Inactivity timeout of a session (default `1h`) |
| `SESSION_RENEW_AFTER` | How long a session in use runs before it renews (default `30m`); must be less than `SESSION_TTL` |
| `SESSION_REMEMBER_TTL` | Inactivity timeout when "Keep me signed in" is ticked (default `24h`) |
| `SESSION_MAX_AGE` | The longest a session lasts from sign-in (default: the longer of `SESSION_REMEMBER_TTL` and 7 days) |
| `EMAIL_BACKEND` | `smtp` \| `resend` \| `log` (`log` is dev-only; refused unless `COOKIE_INSECURE=true`) |
| `TOTP_ENABLED` | Admin TOTP at the admin door; required, because `ADMIN_EMAILS` always names an administrator |
| `TOTP_SETUP_CODE` | One-time code for the first administrator's authenticator (at least 128 bits: 32 or more hex characters, `openssl rand -hex 16`); accepted only while no administrator has one; see [Admin two-factor](#admin-two-factor) |
| `PASSKEYS_ENABLED` | Offer passkey sign-in on phones (off by default); see [Passkeys](#passkeys-optional) |
| `DISPLAY_TIMEZONE` | IANA name for admin-UI timestamps (e.g. `Australia/Melbourne`); empty = UTC |
| `MEMBER_READERS_FILE` | The scaffold-rendered list of the groups each app may read (`.generated/caddy/member-readers.tsv`, mounted read-only at `/etc/vps-auth/member-readers.tsv`); see [Group members for apps](#group-members-for-apps) |
| `MEMBER_READER_TOKEN_<APP>` | Each reading app's own bearer token, from `openssl rand -hex 32` |
| `MEMBER_READER_TOKEN_<APP>_NEXT` | Set only while an app's token is being replaced: the token the app moves to. See [Rotating a reader's token](#rotating-a-readers-token) |
| `AUTH_SIGNING_KEY` | Optional. The Ed25519 seed, 32 bytes in hex, that signs `Remote-Assertion`; make one with `-gen-signing-key`. See [Signed identity for apps](#signed-identity-for-apps) |
| `AUTH_SIGNING_KEYS_FILE` | Optional. The published public-key set (`signing-keys.pub`). When it is set, the gateway refuses to start unless `AUTH_SIGNING_KEY` is set and the file lists its key |
| `ACCESS_REVIEW_UNUSED` | Optional. The number of days, from 30 to 365, after which a role given to one person that the person has not used is removed; 180 when unset, and `off` removes nothing. See [Unused roles](#unused-roles) |
| `ACCESS_REVIEW_NOTICE` | Optional. How many days before the removal the person is emailed; 14 when unset, and at most half of `ACCESS_REVIEW_UNUSED` |
| `LOG_DECISIONS` | Optional. `all` writes one line to the process log for every `/verify` decision; unset, the log records refusals within an allowance and the access log records admissions by the hour. See [The process log](#the-process-log) |
| `GUARD_CONTRACT` | Temporary. `warn` (the default in this release) or `enforce`: whether `-check-config` passes with a warning, or fails, when the manifest's guard contract is missing or older than the gateway needs. Any other value is logged as an error and read as `warn`. See [The guard contract](#the-guard-contract) |
| `RESTORE_GUARD_DIR` | A directory on a volume of its own that the backups leave out, where the gateway keeps its restore guard and its record of removals; see [Backups and restores](#backups-and-restores) |
| `DOMAIN` | The server domain (provided by the server `.env`) |

The gateway refuses to start without `ADMIN_EMAILS` or `APP_ROLES_FILE`, with
`TOTP_ENABLED` off, and
when the manifest cannot be read, declares no app, or gives an app the auth
host. The manifest is read only at start.
The gateway no longer reads `ALLOWED_EMAIL_DOMAINS` or
`OPEN_REGISTRATION_HOSTS`, and ignores either setting if it is still present.

#### The process log

The gateway writes its log to standard error as JSON, one record a line, with
`time` (RFC 3339 in UTC), `level`, `msg` and the record's own attributes. A
recovered panic's `msg` begins `panic in <task>, recovered: `, and a refused
request's begins `refused (<kind>): `.

With `LOG_DECISIONS=all`, every `/verify` decision is logged as a record whose
`msg` is `decision`, with `decision` (`allow` or `deny`), `app`, `role`,
`reader` (`person`, `member`, `guest`, `card` or `anonymous`), `subject` (a
keyed hash of the address or card, a pseudonym that other records can link
to the address), `reason` and `client`.
At full load a server makes tens of thousands of decisions a second, about
200 bytes each, so turn it on only where the journal can take that volume.

#### Checking the configuration before a deploy

A setting the gateway refuses stops it at start, and nobody can sign in until
the setting is fixed. Run `-check-config` with the new image before you
recreate the container, and recreate it only if the check passes:

```bash
docker compose pull auth
docker compose run --rm --no-deps auth -check-config && docker compose up -d auth
```

`docker compose run` gives the check the service's environment, volumes and
user, so the manifest and the database are where a start would find them. The
check prints `configuration OK` and exits 0, or prints each problem on stderr
and exits 1. Without Compose, pass the same environment and mounts:

```bash
docker run --rm --env-file apps/auth/.env -e DOMAIN=example.org \
  -v "$PWD/.generated/caddy/app-roles.tsv:/etc/vps-auth/app-roles.tsv:ro" \
  -v <project>_auth_data:/data:ro \
  ghcr.io/uppertoe/vps-scaffold-auth:<tag> -check-config
```

The check makes every refusal a start makes before it serves: every setting
`config.Load` reads, including `NETWORK_RANGES`, the member readers and the
refusal of `ADMIN_EMAILS` without `TOTP_ENABLED`; the at-rest key; the
app-roles manifest; the database's schema version; and the check of the
stored secrets against the at-rest keys. The check also prints one line on
how many stored secrets open with each key, and a warning for each one that
a start would log. A manifest line that a
start would skip is a problem here, although a start only logs it. The check
reads the database read-only, and only when the file exists. It never
listens, never takes the database lock, never writes the database and never
sends mail, so it is safe to run beside the gateway that is serving.

The check also compares the manifest's guard contract with the one the
gateway needs; see [The guard contract](#the-guard-contract).

The check does not resolve `auth-members`, because that name exists only on
the gateway's own members networks, and a start that cannot resolve it logs
the problem and carries on.
`config.Load` stops at its first problem, so a second bad setting is reported
once the first is fixed; the manifest is still checked alongside it.

#### The deploy check's smoke session

After a deploy, the platform's hook can check the chain in front of an app
with a session that holds no role. Run the command inside the running
gateway's container:

```bash
docker compose exec -T auth /app -smoke-session
```

The command prints one line of JSON with the session cookie's name, its
value, its expiry and the gateway's public address:

```json
{"cookie":"__Secure-vps_auth_session","value":"…","expires":"2026-12-07T09:02:00Z","public_url":"https://auth.example.org"}
```

The session lasts two minutes, is never renewed, and is refused at every
guard. Only a process inside the gateway's container can make one, and a new
one replaces the last. The value is a secret until it expires, so the hook
should not log it. The command exits 1, with one line on stderr, when the
gateway does not answer or does not make the session. A gateway older than
the command does not know the flag and exits 2, and the hook can then skip
the session's probe.

The hook then sends two requests through Caddy on the server, without
following redirects:

| Request | Expected answer |
|---|---|
| `GET {public_url}/login`, with no cookie | 200 |
| `GET` a guarded path of the app, with the cookie | 302, with `Location` beginning `{public_url}/denied?` |

Any other answer to the second request points to the part that failed. A
redirect to `/login` means the gateway that the guard asked did not find the
session; a 503 means the gateway cannot read its role data; a 502 or 504
means the guard cannot reach a gateway; and a 200 means the path is not
guarded. The check does not show that the app serves its pages, because a
refused request never reaches the app.

#### The guard contract

The guard snippets in `apps/auth/auth.caddy` are copied by hand from
[`deploy/auth.caddy`](deploy/auth.caddy), and the gateway relies on them
exactly as written. The guard contract numbers the exact text of the named
guard, gate and helper snippets: `role`, `role_gate`, `role_gate_person`,
`role_redir`, `auth_gate_role`, `auth_gate_static`, `auth_gate_person`,
`strip_client_identity`, `strip_auth_cookie`, `strip_public` and
`uncacheable_gated`. It also holds every auth host's site block to its security
lines: the break-glass and invitation links kept out of the access log, the
404 for `/verify` and `/healthz`, and the overwrite of `X-Forwarded-For` in
the site's one `reverse_proxy`, each exactly once and where it takes effect.
A catalogue may not use backticks, heredocs, or environment placeholders
(`{$...}`) anywhere but in a site address, comments included, because Caddy
would then read other lines than the check does. The guard contract is a separate number from the
[app identity contract](security/app-identity-contract.md).

Each version's snippets are in `internal/guardcontract/versions/N.caddy`,
which the gateway embeds. The catalogues here declare version 3
([`versions/3.caddy`](internal/guardcontract/versions/3.caddy)): version 1
([`versions/1.caddy`](internal/guardcontract/versions/1.caddy)) with every
strip also deleting a client's `Remote-Assertion-ML-DSA-87`, `Remote-Team`,
`Remote-Tenant` and every header whose name holds an underscore or a dot, and
every gate copying the gateway's `Remote-Assertion-ML-DSA-87`. A server's copy of each named snippet must be
identical to that text, apart from comments, blank lines and spacing, so that
copying `deploy/auth.caddy` whole is the way to keep it. A server's own
additions, such as a snippet that serves icons without sign-in, belong in
snippets with other names, which the contract leaves alone. Row G92 of the
[security assumptions](docs/security-assumptions.md) records the rules.

Two checks hold a catalogue to its contract, and they look at different
things:

- `-check-guards FILE` checks the catalogue itself. It reads the version on
  the first line and compares every snippet of that version, and the auth
  host's security lines, with the text this gateway embeds. It needs no
  settings, reads only the file, prints each difference with a line diff, and
  exits 1 on any problem:

  ```bash
  docker run --rm -v "$PWD/apps/auth/auth.caddy:/c:ro" ghcr.io/uppertoe/vps-scaffold-auth:<tag> -check-guards /c
  ```

- `-check-config` sees only the number the renderer copies into the manifest,
  so it compares the declared version with the one the gateway needs, but
  cannot tell whether the catalogue's content still matches that number.

A server's copy is therefore held to the contract only where the platform
runs `-check-guards` with the new image, in the server's CI and in the check
before each deploy. In this repository, `caddy_contract_test.go` runs the
same check on every catalogue shipped here.

The catalogue declares its version on its first line, `# guard-contract: 3`.
The gateway reads the number from the manifest's `@contract<TAB>3` line, and
`-check-config` compares it with the version the gateway needs. When the
manifest declares none or an older one, the check prints:

```
warning: guard contract: the manifest declares no guard contract and this gateway needs 1; copy deploy/auth.caddy from the gateway release into apps/auth/auth.caddy and render again; under GUARD_CONTRACT=enforce this check fails
```

Under `GUARD_CONTRACT=warn`, the default in this release, the check still
passes. Under `enforce` the same line is a problem and the check exits 1. A
start never refuses for this: it logs the line once as a warning and serves.
A value of `GUARD_CONTRACT` other than `warn` or `enforce` is logged as an
error and read as `warn`. No visitor is ever refused because of the guard
contract.

**What is not in place yet.** Enforcement takes effect only once three
pieces of platform work are done, and none is done today:

- the scaffold's renderer writes `@contract` into the manifest from the
  catalogue's marker;
- each server's deploy runs `-check-config` with the new image before it
  recreates the container, and stops when the check fails;
- each server's CI and pre-deploy check run `-check-guards` on
  `apps/auth/auth.caddy` with the new image, and stop when it fails.

Until these are in place, nothing stops a deploy for the guard contract, even
under `enforce`. Both checks are available to an operator who runs them by
hand, as described above.

**Upgrading: the order matters.** A gateway older than this release does not
know `@contract`. Its `-check-config` reports the line as one it would skip
(`unknown keyword "@contract"`) and exits 1. A server must therefore pin this
release, or a later one, before it renders a manifest with `@contract`. The
pin, the new catalogue and the new manifest may land in the same pull
request. The order is:

1. Release this gateway. `GUARD_CONTRACT` defaults to `warn`, so a server
   still on the old catalogue deploys with a warning.
2. Release the scaffold change that writes `@contract`, and make each
   server's deploy run `-check-config`.
3. On each server, in batches that start with the least-used server, pin
   this release, copy `deploy/auth.caddy` into `apps/auth/auth.caddy` and
   render with that scaffold.
4. Once every server's check prints no guard contract warning, a later
   release makes `enforce` the default, and the release after that removes
   the setting (see [security/defaults.md](security/defaults.md#settings-in-transition)).

**Rolling back by pin.** An older gateway starts and serves normally with
`@contract` in its manifest, and only logs the line as one it skips. Only its
`-check-config` objects. To roll a server back to an older gateway, either
deploy the older pin without running the check, or revert the server pull
request that added the pin, the catalogue and the manifest together.

A later version of the guard contract follows the same order: every server's
catalogue declares the new version before a gateway release requires it.

**Version 2.** This release ships guard contract 2 and still needs only 1,
so a server on version 1 deploys as before. Two things change for a server
that has not yet copied version 2:

- its e2e run with `E2E_AUTH_CADDY` fails until its catalogue takes version
  2, because the suite now sends `Remote_User`, `Remote.User` and the other
  underscore and dot spellings, and the ML-DSA-87 header, on every route, and
  requires that no app receives them;
- the gateway refuses `AUTH_SIGNING_KEY_ML_DSA_87` unless the manifest
  declares guard contract 2, since a version 1 catalogue would pass a
  client's `Remote-Assertion-ML-DSA-87` to the apps.

Version 2 deletes every request header whose name holds an underscore or a
dot, on every guarded and public route: CGI and WSGI servers read
`Remote_User` as `Remote-User`, and PHP folds `Remote.User` the same way.
Caddy 2.11 already drops such headers before any route runs, unless a server
lists them in `expected_underscore_headers` or `expected_dot_headers`; the
strips in version 2 are a second layer that holds when a server does, or runs
an older Caddy. An app that reads a client's header spelt with an underscore
or a dot must be given a hyphenated name instead.

**Version 3.** This release ships guard contract 3 and still needs only 1, so a
server on version 1 or 2 deploys as before. Version 3 changes one thing: both
strips also delete a client's `Remote-Team`, the header an app that opts in to
teams is sent, beside the `Remote-Tenant` that version 2 already deleted. The
gateway sends no such header today, and no app opts in, so a server on version
2 is not exposed in the meantime, but it should take version 3 before one does.

#### Rotating the data key

`DATA_ENCRYPTION_KEY` seals the administrators' authenticator secrets and the
cards' codes. To replace it, take these steps in order:

1. Set `DATA_ENCRYPTION_KEY_PREVIOUS` to the current key, and set
   `DATA_ENCRYPTION_KEY` to a new key from `openssl rand -hex 32`.
2. Run `-check-config`. It should report the number of stored secrets that open
   only with `DATA_ENCRYPTION_KEY_PREVIOUS`, and warn that the next start will
   re-seal them under a key that opens none of them today. Check that the new
   key is the one recorded in the server's secrets.
3. Recreate the gateway. Before it serves, the gateway seals those secrets
   again with the new key, all in one transaction, and logs
   `secrets: N stored secrets (…) were sealed with DATA_ENCRYPTION_KEY_PREVIOUS
   and have been sealed again with DATA_ENCRYPTION_KEY`, with counts by table
   and never a value.
4. Remove `DATA_ENCRYPTION_KEY_PREVIOUS` at the next deploy. Until then, each
   start logs that no stored secret needs it.

Nobody is signed out, and every authenticator and card keeps working. The
re-seal changes the key that wraps each secret, not the secret itself. If the
start stops part-way, nothing has been written, and the next start does the
whole re-seal again. Once the re-seal has finished, the gateway no longer
opens anything with the previous key. A backup taken before the rotation
stays readable with the old key, so keep the old key for as long as such
backups are kept. To restore one, set the old key as
`DATA_ENCRYPTION_KEY_PREVIOUS` again.

The gateway keeps a key check: a fixed text sealed with the key it last ran
with. At each start, and in `-check-config`, the key check decides whether the
keys are right. If it opens with `DATA_ENCRYPTION_KEY`, the gateway starts.
If it opens only with `DATA_ENCRYPTION_KEY_PREVIOUS`, a rotation is under way,
and the gateway seals the key check again with the new key along with the
secrets. If it opens with neither, the gateway refuses to start and names the
settings to check. On a database restored from a backup taken before a
rotation, set the key that backup was sealed with as
`DATA_ENCRYPTION_KEY_PREVIOUS`, and the next start seals it again.

The first start after the upgrade that adds the key check makes one with
`DATA_ENCRYPTION_KEY`, provided that some stored secret opens with
`DATA_ENCRYPTION_KEY` or `DATA_ENCRYPTION_KEY_PREVIOUS`, or that none is
stored. If secrets are stored and not one opens with either key, the key is
wrong, and the gateway refuses to start. The gateway also refuses a
`DATA_ENCRYPTION_KEY_PREVIOUS` equal to `DATA_ENCRYPTION_KEY`.

A stored secret that opens with no key, or is held in clear, never stops the
gateway. Each start logs it by table and column with a count, and it is
refused where it is used. No message carries a key or a value. The check
passes over expired pending secrets and withdrawn cards, which are never
opened again.

Rotating the key is enough when the key was exposed alone. If the key was
exposed together with the database or a backup, the secrets themselves are
known, so after the rotation every administrator must set up a new
authenticator and every card must be replaced.

If the key the secrets were sealed with has been lost, those secrets cannot be
recovered, and the authenticators and cards they belong to must be set up
again. To start without them, take these steps with the gateway stopped:

1. Delete the key check with `DELETE FROM key_check;`.
2. Start the gateway. It refuses with `there is no key check yet, and none of
   the N sealed values (…)`, naming each table and column.
3. Delete the rows in those columns: `DELETE FROM totp_secrets;`,
   `DELETE FROM totp_pending;` or `DELETE FROM break_glass_codes WHERE status = 'active';`,
   as named.
4. Start the gateway, which makes a new key check, then set up those
   authenticators and cards again.

If both keys are known to be right but the start is still refused, the key
check may be damaged. With the gateway stopped, delete it with
`DELETE FROM key_check;` and start again. The gateway makes a new one from the
secrets that open, and nothing is lost.

A release from before key rotation ignores `DATA_ENCRYPTION_KEY_PREVIOUS`, so
the first start with the new key must be on a release that has it. Once the
re-seal has finished, an earlier release opens every stored secret with the
new key, so a rollback by pin keeps working as long as the settings keep the
new key.

#### Backups and restores

Back up the database volume (`/data`), and never the restore guard's volume
(`/guard`, set as `RESTORE_GUARD_DIR`). The reference compose file mounts
both.

A backup holds whatever had not yet been revoked when it was taken, so a
restore would bring back sessions that were signed out, passkeys, cards and
authenticators that were removed, roles and list memberships that were taken
away, and codes and invitations that were used. To prevent this, the gateway
keeps a generation both in the database and in the guard's volume, and moves
it on every minute and after every removal. When the database is behind the
guard, carries another guard, or has a guard that the volume lacks, the
gateway treats it as restored at its next start, before it serves anything.
It then signs everyone out, cancels every code, passkey sign-in and open
invitation, repeats the removals made since the backup from the record it
keeps in the guard's volume, and emails the administrators. An outage of any
length, a restart and a fresh install are not treated as restores.

When the platform restores the gateway, it stops the gateway, restores the
volume, runs `-after-restore`, and starts the gateway again:

```sh
docker compose stop auth
# restore /data from the backup
docker compose run --rm --no-deps auth -after-restore
docker compose up -d auth
```

`-after-restore` marks the database, so that the next start treats it as
restored whatever the guard's volume holds. A restore found without it is
answered in the same way.

The record of removals is kept in the `ledger` directory of the guard's
volume, each line sealed with `DATA_ENCRYPTION_KEY`, and the platform copies
that directory, and only that directory, off the server with its logs. Each
line shows only a random lineage, a number, a generation and a time; the
gateway refuses a line it did not seal. Each removal is written as an intent
before it is made, and voided if it fails, under a lock that the gateway and
any command beside it share. A removal is never held back by its record: if
the record cannot be written, the removal is made all the same, logged at
ERROR, and the record is marked incomplete, so that a restore of a backup from
before then reports it as partial and `-check-revocations` says so. The lines of a lineage are numbered without a gap, so a copy
missing a line is reported as reaching only to the line before it. During a
rotation of `DATA_ENCRYPTION_KEY`, the start seals the record again under the
new key before it retires the old one. The gateway also writes a checkpoint there at each
start and every hour, so that a copy says how far it reaches.

After a host is rebuilt, its guard's volume starts empty. The platform puts
the newest copy of `ledger/revocations.jsonl` back into it before the gateway
starts on the restored database, and runs `-after-restore`. The gateway then
signs everyone out, repeats the removals the copy holds from the backup on,
and tells the administrators how far the copy reached, so that they can repeat
any removal made after then. Without the copy, the email asks them to repeat
every removal made since the backup.

`RESTORE_GUARD_DIR` must be a mount point of its own, after any symbolic
link is followed. The gateway refuses a directory that is not, logs the
refusal at ERROR every hour, and relies on `-after-restore` alone, because a
directory in the container's own layer is emptied by every recreate. A
gateway installed without containers needs a dedicated mount, such as a small
file system or a bind mount, for its guard. `-check-config` reports such a directory, or an
unreadable guard, as a problem.

The detection has these limits:

- Restore the whole `/data` volume, or delete `auth.db-wal` and
  `auth.db-shm` along with the database, so that a write-ahead log from after
  the backup is not applied to it.
- A database swapped in by renaming the file while the gateway runs is not
  seen by the running gateway, which keeps its open file, and is found at the
  next start.
- A backup taken in the same generation as the restore is not told apart from
  the live database: nothing was revoked between them, since every removal
  and every minute moves the generation, but a crash in the minute before the
  restore, with no removal since the backup, leaves only `-after-restore` to
  find it.
- A guard volume restored together with the database cannot be told apart
  from the live pair, except by `-after-restore`.

`-check-revocations` reports, without writing anything, whether a restore is
pending and whether every removal the gateway has recorded holds in the
database. It prints counts and times only, and exits 1 if not, so a restore
drill can run it once the gateway has started:

```sh
docker compose run --rm --no-deps auth -check-revocations
```

#### Who is staff

Staff are the administrators in `ADMIN_EMAILS` and every address at a domain of
a domain group that holds at least one app role the manifest declares. A domain
group that holds no role admits nobody, and the sign-in page does not name its
domains. Staff sign in as staff, feeds and the members endpoint keep them, and
the staff-only lists are kept in their sessions. Anyone else signs in as a
member when they hold a role through a list, by name or by an invitation, or as
a guest on the host of an app whose User role is held by guests. Giving a domain
group its first role lets everyone at its domains sign in, and they reach the
apps where the group holds a role, and no other. Taking the group's last role
away, or removing a domain, signs those people out at their next request, or
makes them members if they still hold a role. If the gateway has not been able
to read its domain groups since it started, it answers sign-in and session
checks with a 503 and ends no session until it can. At start, the gateway logs
who can sign in and where guests may.

#### Address form

A domain group can say what form its people's personal addresses take. The
setting is on the group's page, under **Address form**, and offers **No
check**, the default, and **firstname.lastname**: two or more name parts separated
by dots, where a part is letters and may hold a hyphen or an apostrophe, as in
`mary-jane.o'brien`, and the last part may end in a number, as in
`john.smith2` for a second person of the same name. The forms are a fixed list, so an administrator never
writes a pattern; a new form is one entry in `internal/server/address_form.go`.

Lists such as a department's rosters hold people by their personal address. A
person who signs in with an alias at the same domain, such as
`smithteam@example.org`, is staff but on none of their lists, so they hold
fewer roles. When an address at a staff domain is not in the form its domain
group expects, the code page (in each state it is shown in) and the signed-in
page say "Some Example Health apps need your firstname.lastname@example.org address. Sign
in again with that address for full access.", naming the group's organisation
name, or the domain alone when it has none. The link opens the sign-in page
with the same destination; signing in there replaces the session in that
browser. The sign-in goes ahead as before, and the notice changes
nobody's access. The notice depends only on the typed address and the
setting of its domain, never on whether the address is on a list or was sent
a code. Only a domain group that holds a role counts: the form and the
organisation name of a group that holds no role are never shown, even on a
domain another group's role makes staff. When several domain groups that hold
a role have a domain, the oldest with a form set decides, with its
organisation name, and a group with No check never overrides another's form.
Each change is recorded in the admin audit and emailed to the other
administrators. An organisation name loses control characters and Unicode
format characters, such as bidi overrides, when it is saved.

**Upgrading from `ALLOWED_EMAIL_DOMAINS`.** A staff session that began before
this release first ran on the server, and whose address is no longer staff and
holds no role through a list or by name, becomes a guest session at its next
request while some app's role is held by guests, instead of ending. This keeps
the users of an app open to anyone signed in when its server drops
`ALLOWED_EMAIL_DOMAINS=*`. The rule
applies only to sessions from before the release, so it lapses with them, and
is to be removed after 1 March 2027. If a restart's manifest loses an app
that the previous start declared and that guests hold a role in, guest
sessions are kept and answered 503 until the app is declared again or the
gateway starts again, since that is more likely a mistake than a decision.

### Passkeys (optional)

Set `PASSKEYS_ENABLED=true` to let people sign in on their phones with a
passkey instead of an emailed code. After an emailed code on a phone, the
gateway offers to add one; `/passkeys` lists and removes a person's passkeys,
and an administrator removes all of one person's passkeys from the access
page. On a computer, `/passkeys?add=computer` adds a passkey held by the
computer (Touch ID, Windows Hello) only when the person asks, and a
registration the browser reports as held elsewhere (`hybrid`, a security key,
no `internal` transport) is refused. A computer whose client address is in
`NETWORK_RANGES` cannot add one, checked when the challenge is minted and
when the registration is posted; phones there are unchanged. Only a computer
marked by the `__Host-vps_auth_pk_here` cookie (unprefixed only with
`COOKIE_INSECURE`), set when it adds or uses a passkey, is asked for a passkey
at sign-in, only for those passkeys, and only by the button, never in the
email field. Passkeys are bound to the auth host (the relying-party ID is the host of
`AUTH_PUBLIC_URL`), accept only ES256 with user verification and no
attestation. Interlock requires user verification, so a security key without
a PIN or biometric cannot be registered as a passkey, and its owner signs in
with emailed codes instead. The verifier is `internal/passkey`; its one dependency is
fxamacker/cbor, which decodes the credential's COSE key.

- Adding a passkey needs an emailed-code sign-in within the last 15 minutes
  (a passkey sign-in never counts); an administrator also needs a recent
  second step, or an authenticator code entered first. The admin door offers
  a passkey straight after the code: on a phone while the account holds no
  admin passkey, and on a computer while that computer holds none of the
  account's (`adminPasskeysHere`) and its address is not in `NETWORK_RANGES`,
  behind the same warning and under the same computer rules.
- An administrator's passkey, added that way with `TOTP_ENABLED=true`, is the
  second step at sign-in and at the admin door. One added before its owner
  became an administrator, or while TOTP was off, is not; after the code at
  the admin door, the door offers a new one, which replaces it on the phone.
- A session started with a passkey ends at once, everywhere, when the
  passkey is removed.
- The account holder is emailed whenever a passkey is added.
- This is the only setting that adds a script to the sign-in pages:
  `/passkey.js`, allowed by its exact address in `script-src` on the pages
  that run a ceremony and nowhere else.

### Admin two-factor

Magic codes inherit the security of the user's inbox, so the admin tier needs
TOTP: set `TOTP_ENABLED=true`. With it off, an emailed code alone would open
the admin pages, so the gateway refuses to start. Signing in never asks
for it: an admin signs in like anyone else and holds ordinary `user` groups. The
admin door (`/totp`) asks for a 6-digit authenticator code, or an admin passkey,
when an admin opens `/admin` or a route whose `groups=` names `admin`; only then
does the session carry the `admin` group. The second step lasts 12 hours
(`adminStepMaxAge`), after which `admin` leaves the apps' headers at the next
request and the door asks again. Removing an address from `ADMIN_EMAILS` also
drops `admin` at the next request.

**Enabling TOTP re-challenges existing admin sessions.** Admin sessions minted
before TOTP was turned on carry no second step, so at their next request they
lose the `admin` group (at `/verify` and the `/admin` UI) and keep their `user`
access; the admin door restores it. The switch can't be bypassed by riding a
pre-existing cookie. **Set up the first administrator's authenticator before
you rely on `TOTP_ENABLED`**: once it is on, an administrator with no
authenticator reaches the admin pages only by setting one up at the door.

**Authenticators are set up at the admin door, never from the inbox alone.**
A login only proves control of the inbox, so the door never sets up a second
factor on the strength of an email sign-in. It asks for a setup code that
reached the administrator some other way, and no administrator ever sees
another's secret:

- **Other administrators.** An administrator who holds the admin tier opens
  **`/admin/totp`** (Admin 2FA) and creates a setup code for an address in
  `ADMIN_EMAILS` that has no authenticator. The code is 26 characters, shown
  once, works once and only for that address, and lasts 24 hours; only its
  SHA-256 hash is stored, and a new code for the same address replaces the
  old one. Give it to the person in person or by phone, never by email. They
  sign in by email as usual; at the admin door they enter the code and are
  shown their own QR code and setup key.
- **The first administrator.** Set `TOTP_SETUP_CODE` in the gateway's sops
  env (`openssl rand -hex 16`; at least 128 bits, so 32 or more hex
  characters, or 39 decimal digits, with at least 10 distinct characters). The door accepts it from any address in `ADMIN_EMAILS`,
  after an email sign-in, only while no address in `ADMIN_EMAILS` has an
  authenticator, and only once: its hash is recorded as spent as soon as any
  administrator has an authenticator (at start-up, and whenever one is
  saved), so the same value is refused even while it is still set, and even
  if every authenticator is later removed. The gateway logs a warning at start-up while it is set and
  will not be accepted; remove it then.
- **Confirm before saving.** The new secret is kept sealed on the server,
  against that session only, for 15 minutes, and never in a cookie or an
  address. It is saved only when the person enters a right code from it,
  through the usual per-account cap and replay guard; that code is their
  second step, so they go straight on to the admin pages. Saving it spends
  the setup code in the same transaction. Until then the session holds no
  admin tier.
- **Replacing your own.** An administrator holding the admin tier can set up
  a new authenticator from Admin 2FA, with the same confirm-before-save. The
  tier alone is not enough: with an authenticator, they first enter a code
  from it; without one, they must have signed in by emailed code within the
  last 15 minutes (and, with TOTP on, hold a current step), as for adding a
  passkey. Once it is saved, every other
  session of theirs that has passed the admin step ends (a session does not
  record whether it passed by authenticator or passkey, so all of them do);
  the current session carries on with the new code as its step, and sessions
  that never passed the step are left alone, since they hold no admin tier.
- **Removing one.** Remove on Admin 2FA deletes an administrator's
  authenticator and ends every session of theirs; they then need a new setup
  code.

Every setup code, enrolment, replacement and removal is recorded in the admin
audit and emailed to the other administrators, and the person whose
authenticator was set up is emailed too. Setup codes are capped per address
and per network like authenticator codes.

For emergencies only, the CLI still works in the same container and
environment as the server (so it shares the at-rest encryption key): `docker
compose exec auth /app -totp-enroll you@example.com` prints a new secret once,
and `-totp-remove you@example.com` deletes one. Nothing requires it.

**Strongly recommended when using the admin UI** (below): the admin UI can mint
instant-grant break-glass credentials, so the admin tier should carry a second
factor.

### Signing out

`GET /logout` on the auth host shows a confirmation; `POST /logout` ends the
session for every app on the domain, on the gateway as well as in the browser. An app's "Sign out" link may add
`?rd=<https URL on the domain>`; it is validated like the login page's `rd`,
carried through the confirmation form, and handed to the login page, so the
person returns to that app's sign-in rather than the bare login page.

The confirmation page also offers **"Sign out on every device"**, which ends
every session the person has, here and elsewhere, including one someone else
may hold. The admin **Sessions** page lists every live session (the person, its
kind, when it signed in and was last seen, and the browser), and signs out one
session, one person on every device, or everyone but the administrator doing
it. Each is confirmed on the page, recorded in the admin audit and emailed to
the other administrators.

A person's own **Your sessions** page (`/sessions`, linked from the welcome
page and the passkeys page) lists their sessions with the same facts and marks
this browser. It signs out one other session, or every session but this
browser's, which carries on under a new cookie so that a copy of the old one
ends too. Each is confirmed on the page, recorded in the sign-in audit and
emailed to the person. Ending a session there, signing out on every device and
a guest deleting their account each need a sign-in, by emailed code or
passkey, within the last 15 minutes; otherwise the person is sent to sign in
again and comes back to the confirmation. Signing out on every device without
such a sign-in signs out this browser first. Signing out this browser alone
needs nothing more. A guest has the page too; a break-glass card's session has
none. A session also ends at once when:

- the person's administrator authenticator is replaced or removed;
- the passkey it was started with is removed;
- the break-glass card that granted it is revoked or re-minted;
- `SESSION_MAX_AGE` has passed since the person signed in (default: the longer
  of `SESSION_REMEMBER_TTL` and 7 days; it may not be shorter than
  `SESSION_REMEMBER_TTL`), however often the session has renewed.

Ending a session deletes its row. The rows are held in memory and written
through to SQLite, so a request finds its session without a query, and the
database being briefly unavailable leaves existing sessions working. This
needs one gateway process per database, which the gateway enforces. Expired
rows are deleted at most once an hour, and the last-seen time is written at
most every five minutes.

**Upgrading from signed-cookie sessions signs nobody out.** A valid cookie from
an earlier release is checked as before (including any "sign out on every
device", removed passkey or withdrawn card), then becomes a session row at its
next request, keeping its sign-in time and lifetime, and `/verify` hands the
browser the new cookie. Only an old cookie whose sign-in, issue time and
admin step are before 30 November 2026 12:00 UTC, and whose lifetime and
expiry are no longer than a genuine cookie's, is converted: every server had
stopped issuing them by then, so any other could only have been signed with a
leaked `SESSION_SECRET`. No old cookie can be converted after 30 December
2026 12:00 UTC, when the last genuine one has expired, and a release after
6 January 2027 removes the conversion.
Rolling back to an earlier release signs out everyone whose cookie has been
converted.

**Moving the session cookie to `__Secure-vps_auth_session` signs nobody
out.** Until 30 June 2027 a browser that holds no cookie under the new name
is read by the old name, `vps_auth_session`, and is moved to the new name at
its next renewal; answers from the sign-in host also expire the old name, and
signing out clears both. The date must be at least the last server's pin of
the release, plus `SESSION_MAX_AGE`, plus 30 days; check it again whenever a
server pins the release, and move it later if needed. Update each server's
`auth.caddy` first (see the release order above). Rolling back to an earlier
release signs out everyone who signed in after the upgrade, and everyone whose
old cookie the sign-in host has since expired; a browser moved only at a guard
keeps its old cookie until that cookie's own expiry, and stays signed in.
Rolling forward again within `SESSION_MAX_AGE` brings back the sessions that
the rollback signed out, because their browsers still hold the new cookie and
the gateway still holds the session. A person who left a shared computer
believing the rollback had signed them out would then find that computer
signed in as them again. To prevent this, end every session with "sign out
everyone" before rolling forward.

### Staying signed in

The login page has a **"Keep me signed in"** checkbox. Unchecked, a session
lasts `SESSION_TTL` (default 1h); checked, it lasts `SESSION_REMEMBER_TTL`
(default 24h). A passkey sign-in on a phone, with the passkey on the phone
itself and off every listed network, is kept as if the box were checked; a
computer is left to the box. Both slide on activity (renewing every `SESSION_RENEW_AFTER`,
default 30m), up to `SESSION_MAX_AGE` from sign-in. Removing a domain from the
domain groups, a person from the admin listing (once the gateway has restarted
with the new setting), or guests from every app takes effect at each person's
next request, as a group change does. The renewal is issued by `/verify`
and carried to the browser by the guard's auth gate; a hand-rolled
`forward_auth` would drop it (see the note under "Protecting an app").

### Groups and the admin UI

Admins (anyone in the `admin` group) get a web UI on the `auth.<domain>` host,
in six sections with Settings at the foot of the sidebar:

- **Home (`/admin/`)**: four tasks (Give access, Check a person, Invite
  someone, New card), "Waiting on you" with one button for each thing that
  needs an administrator, and how widely each app is open.
- **People (`/admin/people`)**: one person's page, with how they are
  credentialed, each role they hold and the source it comes through, their
  groups, teams, sessions, recent activity and invitations. Its tabs hold
  **Invitations** and **Sessions**.
- **Apps (`/admin/apps`)**: each app's roles and who holds them, the paths
  each role opens, and, with `ROUTE_ACCESS_FILE`, who can reach each site.
- **Groups (`/admin/groups`)**: domain groups and lists, including lists filled
  from a feed. A role given to a list reaches its members at their next request.
- **Break-glass cards (`/admin/break`)**: cards and their designs (below).
- **Activity**: the **access log** (`/admin/access`; sign-in attempts and which
  apps each person reached, one row per person, app and hour) and the **admin
  audit** (`/admin/audit`; every change made on the admin pages, who made it,
  their address and when). Both are pruned after a year.
- **Settings (`/admin/settings`)**: the break-glass session length, the
  card-use emails and webhook, and the **site logo**. Its tabs hold **Admin
  2FA** (`/admin/totp`, with `TOTP_ENABLED=true`; see
  [Admin two-factor](#admin-two-factor)) and **App feeds**.

**Give access** (`/admin/give`) gives one role in a few steps: who, the app and
role, how long (for a person), then a check of what will change. It applies
the same checks as the app's page and saves through the same code, so the
change is recorded and emailed alike. The **search** box on every page finds
people, apps, groups and cards; Cmd-K or Ctrl-K reaches it.

The pages need no script: the search box is a plain form, and one
self-hosted script adds live results. The content policy allows that script
and the page's own inline script only, by exact address and hash, on the
origin of `AUTH_PUBLIC_URL`, which must be a bare origin such as
`https://auth.example.org`, with no path. Every state-changing action needs a signed CSRF token.

### Unused roles

The gateway removes a role given to one person once the person has not used
the app for `ACCESS_REVIEW_UNUSED` days (180 by default). Roles held through a
domain group, a list, a network, guests or a break-glass card are never
removed. Any admission of the person to the app through `/verify` counts as
use, and is recorded at most once a day for each person and app.

A grant's clock starts at the latest of the day it was given, the person's
last use of the app, and the day this feature first ran on the database, so
nothing is removed until `ACCESS_REVIEW_UNUSED` days after the upgrade.
`ACCESS_REVIEW_NOTICE` days before the removal (14 by default), the person is
emailed once with a link to the app; if they use the app before the date,
the role stays and the clock starts again. Any edit to a person's role, such as a
new end date, restarts its 180 days, and an administrator who gives the
role again in Give access also starts the clock again. The removal is recorded in the
admin audit with the actor `access review`, and reaches a live session at its
next request. Afterwards the person meets the usual refusal, and an
administrator gives the role again.

Each week, every address in `ADMIN_EMAILS` is sent a summary: the roles the
gateway removed that week, the roles due for removal, and who holds each
app's roles. The summary replaces a manual access review. With
`ACCESS_REVIEW_UNUSED=off` nothing is removed and the summary is still sent.

### Break-the-glass QR codes

For physical, emergency access — laminated QR cards left in known locations (a
plant room, a first-aid station) so that someone who **cannot otherwise log in** can
still reach an app during a time-critical event.

- Each code has a unique **label** (e.g. "Plant Room 1", up to 100
  characters), a note, the **app** it opens, the **role** it holds there, and
  the page a scan lands on.
- **A card holds one role in one app and nothing else.** The role is the
  app's User role or one of the roles the app keeps for cards
  (`# scaffold-card-roles:`, above); a card can never hold a role that a person
  can be given. A card with the User role reaches every User path; a card with
  a role kept for cards reaches only the paths that role guards. The gateway
  refuses a landing page that the card's role does not reach. A break-glass
  session is *deny-by-default*: no domain group, list, network or guests
  assignment admits it, so a card opens exactly the app it names, not the
  whole estate. Someone who carries a card to another app gets the "no access"
  page (with a sign-in link), and the card keeps working on its own app. The
  app sees `Remote-User` and `Remote-Email` as `breakglass:<label>` and
  `Remote-Roles` as the card's one role.
- **A role the app no longer keeps for cards.** If the app's snippet stops
  keeping a card's role for cards, the card opens nothing: the gateway refuses
  its scans and its sessions, and the cards list shows the card under "Cards
  that open nothing" until an administrator withdraws it.
- **Cards made before app roles named a group.** Such a card names no app,
  so the card opens nothing. The gateway refuses every scan of such a card,
  and the cards list shows the card under "Cards that open nothing" until an
  administrator withdraws the card. No card can be made for a group.
- **Scanning is an instant grant**: the token in the QR URL is the only
  credential, by design. The scan is rate-limited, **logged synchronously**
  (label, client IP, user-agent, time), and **notifies admins** out of band via
  email and/or a webhook — never blocking the grant.
- The granted session is **short-lived** (`BREAKGLASS_SESSION_TTL`, default 8h,
  overridable on the admin Settings page) and is **never renewed**, so it always
  expires at that absolute timeout.
- Codes can be **revoked** (blocks future scans and ends the sessions the card
  granted, immediately) and **re-minted** (issues a fresh token, invalidating
  every already-printed card for that location and ending its sessions).
- Each code has a printable **PDF** (with the QR), downloadable from its detail
  page, for lamination and placement. Each card's look comes from its card
  design (`/admin/break/designs`). Logos with text should be PNG/JPEG (the SVG
  rasteriser draws shapes, not fonts).

> **Accepted risk:** a break-glass QR is a bearer secret left in the open. Anyone
> who photographs a card gets temporary access to one app with no second
> factor. That is the point — the mitigations are the short TTL, the mandatory
> audit log, the admin notification on every use, and instant revocation.


### Group members for apps

Apps learn a person's roles on every request through `Remote-Roles`. For
work an app does outside a request, such as a weekly email to a group, the
gateway can tell the app who is in the group, so membership is kept in the
gateway and nowhere else.

In a scaffold server repo, an app declares the groups it reads with a
marker in its Caddy snippet, with the groups separated by spaces or commas
before ` -- ` and the reason after it. The route renderer writes every app's
groups to `.generated/caddy/member-readers.tsv`:

```
# scaffold-members: teaching_cases_coordinators, rdh-advisers -- weekly digest to the coordinators
```

Mount that file read-only at `/etc/vps-auth/member-readers.tsv` and set
`MEMBER_READERS_FILE` to that path, so the group names are written once, in
the snippet. The only per-app setting left is the app's token, which goes in
the gateway's environment:

```
MEMBER_READERS_FILE=/etc/vps-auth/member-readers.tsv
MEMBER_READER_TOKEN_TEACHING_CASES=<openssl rand -hex 32>
```

The file proposes which groups each app reads, and an administrator approves
each app and group on the App feeds page before the gateway serves it. The
page calls each app and group a feed, and an approval starting the feed. It
appears in the admin menu whenever `MEMBER_READERS_FILE` is set, and the menu item and the Overview show the feeds waiting to start.
The page lists one row per app and group, waiting feeds first: each is
waiting to start, with a Start the feed button; feeding, with a Stop the feed
button; or not usable, with the reason. Each button asks for confirmation in
place before it acts. An approval or a withdrawal takes effect at the app's next read. The
gateway emails the other administrators about each approval and withdrawal,
and records both in the admin log. Until a pair is approved, the app's reads
of that group get the same 403 as a group it may not read, and are not
recorded. An approval is for a group that exists: the page shows "Group does
not exist yet" for a group that has not been created, and deleting
a group deletes its approvals. When a row leaves the file, the scaffold's
deploy recreates the gateway, because a mounted file has changed, and the
gateway stops serving the row from then on. At start-up the gateway clears the
approval of every row that a fully read file no longer lists, records each in
the admin log, and emails the other administrators, so a row that is added
again needs approval again. It keeps the approvals when
the file cannot be read, and while an app the file still lists has an
unusable token. The file can therefore narrow an app's access on its
own, but never widen it.

The file holds one `app<TAB>group` row per line, and the gateway skips blank
lines and lines starting with `#`. A group name in the file is a gateway group
name: lower-case letters,
digits, `-` and `_` (`^[a-z0-9_-]+$` once lower-cased), with no dots.

Each app has its own token in `MEMBER_READER_TOKEN_<APP>`, with the app name
in capitals and `-` written as `_`. The token must be 32 or more characters
with more than eight different characters, must not be shared with another
app, and must not be the same as any other secret the gateway holds, so
generate it with `openssl rand -hex 32`. An app may read only the groups
listed for it, and the base roles (`admin`, `user`, `guest`, in any case) can
never be listed. A domain group admits everyone at its domains and has no
member list, so the gateway refuses a read of one with a 409 rather than
answering with nobody. The gateway checks a group's kind at every read,
because group kinds are kept in the gateway's database rather than its
settings, and lists an app named for a domain group on the App feeds page.

A problem with the file never stops the gateway,
because a gateway that will not start takes sign-in away from every app on the
server. The gateway reads the file once at start-up and treats problems with
it as follows:

- If the file is missing or cannot be read, the gateway logs an error and
  serves no app.
- If a row is malformed, names a base role, or uses a name the gateway does
  not accept, the gateway logs an error and skips that row.
- If an app in the file has no token, a token shorter than 32 characters, or
  a token another app also uses, the gateway logs an error naming the app and
  the variable its token belongs in. The gateway refuses that app's reads as
  an unknown token, and the App feeds page lists the app as not usable
  until the token is set and the gateway has been recreated.
- If an app's token has eight or
  fewer different characters or is the same as another of the gateway's
  secrets, the gateway treats the app in the same way. This check never stops
  the gateway, so an existing deployment with a weak token keeps running.
- If `auth-members` resolves to none of the gateway's own addresses, or
  `LISTEN_ADDR` uses port 8081, the gateway logs an error and runs without the
  members listener.
- If an app in the file is listed for a domain group,
  the gateway logs an error at start-up, refuses each read of that group with
  a 409, and lists the app and group on the App feeds page.

#### Rotating a reader's token

An app may have a second token in `MEMBER_READER_TOKEN_<APP>_NEXT`, and the
gateway accepts either token from that app. The second token passes the same
checks as the first. If it fails one, or is the same as the current token, the
gateway logs an error naming the setting, ignores the second token, and keeps
accepting the current one. To replace a token, take these steps in order:

1. Set `MEMBER_READER_TOKEN_<APP>_NEXT` to a new token from
   `openssl rand -hex 32`, and recreate the gateway.
2. Give the app the new token, and redeploy the app.
3. Check the gateway's log. While the app has a next token, the gateway logs
   `members: <app> read with its next token, MEMBER_READER_TOKEN_<APP>_NEXT`,
   or the same line for its current token, at most once a minute for each
   token. Once no line for the current token has appeared for longer than the
   app's interval between reads, the old token is no longer in use.
4. Move the new token into `MEMBER_READER_TOKEN_<APP>`, remove
   `MEMBER_READER_TOKEN_<APP>_NEXT`, and recreate the gateway. The old token is
   refused from then on.

The gateway sets no expiry on a token. Each server schedules its own
rotations. If a token has leaked, replace it directly instead: set the new
token in `MEMBER_READER_TOKEN_<APP>`, recreate the gateway, then give the app
the new token.

The endpoint is served on its own port, `auth-members:8081`, which Caddy never
proxies. An app reaches it at
`http://auth-members:8081` over its own `<app>_members` network: an internal
network that only the gateway and that app join, generated by the scaffold's
route renderer for an app whose Caddy snippet carries a
`# scaffold-members: <groups>` marker. On every members network the gateway
carries the alias `auth-members`. At start-up it resolves that name, keeps
the answers that are its own addresses, binds the
members listener to those alone, and has the public listener (`LISTEN_ADDR`)
close any connection that arrives on one of them. An app on its members
network therefore reaches the members endpoint and nothing else of the
gateway's, and Caddy's network cannot reach the members endpoint at all.
At every start the gateway resolves that name, whatever its settings, and the
public listener refuses connections on any of the gateway's own addresses
under it, so an app on a members network never reaches the public listener,
even before the readers are configured. If the name resolves to every one of
the gateway's addresses, it is also the name Caddy uses, so the gateway logs
an error and does neither, rather than refuse Caddy; give the gateway the
name `auth-members` on the members networks alone. The members listener answers an
unknown token with 401.
Never reach the endpoint over `auth_proxy`, which the gateway shares with
Caddy, and never publish the port (no `ports:` entry in compose). The gateway runs without the members listener if that port is the one in
`LISTEN_ADDR`, and the listener answers only callers on a loopback or private address (every
Docker network is one, and a published port keeps the caller's public
address), and refuses any request that carries forwarding headers.

```
GET http://auth-members:8081/v1/groups/{group}/members
Authorization: Bearer <token>

200 {"group": "...", "members": ["a@…", "b@…"], "as_of": "2026-11-03T10:00:00Z"}
401 no token, or a token the gateway does not know
403 a group this app may not read, or a group that does not exist (the same answer),
    or a caller outside the private network
409 a domain group, which has no member list: {"error": "domain group has no member list"}
405 any method but GET
429 more than 120 reads a minute from one app
```

The members are the people the gateway applies now: the group's own members
and, through includes, the members of every group it includes, as a session
holds them at sign-in. A held feed change is not included
until it is applied, and an address that is not staff is left
out, so a guest member is never reported. Each read is recorded, one row per
app, group, caller address and hour, and the App feeds page lists the
reads of the last 30 days. A token used from a second container shows there
as a second address.

### Signed identity for apps

An app behind a guard trusts `Remote-User` and `Remote-Roles` because Caddy
strips any copy a client sends. With `AUTH_SIGNING_KEY` set, every `/verify`
that admits a request also returns `Remote-Assertion`, a compact JWS signed
with Ed25519 (`alg` `EdDSA`), and every guard copies it to the app beside the
other headers. An app that verifies it no longer depends on the proxy alone.

The header is `{"alg":"EdDSA","typ":"JWT","kid":…}`, where `kid` is the RFC
7638 thumbprint of the public key. The claims are `iss` (the gateway's
origin), `aud` (the app named in the guard), `sub` (the same value as
`Remote-User`, empty for a network reader), `roles` (the same value as
`Remote-Roles`), `reader` (`person`, `network` or `card`, as
`Remote-Reader`), `iat`, `exp` (60 seconds later) and a random `jti`.

This is phase 1: the gateway signs and the guards pass the token through,
but no app checks it yet. Checking it belongs to the apps' kit, and the
[app identity contract](security/app-identity-contract.md) lists the checks
an app must make. Until an app enforces it, that app relies on Caddy's
strips and on its network being reachable only through Caddy. The apps' kit will verify it first in log-only mode,
then refuse a request without a valid assertion. Without `AUTH_SIGNING_KEY`,
the gateway sends `Remote-Assertion` empty, and `-check-config` and the start
log say so. A gateway too old to sign sends none, and its guards then hand the
app Caddy's placeholder text, so the kit must treat anything that does not
verify as no assertion, and enforcement must wait until every server runs a
gateway that signs.

To set up a server, generate the pair with the gateway image. The command
reads no settings and uses neither the network nor the database:

```bash
docker run --rm ghcr.io/uppertoe/vps-scaffold-auth:<tag> -gen-signing-key
```

It prints two lines. The first is the seed, which is a secret: put it in the
server's sops secrets as `AUTH_SIGNING_KEY`. The second is the public key's
line, `kid x`, which goes in the server repo's `apps/auth/signing-keys.pub`,
committed in the clear. Mount that file read-only into the gateway and point
`AUTH_SIGNING_KEYS_FILE` at it, so that the gateway refuses to start with a
key the apps were not given, or with no key at all. The route renderer copies
the same file into each app's environment.

The file takes one key per line, a `kid`, a space and the key in base64url.
Blank lines and lines starting with `#` are skipped. The gateway refuses a
line whose `kid` is not the thumbprint of its key.

Rotate the key in three reviewed commits, each deployed before the next:

1. Generate a new pair, add its public line to `signing-keys.pub`, and
   deploy. The apps now accept both keys.
2. Switch `AUTH_SIGNING_KEY` to the new seed, and deploy.
3. Remove the old public line, and deploy.

Rotate in a quiet hour, because every gated app is recreated.

#### The ML-DSA-87 assertion

With `AUTH_SIGNING_KEY_ML_DSA_87` set, every admission also carries
`Remote-Assertion-ML-DSA-87`: the same claims signed with ML-DSA-87 (RFC 9964),
which the guards copy to the app beside `Remote-Assertion`. It is version 2 of
the [app identity contract](security/app-identity-contract.md#version-2-the-ml-dsa-87-assertion),
for apps that are to stop relying on Ed25519. The note is about 6.5 KB, so an
app on a stack with a small header limit should be checked before it receives
both. Without the key the header is sent empty, and everything else is as
before.

ML-DSA-87 signing costs about twenty times what Ed25519 does, so the gateway
reuses a note for the same app, identity, roles and kind of reader while at
least 15 of its 60 seconds are left, and signs afresh on any change. It holds
at most 1,024 notes, about 7 MiB.

The key needs guard contract 2: the gateway refuses it unless the manifest's
`@contract` is 2 or later, because an older catalogue neither strips a
client's copy of the header nor copies the gateway's. An ML-DSA-87 key is
also published before it signs. Generate the pair with:

```bash
docker run --rm ghcr.io/uppertoe/vps-scaffold-auth:<tag> -gen-signing-key-ml-dsa-87
```

The first line is the seed: put it in the server's sops secrets as
`AUTH_SIGNING_KEY_ML_DSA_87`. The second line, about 3,500 characters, goes in
the server repo's `apps/auth/signing-keys-ml-dsa-87.pub`. Mount that file
read-only and point `AUTH_SIGNING_KEYS_FILE_ML_DSA_87` at it. The gateway
refuses to start with the key and no file, with the file and no key, or with
a file that does not list the key, and `-check-config` makes the same checks.
The file is separate from `signing-keys.pub` because a release that reads only
Ed25519 keys refuses a whole file that holds any other line.

An app moves to ML-DSA-87 by setting its own policy, `ASSERTION_ALG=ML-DSA-87`,
in warn mode and then in enforce mode, while the gateway signs both. Once no
app's policy is `EdDSA`, `AUTH_SIGNING_KEY` can be removed. The gateway must
never stop signing an algorithm that an app's policy names.

## Security notes

The assumptions register, [docs/security-assumptions.md](docs/security-assumptions.md),
names what each part of the chain relies on and the test that proves it. The
[OWASP ASVS 5.0.0 evidence register](security/asvs/README.md) records the
evidence for every ASVS requirement, and its [summary](security/asvs/report.md)
lists each requirement the gateway does not yet meet. The
[NIST SP 800-63B-4 mapping](security/nist/authentication-profiles.md) sets
each way of signing in against the authenticator assurance levels. The
[security policies](security/policies/) cover key management, the
cryptographic inventory, vulnerability remediation, the log inventory and
session lifetimes. The [assurance case](security/assurance-case.md) draws
these together into claims, each with its evidence, assumptions and remaining
risks; the [app identity contract](security/app-identity-contract.md) is the
interface an app relies on; and [security/defaults.md](security/defaults.md)
records each security setting's default. None of these is a certification,
and the gateway has not been independently audited.

- **Every app on the cookie domain is trusted equally.** The session cookie is
  scoped to `.<domain>` so one login serves every app, which also means any
  host on that domain can set, overwrite or shadow a cookie of the same name in
  a visitor's browser. The `__Secure-` prefix stops a page served without TLS
  from doing so, but not a sibling app served over TLS. The gateway refuses a
  request that carries more than one session cookie rather than honouring
  whichever came first, but a sibling that overwrites the shared cookie
  outright looks like a fresh login. Do not put an
  app you would not trust with your users' sessions on the same domain; give it
  its own domain and its own gateway.
- One-time codes are single-use, short-lived, attempt-capped, and stored only
  as a **keyed HMAC-SHA256** (so a stolen `auth.db` can't brute-force the small
  numeric code space offline); comparison is constant-time.
- No user enumeration: `/request` always responds the same way, and the OTP
  email is dispatched off the request path so response timing doesn't reveal
  whether an address is permitted.
- Rate limiting, shaped so that a stranger cannot spend a person's own sending
  allowance, a person can still get a code on the network they usually sign in
  from, and a shared egress IP (e.g. an organisation's NAT) doesn't throttle many
  distinct users who type their codes correctly:
  - code sends are limited per (address, client IP) (`RATELIMIT_PER_EMAIL`), per
    address across all IPs in an hour (`RATELIMIT_PER_EMAIL_CEILING`) and in a
    day (20), and per client IP across all addresses
    (`RATELIMIT_SENDS_PER_IP`); an address that signed in from the same IP
    within 30 days passes the last three;
  - code requests are limited per client IP (`RATELIMIT_PER_IP`, generous);
  - wrong email or authenticator codes are limited per client IP (60 in 15
    minutes), refunded on a correct code;
  - the per-code attempt caps (`OTP_MAX_ATTEMPTS`, `OTP_MAX_TOTAL_ATTEMPTS`) bound
    guessing against any one code, and reset with every new code;
  - the daily cap (20 wrong codes) bounds the wrong codes
    for one address in a day, across every code and every network. It is kept
    in the database, so neither a new code nor a restart resets it. Once it is
    reached, no code is sent to the address or checked for it until the next
    day (in `DISPLAY_TIMEZONE`), and the code page says that the person can
    sign in with a passkey or try again tomorrow. An address that may not sign
    in reaches the cap and is answered in exactly the same way;
  - the site's daily budget (200 wrong codes) bounds
    the wrong codes for all addresses together, so a campaign spread over many
    addresses is bounded too. Once it is spent, until the day ends, codes are
    sent and checked only for a request from a network in `NETWORK_RANGES` or
    from a browser that has signed in with that address in the past 30 days,
    which the browser's own `__Host-vps_auth_device` cookie records (an HMAC
    of the address and the time, never the address itself; signing out keeps
    it). The client address plays no part, so another browser behind the same
    address learns nothing. Anyone else without a proof of work (below) is
    told that codes are paused for new
    devices and that they can sign in with a passkey or from their
    organisation's network. Passkeys, authenticator codes and break-glass cards are
    unaffected, and the administrators are emailed once that day;
  - while the site is paused, a new device still signs in with a proof of
    work (17 leading zero bits, about a second or two on a mid-range phone).
    The code page carries a signed,
    single-use challenge bound to the address, and the page's script solves
    it in a worker (`/pow-worker.js`) while the person waits for the email:
    the held code is sent once the first challenge is solved, and the code is
    checked with a second. A proof does not exempt a guess from the
    per-address cap or from counting towards the site's budget. Without
    JavaScript the page says that codes are paused, as before. SHA-256 is
    what GPUs and ASICs compute fastest, so the proof raises the cost of
    mass guessing rather than stopping a funded attacker, against whom the
    per-address cap remains the bound. Without the proof of work, from outside the exempt sources, a
    six-digit code with these two limits gives a campaign against every
    address at most 200 guesses a day in a million, about 2 in 10,000, of
    succeeding once; one address gets at most 20 in a million a day. Guesses from an exempt source count towards the budget but
    are not stopped by it, so from the listed networks, or from a browser
    that has signed in with the address, only the per-address cap and the
    per-network limits apply. An attacker can trigger both the per-address
    lockout and the site pause again each day; neither touches passkeys,
    authenticator codes or cards. Break-glass scans use a separate,
  more permissive per-IP limit (60 scans in 5 minutes), since the 128-bit
  token — not the IP throttle — is the real boundary there.
- Six digits is the supported production default. Each code accepts at most
  `OTP_MAX_TOTAL_ATTEMPTS` wrong guesses from all networks together, after
  which the gateway deletes it. The count is stored with the code, so a restart
  does not reset it. Codes sent to one address from unfamiliar networks are
  limited per hour (`RATELIMIT_PER_EMAIL_CEILING`) and per day (20). The administrators are emailed when an address
  reaches the daily limit or a code is destroyed, so that a slow attempt is
  noticed. Every code a guesser triggers is also emailed to the person. The
  send limits are held in memory and reset when the gateway restarts, which
  only the server's operator can do; the daily cap on wrong codes is kept in
  the database, so a guesser who asks for fresh codes from many networks gets
  at most 20 guesses a day at one address, restart or not.
  The administrators are emailed once a day when an address reaches it.
- A guard's path cannot hide a dot segment. `/verify` refuses a request whose
  path has a segment that is `.` or `..`, or begins with `..;` or `.;`, as
  written or percent-decoded once or twice, as it refuses an undeclared app:
  Caddy would match `/emergency/..;/home` to a guard on `/emergency/*`, and a
  Java server behind it reads that path as `/home`.
- Open-redirect safe: the post-login target must be `https` and on a subdomain
  of the server domain. A login with no app target (or one resolving to the bare
  apex) lands on the auth host's own signed-in page instead — that host always
  has a valid certificate, so a missing/misconfigured `DEFAULT_REDIRECT` can never
  strand a user on a TLS error.
- Tight CSP and `Secure`/`HttpOnly`/`SameSite=Lax` cookies. No page runs an
  inline script except the admin pages' own, which the policy allows by its
  hash.
  Admin state-changing actions require a signed CSRF token bound to the
  session that asked for it, so a token dies with its session, and a post from
  the gateway's own origin. Under TLS the sign-in state, the break-glass offer
  and the form token are `__Host-` cookies, which a sibling app cannot shadow,
  and the session cookie and sign-out mark, which the apps' hosts share, are
  `__Secure-` cookies, which a page served without TLS cannot set.
- Reversible secrets (break-glass tokens, admin TOTP seeds) are encrypted at
  rest with AES-256-GCM; a stolen `auth.db` is inert without the key.
- The gateway keeps each session, and the cookie carries only a random token
  whose hash is stored; one session, one person's or everyone's can be ended at
  once from the Sessions page, and **"Sign out on every device"** ends all of a
  person's sessions (see "Signing out"). No session outlives `SESSION_MAX_AGE`. **Policy revocation takes effect at the next request**:
  once the gateway restarts with the new settings, a person removed from the
  admin list loses the admin tier, and a person whose domain is de-listed is
  refused and their cookie cleared, at their next `/verify`, as group changes
  are. Break-glass sessions use a short, non-renewable
  TTL, end when their card is revoked or re-minted, and are never accepted by the
  admin UI.
- **Drawing cards cannot use up the gateway's memory.** The gateway draws at
  most two card PDFs, QR codes, previews or uploaded logos at once, and a
  request for another waits up to 20 seconds for its turn before it is
  answered 503. Sign-in, `/verify` and a card's scan page never wait for a
  drawing. The image sets `GOMEMLIMIT=100MiB`, so that Go reclaims memory
  before the container reaches its 128 MiB `mem_limit`. If you raise
  `mem_limit`, set `GOMEMLIMIT` in `.env` to about four-fifths of it; the
  value in `.env` takes precedence over the image's.
- DB group names cannot be the reserved roles `admin`/`user`/`guest`, so no
  group can silently confer the admin tier or make a member of staff look like
  a guest. A card holds only its app's User role or a role the app keeps for
  cards (see [Break-the-glass QR codes](#break-the-glass-qr-codes)), so
  emergency access never confers an application's administrator role.

## Local development

```bash
go test ./...                       # unit + handler integration tests
CGO_ENABLED=0 go build -o auth .    # static binary
docker build -t vps-scaffold-auth . # image

# Run standalone with the log email backend (codes printed to stdout):
SESSION_SECRET=$(openssl rand -hex 32) DATA_ENCRYPTION_KEY=$(openssl rand -hex 32) \
AUTH_PUBLIC_URL=https://localhost DOMAIN=localhost \
ADMIN_EMAILS=you@example.com APP_ROLES_FILE=deploy/app-roles.sample.tsv EMAIL_BACKEND=log \
COOKIE_INSECURE=true TOTP_ENABLED=true TOTP_SETUP_CODE=$(openssl rand -hex 16) SQLITE_PATH=./auth.db \
./auth
```

For an end-to-end test through Caddy with self-signed certs and a dummy
protected app, see the auth doc in the scaffold (`docs/07-auth.md`).

`scripts/e2e.sh` runs the end-to-end security chain: the production Caddy
with `deploy/auth.caddy`, the image built from this repository, and an app
that echoes what it receives. `scripts/zap.sh` brings up the same stack and
scans it with OWASP ZAP, unauthenticated and then signed in as an
administrator and as a member of staff, and fails on any High alert or on a
Medium alert not triaged in `security/zap/rules.tsv`. The reports are written
to `zap-report/`. The plan, and the destructive endpoints it leaves out, are
in `security/zap/af-plan.yaml`.

`scripts/security-mutate.sh` runs the security mutation catalogue
(`security/mutations/catalogue.d`). Each entry breaks one security control
in a temporary copy of the module, and the run fails unless the tests the entry
names then fail. CI runs it on pull requests that change `internal/` or
`security/`, and on release tags. `go run ./cmd/seccomplexity` rewrites
`security/complexity.md`, which records the size of the security-critical code,
the dependencies, the endpoints, the ways in and the settings; CI fails when
the file is stale, so any growth shows in the pull request's diff.

### Working in parallel

Each assumption row and each mutation entry is a file of its own, so two
pull requests that add rows do not touch the same file.

- To add an assumption row, add a file to `docs/assumptions`, such as
  `G93.md`, in the shape of the others. To add a mutation entry, add a file
  to `security/mutations/catalogue.d`, such as `SM161.yaml`.
- To find the next free number, list the directory with `ls` and take the
  number after the highest. Numbers are never reused.
- The tables of `docs/security-assumptions.md`, `security/asvs/report.md` and
  `security/complexity.md` are generated, and CI fails when one is stale. A
  merge conflict in any of them is resolved by running `scripts/regen.sh` and
  adding the files it rewrites. A conflict in the prose of the assumptions
  page is still resolved by hand.

### Seeding a lab

A lab or test deployment can be seeded without the admin pages. With the
gateway stopped and `SEED_ALLOW=lab` set, `/app -seed seed.json` reads a JSON
file of domain groups, lists, people, role grants and administrators'
authenticator secrets, checks each entry as the admin pages do, and writes
what is missing. The seed refuses without that setting and while a gateway
serves from the same database, and records every change in the admin log
under `seed command`. A second run changes nothing.

`passkey/softauthn` is a software passkey authenticator that another Go
module can import, and `go run ./cmd/softpasskey register` or `login` adds a
passkey to a running gateway or signs in with one. Neither is part of the
gateway's image. The file format, the guardrail and both commands are
described in
[Seeding a test or lab deployment](security/app-identity-contract.md#seeding-a-test-or-lab-deployment).

## Layout

```
main.go                 entrypoint + graceful shutdown + -healthcheck probe
checkconfig.go          -check-config: the start-up checks, without serving
init.go                 -init: a new .env from an example, with new secrets
seed.go                 -seed: a lab or test deployment from a file (internal/server/seed.go)
passkey/softauthn       a software passkey authenticator for labs, importable by any module
cmd/softpasskey         adds a passkey to a running gateway, or signs in with one (not in the image)
internal/config         env parsing + validation (fail fast)
internal/server         routes, handlers, embedded HTML templates
internal/session        session token cookie; signed state / pending / CSRF cookies
internal/otp            one-time code generation + hashing
internal/store          Store interface + CGO-free SQLite implementation
internal/authz          domain/whitelist roles, group set, redirect validation
internal/email          smtp | resend | log backends
internal/totp           optional admin TOTP (RFC 6238, standard library)
internal/secretbox      AES-256-GCM at-rest encryption for stored secrets
internal/assertion      the signed identity assertion (Ed25519 JWS, standard library)
internal/breakglass     token gen, QR (boombuler), branded PDF (go-pdf/fpdf
                        + oksvg), async notifier
internal/ratelimit      in-memory token-bucket limiter
deploy/                 reference server wiring (compose, caddy, env)
deploy/standalone/      a runnable stack, with the starting configurations in examples/
```

## License

MIT
