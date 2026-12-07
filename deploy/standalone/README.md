# Standalone example

A complete, runnable deployment that brings its own Caddy reverse proxy, pulls
the prebuilt gateway image from GHCR, and includes a demo protected app — so you
can see the whole email-OTP `forward_auth` flow end to end.

Three starting configurations are in [`examples/`](examples/), each with
comments on what to fill in and on the step to take on the admin pages:

- [`personal.env`](examples/personal.env) is one app for one administrator,
  and nobody else signs in.
- [`public.env`](examples/public.env) is one app that anyone can sign in to
  with their email address.
- [`organisation.env`](examples/organisation.env) is several apps, with roles
  given to domain groups, lists and people, and the organisation's name on the
  sign-in email.

The gateway's `-init` flag writes a new `.env` from one of them, with a new
`SESSION_SECRET`, `DATA_ENCRYPTION_KEY`, `AUTH_SIGNING_KEY` and
`TOTP_SETUP_CODE`, and adds the signing key's public line to
`signing-keys.pub` beside the `.env`. Run it from this directory, then fill in
the settings it lists and start the stack:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/uppertoe/vps-scaffold-auth:<tag> -init /work/.env -init-profile personal
docker compose up -d
```

`-init-profile` takes `personal`, `public` or `organisation`, and is
`personal` when it is left out. `-init` refuses to replace an existing file,
writes the `.env` with mode 0600, and uses neither the network nor the
database. With a file path, it never prints a secret: it prints the path it
has written and the empty settings, which the command lists.

To pass the secrets straight to another tool, such as an encrypted secrets
file, give `-` as the path. The gateway then writes the `.env` to standard
output and the public key's line to standard error as
`signing-keys.pub: <kid> <key>`, and prints nothing else. Send standard output
straight to that tool, or to a file:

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

To write the `.env` by hand instead, copy [`.env.example`](.env.example) or an
example to `.env` and fill in every empty setting.

First sign in to the admin pages at `https://auth.<DOMAIN>/admin` with an
address in `ADMIN_EMAILS`. The admin door asks once for `TOTP_SETUP_CODE`, to
set up your authenticator. Then open the Demo app under Apps, and give its User role
to a domain group, a list or yourself. Then visit `https://app.<DOMAIN>`: you
will be sent to sign in, receive a 6-digit code, and land on the demo app, which
shows the `Remote-User`, `Remote-Email` and `Remote-Roles` headers the gateway
sent.

Before you recreate the gateway with a new image or new settings, check the
configuration first. The check prints `configuration OK` and exits 0, or prints
each problem and exits 1, and Compose recreates the gateway only if it passes:

```bash
docker compose pull auth
docker compose run --rm --no-deps auth -check-config && docker compose up -d auth
```

Files:

| File | Purpose |
|---|---|
| `docker-compose.yml` | caddy + auth (from GHCR) + a demo `whoami` app |
| `Caddyfile` | TLS, the role guard, and the two sites |
| `app-roles.tsv` | the demo app's roles (`APP_ROLES_FILE`) |
| `.env.example` | the settings; copy to `.env` |
| `examples/` | the three starting configurations, which `-init` copies |
| `signing-keys.pub` | the published signing keys (`AUTH_SIGNING_KEYS_FILE`); `-init` adds to it |

Notes:
- **Pin the image** to a `:vX.Y.Z` tag in production instead of `:latest`.
- **Never publish the auth or app container's ports** — only Caddy may reach
  them; that header-trust boundary is the security model.
- Remove the `whoami` service once you've confirmed the flow, and protect your
  real apps by declaring their roles in `app-roles.tsv` and adding two lines
  to each app's Caddy site block: `vars scaffold_gateway auth:8080`, which
  names the gateway the guard asks, and
  `import role "<app>" "<role>" <upstream>`. A site without the first line
  admits nobody.
- For running this inside an existing scaffold server repo (shared external
  `caddy` network) instead of standalone, use the compose in the parent
  [`deploy/`](../) directory.
