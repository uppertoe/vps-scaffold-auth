# Key management

This page lists every key the gateway uses, where each is made and kept, and
how each is replaced today. The algorithms are in
[crypto-inventory.md](crypto-inventory.md). The server's operator holds the
settings keys; the gateway never writes them to its database or its log.

| Key | Made by | Kept in | Backed up in | Replaced by |
|---|---|---|---|---|
| `SESSION_SECRET` | The operator, with `openssl rand -hex 32` | The server's encrypted secrets, passed to the gateway as a setting | The server's secrets repository | Setting a new value and restarting, then "Sign out everyone" if it leaked |
| `DATA_ENCRYPTION_KEY` | The operator, with `openssl rand -hex 32` | The server's encrypted secrets | The server's secrets repository | Setting the old key as `DATA_ENCRYPTION_KEY_PREVIOUS` and a new key as `DATA_ENCRYPTION_KEY`, restarting, then removing the previous key (G77) |
| Member-reader tokens (`MEMBER_READER_TOKEN_<APP>`) | The operator, with `openssl rand -hex 32` | The server's encrypted secrets and the reading app's settings | The server's secrets repository | Adding `MEMBER_READER_TOKEN_<APP>_NEXT`, moving the app to it, then swapping it into the current setting (G78) |
| `AUTH_SIGNING_KEY` | The gateway image, with `-gen-signing-key` | The server's encrypted secrets; the public key in `signing-keys.pub` | The server's secrets repository and the server repo | Three deployments, as the README's "Signed identity for apps" describes |
| `AUTH_SIGNING_KEY_ML_DSA_87` | The gateway image, with `-gen-signing-key-ml-dsa-87` | The server's encrypted secrets, as the 32-byte seed only (RFC 9964); the public key in `signing-keys-ml-dsa-87.pub` | The server's secrets repository and the server repo | The same three deployments, in `signing-keys-ml-dsa-87.pub`; the gateway refuses the key until the file lists it (G90) |
| Authenticator (TOTP) secrets | The gateway, 160 bits from `crypto/rand`, at an administrator's setup | The database, sealed with `DATA_ENCRYPTION_KEY` (G42) | The server's database backups | The administrator setting up a new authenticator (G47) |
| Passkey public keys | The person's device | The database, in the clear, since a public key signs nobody in | The server's database backups | The person adding a new passkey and removing the old one (G20) |

`SESSION_SECRET` keys the HMACs on the gateway's short-lived cookies, the
keyed hash of each emailed code, the known-device entries, the seen-browser
entries, the proof-of-work challenges and the decision log's subject hashes
(G76). Sessions in the sessions table do not depend on it,
because a session is a random token whose hash is stored (G36). Changing it
therefore signs out nobody whose session is in that table, but it voids every
sign-in under way, every live emailed code, every form token, every
known-device entry and every seen-browser entry, so it is best done in a
quiet hour. After a change, a person's next sign-in from a browser they
already use may send a new-browser notice (G70). The decision log's subject
hashes also change, so one person's decisions before and after the change
carry different hashes.

Until the old session format is retired, `SESSION_SECRET` also signs the
old-format session cookies that the gateway still converts into sessions
(G38). A browser still holding an unconverted old cookie is signed out by a
change, and anyone who held the secret could have signed such a cookie for
any identity. The gateway converts only an old cookie whose sign-in, issue
time and admin step are before 30 November 2026 12:00 UTC, when every server
had stopped issuing them, and whose lifetime and expiry are no longer than a
genuine cookie's. No old cookie can therefore be converted after 30 December
2026 12:00 UTC, when the last genuine one has expired. A leaked
`SESSION_SECRET` is still replaced at once and followed by "Sign out
everyone", as SECURITY.md describes, since a cookie converted before then
is a session like any other.

`DATA_ENCRYPTION_KEY` seals the two secrets the gateway must read back: the
authenticator secrets and the cards' codes. It is replaced in four steps:

1. Set `DATA_ENCRYPTION_KEY_PREVIOUS` to the current key, and set
   `DATA_ENCRYPTION_KEY` to a new key from `openssl rand -hex 32`.
2. Run `-check-config`, which reports how many stored secrets open only with
   the previous key.
3. Restart the gateway. Before it serves, the gateway seals every such secret
   again with the new key in one transaction, and logs the counts by table.
4. Remove `DATA_ENCRYPTION_KEY_PREVIOUS` at the next deploy.

Nobody is signed out, and no authenticator or card needs to be set up again.
The re-seal changes the key that wraps each stored secret, not the secret
itself. A start that stops part-way writes nothing, and the next start does
the whole re-seal again. When the new key opens none of the stored secrets,
as at the start of every rotation, the start log and `-check-config` warn
that the start will re-seal them under a key that opens none of them today,
so that a mistyped key is caught before the previous key is removed.

The gateway keeps a key check: a fixed text sealed with the key it last ran
with. At each start, and in `-check-config`, the gateway refuses to start
only when the key check opens with neither key, or, at the first start after
the upgrade that adds the key check, when secrets are stored and not one
opens with either key. It also refuses two keys that are the same. A stored
secret that opens with no key never stops the gateway. It is logged at each
start by table and column with a count, and refused where it is used (G77).
An expired pending secret and a withdrawn card's code are never opened again,
so the check passes over them, and withdrawing a card clears its sealed code.

A database backup taken before the rotation stays readable with the old key.
The old key therefore stays in the secrets repository's history for as long
as such backups are kept, and the two are kept apart. To restore such a
backup, set the old key as `DATA_ENCRYPTION_KEY_PREVIOUS` again. The restored
key check opens with it, and the next start seals the backup again with the
current key.

A member reader's token is replaced in the same overlapping way. The operator
adds the new token as `MEMBER_READER_TOKEN_<APP>_NEXT`, gives it to the app,
and then moves it into `MEMBER_READER_TOKEN_<APP>` and removes the old one.
The gateway accepts both tokens in the meantime and logs which one the app
reads with, so the operator can see when the old token has stopped being used
(G78). The gateway sets no expiry on a token, and each server schedules its own
rotations. A token believed leaked is replaced directly, without the overlap:
set the new token as `MEMBER_READER_TOKEN_<APP>`, recreate the gateway, then
give the app the new token. The app's reads fail until it has the new token.

Each key is held by one party. The settings keys are shared only between the
server's encrypted secrets and the running gateway, and the signing key's
private half never leaves them. The other secrets in the settings
(`TOTP_SETUP_CODE`, the member-reader and feed tokens, and the mail
credentials) follow the same storage, and the gateway refuses weak or shared
values at start (G32, G46).

A key believed exposed is replaced at once by the steps above. What else is
needed depends on what was exposed with it:

- If `DATA_ENCRYPTION_KEY` was exposed alone, rotating it is enough, since
  the key opens nothing without the database.
- If the key was exposed together with the database or a backup of it, the
  secrets themselves must be treated as known, and rotating the key does not
  change them. After the rotation, every administrator sets up a new
  authenticator, and every card is replaced with a new code and reprinted.
- If `DATA_ENCRYPTION_KEY` has been lost, the secrets it sealed cannot be
  recovered, and those authenticators and cards must be set up again. With
  the gateway stopped, delete the `key_check` row. The next start refuses
  and names the columns whose values open with no key. Delete those rows,
  then start the gateway, which makes a new key check.
- If both keys are known to be right but the start is refused, the key check
  may be damaged. With the gateway stopped, delete the `key_check` row and
  start again. The gateway makes a new one from the secrets that open, and
  nothing is lost.
