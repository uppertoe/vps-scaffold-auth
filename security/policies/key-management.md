# Key management

This page lists every key the gateway uses, where each is made and kept, and
how each is replaced today. The algorithms are in
[crypto-inventory.md](crypto-inventory.md). The server's operator holds the
settings keys; the gateway never writes them to its database or its log.

| Key | Made by | Kept in | Backed up in | Replaced by |
|---|---|---|---|---|
| `SESSION_SECRET` | The operator, with `openssl rand -hex 32` | The server's encrypted secrets, passed to the gateway as a setting | The server's secrets repository | Setting a new value and restarting |
| `DATA_ENCRYPTION_KEY` | The operator, with `openssl rand -hex 32` | The server's encrypted secrets | The server's secrets repository | Not yet possible while secrets are stored |
| `AUTH_SIGNING_KEY` | The gateway image, with `-gen-signing-key` | The server's encrypted secrets; the public key in `signing-keys.pub` | The server's secrets repository and the server repo | Three deployments, as the README's "Signed identity for apps" describes |
| Authenticator (TOTP) secrets | The gateway, 160 bits from `crypto/rand`, at an administrator's setup | The database, sealed with `DATA_ENCRYPTION_KEY` (G42) | The server's database backups | The administrator setting up a new authenticator (G47) |
| Passkey public keys | The person's device | The database, in the clear, since a public key signs nobody in | The server's database backups | The person adding a new passkey and removing the old one (G20) |

`SESSION_SECRET` keys the HMACs on the gateway's short-lived cookies, the
keyed hash of each emailed code, the known-device entries, the seen-browser
entries, the proof-of-work challenges and the decision log's subject hashes
(G76). Sessions do not depend on it,
because a session is a random token whose hash is stored (G36). Changing it
therefore signs nobody out, but it voids every sign-in under way, every live
emailed code, every form token, every known-device entry and every
seen-browser entry, so it is best done in a quiet hour. After a change, a
person's next sign-in from a browser they already use may send a new-browser
notice (G70). The decision log's subject hashes also change, so one
person's decisions before and after the change carry different hashes.

`DATA_ENCRYPTION_KEY` seals the two secrets the gateway must read back: the
authenticator secrets and the cards' codes. A stored secret opens with this
key only. The gateway cannot yet take an old key and seal again with a new
one, so this key cannot be replaced while secrets are stored. That gap is
ASVS V11.2.2, and it stays open until the gateway accepts a previous key at
start, as it already does for the key it once derived from `SESSION_SECRET`.

Each key is held by one party. The settings keys are shared only between the
server's encrypted secrets and the running gateway, and the signing key's
private half never leaves them. The other secrets in the settings
(`TOTP_SETUP_CODE`, the member-reader and feed tokens, and the mail
credentials) follow the same storage, and the gateway refuses weak or shared
values at start (G32, G46).

A key believed exposed is replaced at once by the steps above. For
`DATA_ENCRYPTION_KEY`, until the gap is closed, the only remedy is to remove
every authenticator and card, change the key, and set them up again.
