# Key management

This page lists every key the gateway uses, where each is made and kept, and
how each is replaced today. The algorithms are in
[crypto-inventory.md](crypto-inventory.md). The server's operator holds the
settings keys; the gateway never writes them to its database or its log.

| Key | Made by | Kept in | Backed up in | Replaced by |
|---|---|---|---|---|
| `SESSION_SECRET` | The operator, with `openssl rand -hex 32` | The server's encrypted secrets, passed to the gateway as a setting | The server's secrets repository | Setting a new value and restarting |
| `DATA_ENCRYPTION_KEY` | The operator, with `openssl rand -hex 32` | The server's encrypted secrets | The server's secrets repository | Setting the old key as `DATA_ENCRYPTION_KEY_PREVIOUS` and a new key as `DATA_ENCRYPTION_KEY`, restarting, then removing the previous key (G72) |
| Member-reader tokens (`MEMBER_READER_TOKEN_<APP>`) | The operator, with `openssl rand -hex 32` | The server's encrypted secrets and the reading app's settings | The server's secrets repository | Adding `MEMBER_READER_TOKEN_<APP>_NEXT`, moving the app to it, then swapping it into the current setting (G73) |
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
authenticator secrets and the cards' codes. It is replaced in four steps:

1. Set `DATA_ENCRYPTION_KEY_PREVIOUS` to the current key, and set
   `DATA_ENCRYPTION_KEY` to a new key from `openssl rand -hex 32`.
2. Run `-check-config`, which reports how many stored secrets open only with
   the previous key.
3. Restart the gateway. Before it serves, the gateway seals every such secret
   again with the new key in one transaction, and logs the counts by table.
4. Remove `DATA_ENCRYPTION_KEY_PREVIOUS` at the next deploy.

Nobody is signed out, and no authenticator or card needs to be set up again.
A start that stops part-way writes nothing, and the next start does the whole
re-seal again. The gateway refuses to start, and `-check-config` fails, when
a stored secret opens with neither key, or when the two keys are the same, so
a wrong key is never accepted quietly. The refusal names the table and
column, never the key or the value (G72). A database backup taken before the
rotation is still sealed with the old key, so the old key stays in the
secrets repository's history for as long as such backups are kept. To restore
one, set the old key as `DATA_ENCRYPTION_KEY_PREVIOUS` again.

A member reader's token is replaced in the same overlapping way. The operator
adds the new token as `MEMBER_READER_TOKEN_<APP>_NEXT`, gives it to the app,
and then moves it into `MEMBER_READER_TOKEN_<APP>` and removes the old one.
The gateway accepts both tokens in the meantime and logs which one the app
reads with, so the operator can see when the old token has stopped being used
(G73). The gateway sets no expiry on a token, and each server schedules its own
rotations.

Each key is held by one party. The settings keys are shared only between the
server's encrypted secrets and the running gateway, and the signing key's
private half never leaves them. The other secrets in the settings
(`TOTP_SETUP_CODE`, the member-reader and feed tokens, and the mail
credentials) follow the same storage, and the gateway refuses weak or shared
values at start (G32, G46).

A key believed exposed is replaced at once by the steps above. If
`DATA_ENCRYPTION_KEY` itself has been lost, the secrets it sealed cannot be
recovered: delete the rows the refusal names while the gateway is stopped,
then set up those authenticators and cards again.
