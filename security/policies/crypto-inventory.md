# Cryptographic inventory

This page lists each algorithm the gateway uses, where it is used, and how it
would be replaced. Every primitive comes from Go's standard library; the
passkey checks parse WebAuthn data themselves and verify the signature with
`crypto/ecdsa`. The keys are in [key-management.md](key-management.md).

## Long-term targets

ASD's Information Security Manual names ML-DSA-87, ML-KEM-1024, AES-256 and
SHA-384 or SHA-512 as the long-term algorithms, and recommends ceasing
traditional asymmetric cryptography by the end of 2030. NIST has standardised
ML-KEM (FIPS 203) and ML-DSA (FIPS 204), and its transition plan (NIST IR 8547)
proposes withdrawing quantum-vulnerable public-key algorithms between 2030 and
2035. The gateway makes no key exchange of its own: TLS towards browsers is
Caddy's, and TLS towards the mail relay is negotiated by Go's `crypto/tls`.
The gateway therefore has no use for ML-KEM directly.

This page describes what the gateway uses and what would replace it. It makes
no claim that the gateway is secure against a quantum computer, and nothing
here has been certified.

## The inventory

The post-quantum status of each row is one of four values. A
quantum-vulnerable algorithm would be broken by a large quantum computer. A
symmetric algorithm or hash marked adequate keeps a useful margin against
known quantum attacks. A post-quantum standard is an algorithm NIST
standardised for that purpose, which says what it was designed for and not
that it has been shown secure. An entry that is not cryptography in that
sense, such as the random source, is marked not applicable.

| Algorithm | Key size | Go package | Purpose | Where | Exposure | Post-quantum status | Rotation | Replacement | Migration blocker |
|---|---|---|---|---|---|---|---|---|---|
| AES-256-GCM | 256-bit key (`DATA_ENCRYPTION_KEY`), 96-bit random nonce | `crypto/aes`, `crypto/cipher` | Sealing authenticator secrets and card codes | `internal/secretbox` | Ciphertext in the database and its backups, kept for as long as the backups are kept | Symmetric, adequate | [Replacing the data key](key-management.md) (G77) | Keep | None |
| HMAC-SHA256 | 256-bit keys (`SESSION_SECRET`, and keys derived from it) | `crypto/hmac`, `crypto/sha256` | Signed cookies, keyed code hashes, known-device and seen-browser entries, proof-of-work tokens, the decision log's subject hashes, deriving the old sealing key | `internal/session`, `internal/otp`, `internal/server`, `internal/secretbox` | MACs in browser cookies and forms for minutes to weeks; keyed hashes in the database and the log | Symmetric, adequate | [Replacing `SESSION_SECRET`](key-management.md) | Keep; HMAC-SHA-384 at the next change of a format the gateway controls | Every format is the gateway's own, but a change voids the cookies and sign-ins in flight, so it waits for a release that changes the format anyway |
| SHA-256 | No key | `crypto/sha256` | Hashes of session, card, invitation and setup tokens; member-reader token comparison; the proof of work; script hashes in the Content-Security-Policy; JWK thumbprints (`kid`); the WebAuthn relying-party and client-data hashes | `internal/session`, `internal/otp`, `internal/server`, `internal/assertion`, `internal/passkey` | Token hashes in the database; script hashes in every page's headers; thumbprints in `signing-keys.pub` | Symmetric, adequate | Not applicable | SHA-384 where the gateway controls the format (token hashes, script hashes) | WebAuthn fixes SHA-256 for the relying-party and client-data hashes, and RFC 7638 thumbprints use SHA-256 by convention |
| SHA-384 | No key | `crypto/sha512` | The Subresource Integrity hash of `search.js` | `internal/server` | The hash in the admin pages | Symmetric, adequate | Not applicable | Keep | None |
| HMAC-SHA1 | 160-bit secret per administrator | `crypto/hmac`, `crypto/sha1` | TOTP codes, as RFC 6238 and authenticator apps expect | `internal/totp` | The secret is sealed in the database and shown once at setup; each six-digit code lasts 30 seconds | Symmetric, adequate | [A new authenticator](key-management.md) (G47) | HMAC-SHA256 or HMAC-SHA-512, which RFC 6238 allows | Authenticator apps: support for anything but SHA-1 is uneven, and every administrator would set up a new authenticator |
| Ed25519 | 256-bit seed (`AUTH_SIGNING_KEY`); about 128-bit classical security | `crypto/ed25519` | Signing `Remote-Assertion` | `internal/assertion` | A signature on every admitted `/verify`, each valid for 60 seconds; the public key is published in each server repo | Quantum-vulnerable | [Three deployments](../../README.md#signed-identity-for-apps) ([key-management.md](key-management.md)) | ML-DSA-87 (RFC 9964), signed beside Ed25519 until every app has moved | The apps' kit must verify ML-DSA-87 and each app must choose it; the assertion grows from about 0.5 KB to about 6.5 KB |
| ML-DSA-87 (FIPS 204, RFC 9964), hedged, empty context | 32-byte seed (`AUTH_SIGNING_KEY_ML_DSA_87`); 2,592-byte public key; NIST security category 5 | `crypto/mldsa` | Signing `Remote-Assertion-ML-DSA-87` (contract version 2), when the key is set | `internal/assertion` | A signature on every admission, reused for one set of claims for up to 45 of its 60 seconds; the public key is published in each server repo | Post-quantum standard | [The same three deployments, in `signing-keys-ml-dsa-87.pub`](key-management.md) (G90) | Keep | The apps' kit must verify it, and each app must choose it; the note is about 6.5 KB |
| ECDSA P-256 with SHA-256 (ES256) | P-256 public keys, made on each person's device; about 128-bit classical security | `crypto/ecdsa`, `crypto/elliptic`, `crypto/x509` | Verifying passkey sign-ins; parsing stored keys | `internal/passkey` | Public keys in the database and its backups; a signature in each sign-in | Quantum-vulnerable | [The person adds a new passkey and removes the old one](key-management.md) (G20); the algorithm policy withdraws an algorithm (G79) | A post-quantum WebAuthn algorithm once one is standardised and offered (ML-DSA in COSE, RFC 9964, is a candidate) | Browsers and passkey providers: none offers a post-quantum algorithm yet |
| CBOR (strict decoding) | No key | `github.com/fxamacker/cbor/v2` | Reading passkey public keys at registration | `internal/passkey` | The COSE key a browser posts at registration | Not applicable | Not applicable | Keep, reading AKP keys (COSE key type 7) when a post-quantum algorithm is added | None |
| TLS 1.2 or later | The relay's certificate; the key exchange is Go's default, which offers the hybrid X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 | `crypto/tls` | Sending mail by SMTP | `internal/email` | Mail in transit to the relay, which a recording could hold for years | Quantum-vulnerable | Not applicable (the relay's certificate is the relay operator's) | Go's hybrid ML-KEM key exchange, which needs no change in the gateway; ML-KEM-1024 (SecP384r1MLKEM1024) when the relay offers it | The mail relay: the hybrid key exchange is used only when the relay supports it, and the relay's certificate is still a classical signature |
| Random values | Not applicable | `crypto/rand` | Every token, code, challenge, salt, nonce and secret | Throughout | Not applicable | Not applicable | Not applicable | Keep | None |
| Constant-time comparison | Not applicable | `crypto/subtle` | Comparing MACs, hashes and codes | Throughout | Not applicable | Not applicable | Not applicable | Keep | None |

TLS towards browsers is ended by each server's Caddy, and its settings belong
to the server platform's register.

## Keeping this current

`TestCryptoInventoryNamesEveryPackage`, in `security/asvs`, finds every
cryptographic package that the gateway's Go code imports and fails unless a
row of the table above names it in the Go package column. It counts as
cryptographic any import path that contains `crypto`, the CBOR decoder, and
anything from `filippo.io` or `github.com/cloudflare/circl`, so that a
post-quantum library cannot arrive unlisted;
`TestCryptoInventoryDiscoversNewLibraries` shows each of these found in a
fixture. It also fails when
the table's columns change, when a row leaves a cell empty, or when a row's
post-quantum status is not one of the four values. A new use of cryptography
therefore cannot be merged without a complete row here.

## Post-quantum readiness

Each signed or sealed value names its version, key or algorithm (`v1:`,
`kid`, the COSE algorithm), so a new algorithm can be added beside the old
one. Passkeys store their COSE algorithm and are checked against an explicit
policy (G79). The gateway can sign the assertion with ML-DSA-87 beside Ed25519 (G90), and
each app moves when its kit verifies it and its policy names it; the passkeys'
move depends on browsers and passkey providers, and TLS follows Go and the
mail relay. Neither move has a date yet.
