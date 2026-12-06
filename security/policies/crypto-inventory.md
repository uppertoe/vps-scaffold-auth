# Cryptographic inventory

This page lists each algorithm the gateway uses and where. Every primitive
comes from Go's standard library; the passkey checks parse WebAuthn data
themselves and verify the signature with `crypto/ecdsa`. The keys are in
[key-management.md](key-management.md).

| Algorithm | Go package | Used for | Where |
|---|---|---|---|
| AES-256-GCM | `crypto/aes`, `crypto/cipher` | Sealing authenticator secrets and card codes | `internal/secretbox` |
| HMAC-SHA256 | `crypto/hmac`, `crypto/sha256` | Signed cookies, keyed code hashes, known-device and seen-browser entries, proof-of-work tokens, the decision log's subject hashes, deriving the old sealing key | `internal/session`, `internal/otp`, `internal/server`, `internal/secretbox` |
| SHA-256 | `crypto/sha256` | Hashes of session, card, invitation and setup tokens; member-reader token comparison; the proof of work; script hashes in the Content-Security-Policy | `internal/session`, `internal/otp`, `internal/server` |
| SHA-384 | `crypto/sha512` | The Subresource Integrity hash of `search.js` | `internal/server` |
| HMAC-SHA1 | `crypto/hmac`, `crypto/sha1` | TOTP codes, as RFC 6238 and authenticator apps expect | `internal/totp` |
| Ed25519 | `crypto/ed25519` | Signing `Remote-Assertion` | `internal/assertion` |
| ECDSA P-256 with SHA-256 (ES256) | `crypto/ecdsa`, `crypto/elliptic`, `crypto/x509` | Verifying passkey signatures; parsing stored keys | `internal/passkey` |
| CBOR (strict decoding) | `github.com/fxamacker/cbor/v2` | Reading passkey public keys at registration | `internal/passkey` |
| TLS 1.2 or later | `crypto/tls` | Sending mail by SMTP | `internal/email` |
| Random values | `crypto/rand` | Every token, code, challenge, salt, nonce and secret | Throughout |
| Constant-time comparison | `crypto/subtle` | Comparing MACs, hashes and codes | Throughout |

TLS towards browsers is ended by each server's Caddy, and its settings belong
to the server platform's register.

## Keeping this current

`TestCryptoInventoryNamesEveryPackage`, in `security/asvs`, finds every
cryptographic package that the gateway's Go code imports and fails if this
page does not name it. A new use of cryptography therefore cannot be merged
without a row here.

## Post-quantum note

The symmetric algorithms (AES-256, HMAC-SHA256, SHA-256) keep an adequate
margin against known quantum attacks. Ed25519, ECDSA P-256 and the key
exchange in TLS do not. Their replacements depend on others: passkeys follow
the WebAuthn algorithms that browsers and devices offer, TLS follows Caddy and
Go, and the assertion follows the apps' kit. The gateway is ready to move
because each signed or sealed value names its version or key (`v1:`, `kid`,
COSE algorithm), so a new algorithm can be added beside the old one. The plan
is to add ML-DSA for the assertion once Go's standard library offers it, and
to accept a post-quantum WebAuthn algorithm once browsers offer one. Neither
has a date yet.
