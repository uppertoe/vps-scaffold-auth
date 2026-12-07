# Test data

- `corpus.json` is the verifier's own corpus of ceremonies and verdicts. It is
  made by `corpus_test.go`, and only grows.
- `w3c-vectors.json` holds the WebAuthn Level 3 test vectors, which
  `w3c_vectors_test.go` runs through the verifier.
- `teleport-31187.json` holds one registration captured from Chrome with a
  YubiKey 5Ci, which `TestYubiKeyCredProtect` in `extensions_test.go` runs
  through the verifier.

## w3c-vectors.json

This file includes material copied from or derived from *Web Authentication:
An API for accessing Public Key Credentials, Level 3*, W3C Recommendation,
25 August 2026, <https://www.w3.org/TR/2026/REC-webauthn-3-20260825/>,
section 16, "Test Vectors". Copyright © 2026 World Wide Web Consortium.
<https://www.w3.org/copyright/software-license-2023/>

The file holds sections 16.2 to 16.16, each a registration and a sign-in with
the same credential, for the RP ID `example.org` and the origin
`https://example.org`. Section 16.1 (the attestation root certificate) and the
extension vectors in 16.17 are not included.

Changes from the specification: the byte strings are copied as the
specification prints them, in hexadecimal, and only the values a relying
party receives or issues are kept (the challenge, the credential ID,
`clientDataJSON` and `attestationObject` for a registration; the challenge,
`clientDataJSON`, `authenticatorData` and `signature` for a sign-in). The
private keys, the generation parameters and the specification's comments are
left out. Nothing else is altered.

The specification is published under the W3C Software and Document License
(2023 version), whose notice follows in full.

> **License**
>
> By obtaining and/or copying this work, you (the licensee) agree that you
> have read, understood, and will comply with the following terms and
> conditions.
>
> Permission to copy, modify, and distribute this work, with or without
> modification, for any purpose and without fee or royalty is hereby granted,
> provided that you include the following on ALL copies of the work or
> portions thereof, including modifications:
>
> - The full text of this NOTICE in a location viewable to users of the
>   redistributed or derivative work.
> - Any pre-existing intellectual property disclaimers, notices, or terms and
>   conditions. If none exist, the W3C software and document short notice
>   should be included.
> - Notice of any changes or modifications, through a copyright statement on
>   the new code or document such as "This software or document includes
>   material copied from or derived from [title and URI of the W3C document].
>   Copyright © [$year-of-document] World Wide Web Consortium.
>   https://www.w3.org/copyright/software-license-2023/"
>
> **Disclaimers**
>
> THIS WORK IS PROVIDED "AS IS," AND COPYRIGHT HOLDERS MAKE NO
> REPRESENTATIONS OR WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT
> LIMITED TO, WARRANTIES OF MERCHANTABILITY OR FITNESS FOR ANY PARTICULAR
> PURPOSE OR THAT THE USE OF THE SOFTWARE OR DOCUMENT WILL NOT INFRINGE ANY
> THIRD PARTY PATENTS, COPYRIGHTS, TRADEMARKS OR OTHER RIGHTS.
>
> COPYRIGHT HOLDERS WILL NOT BE LIABLE FOR ANY DIRECT, INDIRECT, SPECIAL OR
> CONSEQUENTIAL DAMAGES ARISING OUT OF ANY USE OF THE SOFTWARE OR DOCUMENT.
>
> The name and trademarks of copyright holders may NOT be used in
> advertising or publicity pertaining to the work without specific, written
> prior permission. Title to copyright in this work will at all times remain
> with copyright holders.

## teleport-31187.json

This file includes material copied from Teleport,
`lib/auth/webauthn/register_test.go` at commit
`23e77e1bc3d04747f38684578a339ea18db7bc53` (31 August 2023, pull request
31322, for issue 31187),
<https://github.com/gravitational/teleport/blob/23e77e1bc3d04747f38684578a339ea18db7bc53/lib/auth/webauthn/register_test.go>.
Copyright 2021 Gravitational, Inc. At that commit Teleport was published under
the Apache License, Version 2.0, a copy of which is in
`LICENSE-Apache-2.0.txt`; Teleport moved to the AGPL later, in December 2023,
and nothing here is taken from a later version. Teleport had no NOTICE file at
that commit.

Changes from the source: `body` is the test's `body` constant, the credential
creation response, copied unaltered. `source`, `rpId` and `origin` were added
here; the relying-party ID is the one whose SHA-256 opens the captured
authenticator data, and the origin is the one in its client data.

