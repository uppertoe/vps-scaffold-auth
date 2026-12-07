# Security policy

## Reporting a vulnerability

If you find a vulnerability in the gateway, please report it privately through GitHub's private vulnerability reporting. Open the repository's Security tab and choose "Report a vulnerability", or go to [the advisory form](https://github.com/uppertoe/vps-scaffold-auth/security/advisories/new).

Please do not open a public issue or pull request about a vulnerability until it has been fixed.

## Supported versions

Only the latest release receives security fixes.

## How the gateway's security is argued

The [assurance case](security/assurance-case.md) sets out what the gateway claims, the evidence for each claim, what each claim assumes and the risks that remain. The [app identity contract](security/app-identity-contract.md) is the interface an app relies on, and [security/defaults.md](security/defaults.md) records each security setting's default. The gateway has not been certified, and no independent party has audited it.

## Revoking keys and sessions

Each step below links to the section of the README that gives the detail.

- **End one person's sessions.** On the admin Sessions page, sign out that person on every device, or ask the person to choose "Sign out on every device" on the sign-out page. Every session ends at once ([Signing out](README.md#signing-out)).
- **End everyone's sessions.** On the admin Sessions page, choose "Sign out everyone". Every session ends at once, break-glass sessions included, and the acting administrator's own session carries on under a new cookie ([Signing out](README.md#signing-out)).
- **Withdraw a break-glass card.** On the card's page, withdraw it to stop it altogether, or replace it to issue a new code. Either ends the sessions the card started ([Break-the-glass QR codes](README.md#break-the-glass-qr-codes)).
- **Remove passkeys.** A person removes their own on `/passkeys`, and an administrator removes all of one person's passkeys from the access page. The sessions each passkey started end at once ([Passkeys](README.md#passkeys-optional)).
- **Remove an authenticator.** On Admin 2FA, remove the administrator's authenticator. Every session of theirs ends, and they need a new setup code ([Admin two-factor](README.md#admin-two-factor)).
- **Rotate `DATA_ENCRYPTION_KEY`.** Set the current key as `DATA_ENCRYPTION_KEY_PREVIOUS` and a new key as `DATA_ENCRYPTION_KEY`, run `-check-config`, recreate the gateway, then remove the previous key ([Rotating the data key](README.md#rotating-the-data-key)). If the key was exposed together with the database, every authenticator must also be set up again and every card replaced ([key management](security/policies/key-management.md)).
- **Rotate `AUTH_SIGNING_KEY`.** Make the change in three reviewed deploys, each deployed before the next: publish the new public key beside the old one, switch the gateway to the new key, then remove the old public key ([Signed identity for apps](README.md#signed-identity-for-apps)). A leaked signing key can sign an identity for any app that verifies assertions, so take the three steps without delay.
- **Rotate a member reader's token.** Add the new token as `MEMBER_READER_TOKEN_<APP>_NEXT`, move the app to it, then make it the current token. If the token has leaked, replace the current token directly instead ([Rotating a reader's token](README.md#rotating-a-readers-token)).
- **After a restore of the database.** The gateway finds the restore at its next start, signs everyone out, cancels every code, passkey sign-in and open invitation, repeats the removals made since the backup, and emails the administrators. After a host is rebuilt, the platform puts the copy of the record of removals back first, and the email says how far it reached: repeat every passkey removal, card withdrawal or replacement, authenticator removal, and role or list removal made after then, or since the backup if the email says the gateway has no record. Run `-check-revocations` to confirm that the recorded removals hold ([Backups and restores](README.md#backups-and-restores)).
- **If `SESSION_SECRET` leaks.** Set a new value from `openssl rand -hex 32`, run `-check-config`, and recreate the gateway ([Checking the configuration before a deploy](README.md#checking-the-configuration-before-a-deploy)). Then choose "Sign out everyone" on the admin Sessions page, and review the admin audit and the sign-in log for the period of the exposure.

  Rotating the secret alone does not sign anyone out, because a session is a random token whose hash is stored, and nothing about it depends on the secret. Until the old session format is retired, however, the leaked secret could have been used to sign an old-format cookie that the gateway then converted into a session, and such a session survives the rotation. "Sign out everyone" ends it. The gateway converts an old-format cookie only if everything it claims is something a release before the sessions table could have written: a sign-in, issue time and admin step before 30 November 2026 12:00 UTC, and a lifetime and expiry no longer than a genuine cookie's. No old cookie can be converted after 30 December 2026 12:00 UTC, when the last genuine one has expired (G38).

  The rotation also voids every sign-in under way, every live emailed code and every form token, so people mid-sign-in start again. It resets the gateway's memory of each browser: each person's next sign-in from a browser they already use sends a new-browser notice, and a browser that was exempt from the site's daily pause on codes is treated as new. It voids any proof-of-work challenge in progress, and it changes the decision log's pseudonyms, so one person's records before and after the rotation do not link. A browser that still holds an old-format cookie not yet converted is signed out. The [key management policy](security/policies/key-management.md) lists everything the secret keys.
