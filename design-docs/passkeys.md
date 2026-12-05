---
title: Passkeys
summary: How a person signs in on their phone, or on their own computer, with a passkey instead of an emailed code, and the rules that keep a passkey as safe as the sign-in it replaces.
weight: 4
lastmod: 2026-11-28
---

## What a passkey changes

A passkey lets a person sign in on their phone without an emailed code. The
phone keeps a private key for the sign-in host, and unlocks it only after
checking the person's face, fingerprint or PIN. The gateway keeps only the
matching public key. A passkey cannot be guessed, phished or replayed, and the
face, fingerprint and PIN never leave the phone.

The department's computers cannot hold passkeys, so the gateway never offers
one on a computer after an emailed code. A computer continues to use the emailed code, and
the sign-in page shows nothing new there.

A person may add a passkey on their own computer, held by the computer itself
and unlocked with Touch ID, Windows Hello or the computer's PIN. The passkeys
page offers one on a computer only when the person chooses to add it, and
first warns them to do so only on a computer that nobody else signs in to. If
the browser has no such check, the page says so and offers nothing. The
gateway refuses a passkey that the browser saved on a phone instead, and it
never asks a computer to fetch a passkey from a phone. Only a computer that
already holds one of the person's passkeys is asked for it at sign-in, and only
when the person presses "Sign in with a passkey". The email field on a
computer never offers a passkey, because some browsers would list a passkey
from another device there.

A computer on the organisation's network cannot add a passkey, because the
computers there are shared. The gateway knows the network by the address
ranges the server lists for it, which are the same ranges it uses when an app
gives a role to the organisation's network. The gateway checks the address both when
the passkeys page starts the ceremony and when the passkey comes back. On that network, the passkeys page says why it
offers nothing. A person can still sign in there with a passkey that their
computer already holds, and phones on the organisation's Wi-Fi are offered a
passkey as before.

The gateway tells a computer from a phone by what the browser says it is, and
learns where a passkey was saved from what the browser reports. Neither is
signed. The network rule therefore stops a person who follows the pages, not
a determined one: a computer that claims to be a phone is treated as a phone.
The rule also covers only the addresses the server lists, so if the organisation
reaches the gateway over IPv6 as well as IPv4, the server must list the
organisation's ranges in both.

Each server turns passkeys on with one setting. The department's server has
them on.

## Adding a passkey

A person signs in on their phone with an emailed code as before. The gateway
then offers to add a passkey, and the person can decline. The offer comes
after every sign-in with an emailed code on a phone, so a person who
declined can add one the next time. Their passkeys page lists each passkey
with the kind of device it was added on, the date it was added and when it was
last used, and a passkey can be removed there. If a
person loses a phone, they remove its passkey and sign in with an emailed code
until they add a new one. Whenever a passkey is added, the gateway emails the
person to say so, with the date, the time and the kind of phone, and a link to
their passkeys page.

Adding a passkey needs a sign-in with an emailed code within the last fifteen
minutes. A sign-in with a passkey does not count, so a thief holding one
passkey cannot add a passkey of their own that would survive the stolen one
being removed. A person whose sign-in is older is asked to sign in again
before a passkey is added.

A guest may add a passkey under the same rules as anyone else. A guest's
passkey never stands in for the admin second step, and it signs the guest in
only where an emailed code would make them a guest. A break-glass session
cannot add a passkey, and nor can an address that may no longer sign in.

## Administrators

A passkey counts as two factors on its own: the phone, and the face,
fingerprint or PIN check that unlocks it. An administrator who signs in with
an admin passkey therefore has the second step already, and the admin door
offers that passkey first on a phone.

An administrator can add an admin passkey only after an authenticator code.
The offer comes at the admin door, straight after the code, rather than after
signing in, on a phone and on the administrator's own computer alike. On a
computer, the offer carries the same warning as the passkeys page, and the
gateway makes it only when the computer holds no admin passkey of the
administrator's and is not on the organisation's network. An administrator whose second step is not recent enters an
authenticator code on the passkeys page first, and the phone makes the
passkey only once the code has been accepted.

A passkey added before its owner became an administrator, or while the second
factor was switched off, gives an ordinary session, and the admin door asks
for the code. After the code, the door offers to add a new passkey on the
phone. Made for the same account, it replaces the older one there, and it
opens the admin pages by itself from then on. The gateway never upgrades the
older passkey in place, because the session that names it could have been
planted in the browser by another site on the domain.

An administrator who loses every passkey still signs in with an emailed code
and takes the second step with an authenticator code.

## Ending access

A session started with a passkey names that passkey. When the passkey is
removed, the sessions it started end at once, on the tools as well as the
admin pages. A person removes their own passkeys on their passkeys
page, and the gateway emails them each time, as it does when a passkey is
added. An administrator removes all of one person's passkeys on that person's
access page, and the removal is recorded in the admin audit.

Sessions started with an emailed code can be ended too: the person can sign
out one session or every other device on their Your sessions page, or sign
out on every device, and an administrator can end any session on the Sessions
page, as [Signing in](signing-in.md) describes.

## The rules the gateway enforces

- **A passkey belongs to the sign-in host alone.** It is bound to
  `auth.example.org`, not to the whole domain, so another tool on the
  domain cannot ask the phone to use it.
- **Each sign-in answers a fresh challenge.** The challenge expires after ten
  minutes and can be used once.
- **The phone must check the person.** A passkey that was used without the
  face, fingerprint or PIN check is refused. The same holds on a computer.
- **A computer's passkey is held by the computer.** The gateway asks the
  browser for a passkey kept on the computer, and refuses one that the browser
  reports was saved on a phone over Bluetooth or a QR code, or on a security
  key.
- **The rules are checked again at every passkey sign-in.** A passkey does not
  let in an address that may no longer sign in, and it makes a guest only
  where an emailed code would.
- **Only one kind of key is accepted.** The gateway accepts the P-256 keys that
  Apple's and Google's passkeys use, and nothing else. It asks the phone for no
  proof of its make or model, so the gateway's checks are short enough to read
  in full.

## The one script

A passkey sign-in needs a script in the page, which asks the phone to use the
passkey. The sign-in pages had no scripts before passkeys, and the gateway's
content policy forbade them. With passkeys on, the pages that use a passkey
load one script from the gateway itself, and the content policy on those pages
allows that script and no other. Every other sign-in page still forbids scripts. The
script makes no requests of its own: it puts the phone's answer into an
ordinary form, and the gateway checks everything.

## Accepted

The gateway asks the phone for no proof of what made a passkey, as is usual
for passkeys. A program that has stolen a person's session cookie within
fifteen minutes of their sign-in could therefore register a key of its own,
which would then work until it is removed. The gateway emails the person
whenever a passkey is added, so they would be told, and their passkeys page
and the access page would list it.

The browser's report of where it saved a passkey is not signed, so the
refusal of a passkey saved on a phone guards against a mistaken choice in the
browser, not against a program that has stolen a session cookie. That program
could already register a key of its own, as the paragraph above describes.

A passkey on a computer is only as safe as the computer. Anyone who can unlock
the computer can sign in as its owner, which is why the gateway adds one only
when the person asks, or accepts the offer at the admin door, after warning
them.

A passkey is only as safe as the phone and the account it syncs to. Anyone who
can unlock the person's phone, or who controls the Apple or Google account
that holds the passkey, can sign in as that person. That is the same trust a
person already places in their phone for their email, and an emailed code
gives no more protection against it.
