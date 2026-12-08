---
title: Break-glass cards
summary: Emergency access by QR code, how each card is limited to one app, how its use is recorded and announced, and the risk accepted with it.
weight: 5
lastmod: 2026-12-01
---

## What a card is for

A break-glass card is a laminated QR code left in a known place, such as a
plant room or a first-aid station. It lets someone who cannot otherwise
sign in reach a particular app during a time-critical event. Scanning the
card opens a page with one button, and pressing it grants access at once,
with no email and no second factor.

## The accepted risk

The QR code is the only credential, and the card sits in the open. Anyone who
photographs a card can use it. The organisation accepts this risk because the
alternative is a member of staff locked out during an emergency. The risk is limited
by the controls on the rest of this page: each card opens one app, either as
an ordinary user or with a narrower role that the app keeps for cards, its
sessions are short, every use is recorded and announced, and a card can be
withdrawn at once.

## What a card can reach

A card opens one app and holds one role in it. The administrator chooses the
role when making the card, and the choice is the User role or one of the
roles the app keeps for cards. Because the person carrying a card is not
identified, a card can never hold a role that a person can be given, such as
an administrator's. Each scan lands on one of the pages that the app's
snippet names for cards, chosen when the card is made, and the gateway
refuses a page that the card's role does not reach.

A card that holds the User role reaches every path that the User role opens
in that app, and never an administrator's path or another app. A card that
holds a role kept for cards reaches only the paths guarded by that role. A
card holds exactly its one role in its own app: a card scanned on a network
that is given the User role gains nothing there from the network. In another
app, the network admits the card's browser as it admits any visitor there.

## Roles kept for cards

An app may keep a role for cards, so that a card can open a few emergency
pages without opening the whole app. The app's snippet declares the role as
usual and marks it with `# scaffold-card-roles:`, which the scaffold writes
into the manifest as a `@card-role` line. The User role can never be kept for
cards, and the gateway ignores a `@card-role` line that names it or a role the
app does not declare.

The gateway decides each path by this ladder:

| The path is guarded by | It admits |
|---|---|
| The User role | anyone who holds an ordinary role in the app, that is any role not kept for cards, and a card that holds the User role |
| A role kept for cards | a card that holds that role, and anyone who holds an ordinary role in the app |
| Any other role | only those who hold that role, as before |

A role kept for cards therefore never stands in for any other role. A card
that holds one is refused on the app's User paths, on its administrator's
paths and on the paths of any other role kept for cards. Staff, named people,
a network given the User role and a card that holds the User role all reach
the paths of a role kept for cards, so those pages stay open to everyone who
could already use the app. The app reads the card's role in `Remote-Roles`,
which holds that one role, such as `emergency`.

Only a card can hold a role kept for cards. The app's page in the admin
pages offers no way to give it to a person, a list, a domain group, a network
or guests, the invitation form does not offer it, and the gateway refuses a
form that tries. If an app later keeps for cards a role that people already
hold, those assignments give nothing, and the app's page lists them under
"Roles now kept for cards", each with Remove. A list given such a role stays
staff only until the assignment is removed.

If the app's snippet stops keeping a role for cards, every card that holds the
role opens nothing: the gateway refuses its scans and its sessions, and the
cards list shows it under "Cards that open nothing". If an app instead starts keeping for cards a role that people already
hold, the paths that role guards open to everyone with an ordinary role in the
app, User cards included. The scaffold's lint refuses a card role that guards
anything but card pages and the paths below them, and the gateway's start log
names each card role, the paths it guards and any assignments it still has.

A card can never grant the admin tier, because the admin pages refuse
break-glass sessions outright. A card's label cannot pass for an email
address at a domain either: the gateway never reads a domain from a
break-glass session, so a label such as `ops@example.org` satisfies no domain
group.

## Cards made before app roles

A card made before app roles named a group rather than an app. Every site now
uses app roles, so such a card opens nothing. The gateway refuses every scan
of such a card with the same page as for a withdrawn card, and records the
scan as refused. The cards list shows these cards under "Cards that open
nothing" until an administrator withdraws each card. A session that an earlier
release started from such a card reaches nothing until it ends. No card can
be made for a group.

## How long access lasts

A break-glass session lasts eight hours by default, and the gateway will not
allow more than twelve. It never renews, so it always ends at that time.

## What happens on each scan

| Step | What the gateway does |
|---|---|
| On opening the card's address | Shows a page with one button and grants nothing. Chat apps, link previews and mail scanners such as Safe Links fetch an address on their own, so a shared card's address starts no session and sends no notification. The visit is recorded as viewed. |
| Before granting | Writes the scan to the record: the card, the network address, the browser and the time. If the record cannot be written, no access is granted. |
| While granting | Alerts the operators on the server's ntfy topic, and calls the webhook an administrator has set, if any. Neither is sent by email, and neither delays access. |
| After granting | Sends the person to the card's page. |

Scans are limited per network address, more generously than sign-ins, so that
many staff behind one shared address can scan at once. The limit is not what
protects a card. Each card's code is 128 random bits, so it cannot be guessed.

The card's code travels in the scanned address, so the server leaves those
requests out of its access log, and the code is never written to disk there.
The button sends the code in the body of a form, which the gateway accepts
only from its own pages, so another site cannot press it on someone's behalf.
The browser's history still holds the code, which is inherent to a card that
can be scanned.

## A person who is already signed in

If someone scans a card while already signed in as themselves, the gateway
keeps their own session and sends them to the card's page on it. Their own
access may be enough, and replacing it with a narrower emergency session would
cut them off from their other apps. If the app then refuses them, the no-access
page offers emergency access in one tap, without a second scan.

The one-tap offer is protected in three ways. It needs a form token that
another site cannot obtain. It works only while the person's own session is
still live. The gateway also checks again that the card is still active
before granting anything.

## Withdrawing a card

An administrator can withdraw a card, which refuses every later scan at once
and ends the sessions the card has granted. An administrator can also replace
an active card with a new code, which makes every printed copy of the old card
useless and ends its sessions in the same way. A withdrawn card cannot be
replaced and brought back. A scan of a withdrawn or unknown card shows the
same neutral page, and a scan of a withdrawn card is still recorded.

## The printed card

Each card has a printable PDF with its QR code and the place where the card
will be kept. The card's design sets its colours, logo, wording and printed
size, and administrators manage the designs on the break-glass pages. A
card's note for administrators is never printed. The gateway checks every uploaded image before it is stored and again
before it is printed, as [Security hardening](security-hardening.md) describes.
