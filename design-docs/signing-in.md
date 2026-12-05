---
title: Signing in
summary: The emailed code, the limits on guessing it, what the sign-in page reveals, how long a session lasts and where a person lands afterwards.
weight: 2
lastmod: 2026-12-05
---

## The code

A person enters their email address, and the gateway emails them a code to
type in. The code has six digits, and the gateway refuses any setting below
six. A code lasts ten minutes and can be
used once. The email puts the code in its subject line, so that phones can
offer to fill it in.

The gateway stores only a keyed hash of each code. A copy of the database
therefore reveals no live code, and the code cannot be worked out from the
hash without the gateway's key.

## Limits on guessing

On the department's server, ten wrong guesses at one code, from anywhere,
destroy the code, so an attacker's chance of guessing a given code is about one
in a hundred thousand. Four codes an hour, and twenty a day, can be sent to one
address from an unfamiliar network, and each one reaches the person's inbox.
Twenty wrong codes for one address in a day, across all its codes and all
networks, stop codes for that address until the next day; the person can
still sign in with a passkey. The gateway keeps that count in its database,
so a restart does not reset it, whereas the limits on sending are kept in
memory. Two hundred wrong codes in a day across all addresses pause codes
for new devices until the next day: codes are then sent and checked only on
the organisation's network, or in a browser that has signed in with that address in
the past thirty days, and passkeys work as usual. With six digits, these two
limits give an attacker outside the organisation's network who tries every address
at most about two chances in ten thousand a day of guessing one code. Guesses
from the organisation's network still count towards the two hundred, but are not
stopped by it, so there only the limit for each address and each network
applies. An attacker can cause either pause again each day, and passkeys,
authenticator codes and cards are never affected. The administrators are emailed when
an address reaches either daily limit, when codes are paused, or when a code
is destroyed. The other limits stop one network or one attacker from
wearing down the defences or flooding an inbox.

| Limit | Gateway default | What it prevents |
|---|---|---|
| Wrong guesses at one code from one network | 5 | One network guessing at a code until it is destroyed for its owner |
| Wrong guesses at one code from all networks | 50 (10 on the department's server) | Many networks sharing out the guessing |
| Wrong codes from one network, across all addresses | 60 in 15 minutes | Guessing spread across many people's codes |
| Code requests from one network | 60 in 15 minutes (300 on the department's server) | Scripted requests from one place |
| Codes sent to one address from one network | 5 in 15 minutes | A stranger spending the owner's allowance |
| Codes sent to one address from all networks | 12 an hour (4 on the department's server) | A distributed flood of one inbox |
| Codes sent to one address from all networks, in a day | 20 | A guesser who is in no hurry |
| Wrong codes for one address from all networks, in a day | 20 | A guesser who asks for a new code from a new network each time |
| Wrong codes for all addresses, in a day, before codes pause for new devices | 200 | A guesser who tries many addresses |
| Codes sent from one network, across all addresses | 60 an hour (120 on the department's server) | Mail that would damage the sending account's reputation |

The limits are shaped around the organisation's network. Many staff reach the
server from one public address, so the limits per network are generous and a
correct code costs nothing against them. An address that has signed in
successfully from the same network in the past thirty days passes the three
sending ceilings, so an attacker who floods an address cannot lock its owner
out from their usual network.

A second request for a code within a minute of the first does nothing. The
existing code and its count of wrong guesses are kept, so refreshing the page
or opening a new tab cannot reset the count.

## What the sign-in page reveals

The sign-in page answers in the same way whether or not an address may sign
in, as [Who can reach what](who-can-reach-what.md) describes. For an address
that may not, the gateway stores a code that is never sent, so the step that follows behaves identically, down to the count of
wrong guesses. The email is sent after the page has answered, so the time
taken does not reveal the difference either.

One exception is deliberate. If the role a page needs is given only to
domain groups, the sign-in page names the domains, and it declines an address
at another domain before sending a code. The person is then not emailed a code
that would be refused after they had used it. The domains are not a secret,
and the role itself is checked afterwards on every request.

## The sign-in forms

The gateway accepts the sign-in forms only from its own page. Every tool on
the department's domain counts as the same site, and browser cookie rules do
not separate one site's hosts from each other. Without this check, a
compromised tool could drive a visitor's browser through the sign-in steps
with a code its operator had requested, leaving the visitor signed in as
someone else. The gateway therefore refuses a form that the browser reports
as coming from another host.

The first version of this check refused the literal origin `null`, which
mobile browsers send for the sign-in page's own forms under its privacy
settings. On 11 October 2026 it stopped every mobile sign-in on two of the
data lab's servers until the release was rolled back. The check now relies on
the browser's separate report of whether a request is from the same host,
and every change is tested against nine recorded header patterns from real
desktop and mobile browsers. Older versions of Safari do not send that
report, and the remaining risk with them is accepted: another site can make
such a browser sign out or start a sign-in, but cannot complete one.

## How long a session lasts

A session lasts two hours by default, or twenty-four hours if the person ticks
"Keep me signed in". On the department's server the two lifetimes are twelve
hours and thirty days.

A session in use renews itself, every hour by default and every six hours on
the department's server. A change to the rules takes effect at each person's
next request. A person who may no longer sign in is signed out, a person
removed from the admin listing loses the admin pages, and a change to a
person's roles or lists applies straight away. A person whose domain leaves
every domain group that holds a role continues as a member if they still hold
a role.

However often it renews, no session lasts longer than a fixed time from the
moment the person signed in: seven days by default, or the "Keep me signed in"
lifetime if that is longer. On the department's server that is thirty days.
The person then signs in again with an emailed code or a passkey.

A guest is never given the longer lifetime, and a break-glass session never
renews. [Who can reach what](who-can-reach-what.md) and
[Break-glass cards](break-glass-cards.md) explain why.

## Signing out

Signing out ends the session for every tool on the domain. The gateway asks
for confirmation first, so a link alone cannot sign anyone out.

Signing out also leaves a mark in the browser that holds only the time of
the sign-out. The static sites read it and delete the staff pages they saved
on that device for offline use, and their list of pages recently viewed. A
session ended some other way, by an administrator or from another device,
leaves no mark in the browser it was used in.

The confirmation page also offers to sign out on every device. That ends every
session the person has, on this device and any other, including one someone
else may be using.

A person can list their own sessions on the Your sessions page, which the
welcome page and the passkeys page link to. Each session shows the browser,
when it signed in and when it was last used, and the page marks the browser
being used. The person can sign out any other session, or every session except
this browser's. This browser stays signed in under a new cookie, so a copy of
its old cookie in anyone else's hands ends too. The gateway emails the person
each time, as it does when a passkey is added, so a stolen session that signs
its owner out is noticed. Guests have the page too; break-glass cards do not.

The Sessions page lists every session, with the person, when they signed in,
when the session was last used and the browser. An administrator can sign out
one session, one person on every device, or, in an incident, everyone except
themselves. Each action is confirmed on the page, recorded in the admin audit
and emailed to the other administrators. A session also ends at once when the
person's administrator authenticator is replaced or removed, or when the
passkey it was started with is removed.

When the gateway began keeping sessions, a person already signed in stayed
signed in: their session moved across at their next request.

## Where a person lands

After signing in, a person returns to the page they asked for, provided it is
an `https` address on the server's own domain. Any other destination,
including an address on another site, is replaced with the gateway's own
signed-in page. The sign-in page therefore cannot be used to send someone to a
look-alike site after they have entered a code.
