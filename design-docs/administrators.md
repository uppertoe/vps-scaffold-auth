---
title: Administrators
summary: How the admin tier is granted, how its second factor is issued and checked, how it differs from an app's own roles, and what the admin pages can change and record.
weight: 4
lastmod: 2026-11-28
---

## Who is an administrator

An administrator is an address on a fixed list in the gateway's settings. The
list is an exact list of addresses, not a domain, and no admin page can add to
it. Removing an address from the list takes effect at that person's next
request, on the admin pages and on the tools.

Only a normal sign-in can hold the admin tier. A break-glass session, a guest
session or a member's session is never treated as an administrator, whatever
lists it carries.

Being a gateway administrator gives no role in any app. An app's roles are
given on its page, to administrators as to anyone else. On the department's
server, the administrators hold each app's Administrator role through the
Server Administrators list.

## The second factor

An emailed code is only as safe as the inbox it is sent to, so the gateway
can require administrators to take a second step as well: a six-digit code
from an authenticator app, or a passkey that stands in for one. The second
factor is on for the department's server.

Administrators sign in exactly as staff do, with an emailed code or a
passkey. The second step is asked for only at the admin door, which an
administrator reaches by opening the gateway's admin pages. An
administrator's roles in the apps do not depend on the second step: an
administrator who has been given an app's Administrator role holds it from
the moment of signing in, as anyone else given that role does.

The second step lasts twelve hours, however long the session lasts. After
twelve hours, the admin door asks again; with a passkey, that is a single
check of the face, fingerprint or PIN.

Administrators do not set up their own second factor. If a sign-in could set
one up, whoever controlled the inbox could set it up, which would defeat its
purpose. The first administrator's secret is created with a command run on
the server. After that, a signed-in administrator creates or resets a
colleague's secret on the admin pages, where it is shown once to be passed on
in person. An administrator with no secret still signs in as staff, and the
admin door asks another administrator to set one up.

The person who creates a secret sees it once, and so could in principle act
as that administrator. Administrators are therefore trusted equally, as they
already are by their power to issue break-glass cards.

The gateway checks the authenticator code with these limits:

- Five wrong codes for one administrator within fifteen minutes lock that
  account for the rest of the period.
- Each attempt is recorded before the code is checked, so many attempts
  arriving together cannot all be checked before any is counted.
- If the gateway cannot record an attempt, it does not check the code, and
  the administrator is asked to try again shortly.
- A code that has been accepted once is refused if it is presented again,
  so that a code seen over someone's shoulder cannot be reused.

When the second factor is first turned on, administrators who are already
signed in lose the admin pages at their next request and keep their other
access. A session from before the change, or from before a person became an
administrator, does not carry the second step, so the admin door asks for it.

## The admin pages

The admin pages sit on the gateway's own host. Anyone else who is signed in
and opens an admin page is shown the no-access page, which names the address
they signed in with.

A sidebar holds six sections: Home, People, Apps, Groups, Break-glass cards
and Activity, with Settings at its foot. On a phone the sidebar becomes a bar
along the bottom of the screen.

Home greets the administrator and lists four tasks: Give access, Check a
person, Invite someone and New card. Below them, "Waiting on you" lists
anything that needs an administrator, each with one button that deals with
it, and "Your apps" shows how widely each app is open.

People is the place to start with one person. A search finds an address, and
the person's page shows what they can open and why, the lists they are on,
where they are signed in, what has happened lately and their invitations,
with Give access, Sign out everywhere and Add to a list beside them.

The search box at the top of every page finds people, apps, groups and cards
as the administrator types, and Cmd-K or Ctrl-K reaches it from anywhere.
Without its script the box is an ordinary search form, and the results page
works the same way.

Give access gives one role in four short steps: who (a person, a list or
everyone at a domain), the app and role, how long (for a person), and a check
of what will change before Save. It refuses what the app's page refuses, and
Save is the app's page's own save, so the change is recorded and emailed in
the same way.

| Section | What an administrator can do there |
|---|---|
| Home | See what is waiting, start a task, and see how widely each app is open |
| People | Find a person and see what they can open and why, and act for them; send, resend and withdraw invitations; see who is signed in where, and sign out one session, one person or everyone |
| Apps | Give each app's roles and take them away, see which paths each role opens, and see who can reach each site |
| Groups | Manage domain groups and lists, including lists filled from a feed |
| Break-glass cards | Make, replace and withdraw cards, manage the card designs, and download each card's printable PDF |
| Activity | See sign-in attempts and which tools each person reached, and every change made on the admin pages and who made it |
| Settings | Change the break-glass session length, who is notified when a card is used and the site logo; manage administrators' authenticators (Admin 2FA); approve which apps may read the members of which lists (App feeds) |

Most of the pages contain no scripts. The Apps pages, the new-card form and
the card design editor each carry one script written into the page, and the
gateway's content policy allows that script alone, by its hash. Every page
also loads the search script from the gateway's own address, and the policy
names that address exactly. Every change requires a form token that is
bound to the administrator's own session, so another site cannot submit a
change on an administrator's behalf.

Every change is recorded with the administrator who made it, what changed,
their network address and the time. The other administrators are also
emailed about each change to an app's roles and each approval on the App feeds
page. The access log keeps one row per person,
tool and hour rather than one per request. Both records are kept for one year
and then deleted.

<!-- TODO (proposal, not built): role descriptions. Give access describes
only the User role, from the app's paths, because the manifest says nothing
more about any other role. A `@role-note <app> <role> <one sentence>` line in
an app's Caddy snippet would let the app say what each role is for, in the
app's own words, and Give access would show it under the role's label. The
note is shown as text only and changes no access. -->
