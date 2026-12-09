---
title: The sign-in gateway
summary: One small service signs people in with an emailed code and decides, on every request, whether they may open each of the organisation's web tools.
status: live
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 2
lastmod: 2026-12-05
---

The gateway is Interlock, the component of Backbar that handles sign-in and
access. It puts one sign-in in front of an organisation's web tools. A
person enters their work email address, receives a code by email and types it
in. From then on, the gateway decides on every request to every protected tool
whether that person holds a role that opens the page they asked for. It stores
no passwords, uses no outside identity provider, and keeps its records in a
single database file. These pages are written for someone who is comfortable
with terms such as cookie and reverse proxy but has not read the code.

## The pages

[How it works](how-it-works.md) follows a request from the browser through
the reverse proxy to the gateway and back. [Signing in](signing-in.md) covers
the emailed code, the limits on guessing it, and how long a session lasts.
[Passkeys](passkeys.md) covers signing in on a phone without a code.
[Who can reach what](who-can-reach-what.md) sets out the roles each tool
declares, who the gateway gives them to, and who may sign in.
[Administrators](administrators.md) covers the admin tier, its second factor
and its records. [Break-glass cards](break-glass-cards.md) explains emergency
access by QR code and the risk it carries.
[Teams](teams.md) records the decision on what a team is, how teams are stored and the order of work to bring the code into line. [What the gateway holds](what-the-gateway-holds.md) lists the records the
gateway keeps and how each is protected.
[Security hardening](security-hardening.md) gathers the defences in one place,
and [Reviews](reviews.md) records how the gateway has been reviewed and what
each review changed.

## Decisions still open

These questions are listed here so that there is one list.

- Whether any tool should move to a separate domain. Every tool on the
  organisation's domain can set the shared session cookie in a visitor's
  browser, so a compromised tool could sign a visitor in as someone else. The
  gateway refuses the cruder forms of this, but only a separate domain with
  its own gateway removes the risk.
