---
title: Simplifying Interlock's administration
summary: An inventory of every admin page, control and grant concept, what each becomes when structural policy moves into the server repository, and the proposals for suspension, explanation, the declared file, migration and the team lead's workflow.
status: proposal
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 12
lastmod: 2026-12-08
---

This page is a proposal. It describes no running behaviour, and nothing in it
has been built. It was written from `origin/main` at `ea3af81`, the teams decision in [Teams](../teams.md), and the reference model on the
`r01-reference-model` branch. The guarantees that this proposal must keep, and
the tests that hold them, are in [Team invariants](team-invariants.md). This page
uses the same terms as those two pages: a team, its lead, the administrators,
`access.yaml`, and the decision stages suspended, may enter the app, may enter
the team, which roles, and the record.

## The approved philosophy

The owner has approved this principle: structural authority is declared,
individual access is administered, and effective permissions are explained.
The person who administers Interlock is probably not an identity specialist.
That person understands the organisation, and the interface should ask them
for nothing more.

Three responsibilities follow for the admin pages.

- **Act.** An administrator gives, removes and extends one person's access,
  manages the members of groups and teams, sends invitations, and issues and
  withdraws break-glass cards.
- **Understand.** An administrator sees who can reach what, why, and under
  which conditions, from a person's side and from an app's side. Every entry
  names its source, such as "hospital email domain, declared in the server
  repository", "equipment committee, 15 members" or "given directly by Jane
  until 1 March 2027".
- **Oversee.** An administrator sees access that is about to end, feeds that
  are stale or failing, cards and their use, and any access that is
  exceptional.

Structural policy moves into one constrained, validated file in each server's
repository, which the deploy checks. The file is data, never executable code.
It declares the trusted domains, which apps admit the public, which networks
confer access, which feeds fill which groups, which apps may read which
groups, and what each group confers. Apps already declare their own roles,
card roles and card pages in their Caddy snippets, and they keep doing so. A
hand-kept group stays wherever it represents a real fact about the
organisation, such as an equipment committee: its members are administered in
Interlock, and what it confers is declared in the repository. Nothing
clickable may grant access to a crowd, by which this page means any set of
people who are not each named, such as everyone at a domain, everyone on a
network or the public.

## Inventory

Each row names one page, control or concept as it is today, what it does, and
what it becomes. The classes are these.

- **Act** stays an action in the admin pages.
- **Declare** moves into the server repository's access file.
- **Understand** and **Oversee** are shown but change nothing.
- **Eliminate** removes the concept outright. Each such row says why nothing
  is lost.
- **Keep** leaves the item as it is. This class is used for the
  administrators' own security settings and for internal mechanisms that no
  administrator handles.

The last column names the security guarantee the item carries, by its row in
`docs/security-assumptions.md` where there is one, and the mechanism that
keeps the guarantee after the change.

### Who administers

| Item today | What it does | Class | Guarantee and how it survives |
|---|---|---|---|
| The administrators' list (`ADMIN_EMAILS`) | Names the exact addresses that hold the admin tier. No page can add to it. | Keep | G5 and G14 are unchanged. The list is already declared in the server repository, in the encrypted settings, and it stays there. |
| The admin second step: an authenticator code or an admin passkey | Asks an administrator for a second factor at the admin door, which lasts twelve hours. | Keep | G5, G19 and G44 to G47 are unchanged. |
| Admin 2FA page: setup codes, own authenticator, removal | Lets one administrator issue or reset a colleague's authenticator, and set up their own with a confirmed code. | Keep | G44 to G47 are unchanged. The page is renamed "Administrators' authenticators" and is the only item left under Settings. |
| Remove a person's passkeys | Deletes a person's passkeys and the sessions they started. | Act, on the person's page | G20 and G69 are unchanged, because the handler is unchanged. |

### Structural sources of access

| Item today | What it does | Class | Guarantee and how it survives |
|---|---|---|---|
| Domain group, as a named set of domains | Lets an administrator give a role to everyone at a set of domains. | Eliminate | The name existed only so that the admin pages had something to give a role to. The file lists each trusted domain with a label and says what each confers, so the set needs no name. Nothing is lost, because a role given to a group of two domains is the same as the role given to each. |
| Add or remove a domain | Widens or narrows a domain group. | Declare | The webmail refusal in `internal/store/roles.go` moves into the validator, which also refuses a public suffix such as `edu.au` and the server's own domain. G33 (the one test of who is staff) reads the declared domains. G57 (the sign-in page names only known domains) reads the same list. |
| Organisation name of a domain group | Names the organisation on a withdrawn card's page. | Declare | The file holds one organisation name. It changes nobody's access. |
| Expected address form of a domain | Suggests the usual shape of an address at the domain on the code page. | Declare | G52 is unchanged: the form only suggests an address. The validator accepts only the forms the code already knows. |
| Create or delete a list | Makes a group that roles can be given to. | Declare | A group exists because the file declares it. G9 (no group carries a reserved name) moves into the validator as well as staying in `ValidGroupName`. When the file drops a group that still has members, the validator warns, and Interlock keeps the members for 30 days so that a mistaken deploy can be reversed. |
| List label | The name administrators see. | Declare | It changes nobody's access. |
| List includes (one list counting another's members) | Lets a hand-kept list admit the members of another list. | Eliminate | An include existed only to manage another list. The file can say that two groups confer the same role, which is explicit where an include was hidden. The include rules that exist only to keep includes safe, the cycle check, the refusal for feed-filled lists and the outsider check in `staffOnlyListOutsiders`, go with it. The migration flattens each include into the declared conferrals and reports any include that an app reads through the members endpoint, because flattening changes what that app is told. |
| Staff-only list | A list that holds any role other than User accepts only staff. Interlock infers the property today from the roles the list holds. | Declare (owner's decision) | G34 keeps its protection, and the file now declares the property on each list as `staff-only`, so that removing a role cannot change it. A list declared staff only accepts only addresses at the trusted domains, and the validator refuses a list that confers a role other than User and is not declared staff only. The group's page says whether the list is staff only, as declared in the server repository. No administrator sets it in the pages. Question (f) states the guarantee that removal only takes access away. |
| Feed-filled list, rotating feeds, auto-apply delay (`GROUP_FEEDS`, `GROUP_FEED_ROTATING`, `GROUP_FEED_AUTO_APPLY_AFTER`) | Fills a list from an outside feed such as the roster, every hour. | Declare | These are already declared in the server repository, in the auth service's compose file. They move into the access file so that a group and its feed are read in one place. The feed tokens stay in the encrypted settings. |
| Held feed change: Accept, Keep current members | Holds a change that adds or removes more than a quarter of a list until an administrator accepts it or keeps the current members. | Act | The hold thresholds in `group_feeds.go` are unchanged. Accept still carries the hash of the change shown, so an administrator never accepts a change they have not seen. |
| Sync now | Fetches a feed at once, outside the hourly schedule. | Eliminate | A held change's Accept already fetches the feed again before applying it. Otherwise the feed is fetched every hour and retried when it fails, and the group's page shows when the next fetch is due. Nothing is lost except an early fetch, and the feed's own app can be fixed and left to the schedule. |
| Feed retries and alerts | Retries a failed fetch and sends a web notification when a feed fails. | Oversee | Unchanged. Home lists each failing or held feed. |
| App feeds page: approve and withdraw | Lets an administrator approve each app that reads the members of a list. | Declare, and the page is eliminated | G22 and G32 are unchanged in effect. The finding of 17 November was that an app's own snippet could widen the lists it reads with nothing on the organisation's side to approve it. The access file is now that approval: the validator refuses any `scaffold-members` read that the file does not also list, and the file is a separate, organisation-owned file under signed deploys. |
| A role given to a domain group | Gives a role to everyone at the group's domains. | Declare | G31 and G33 are unchanged. The validator refuses a declared role that the app does not declare (G43), a card role (G49) and any role in a team app (G99, and the single rule the teams decision adopts). |
| A role given to a list | Gives a role to a list's members. | Declare | G34 is derived from these declarations. The same refusals apply as for domains. |
| A role given to the organisation's network (`NETWORK_RANGES` and the assignment) | Admits any request from the network's ranges, signed in or not. | Declare | G11 and G31 are unchanged: the validator refuses any role but User for a network. It also refuses a range wider than a /16 for IPv4 or a /32 for IPv6, and any private, loopback or link-local range, because such a range would admit the server's own containers. |
| A role given to guests | Opens a public app to anyone with a verified address. | Declare | G40 and G31 are unchanged: the validator refuses any role but User for the public. The review warning that a change opens an app to the public becomes a line in the deploy's summary of effective changes. |
| A role given to one person, with an end date | Gives one address a role until a date or permanently. | Act | G55 (`giveRefusal`) still decides every person grant. G86 (the access review) still applies to person grants only. |
| Change a person's end date | Extends or shortens a person's role. | Act | The restore ledger's role-until kind is unchanged, so a restore never lengthens a role (SM117). |
| Invitation: send, resend, withdraw, check, edit | Emails one address a link that gives one role once accepted. | Act, folded into giving a person access | G30 is unchanged. Giving access to an address that has never signed in offers "Email an invitation" as a choice in the same form. The separate Invitations pages are eliminated, and open invitations are listed on the person's page and in Home. |
| Give access, the four-step guided flow | Gives one role to a person, a list or a domain. | Eliminate as a separate flow | Two of its three kinds of "who" are now declared. What remains, one person and one role, is the Give access form on the person's page, which still calls `giveRefusal`. |
| An app's page: edit, review and save role holders | Changes who holds each of an app's roles, for every kind of holder. | Eliminate the editing; the page becomes Understand | Crowd rows can no longer be edited. The review's warnings, "this leaves a role with nobody" and "this opens the app to the network or the public", become validator warnings in the deploy's summary. Person grants are changed from the person's page. |
| Role notes, card roles, card pages and the team opt-in | The app's own declarations in its snippet. | Keep (already declared) | G48 to G51 and G99 are unchanged. They stay in each app's snippet, which is already in the server repository. |
| Leftover roles (a role the app no longer declares) | Lists assignments that give nothing. | Oversee, for person grants only | G43 is unchanged. A declared conferral of an undeclared role is refused by the validator, so only person grants can become leftovers. Home lists them with Remove. |
| Roles now kept for cards | Lists people who hold a role the app has since kept for cards. | Oversee, for person grants only | G49 is unchanged. The validator refuses a declared card role, so only person grants can appear here. |
| App-wide grants in a team app | Lists app-wide grants that give nothing in an app that uses teams. | Eliminate | The teams decision adopts one rule at role resolution, and the validator refuses such a declaration. The migration removes the person grants of this kind and records each removal. |
| Cards made before app roles | Lists cards that name a group and open nothing. | Eliminate | The migration withdraws every such card and records each withdrawal. G7 is unchanged. |
| Cards that open nothing | Lists cards whose role the app no longer keeps for cards. | Oversee | G50 is unchanged. Home lists each one with Withdraw. |

### Break-glass cards

| Item today | What it does | Class | Guarantee and how it survives |
|---|---|---|---|
| New card, Replace, Withdraw | Issues a card for one app, role and page; replaces its code; withdraws it. | Act | G7, G23, G25, G50 and G51 are unchanged. |
| Card designs: create, save, delete, and choosing a card's design | Sets each card's colours, logo, wording and printed size. | Eliminate (owner's decision) | The designs exist only to style cards. Cards take their look from the organisation's brand pack (Label) in the repository, and each card prints its own place and wording. This removes the only image upload an administrator can make. G64 still applies, because the logo from the repository is checked with `CheckSVG` when it is loaded. G62 and G88 still apply to drawing it. |
| Card settings: session length, who is notified, the webhook | Sets the break-glass session length (at most twelve hours), the people emailed on each use and the notification address. | Declare | G71 and the twelve-hour cap are unchanged, and the validator refuses a longer session or an `http://` webhook. |
| The site logo | Sets the logo on the sign-in pages and cards. | Declare (owner's decision) | As for card designs. |
| A card's use | Emails and notifies the chosen administrators on each scan. | Oversee | Unchanged. Home lists each card used in the last seven days. |

### People, sessions and records

| Item today | What it does | Class | Guarantee and how it survives |
|---|---|---|---|
| Staff, member and guest | The three kinds of person's sign-in. | Understand | G29 and G33 are unchanged. The person's page says which kind the person signs in as, and why, in one sentence. No administrator sets it. |
| The recheck of a refusal | Decides a refusal again after a fresh read of a person's lists. | Keep | SM76 is unchanged. It is internal and has no control. |
| Sessions page: sign out one session, one person, everyone | Ends sessions at once. | Act. One session and one person move to the person's page, and "Sign out everyone" moves to Activity. | G23 and G37 are unchanged, because the handlers are unchanged. |
| People: search and the person's page | Shows what one person can open and why, and acts for them. | Understand and Act | This page becomes the centre of the admin pages. |
| Search box (Cmd-K) | Finds people, apps, groups and cards. | Keep | G53 and G54 are unchanged. |
| Activity: sign-ins, access and the admin audit | The records of who signed in, what they reached and what administrators changed. | Understand | Unchanged, with one year's retention. |
| The access review (`ACCESS_REVIEW_UNUSED`, 180 days) | Removes a person grant that has gone unused, after a notice, and emails a weekly summary. | Oversee; the period is declared | G86 and SM100 to SM105 are unchanged for app-wide grants. For teams, see the answer to question (e). |
| Reminders seven days before a role ends | Emails the person and the administrator who gave the role. | Oversee | Unchanged. Home lists access ending within 14 days. |
| Home, "Waiting on you" | Lists what needs an administrator, each with one button. | Oversee | Its sources change: the unused domain group and the feed-group-with-includes items go with their concepts, and any active group suspension and any person suspended for more than 30 days are added. |
| Notices after an action | A short-lived cookie that shows a confirmation. | Keep | It is an implementation detail with no control. |

### Teams

| Item today | What it does | Class | Guarantee and how it survives |
|---|---|---|---|
| Make a team | Only an administrator makes one, on the app's page. | Act, by any person who may start a team, who becomes its lead | G99 is unchanged. Interlock generates the ID, as the teams decision says. |
| Add or remove a member; give or take a role | Changes a team's members and roles. | Act, by the team's lead or an administrator | SM437, SM438, SM458 and SM459 are unchanged. A lead's change is audited and notified as an administrator's is. A lead adds only a person whom the Theatre already admits and gives only a role the app declares delegable. An administrator alone may add someone the Theatre does not admit, as a direct grant with an end date. |
| Retire a workspace | Closes it, removing every member and role. | Act, by a lead or an administrator | SM441 and SM444 are unchanged. Closing retires and never deletes at once. |
| The per-role access review clock for workspaces | Removes a workspace role that has gone unused. | Replaced, as question (e) proposes | SM446, SM447 and SM463 are replaced by entries for the new clock. |

### New items

| Item | What it does | Class | Guarantee |
|---|---|---|---|
| Suspend and lift a suspension | Removes access from a person at once and until lifted. Removes access from a whole group, domain, network or one app's public access as a group suspension that lapses after 24 hours. | Act | Question (a) below. |
| Rules | Shows the declared file in words, with the commit and date it came from. | Understand | It changes nothing. |
| The summary of effective changes | Lists what a deploy changes in who can reach what. The deploy computes it before the release is switched, and Interlock emails it to the administrators. | Oversee | It replaces the email that each crowd grant sent the other administrators. |

## The questions

### (a) Suspending a person, a group or a domain without a deploy

**Proposal.** An administrator can suspend one person at once, and can apply a
group suspension to a whole source of access. Each is a button: on a person's
page for a person, and on a group's page and on each trusted domain, network and
public app on the Rules page for the group suspension. A suspension only ever removes
authority. It is kept in Interlock's database with the administrator who made
it, the reason they gave and the time, and it takes effect at the next request,
because the role cache is dropped as it is for any change today.

The two kinds differ in how long they last, and in what they ask of the
administrator.

- **Suspending one person** is immediate and lasts until an administrator lifts
  it. It needs the administrator's ordinary admin step.
- **Group suspension on a whole group, domain, network or one app's public
  access** may be applied only by an administrator who has just confirmed with
  their authenticator. It lapses after 24 hours unless the repository is
  changed to make it permanent, which means a signed commit that removes or
  narrows the source in `access.yaml`. While a group suspension is active, the home page
  shows it prominently, with the time at which it lapses.

| Suspended | What stops |
|---|---|
| A person | Every role the person holds, from every source, in every app and team. Their sessions end at once. The sign-in page treats the address as one that may not sign in, with the same page as any other address (G11). If the person is an administrator, they also lose the admin tier at their next request. |
| A group (group suspension) | Everything the group confers. The members stay, so lifting the group suspension, or its lapse, restores the group exactly. |
| A domain (group suspension) | Everything the domain confers. Addresses at the domain stop counting as staff (G33), unless they hold access some other way. |
| A network (group suspension) | Everything the network confers. |
| One app's public access (group suspension) | Guest sign-in to that app, and every guest session there. |

**How "never grants" is kept.** Suspension is the first stage of
`policy.Decide`, ahead of every other stage. The order is suspended, may enter
the app, may enter the team, which roles, and, in Circuit, the record. A
suspended person is therefore refused with the reason `suspended`, and no grant,
membership, lead appointment, temporary role or invitation can admit them. A
property test runs the reference model's generated inputs with and without any
set of suspensions and requires that what is admitted with them is always a
subset of what is admitted without. A mutation entry moves the stage after role
resolution and must be caught. Two refusals protect the admin pages: an
administrator cannot suspend themselves, and cannot suspend the last
administrator who is not suspended. A suspension is a removal, so it is recorded
in the restore ledger before it is saved, and a restore of an older database
makes it again (G87). Lifting a suspension is a grant, so a restore never
replays it. A restore never makes a lapsed group suspension active again, and it
never drops a group suspension that was active: the restore ledger records each group suspension and
its end time before the group suspension is saved, and a restore applies only the group suspensions
whose end time has not passed.

**What a suspension cannot do.** A person who is suspended can still reach an
app that admits the organisation's network, while they are on that network,
because the network admits requests without naming anyone. A network admission
carries no identity, so it cannot be refused by name. The person's page says so
when it is relevant, and offers group suspension on the network.

**Reconciling with the file.** The group suspension lapses by itself after 24 hours, so it
cannot become a second, hidden policy. If the repository changes the source
within that time, the change takes over and the group suspension is recorded as settled in
the audit. The deploy's summary of effective changes says so when a deploy
declares something that a group suspension is suspending, and the group suspension continues to apply
until it lapses. A person's suspension never settles by itself, because the
person may hold access through a domain that stays declared. After 30 days,
Home asks an administrator to lift it or to remove the person's access.

### (b) Saying what access remains when a direct grant is removed

**Proposal.** Removing a person's role, or a person from a group, ends with a
confirmation that lists what the person can still open in that app, and from
which source. The list is not produced by a second function. `policy.Decide`
returns the deciding stage and the source of each role it grants, and the
confirmation renders those. The evaluator that enforces is therefore the
evaluator that explains, and the explanation cannot drift from the decision. A
unit test requires that the confirmation's lines equal `Decide`'s sources for
the same person and guard.

The confirmation reads like these examples.

> Jane's direct access to Planka has been removed. Jane can still open
> Planka as a User, because her address is at hospital.example.org, the hospital
> email domain, which the server repository declares. If Jane should not open
> Planka at all, you can suspend her.

> Sam has been removed from the equipment committee. Sam can still open
> Records as an Administrator, because Sam was given that role directly by
> Alex until 1 March 2027.

> Caffeine admits anyone on the hospital network, so Jane can also open
> Caffeine while she is on that network.

The same lines appear before the change, so the administrator can stop and
choose Suspend instead. A team lead sees only the sources inside the team, because `Decide`'s sources
are filtered to the team for a lead. The confirmation never tells a lead what
the person can open elsewhere in the organisation, because a lead's view must
not reach outside the team.

### (c) The shape of the declared file

**Proposal.** One YAML file, `access.yaml`, at the root of each server's
repository, mounted read-only into Interlock beside `app-roles.tsv`. It holds
a version, the organisation, the trusted domains, the networks, the groups
and, for each app, who holds which role. It has no expressions, no
templating other than the domain placeholder already used in the manifest,
and no way to name a person. It is the second of the three places that the teams decision names: the server's repository holds it and the deploy checks it. It replaces `NETWORK_RANGES`, `GROUP_FEEDS`,
`GROUP_FEED_ROTATING`, `GROUP_FEED_AUTO_APPLY_AFTER`, the access review's
period, the break-glass settings and the App feeds approvals. The feed tokens
stay in the encrypted settings.

This example is modelled on one anaesthesia department's app snippets, auth
service compose file and deployment records, with every name replaced, and its
`staff-only` values are illustrative. The migration's export writes the
real file from the live database, and the comparison in (d) proves it.

```yaml
version: 1
organisation: Example Anaesthesia

domains:
  hospital.example.org:
    label: hospital email domain
    address-form: first.last
  institute.example.org:
    label: a research institute

networks:
  hospital:
    label: hospital network, including guest Wi-Fi
    ranges: [203.0.113.0/24]

groups:
  consultants:
    label: Consultants
    staff-only: true
    feed: https://roster.{$DOMAIN}/feeds/staff/consultants.json
  fellows:
    label: Fellows
    staff-only: true
    feed: https://roster.{$DOMAIN}/feeds/staff/fellows.json
    rotating: true
  registrars:
    label: Registrars
    staff-only: true
    feed: https://roster.{$DOMAIN}/feeds/staff/registrars.json
    rotating: true

feeds:
  hold-after: 12h

apps:
  caffeine:
    user: [hospital.example.org, institute.example.org, network hospital]
  formulary:
    user: [hospital.example.org, institute.example.org, network hospital]
  handbook:
    user: [hospital.example.org, institute.example.org]
  letters:
    user: [hospital.example.org]
  records:
    user: [hospital.example.org]
  insights:
    user: [hospital.example.org]
  planka:
    user: [hospital.example.org]
    reads: [consultants, fellows, registrars]
  # Each remaining app is listed in the same way. An app that admits only
  # named people is listed with "user: []", so that a closed app is a
  # decision rather than an omission.

cards:
  session: 8h
  notify: [administrators]

review:
  unused: 180d
```

A source is a trusted domain, `group <name>`, `network <name>` or `public`.
Roles other than User are mostly given to named people, so most apps list
only `user`. A hand-kept group, such as an equipment committee, would appear
under `groups` with a label and no feed, and its conferral would appear under
the app, for example `owner: [group equipment-committee]`.

**What the validator refuses.** The check runs in Theatre's CI, in the
deploy before the release is switched (as `-check-config` does today), and
again when Interlock starts, which refuses to start on a file it would refuse
(G14).

- An unknown key, a missing or unknown version, or a file larger than 64 KiB.
- An app, role or host that the manifest does not declare (G43).
- A card role given to any source (G49), or any role in a team app (G99).
- A network or the public given any role but User (G31).
- A domain that is webmail, a public suffix, the server's own domain, not a
  valid host name, or listed twice.
- A network range wider than a /16 for IPv4 or a /32 for IPv6, or any
  private, loopback, link-local or unspecified range.
- A group that confers a role other than User and is not declared
  `staff-only: true`, so that G34 holds for every list the file declares.
- A group name that `ValidGroupName` refuses or that is reserved (G9), a
  group referred to but not declared, or a feed that is not an https address
  on the server's own domain or another domain the file names.
- An app reading a group that the file does not list for it, or that its own
  `scaffold-members` marker does not ask for (G32), and any team app reading a
  group (SM468).
- A break-glass session longer than twelve hours, or an `http://` webhook.
- An access review period shorter than 30 days.

The validator warns, and does not refuse, when a domain or group confers
nothing, when a role is left with no declared source, when an app is newly
open to the public or the network, or when an app in the manifest is missing
from the file. The deploy also runs `-simulate-access`, which computes who can reach what
before and after the change, with the same loader and the same `Decide` that
the running gateway uses. This happens before the release is switched. The
summary reports people gaining and losing each app, new roles other than User,
and changes to public and network admission. It reports a rule about a domain,
a network or the public as a class of people, and lists the number of
identities observed in that class separately. Interlock emails the finished
summary to the administrators once it starts, and computes nothing itself.

**Decided by the owner on 8 December 2026.** Structural changes move from "an administrator
with a second factor, with the other administrators emailed" to "a signed
commit to the server repository, deployed by the release tree, with the
administrators emailed a summary". Signed pushes and the verified-HEAD wrapper
already protect the release tree. Renovate's rules should exclude
`access.yaml`, and the CI check should refuse a change to it in a commit
authored by a bot.

### (d) Proving the migration changes nobody's access

**Proposal.** The migration has six steps for each server, run on the larger
server first and the smaller second. The smaller server is the simpler case: one
network with two ranges, no feeds and no app reading a group.

1. **Export.** A new one-shot command, `-export-access`, reads the live
   database read-only inside the running container and writes `access.yaml`
   from the domain groups, list and crowd grants, networks, feeds and App feeds
   approvals. It sets each list's declared `staff-only` value from what the
gateway derives for that list today. It also writes a report of everything it cannot express: each
   include, each include that an app reads, crowd grants of roles the
   manifest no longer declares, app-wide grants in team apps and cards made
   before app roles.
2. **Validate and commit.** The owner reads the file and the report, and
   commits the file. The validator must pass.
3. **Compare decisions.** A second command, `-compare-access`, which becomes
   the permanent `-simulate-access` that the deploy runs, builds the
   `policy.Grants` that the database gives today and the `policy.Grants` that
   the file plus the remaining person grants give, and calls `policy.Decide`
   on both for every subject and every guard. The subjects are every address
   in the sessions, the access log for the last year, the sign-in events,
   role assignments, list members, invitations and workspace members; a probe
   address at each trusted domain; one webmail address; and each kind of
   session (staff, member, guest, card, none) for each. The addresses are the
   first, last and one address outside each network range, with no session
   and with each kind of session. The guards are every app, role and host in
   the manifest, as a role guard and as a person guard. The larger server has
   about 40 guards, so the comparison is about 200,000 calls to a pure function and
   takes seconds. It also compares who may sign in and as which kind, the
   domains the sign-in page names for each guard, the members each approved
   app is given by the members endpoint, and the set of staff-only lists. Any
   difference is listed with the subject, the guard, both outcomes and both
   reasons. The migration goes ahead only with no difference, or with each
   difference explained in the report and accepted by the owner. The one
   exception is the declared `staff-only` value of each list: the comparison
   must show zero changes in effective decisions that result from it, and
   the owner accepts no difference there.
4. **An independent check.** Once the reference model on the
   `r01-reference-model` branch is merged, the comparison also runs it on both
   inputs, so that the file's grants are checked against the documented
   semantics as well as against `Decide`. A property test in CI generates
   random stores with the model's generator, exports each to a file, loads
   the file back and requires the same decisions for every subject and guard.
5. **Shadow running.** Interlock runs for seven days with the file loaded but
   not enforced. It decides from the database, decides again from the file,
   and counts any disagreement by app, role and kind of reader. Home shows
   the count, and the switch waits until it has stayed at zero.
6. **Switch.** Interlock enforces the file. The crowd grants in the database
   become read-only and are deleted after 30 days, so that switching back
   within that time needs no restore. The restore ledger's kinds for groups,
   includes, domains, readers and crowd grants retire, because a restore of
   the database can no longer bring back a crowd grant that the repository
   has removed.

### (e) One workflow for Theatre's administrators and team leads

**Proposal.** Interlock serves one person-centred workflow, with a scope. An
administrator's scope is the organisation. A lead's scope is one team. Both
use the same three things: a list of members, each shown as a row with a
fixed cell for each app that the team spans and a missing role shown as
missing; a Give access form for one person, with the role in each app, an
optional end date and "Email an invitation"; and the removal confirmation
from (b), limited to the team for a lead. An administrator's team page adds
Close the team and shows each team's leads. Appoint a lead is on the team page for
a lead as well as for an administrator, and offers only the team's current
members. The team page is
`/teams/<team>` on Interlock's own host, and an app links to it from its own
navigation. Circuit provides the link builder, so an app author writes no
membership screen at all.

**This confirms the premise.** Interlock pages reached from the app are
simpler and safer than each app building membership screens, for three
reasons.

- Interlock is the only authority on which teams exist and who belongs to
  them, and the signed claim carries that decision. A membership screen in
  each app would need a write path from every app container into Interlock,
  which is a new surface that expands authority and that each app would have
  to protect.
- The audit, the notifications, the invitation email, the last-lead rule and
  the rule that a lead never reaches outside the team are written once, tested
  once and covered by one set of mutation entries.
- A layperson learns one screen, which looks the same in every app.

The premise is refuted only for what belongs to the app: sharing within a
record, such as who may edit one document, and the word the app uses for a
team stay in the app's code, as the teams decision already says.

**What a lead may give.** A lead gives only the roles that the app's code
declares delegable, and a card role is never delegable. A lead adds or invites
only a person whom the Theatre already admits to sign in, apart from any team
membership, so a team's membership admits nobody to sign in. Only an
administrator may add someone the Theatre does not otherwise admit, and does so
as a direct grant to that person with an end date. Nothing a lead does changes
an app-wide grant, a group, another team, a card, a suspension or the set of
roles.

**An administrator's access to a team.** Administrators manage every team and
hold no standing access to its records. An administrator who has not joined a
team reaches its records only through a temporary role, or may join the team as an
ordinary member or lead with a reason, as the team invariants describe. A temporary role lasts 8 hours
by default and 12 at most, and needs a reason. The audit records it as its own
kind of change, and Interlock always emails the other administrators and the
team's lead. No setting turns that email off.

**A lead's sign-in.** A lead acts with their own session, which must be a
person's own sign-in. A card's session never qualifies. Every change needs a
sign-in within the last 15 minutes, as ending sessions does under G72, and a
lead does not need an authenticator, because nothing a lead does reaches
outside the team. Each change is audited and notified as an administrator's
is, which the teams decision has settled.

**The team review.** The teams decision leaves the periodic review of team roles
to this proposal. The proposal is one clock for each person in each team. Any
use of the team, in any app it spans, keeps all of that person's roles in the
team. A membership unused for the declared period is removed after a notice,
which goes to the person and to the team's leads. The review never removes a
team's last lead. It lists that team to the administrators as unused instead.
This replaces the per-role clock that SM446, SM447 and SM463 cover today.

### (f) Removing a grant never adds access

**Background.** R01's reference model generated 411,960 removals of a role, a
membership or a list, as property 4 of pull request 226's description first
recorded, and in 321 of them the removal of a privileged
assignment from a staff-only list opened the list to external members. The
cause is that Interlock infers a list's staff-only property from the roles the
list holds, so taking away the last privileged role also takes away the
property.

**Decision.** The owner decided on 8 December 2026 that staff only is a
property declared on each list in `access.yaml`, and that Interlock no longer
infers it from the roles the list holds. Removing a role therefore cannot
change who the list accepts. The migration sets each existing list's declared
value from what Interlock derives today, and the shadow comparison in (d) must
show zero changes in effective decisions.

**Invariant, monotonic removal.** Removing any grant never adds access for
anyone. Interlock makes this hold for every removal of a role, a person grant,
a group membership, a conferral or a list, and for every lapse or ending of
such a grant. The new evaluator must satisfy it as a property: for every
generated store and every grant in it, the set of decisions that admit a
subject after the removal is a subset of the set before. The property is the
counterpart of the suspension property in (a), which holds that adding a
suspension never adds access.

**Proposed test.** `TestRemovingAGrantNeverAddsAccess` is a property test in
Interlock over the reference model's generator. It removes each grant of each
generated store in turn and requires that no subject gains admission to any
app, role, host or list. It must fail on the stores that produced the 321
cases when run against the inferred property. A mutation entry restores the
inference of the staff-only property from the list's roles and must be killed
by that test, and a second entry ignores the declared value and must be killed
by the migration comparison.

## The page map after the change

| Page | What it is for |
|---|---|
| Home | Home lists what is waiting on an administrator, each item with one button, and shows any group suspension prominently while it is active: access ending soon, held or failing feeds, cards used or opening nothing, people suspended for more than 30 days, leftovers, open invitations and administrators without an authenticator. |
| People | People finds a person by address and lists the people seen lately. |
| A person | A person's page shows what the person can open, why and until when, and is where their access is given, extended, removed or suspended and their sessions and passkeys are ended. |
| Apps | Apps lists every app with how widely it is open, in one line each. |
| An app | An app's page shows who can reach each role and through which source, and is where its public access is suspended. |
| Groups | Groups lists each declared group with its members, its feed's state and what it confers. |
| A group | A group's page is where hand-kept members are added and removed, a held feed change is accepted or declined, and the group is suspended. |
| Teams | Teams lists every team with its leads, members and last use. |
| A team | A team's page is where a lead or an administrator manages the team's members and roles and appoints a lead from the team's members, and where an administrator closes the team. |
| Cards | Cards lists every card with its app, place and last use. |
| A card | A card's page is where a card is replaced or withdrawn and its PDF is downloaded. |
| New card | New card issues a card for one app, role and page. |
| Activity | Activity shows sign-ins, access and every administrator's change, and holds Sign out everyone. |
| Rules | Rules shows the declared file in words, with the commit it came from, and is where group suspension is applied to a domain, network or public app. |
| Administrators' authenticators | This page issues and resets the administrators' second factors. |

The search results page stays as the form behind the search box.

## Counts

| Measure | Before | After |
|---|---|---|
| Admin pages, counted by route, the search results included | 24 | 15 |
| Admin controls that change something, counted by `POST` route | 49 | 29 |
| Concepts an administrator works with | 38 | 13 administered, and 7 declared that are shown read-only |

The 38 concepts today are these: administrator, second step, domain group,
organisation name, address form, list, list label, include, staff-only list,
feed, held feed change, rotating feed, auto-apply delay, App feeds approval,
domain grant, list grant, network grant, guests grant, person grant, end date,
invitation, the guided Give access flow, card, card role, card page, card
design, card settings, logo, staff, member and guest, leftover role, role now
kept for cards, card that opens nothing, card made before app roles, access
review, end reminder, session, and workspace with its members and roles.

The 13 administered concepts after the change are these: administrator,
second step, person grant with its end date, invitation as a way of giving a
person access, group membership, held feed change, suspension, card, team with
its lead, members and roles, session, access review, leftover person grant,
and card that opens nothing. The 7 declared concepts are trusted domain,
network, public app, group with its feed and its staff-only value, what each source confers, which app
reads which group, and the card and review settings.

**Code.** About 4,500 lines of non-test Go would be retired: all of
`admin_app_feeds.go`, `member_reader_approvals.go`, `admin_designs.go` and
`admin_roles_script.go`, and most of `admin_groups_roles.go`,
`admin_give.go`, `admin_app_review.go`, `admin_role_rows.go`,
`admin_roles_view.go`, the include handling in `admin_group_lists.go` and the
store, the uploads in `admin_settings.go`, and the separate Invitations and
Sessions pages. The validator, suspension, the stage and sources that `Decide` returns and the
team pages would add about 1,500, so the net is about 3,000 fewer lines.

**Security mutation catalogue.** The catalogue (337 entries) covers the admin
pages lightly, so few entries retire. These would be retired: SM78, because
card designs and the logo upload give way to the brand pack; and SM433 and SM434, the
app page's refusal of app-wide grants in a team app, which the teams decision
already collapses into one rule. SM466 retires under the teams plan. SM446,
SM447 and SM463 are replaced by entries for the per-team clock. SM423 and
SM436 keep their runtime check and gain a twin in the validator. About 19
entries would be added: one for each validator refusal in (c), one for the
suspension stage, three for group suspension (the fresh authenticator
confirmation, the lapse and the restore), one for the last-administrator refusal, one for a lead's
scope and one for the agreement of the confirmation with `Decide`'s sources, one for the declared staff-only value and one for monotonic removal. Five kinds in the
restore ledger retire: group, include, domain, reader and crowd grant.

## Decisions

The owner decided questions 1 to 8 on 8 December 2026, and the later answers on
the same day.

1. Structural changes rest on a signed commit and a deploy, with no
   administrator second factor, as (c) describes.
2. Card designs and the uploaded logo give way to the brand pack in the
   repository.
3. A team lead's changes need only a recent sign-in, and not an authenticator.
4. The team review keeps one clock for each person in each team.
5. A suspended person is also refused at sign-in.
6. Sync now is removed.
7. Any include that an app reads is settled if the migration export finds one.
8. Administrators manage every team but hold no standing access to its records
   unless they join a team as an ordinary member or lead, which needs a reason
   and is audited and emailed. A temporary role needs a reason, is
   recorded distinctly in the audit and is always emailed to the other
   administrators and the team's lead.
9. Suspending a person is immediate and lasts until lifted. Suspending a whole
   group, domain, network or public app is a group suspension with the limits
   in (a).
10. A temporary role lasts 8 hours by default and 12 at most.
11. Only an administrator may add someone the Theatre does not otherwise
    admit, as a direct grant with an end date. A lead may not.
12. Staff only is a property declared on each list in `access.yaml`, and
    Interlock no longer infers it from the roles the list holds. The migration
    sets each list's declared value from what Interlock derives today and
    shows zero changes in effective decisions. Removing any grant never adds
    access for anyone (question (f)).
