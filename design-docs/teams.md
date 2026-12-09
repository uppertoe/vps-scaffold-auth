---
title: Teams
summary: What a team is, who owns each part of one, how one is started and closed, how an app stores a team's records, and the ordered work that brings the code into line.
status: proposed
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 11
lastmod: 2026-12-09
---

The owner chose the word team on 8 December 2026, as the [administration pages](proposals/admin-pages/index.md) record.

This page records the owner's decisions of 8 December 2026 and the order of work that follows from them. It describes no running behaviour. The [administration proposal](proposals/admin-simplification.md) sets out the pages and the declared file, and the [team invariants](proposals/team-invariants.md) list the guarantees that the work must keep and the tests that hold them. Interlock's code says team since step 1. Circuit's code still says tenant until step 5. <!-- retired-term-ok: Circuit's name -->

## What a team is

A team is a part of one organisation whose members hold their own roles and see only their own records, under the organisation's administrators. A team is not a security boundary against the organisation's own administrators. Anyone who needs that protection gets a separate Theatre.

Backbar drops "tenant" as a concept. A separate customer or organisation gets a separate Theatre. An app author may choose the word an app shows for a team, such as "crew" or "department", in the app's code. The word Backbar uses in its own pages, wire names and records stays "team". <!-- retired-term-ok: Circuit's name or the old wire name -->

## Scope

A team spans every app of the organisation that opts in. Today a team belongs to one app, and its row is keyed by the app and the team ID. That changes: a team belongs to the organisation, and each opted-in app serves the team's members within it.

There is one mechanism. The demonstration uses the standard teams. The demonstration build's separate persona-team path is removed, which means `teamFor` and `refuseTeamApps` in `internal/server/build_demo.go`, and the stored session team that only that build writes.

## Three places, one owner each

- **App code.** The app author decides five things: the line that opts the app in, which tables hold per-team records, the word the app shows for a team, who may start a team, and which of the app's roles a team's lead may give. A card role is never one of them.
- **The server's repository.** The sysadmin, working through an agent, decides which apps are installed and how they are wired. Deploy checks the result, and a signed commit followed by a deploy is the approval, with no second factor asked of an administrator.
- **Things people make.** Teams and their membership belong to the people in them, managed by each team's lead.

Anything that can lock people out lives in code and is checked at deploy. No runtime setting can break access.

## Lifecycle

A person starts a team and becomes its lead. The demonstration's visitor sign-in starts a team automatically for each visit.

Seven rules are built in and are not settings.

- The organisation's administrators can always manage every team: they see its members and leads, add and remove members, appoint a lead, and close it. They hold no standing access to a team's records, and being an administrator gives no role inside a team. An administrator may give themselves a role in a team only for a limited time, eight hours by default and twelve at most, and only with a reason. The audit records the temporary role as its own kind of change, and Interlock always emails the other administrators and the team's lead. No setting turns that email off.
- A lead acts only after their own sign-in within the last 15 minutes, and needs no authenticator, because nothing a lead does reaches outside the team.
- A lead gives only the roles that the app's code declares delegable, and only to people whom the Theatre already admits to sign in, apart from any team membership. Only an administrator may add someone the Theatre does not otherwise admit, and does so as a direct grant to that person with an end date.
- A lead may appoint another lead from the team's current members, and an administrator may do the same. Appointing a lead gives no app role by itself.
- A team always keeps at least one lead, so the last lead cannot leave.
- Closing a team retires it. Its records are kept for a fixed period and are then deleted.
- Nothing a lead does reaches outside the team.

Membership of a team does not admit anyone to sign in. A person signs in because the Theatre admits them, and the team then gives them roles.

Interlock makes each decision in a fixed order, and `policy.Decide` is the only place that does so. The stages are: suspended, may enter the app, may enter the team, which roles, and, in Circuit, whether the person may touch this record. The first stage that refuses is the reason given, and a suspension always wins. `Decide` also returns the deciding stage and the source of each role it grants, which is the explanation that an administrator or a lead sees.

Apps that use teams take roles from the team's lead. Interlock's app-wide role assignment gives nothing in them. One rule, at the place where roles are resolved, refuses app-wide grants in a team app. The many refusals that G99 lists today (manifest load, app page, Give access flow, invitations, `/verify`) collapse into that rule.

Suspension only ever removes access. Suspending one person is immediate and lasts until an administrator lifts it, and a suspended person is also refused at sign-in. Suspending a whole group, domain, network or public app is a group suspension: an administrator applies it after a fresh authenticator confirmation, it lapses after 24 hours unless the repository makes it permanent, and the home page shows it prominently while it is active.

Interlock generates every team ID at random and never accepts one typed by an administrator.

## Storage in Circuit

Each team has one SQLite file. Records that belong to the whole organisation stay in the app's main database, in tables the author marks as such.

Circuit creates a team's file on the first signed claim that names it. Interlock is the sole authority on which teams exist, so a file restored for a closed team is unreachable. Circuit closes idle team files, and the app's compose file raises the container's open-file limit.

Circuit asks Interlock whether a team is open just before it runs the team's background job and before it deletes a retired team's file. Interlock sends Circuit no notice when a team closes. A team file that no claim has named for longer than the retention period is listed on the operator's Monitor and is not deleted.

One file for each team stops an app's own query from reaching another team's records by mistake. It does not stop hostile code in the same process, which can open any file the container can read. Backbar answers hostile code by containing the whole app, not the team.

The evidence is backbar-dev/examples pull request 36. Its README and results show that row-level isolation leaked on all six wrong raw-SQL queries and that file-per-team leaked on none. At 300 active teams file-per-team held about 1,500 files open and used about 85 MB, falling to six files after five seconds idle. Expiry and single-team restore become deleting and copying a file.

Circuit's row-level tenant predicate machinery in pull request 102 is replaced by file selection. One check stays: the "stale form after a switch" check, because record IDs repeat across team files and a form posted from one team must not land in another. <!-- retired-term-ok: Circuit's name or the old wire name -->

## The team lead's screens

The lead's screens follow the [administration proposal](proposals/admin-simplification.md), whose section (e) describes the one workflow that administrators and leads share.

## Simplifications adopted

A read-only inventory found these. Each is carried out in the plan below.

- The ID reservation and its `team-created` ledger kind go, because generated IDs are never reused. Removals stay in the recovery ledger.
- One role-resolution rule refuses app-wide grants in team apps.
- Circuit's device cookie uses `device.Write(w, r, v)`. `BindWriter`, `Unwrap` and `ErrUnbound` go.
- The per-team access-review clock is replaced by one clock for each person in each team, as the administration proposal decides.
- Interlock builds no second evaluator for explanations: `Decide` returns its own stage and sources.

## Points where the code contradicted a decision, and how each is settled

The coordinator settled these on 8 December 2026.

1. **Administrators and teams.** G99 stands: an administrator holds no app role by being an administrator. Interlock gains no new admission path in `policy.Decide`. The owner approved the built-in rule above, with its reasoned and always-emailed temporary role, on 8 December 2026.
2. **Lead actions.** A lead's membership and role changes go through the same audit records and notification emails as an administrator's, triggered by the lead's action.
3. **Team role review.** The owner decided on 8 December 2026 that the review keeps one clock for each person in each team, under the administration proposal's Oversee responsibility.
4. **The demonstration.** The demonstration build uses the persona tenant and `Remote-Tenant` today. Step 1 renames both together and the demonstration host is redeployed in the same change. No external user depends on the names. <!-- retired-term-ok: the old wire name -->
5. **Open pull requests.** Circuit pull request 102 is closed, not renamed. Machine pull request 404 is held and renamed as part of step 1.
6. **Members API.** The members API is unchanged. A team-scoped members read waits for an app that needs one, as pull request 223 already says.

## Work plan

Each step lists the repository, what changes, what is removed and how it is proven.

1. **Rename to team across the wire names, and add the stable person ID.** The names are the `Remote-Tenant` header, the `@tenant` manifest marker, the `tenant` claim, the `scaffold-tenant` snippet line, `GATEWAY_SENDS_TENANT`, and Circuit's `kit_ws` marker cookie. The same signed-claim change adds a `pid` claim that carries a person's stable internal ID, which Interlock generates and which Circuit uses to key records instead of an address. <!-- retired-term-ok: Circuit's name or the old wire name -->
   - Interlock adds a `people` table with a random ID and the address as an attribute, and keys every team membership, lead appointment, team role, temporary role and suspension by that ID. App-wide grants keep their addresses for now.
   - Interlock changes `App.Team`, the header strip in the Caddy contract, the identity contract, G94 and G99.
   - Circuit pull request 102 is closed and not renamed; the new names are first written in step 5.
   - Machine pull request 404 is held and renamed here, with the renderer and `check-app-declarations.py`. The persona tenant and `Remote-Tenant` in the demonstration are renamed together, and the demonstration host is redeployed in the same change. <!-- retired-term-ok: Circuit's name or the old wire name -->
   - Nothing is removed except the old names. Proof is the existing strip test in `caddy_contract_test.go`, the end-to-end forged-header case in `e2e/chain_test.go` under the new name, a test that a change of address moves no membership, a contract test in both repositories that the claim carries `team` and `pid`, the Machine golden-manifest tests, and a repository search showing no old name remains. The mutation entries that name the old header are renamed, not retired.
2. **Teams span apps.** Interlock changes the team's key from (app, ID) to the organisation, adds a per-app opt-in, and moves the choice page and per-session choice to be one choice for all apps. Removed: the per-app ownership of a team. Proof is new tests that one member of two teams is admitted to two apps in each, that a team's roles in one app give nothing in another, and that the note cache keys still differ. SM420 to SM469 are reviewed, and those about per-app ownership are retired and replaced.
3. **The demonstration moves to standard teams.** Interlock removes `teamFor` and `refuseTeamApps` from `build_demo.go`, the stored session team, `TestDemoBuildRefusesATeamManifest` and the persona-team text in G94 and G97. A visitor's sign-in starts a team and makes the persona its lead. Proof is the demonstration's own sign-in tests rewritten against teams, `scripts/check-no-demo.sh`, and a drill: a fresh demonstration visit on the test VPS, then a second visit that cannot see the first's records.
4. **Interlock simplifications.** Interlock generates random IDs and refuses typed ones. It removes `ReserveTeamID` and the `team-created` ledger kind, and keeps the removal kinds. It adds the lead role, the last-lead rule, closing with a retention period, and the single role-resolution rule.
   - Administrators hold no standing access. Their management rights add no admission path. A temporary role takes a reason, lasts 8 hours by default and 12 at most, has its own audit record and is emailed to the other administrators and the team's lead in the same transaction. The member and role forms refuse an administrator's own person ID, and no setting turns the email off.
   - Membership of a team does not admit anyone to sign in. A lead may add or invite only a person whom the admission policy already admits without team grants, and may give only a role the app declares delegable. The manifest gains the delegable marker and the start-permission line, and the parser and the deploy check refuse a delegable card role. A lead may appoint another lead from the team's current members. Only an administrator may add someone the Theatre does not admit, as a direct grant with an end date.
   - `Decide` returns the deciding stage and the sources, with suspension as the first stage.
   - Machine adds the permanent `-simulate-access` mode, run by the deploy before the release switch beside `-check-config`. It computes who gains and loses each app from the manifest, and from `access.yaml` once the administration proposal adds it, and it refuses the outcomes that the invariants list.
   - A lead's membership and role changes use the same audit records and notification emails as an administrator's, triggered by the lead's action. `reviewTeamRoles` waits for the review decided with the admin-simplification proposal. Proof is the restore tests rewritten (a restored database never reuses an ID because none repeats), new tests for each built-in rule, a test that the simulator and the running gateway agree on generated stores, mutations added for the last-lead rule and the app-wide refusal, and the retired mutations for the reservation and the per-team review listed in the pull request.
5. **Circuit: close pull request 102 and rebuild on file-per-team.** Circuit ports what survives: the 401 for a missing claim, the refusal of network and card routes in a team app, the matrix's `OwnerElsewhere` row, and the stale-form check. It removes the tenant predicate machinery in `ownership/`, and `BindWriter`, `Unwrap` and `ErrUnbound` from `device/`. The device cookie uses `device.Write(w, r, v)`. It adds file selection, creation on the first signed claim, idle closing and a compose open-file limit. A handler receives a team handle that is valid only for its own request, and a job receives one valid only for its own run. Just before it runs a team's background job, Circuit asks Interlock whether the team is open, and Interlock sends Circuit no notice of a closure. A team's jobs live in its own file, so deleting the file deletes them. A bound on open team files makes Circuit answer 503 before the container's limit is reached. Proof is the experiment's six wrong queries run as tests against the kit, kitmutate entries added for file selection and retired for the predicate, kitgate against the new Interlock image, a test that a retained handle refuses use, a test that a job for a closed team is refused, and a 300-team run on the test VPS that stays under the open-file limit. <!-- retired-term-ok: Circuit's name or the old wire name -->
6. **Gas adoption.** Gas moves to teams through the kit from step 5. It removes any tenant column or predicate it carries. Proof is Gas's own tests, a drill on the test VPS that starts two teams, closes one and restores the file for it, and shows the closed team unreachable. <!-- retired-term-ok: Circuit's name or the old wire name -->
