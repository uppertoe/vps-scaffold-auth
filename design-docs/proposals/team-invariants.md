---
title: Team invariants
summary: The guarantees teams and the simplified administration must keep, what today's code and the two proposals already provide, what is missing, and the tests that will hold each guarantee before any of it is built.
status: proposal
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 13
lastmod: 2026-12-09
---

This page is a design-assurance proposal. It describes no running behaviour,
and nothing in it has been built. It was written from `origin/main` at
`cedea48`, the teams decision in pull request 230 ([Teams](../teams.md)), the
administration proposal in pull request 231
([Simplifying Interlock's administration](admin-simplification.md)), the reference model in
pull request 226 (`r01-reference-model`, still open), Circuit's held pull
request 102, and the storage experiment in backbar-dev/examples pull
request 36.

The owner settled the eight questions of pull request 231 on 8 December 2026,
and answered this page's five questions the same day. This page treats those
answers as decided, and the two other pages have been brought into line with
them. In short, access.yaml changes rest
on a signed commit and a deploy; the brand pack replaces card designs and the
logo upload; a team lead acts after a recent sign-in and needs no
authenticator; the review keeps one clock for each person in each team; a
suspended person is also refused at sign-in; Sync now goes; includes are
settled if the export finds any; and administrators manage every team but hold
no standing access to its records, with reasoned, distinctly
audited and always-emailed temporary roles, unless they join a team as an ordinary
member or lead (decision 9). The five later answers are these.
Circuit asks Interlock whether a team is open just before it runs a team's
background job, and Interlock pushes nothing. Suspending one person is
immediate and lasts until lifted, while suspending a whole group, domain,
network or public app without a deploy is a group suspension that only an
administrator who has just confirmed with their authenticator may apply, that
lapses after 24 hours unless the repository is changed to make it permanent,
and that the home page shows prominently. A temporary role lasts 8 hours by
default and 12 at most. Only an administrator may add someone the Theatre does
not otherwise admit, as a direct grant with an end date, and a lead may not.
A stable internal person ID is built now, with teams, in the same signed-claim
change as the rename.

## The principles this page holds the design to

The owner endorsed eight principles on 8 December 2026. Backbar adopts each
principle and none of the machinery of the product it comes from. Backbar
adds no runtime service, no general policy language and no runtime setting
that could break access, because the person who runs a server is not an
identity specialist and the configuration lives in code that the deploy
checks.

1. **Eligible, not active.** Administrators manage every team but hold no
   standing access to its records. An administrator who has not joined a
   team reaches its records only through a temporary role of 8 hours by
   default and 12 at most, with a reason, which the audit records distinctly
   and which is always emailed to the other administrators and to the team's
   leads. An administrator may instead join the team as an ordinary member or
   lead, with a reason (TEAM-59 to TEAM-61).
2. **Bounded delegation.** Holding a role and being allowed to grant it are
   different. A lead may add people the Theatre already admits, appoint
   another lead and give only the roles the app declares delegable.
3. **Identity apart from membership.** Each person has one identity, and
   people and teams have stable internal IDs, so a rename or a change of
   address never moves a permission.
4. **Explainable decisions.** The evaluator that enforces is the evaluator
   that explains, and it names the deciding stage in a fixed order:
   suspended, may enter the app, may enter the team, which roles, and (in
   Circuit) may touch this record. Suspension always wins.
5. **Simulation before structural change.** A deploy that changes access
   computes effective access before and after, refuses a short list of
   outcomes outright and reports the rest. The signed commit is the approval.
6. **Freshness.** A removal stops the next request, a switch of team reuses
   nothing from another team, a retired team gains no records, and a restore
   brings back no revoked membership or closed team.
7. **Storage isolation.** Circuit selects a team's file only from the verified
   claim, scopes every handle, file, cache and job to one team, and closes a
   retired team's access before its storage.
8. **Simplicity.** Backbar removes a mechanism where it can, and otherwise
   reuses the grants, expiry, audit, admin step and email it already has.

## What separate files do and do not guarantee

One SQLite file for each team stops an app's own query from reaching another
team's records by mistake, such as a missing condition or a join that forgets
the team. The storage experiment showed row-level isolation leaking on all six
wrong queries and the file-per-team arm leaking on none. Separate files do not
stop malicious code in the same process. An app's code can open any file the
container can read, so a deliberately hostile app, or a compromised
dependency inside it, can read every team. Backbar's answer to hostile code is
the containment of the whole app (Circuit's grants and the image-label
check), not the team. A team is also not a boundary against the organisation's
own administrators, as the teams decision already says. Anyone who needs that
protection gets a separate Theatre.

## Invariant catalogue

Each invariant is one guarantee. The scope names the part that enforces it:
Interlock (the gateway), Circuit (the app kit) or Machine (the server
repository and its deploy). The verification column names the kind of
evidence: a unit or property test, an extension of the reference model, a
security-mutation entry that the test must kill, the state-machine model
proposed below, or a drill on the test VPS.

### Identity

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-01 | Every person has one internal ID that Interlock generates, and every membership, lead appointment, team role, temporary role and suspension names that ID rather than an address. Interlock builds the ID with teams, in the same signed-claim change as the rename. | Interlock | A `people` table with a random ID and the address as an attribute; team tables keyed by the person ID. | Unit test that a change of address moves no membership; mutation entry. |
| TEAM-02 | Every team has a random ID that Interlock generates, never accepts typed, and never reuses, and renaming a team changes only its label. | Interlock | The team-create handler draws the ID; the store refuses a supplied one. | Unit test; property test that IDs from a restored database never repeat; mutation entry. |
| TEAM-03 | The signed claim names the team by its ID and the person by their ID, and Circuit keys records by those IDs, never by an address or a team's label. | Interlock, Circuit | `team` and `pid` claims in the note; Circuit's ownership columns. | Contract test in both repositories; kitgate against the team image. |

### Decisions and explanations

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-04 | `policy.Decide` is the only evaluator of admission, and every decision it returns names the deciding stage and, for an admission, the source of each role it grants. There is no separate explanation function. | Interlock | `Decision.Stage` and `Decision.Sources` filled by `Decide` itself. | Reference-model extension comparing stage and sources; mutation entry. |
| TEAM-05 | `Decide` evaluates the stages in the fixed order suspended, app, team, roles, and the first stage that refuses is the reason given. | Interlock | A single ordered function body, as today. | Reference-model property test over generated inputs. |
| TEAM-06 | A suspended person is refused at every guard and at sign-in whatever any grant, membership, lead appointment, temporary role or invitation says, and a network admission of their request carries no identity. | Interlock | A suspension stage at the top of `Decide` and in `MaySignIn`. | Property test that adding any suspension only removes admissions; mutation entries. |
| TEAM-07 | Every explanation an administrator or a lead sees is produced by calling `Decide`, so the explanation cannot differ from the decision. | Interlock | The removal confirmation and the person's page render `Decision` values. | Unit test; mutation entry that breaks a source label. |
| TEAM-08 | A lead's explanation lists only sources inside the lead's team and never says what the person can open elsewhere. | Interlock | The lead view filters `Decision.Sources` to the team. | Unit test. |
| TEAM-09 | Circuit decides whether a request may touch a record only after Interlock has admitted it to the team, and logs the record-level reason it refused. | Circuit | The ownership check after the claim is verified. | Circuit matrix test (`OwnerElsewhere` row); kitmutate entry. |

### Administrators: eligible, not active

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-10 | An administrator holds no role in any team by being an administrator. | Interlock | G99; no admission path for `ADMIN_EMAILS` in `Decide`. | Existing SM422 and SM424; reference model. |
| TEAM-11 | An administrator can list a team's members and leads, add and remove members, appoint a lead and close the team without holding any role in it. | Interlock | Team management routes behind the admin step. | Unit tests. |
| TEAM-12 | An administrator who has not joined a team gains a role in it only through a temporary role that carries a reason and ends within 12 hours at most, with 8 hours as the default, both fixed in code. | Interlock | A temporary role kind of team role with a required reason and a code constant for the default and the ceiling. | Unit tests; mutation entries for the reason and the ceiling. |
| TEAM-13 | The ordinary add-member and give-role forms refuse the acting administrator's own person ID. An administrator reaches a team's records themselves only through the temporary role or through joining the team with a reason (TEAM-60). | Interlock | A refusal in the team change handlers, which names the two routes. | Unit test; mutation entry. |
| TEAM-14 | Every temporary role is recorded under its own audit action and is committed in the same transaction as its notification to every other administrator and every lead of the team, and no setting can turn that notification off. | Interlock | A distinct `AdminAction`; the notification enqueued in the grant's transaction. | Unit test; mutation entries for the audit kind and the recipients. |
| TEAM-15 | A temporary role stops counting at its end without any job running, and a restore never lengthens it. | Interlock | `Decide` compares the end with `Now`; the restore ledger's end kind. | Reference model; state-machine model; existing SM117 extended. |
| TEAM-16 | A temporary role is taken only from an administrator's own sign-in within the admin step's lifetime, never from a card's session. | Interlock | The admin step and `teamPerson`. | Unit test; mutation entry. |

### Leads: bounded delegation

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-17 | A lead may add a member only when Interlock's admission policy already admits that person to sign in, apart from any team membership. Only an administrator may add someone it does not admit, as a direct grant to that person with an end date. | Interlock | The lead's add path calls `roles.MaySignIn` without the team grants. | Unit test; mutation entry. |
| TEAM-18 | A lead may give only a role the app's code declares delegable, and a card role is never delegable. | Interlock, Machine | A delegable marker in the app's manifest lines, refused by the manifest parser and the deploy check for a card role. | Unit test; manifest test; mutation entries. |
| TEAM-19 | A lead may appoint another lead from the team's current members, and the lead appointment gives no app role by itself. | Interlock | A lead flag on the membership, separate from team roles. | Unit test. |
| TEAM-20 | Nothing a lead does changes an app-wide grant, a group, another team, a card, a suspension, the admission policy or the set of roles, and every lead route checks the actor's appointment in the team its path names. | Interlock | One lead-change guard that loads the team from the path and the actor's appointment of that team. | Unit test per route; mutation entry for the guard. |
| TEAM-21 | Teams do not nest, a lead's authority does not chain beyond appointing another lead of the same team, and no person can define a role. | Interlock | No parent column in the team table; roles come only from the manifest. | Schema test; manifest test. |
| TEAM-22 | A team always keeps at least one lead, so no removal, departure or review removes its last lead; only closing the team ends the last appointment. | Interlock | A check in the store's transaction. | Unit test; state-machine model; mutation entry. |
| TEAM-23 | A lead acts only from their own sign-in, made within the last 15 minutes, and never from a card's session. | Interlock | The G72 recent-sign-in check on lead routes. | Unit test; mutation entry. |
| TEAM-24 | Each lead change is recorded in the audit and emailed exactly as an administrator's change would be. | Interlock | The same audit and email calls, with the lead as actor. | Unit test. |
| TEAM-25 | Starting a team makes the starter its lead and nothing more, and only a person whom the app's code allows to start one may do so. | Interlock, Circuit | A start-permission line in the app's manifest, checked by the start handler. | Unit test; manifest test. |
| TEAM-26 | No app-wide grant, from any source, gives a role in a team app. | Interlock | The single rule at role resolution that the teams decision adopts. | Existing SM422 and SM433, consolidated; reference model. |

### Simulation before structural change

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-27 | A deploy that changes `access.yaml` or the app manifest computes effective access before and after, with the same loader and the same `Decide` the running gateway uses, before the release is switched. | Machine, Interlock | A `-simulate-access` mode of the gateway binary run by the deploy, beside `-check-config`. | Property test that the simulator and the runtime agree on generated stores. |
| TEAM-28 | The simulation reports people gaining and losing each app, new roles other than User, and changes to public and network admission, and it reports a rule about a domain, a network or the public as a class of people, with the number of identities observed in that class listed separately. | Machine, Interlock | The summary groups changes by source kind. | Golden-output test. |
| TEAM-29 | The deploy refuses a change that leaves no administrator, gives a crowd any role but User, gives any crowd role in a team app, marks a card role delegable, or was authored by a bot, and it reports every other change without refusing it. | Machine | The validator's refusal list, with `ADMIN_EMAILS` still checked by G14. | Unit test per refusal; mutation entry per refusal. |
| TEAM-30 | `access.yaml` holds no setting that changes behaviour at run time, so nothing an administrator clicks can widen or break what the file declares. | Interlock | The file is read at start only, as the manifest is (G14). | Unit test that a running gateway keeps the file it started with. |

### Freshness

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-31 | Removing a member, taking a role, ending a lead appointment, suspending a person or closing a team refuses that person's next request in the team. | Interlock | The role cache is dropped on every change (SM452), and the note cache is reached only after `Decide` admits. | Unit test; state-machine model; existing SM452 and SM463. |
| TEAM-32 | A change made outside a request, such as an expiry, a review or a feed sync, takes effect within the role cache's 15-second lifetime, and an end date takes effect at that instant. | Interlock | `roleCacheTTL`; `Decide` reads `Now`. | Existing cache tests; reference model. |
| TEAM-33 | A session's choice of team counts only while the person is a current member of it, and a switch of team never reuses another team's note, roles, cookies or database handle. | Interlock, Circuit | The choice check (SM426, SM454); the note cache keyed by team; Circuit's team marker and request-scoped handle. | State-machine model; existing SM426, SM454, SM460, SM461; Circuit's switch tests. |
| TEAM-34 | Interlock never names a closed team in a signed claim again. | Interlock | `MemberOf` reads only live teams. | Existing SM429; state-machine model. |
| TEAM-35 | Once Interlock has closed a team, no request and no background job adds a record to that team. | Circuit, Interlock | Claims stop at once, and Circuit asks Interlock whether the team is open just before it runs each of the team's jobs and refuses the job if it is not. Interlock sends Circuit no notice. | State-machine model; drill. |
| TEAM-36 | A restore of Interlock's database never brings back a removed membership, a taken role, an ended lead appointment, a closed team or an ended or shortened temporary role, never drops a suspension that was in force, and never replays the lifting of a suspension. | Interlock | The restore ledger records each removal before it commits and replays it after a restore; grants are never ledgered. | Existing SM442 to SM445; new entries for leads, temporary roles and suspensions; the group suspension's own restore test under TEAM-49; state-machine model. |
| TEAM-37 | A restore of a Circuit team file for a closed team gives nobody access to it. | Circuit, Interlock | Interlock never signs a claim for a closed team (TEAM-34). | Drill. |

### Storage isolation in Circuit

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-38 | Circuit selects a team's file only from the team ID in the verified claim, and no path, form value, query, header or cookie from the browser contributes to the file's path. | Circuit | One function maps a verified team ID to a path. | Unit test; kitmutate entry; kitlint rule against other callers. |
| TEAM-39 | The mapping accepts only Interlock's ID alphabet and length, and every path it returns lies inside the app's teams directory. | Circuit | A fixed pattern check before the join. | Fuzz test; kitmutate entry. |
| TEAM-40 | A handler receives a team handle that is valid only for its own request, and a job receives one valid only for its own run. | Circuit | A wrapper invalidated when the request or the job ends. | Unit test that a retained handle refuses use; kitmutate entry. |
| TEAM-41 | Uploaded files, caches and jobs that belong to a team are kept in, or keyed by, that team, and nothing keyed without a team is served in a team app. | Circuit | Team-scoped directories and cache keys; jobs carry the team ID. | Unit tests; kitlint rule. |
| TEAM-42 | Idle team connections close after a bounded time, open team files stay below a bound that is under the container's open-file limit, and Circuit answers 503 rather than fail elsewhere when the bound is reached. | Circuit, Machine | The idle timeout; a counted pool; the compose `nofile` limit. | Unit test; 300-team run on the test VPS. |
| TEAM-43 | A form posted from one team never writes into another. | Circuit | The stale-form check that the teams decision keeps. | Existing #102 test ported; kitmutate entry. |
| TEAM-44 | A request in a team app reaches the main database only through tables the author has marked as organisation-wide. | Circuit | The default handle is the team's file; the main handle is a separately named function. | kitlint rule; unit test. |
| TEAM-45 | Closing a team blocks new handles to its file before Circuit closes or deletes the file, and the file is deleted only after the retention period. | Circuit | A retired mark checked by the handle function before the file is touched. | State-machine model; drill. |
| TEAM-46 | The server's backups include every team file, and a restore keeps a closed team closed and a revoked membership revoked. | Machine | The backup paths; TEAM-34 and TEAM-36. | Drill on the test VPS. |

### Suspension

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-47 | A suspension only ever removes access, and lifting it restores exactly what it removed. Suspending one person is immediate and lasts until lifted. | Interlock | The suspension stage removes and never adds. | Property test over the reference model's inputs; mutation entries. |
| TEAM-48 | An administrator cannot suspend themselves or the last administrator who is not suspended. | Interlock | A check in the suspend handler. | Unit test; mutation entries. |
| TEAM-49 | Suspending a whole group, domain, network or public app only ever removes access. It needs an administrator who has just confirmed with their authenticator. It lapses by itself after 24 hours unless the repository is changed to make it permanent. While it is active the home page lists it. A restore never makes an expired group suspension active again and never drops an active one silently. | Interlock | The group suspension is a suspension source that carries an expiry, which `Decide` compares with `Now`; the confirmation is the admin step's fresh authenticator check; the restore ledger records each group suspension and its end before the group suspension is saved. | Property test that a group suspension never grants; clock-driven test of the lapse; restore test for an expired and for an active group suspension; mutation entries. |

### Closure and background jobs

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-50 | A background job's write commits only inside a lease that a fresh "open" answer from Interlock granted, and a closure that falls between the job's check and its write cannot let the write commit after the lease ends. A write that commits inside the lease after the closure lands in a retired file, which nobody can reach (TEAM-37) and which Circuit deletes after the retention period (TEAM-45). | Circuit | The job's team handle carries a lease of 30 seconds, a constant in code that the owner decided on 8 December 2026. Every write transaction begins by checking the lease, and a write after the lease ends first asks Interlock again. A "closed" answer, a missing answer or an expired lease makes Circuit refuse the write and revoke the handle. | Circuit test with a gateway double that closes the team between the check and the write; state-machine model and TLA+ specification with check, write and commit as separate steps; kitmutate entries. |

### Indirect temporary roles

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-51 | Withdrawn 8 Dec 2026, see decision 9. The refusal of a team role for an administrator is replaced by TEAM-59. | Interlock | None. | None. |
| TEAM-52 | Adding an administrator to any group, by anyone and at any time, gives that administrator no role in a team app. | Interlock | TEAM-26: no group, domain or other app-wide source resolves to a role in a team app. | Property test over the reference model that every group membership leaves team roles unchanged; mutation entry. |
| TEAM-53 | Withdrawn 8 Dec 2026, see decision 9. The limits on an administrator's lead appointment are replaced by TEAM-59 and TEAM-60. | Interlock | None. | None. |
| TEAM-58 | Withdrawn 8 Dec 2026, see decision 9. The ending of a team role when a person becomes an administrator is replaced by TEAM-59. | Interlock | None. | None. |

### Administrators as members and leads

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-59 | An administrator may be a member or a lead of a team like anyone else, and the membership stands like anyone else's. On the team's member list, in the administrators' view and the lead's view, the administrator's name always carries a mark that says the person is an administrator. Interlock derives the mark from current administrator status each time it draws the list and never stores it, so the mark ends when administrator status ends. Becoming an administrator changes no team membership, role or lead appointment, and the last-lead rule (TEAM-22) counts an administrator who leads like any other lead. | Interlock | The member list reads `ADMIN_EMAILS` at render time. No column holds the mark, and no code changes a membership because of administrator status. | Unit tests; state-machine model; mutation entries. |
| TEAM-60 | When an administrator adds themselves to a team, or appoints themselves its lead, Interlock requires a reason, records the action under its own audit action, and emails the team's other leads and the other administrators, in the same transaction as the change. If the team has no other lead and no other administrator exists, nobody receives an email and the audit record alone suffices. When someone else adds an administrator or appoints one as lead, the change is an ordinary grant with no reason required of the administrator and no extra notice, and the mark in TEAM-59 provides the visibility. | Interlock | A join route on the team page for an administrator, with a required reason, whose notification is enqueued in the change's transaction. The ordinary add and appoint forms treat an administrator as any other person. | Unit tests; mutation entries. |
| TEAM-61 | The administrator's forms for a team offer the 8-hour temporary role first, as the way to look into a team without joining it, and offer joining second. The temporary role keeps every rule of TEAM-12 to TEAM-16. | Interlock | The order of the two routes on the team page and in the refusal that TEAM-13 shows. | Unit test. |

### Restore and orphaned team files

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-54 | Circuit never opens a team file whose ID Interlock does not know. Circuit moves the file into a quarantine directory, Interlock reports it on the home page, and nobody can reach its records. | Circuit, Interlock | Interlock's open check answers open, closed or unknown. At start and in each sweep, Circuit asks about every file in the teams directory and moves a file whose answer is unknown into `teams/quarantine/`. The path mapping of TEAM-38 refuses any ID in quarantine. Circuit reports the quarantined IDs to Interlock on the call it already makes for the open check, and the home page lists them to administrators. | Circuit test with a restored directory holding an unknown file; kitmutate entry; state-machine model with a restore from before a team's creation. |
| TEAM-55 | An administrator reconciles each quarantined file by readopting it or retiring it, and Interlock records either choice as a distinct audit action and emails the other administrators. Readopting recreates the team under the file's own ID, which Interlock takes from Circuit's report and never from a form, with no members and one lead whom the administrator names from people the Theatre already admits. Retiring records the ID as a closed team, so that the retention clock starts and Circuit deletes the file by the ordinary rule. | Interlock, Circuit | A reconciliation action on the home page whose only inputs are a reported ID and a choice; TEAM-02 is unchanged for every other creation. | Unit test that the action refuses an ID Circuit did not report; unit test for the audit and email; drill. |
| TEAM-56 | Circuit never creates an empty file for a team that Interlock knows and that has already been served. Circuit refuses the request with a 503, records the team as missing its file, and Interlock reports it on the home page until an administrator reconciles it by restoring the file, starting the team empty, or closing the team. | Circuit, Interlock | Circuit keeps a registry in the app's main database of each team ID for which it has created a file. A signed claim for a registered team with no file is refused, and a claim for an unregistered team creates the file and its registry row together. | Circuit test that deletes a registered file and sends a claim; kitmutate entry; drill. |

### Group suspension warning

| ID | Guarantee | Scope | Mechanism | Verified by |
|---|---|---|---|---|
| TEAM-57 | Before a group suspension lapses, Interlock warns every administrator by email and on the home page, names the incident, and offers one action that renews the group suspension or makes it permanent in the repository. The warning never delays or prevents the lapse. | Interlock | The group suspension records an incident name, which the administrator must give when applying it. A lead time of 4 hours before the end, which the owner decided on 8 December 2026, triggers one email to every administrator and a prominent notice on the home page that stays until the lapse. The action opens a page that offers both choices. Renewing needs the fresh authenticator confirmation that applying needed, extends the end by 24 hours and is audited and emailed as the application was. Making the group suspension permanent shows the change to `access.yaml` for the administrator to commit and sign, because the signed commit is the approval. | Clock-driven test of the warning's timing, recipients and incident name; test that a lapse with no warning sent still lapses; mutation entries. |

That makes 61 numbered invariants. TEAM-51, TEAM-53 and TEAM-58 are withdrawn and keep their numbers, so 58 stand.

## Gap analysis

Each row says what the code on `origin/main` already does, what pull
requests 230 and 231 propose, and what is still missing or contradicted.

### Identity

| ID | Today | Proposed in 230 or 231 | Missing or contradicted |
|---|---|---|---|
| TEAM-01 | Every grant, membership and team role is keyed by the address (`team_members.email`, `role_assignments`). There is no person ID. | Teams step 1 now adds the person ID, as the owner decided. | Missing in code until built. An address change would today strand every grant. The `people` table serves team tables only, with the address kept as an attribute, so that app-wide grants can migrate later. |
| TEAM-02 | An administrator types the ID (`assertion.ValidTeam`), and `ReserveTeamID` keeps a used ID retired (SM439, SM466, SM467). | 230 generates IDs at random and removes the reservation and the `team-created` ledger kind. | Consistent. The new test must show that a random ID cannot collide across a restore, which replaces SM439 and SM466 to SM467. |
| TEAM-03 | The note carries `sub` as the address and `tenant` as the typed ID. | 230 renames `tenant` to `bay`. | Teams step 1 adds the `pid` claim. Circuit's ownership columns hold addresses today and change to the person ID in step 5. | <!-- retired-term-ok: quotes the old name -->

### Decisions and explanations

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-04 | `Decide` is pure and the only evaluator, and returns a coarse `Reason` (for example `role`, `no_team`), but not the source of a role. | 231 (b) proposes a separate `roles.Explain`, held to `roles.Held` by a property test. | **Contradicts principle 4.** A second function would be a second evaluator, and the property test would compare it with `Held` rather than with the decision that enforces. Fix: `Decide` returns `Stage` and `Sources`; the confirmation renders those. |
| TEAM-05 | The order in `Decide` is fixed and documented, but has no suspension stage. | 231 (a) applies suspensions "after `roles.Held` as a filter". | **Contradicts the precedence.** A filter after `Held` would name `no_role` as the reason. Fix: a first stage with `ReasonSuspended`. |
| TEAM-06 | No suspension exists. | 231 (a); the owner has decided that a suspended person is also refused at sign-in. | Missing until built. `MaySignIn` and `Teams.MaySignIn` both need the suspension check. |
| TEAM-07, TEAM-08 | No explanation exists. | 231 (b) and (e) describe the confirmation and the lead's limited view. | The lead's filter is proposed; the single-evaluator requirement is missing (see TEAM-04). |
| TEAM-09 | Circuit has a record-level ownership check, row-based, on #102's branch. | 230 replaces the row predicate with file selection and keeps the `OwnerElsewhere` row. | Consistent. The record-level reason should be logged with the same stage name. |

### Administrators

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-10, TEAM-11 | G99 holds. Administrators make, fill and retire teams on the app page. | 230 keeps G99 and adds appointing a lead and closing. | Consistent. |
| TEAM-12 | An administrator can add themselves as a member and give themselves any role with no end, which is standing access. | 230's lifecycle text said the temporary role is "recorded in the audit like any other grant". The owner's decision of 8 December requires a reasoned temporary role. | **230's wording contradicted the decision, and 230 now carries the corrected rule.** The ceiling of 12 hours is the owner's answer. |
| TEAM-13 | Nothing refuses the actor's own address in `handleTeamMember` or `handleTeamRole`. | Not proposed. | Missing. Without it the temporary role is optional. Interlock cannot detect a second address the administrator controls, so this invariant deters and records; it does not wall off an administrator, which the teams decision already accepts. |
| TEAM-14 | `wsDone` emails the other administrators after the change commits, so a failed email leaves a grant with no notice. | The decision requires the email always. | Missing: a distinct audit action, the leads as recipients, and the notification enqueued in the grant's transaction. |
| TEAM-15, TEAM-16 | Membership ends are honoured by `Decide` (SM428) and ledgered (SM445). | Not specific to temporary roles. | Reuse the existing end and ledger kinds; add the mutation entries. |

### Leads

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-17 | A team membership that holds a role is itself a reason to sign in (SM451), so whoever adds a member admits a new person to the Theatre. | 231 (e) gives the lead a Give access form with "Email an invitation". | **Contradicts principle 2** for leads. Fix: the lead's add path and the lead's invitation accept only an address that `MaySignIn` admits without team grants. An administrator's add keeps today's behaviour, which the owner confirmed on 8 December 2026 as a direct grant with an end date. |
| TEAM-18 | No delegable marker exists; an administrator may give any declared non-card role (SM450). | 231 (e): "the role in each app". | **Missing and contradicted.** Fix: a delegable marker in the app's manifest lines, the lead's form limited to delegable roles, and the parser refusing a delegable card role. |
| TEAM-19 | No lead exists. | 230 lists appointing a lead among the administrators' rights; 231 (e) says "an administrator's team page adds Appoint a lead". | **Contradicts principle 2**, which lets a lead appoint another lead. Fix: Appoint a lead is on the lead's page as well, limited to the team's current members. |
| TEAM-20, TEAM-21 | Team routes are admin-only and take the app and team from the path. | 230 states "nothing a lead does reaches outside the team". | Missing: one guard that every lead route calls, so a new route cannot skip it. |
| TEAM-22 | No lead exists. | 230 and 231 (e) both state the last-lead rule, and the review never removes the last lead. | Consistent; needs the store check and a mutation entry. |
| TEAM-23, TEAM-24 | G72's recent-sign-in check exists for ending sessions. | Decided by the owner. | Consistent. |
| TEAM-25 | Only administrators make teams. | 230: the app author decides who may start a team. | Missing: where that decision is declared. Fix: one manifest line per app, so Interlock checks it without calling the app. |
| TEAM-26 | Many refusals (SM422, SM423, SM433 to SM436, SM462, SM469). | 230 collapses them into one rule at role resolution. | Consistent. The retired entries need one replacement entry that the rule's test kills. |

### Simulation

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-27 | `-check-config` validates; nothing computes effective access. | 231 (c) has the validator print "a summary of effective changes" and Interlock email it after start; 231 (d) has a one-off `-compare-access` for the migration. | Partly missing. Fix: make `-compare-access` the permanent `-simulate-access`, run by the deploy before the switch, so the comparison is computed before the release goes live rather than after Interlock starts. |
| TEAM-28 | None. | 231 (c) lists warnings; 231 (d) compares observed addresses. | Missing: separating a class ("everyone at institute.example.org") from the identities observed in it, which the summary needs so that "34 people gain access" is not read as the whole effect of a domain rule. |
| TEAM-29 | G14 refuses an empty `ADMIN_EMAILS`. | 231 (c) refuses most of the list and proposes the bot-author refusal. | Consistent, with one addition: a delegable card role. No further approval step is needed, because the signed commit is the approval and the refusals cover every outcome that cannot be undone by the next commit. |
| TEAM-30 | The manifest is read only at start (G14). | 231 (c) mounts `access.yaml` read-only and reads it at start. | Consistent. 231 (d)'s seven days of shadow running is a runtime mode; it should be a build of the gateway that exists only for the migration, so that no setting remains afterwards. |

### Freshness

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-31, TEAM-32 | Each change drops the role cache (SM452, SM463); the note cache is reached only after admission. | Unchanged. | Consistent; the state-machine model should hold it across all change kinds, leads and temporary roles included. |
| TEAM-33 | Choices are forgotten when stale (SM454, SM455, SM460, SM461); the note cache key includes the team; #102 adds a marker cookie and sealed device cookies. | 230 keeps the stale-form check and moves the choice to one for all apps. | Missing in Circuit: a request-scoped handle (TEAM-40). The team-wide choice must still be checked against current membership in each app's admission. |
| TEAM-34 | `MemberOf` reads only live teams (SM429). | Unchanged. | Consistent. |
| TEAM-35 | Circuit's jobs carry the tenant, and the internal lifecycle handler (the `tenancy` package, behind its own bearer token) deletes a tenant's records and jobs on request. Nothing tells an app that a team has closed. | 230 relies on Interlock being "the sole authority on which teams exist". | **Missing.** A job queued before the closure runs after it. The owner chose that Circuit asks Interlock before each job (see Gaps that needed a design choice). | <!-- retired-term-ok: Circuit's name or the old wire name -->
| TEAM-36 | Removals, role takes, retirements and ends are ledgered (SM442 to SM445). | 230 keeps the removal kinds; 231 (a) ledgers suspensions and never replays a lift. | Missing: ledger kinds for an ended lead appointment and a shortened temporary role. |
| TEAM-37 | Not applicable yet. | 230 states it. | Needs the drill in 230's step 6. |

### Storage

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-38, TEAM-39 | Row-level predicate on #102's branch. | 230: file per team, created on the first signed claim. | Missing until built; the mapping function and its fuzz test are new. |
| TEAM-40 | Not applicable. | Not stated. | **Missing.** 230 and the experiment describe a pool with an idle timeout but not a handle that dies with its request. |
| TEAM-41 | Jobs carry the tenant in the main database. | Not stated. | Missing: whether a team's jobs live in its own file or in the main queue with the team ID. The team's file is simpler, because deleting the file deletes its jobs, and Teams now says so. | <!-- retired-term-ok: Circuit's name or the old wire name -->
| TEAM-42 | Not applicable. | 230: idle closing and a compose open-file limit. | Missing: a bound inside Circuit, so that reaching the limit gives a 503 rather than failures in unrelated files. |
| TEAM-43 | On #102's branch. | Kept by 230. | Consistent. |
| TEAM-44 | Not applicable. | 230: "tables the author marks as such". | Missing: the separate named function for the main handle and a kitlint rule. |
| TEAM-45 | Not applicable. | 230: kept for a fixed period, then deleted. | Missing: the ordering, which follows from the job check in TEAM-35. |
| TEAM-46 | Machine backs up app volumes. | 230 step 6 drill. | Consistent once the team directory is inside a backed-up volume. |

### Suspension

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-47 to TEAM-49 | No suspension. | 231 (a) proposes all three, with a property test and mutation entries, and carries the owner's group-suspension rule. | Consistent, except that 231 (a) did not say what a restore does to a group suspension; it now does (TEAM-49). |

### Closure, indirect temporary roles, restore and the suspension warning

| ID | Today | Proposed | Missing or contradicted |
|---|---|---|---|
| TEAM-50 | Circuit's jobs carry the tenant, and nothing checks whether the team is open. No TLA+ specification exists in the repository, and the state-machine model proposed below has not been built. | The owner's decision in G-6 has Circuit ask Interlock just before it runs a team's job. | **Missing.** TEAM-35 covers the check but not the interval between the check and the write. The state-machine model's "run a job" action, as the section below describes it, is one step, so it cannot show the race. The proposed TLA+ specification lists the closure, the check and the restore, and does not yet split the job into check, write and commit. The page chooses a lease that Circuit refreshes by asking again, over a handle that Interlock revokes at closure, because revocation at closure needs Interlock to push a notice and the owner has ruled that out. The window cannot reach zero without Interlock holding the commit, and the page accepts the lease's length as its bound. | <!-- retired-term-ok: Circuit's name or the old wire name -->
| TEAM-51 | The member and role forms refuse nothing. | None. | Withdrawn 8 Dec 2026, see decision 9. The owner reversed the refusal because a small organisation may have only a few people, so an administrator must be able to work in a team as an ordinary member. |
| TEAM-52 | Group and domain roles are app-wide, and G99 gives an administrator no role by being one. | TEAM-26 gives no app-wide source a role in a team app. | Consistent. The path is refused by TEAM-26 without any limit, and the property test names the group case, because the single rule's test would otherwise not show it. This page changes nothing about an administrator's group membership in apps that are not team apps. |
| TEAM-53 | No lead exists. | None. | Withdrawn 8 Dec 2026, see decision 9. The limits on an administrator's lead appointment fall for the same reason as TEAM-51. |
| TEAM-54 | A restore of Interlock from before a team was made leaves the team's file in Circuit, and nothing says what happens to it. The sweep in G-6 lists only files that no claim has named for the retention period. | The same sweep lists the file on the operator's Monitor and deletes nothing. | **Missing.** The listing waits out the retention period and reaches the operator only. Quarantine acts at once, reports to administrators on the home page, and relies on random IDs never being reused (TEAM-02), so no later claim names the file. |
| TEAM-55 | No reconciliation exists. | None. | Missing. Interlock cannot restore the team's members from the file, so a readopted team starts with a lead and no members. |
| TEAM-56 | Circuit creates a file on the first signed claim that names a team, so a file lost from a restore of Circuit is replaced by an empty one without a word. | 230 states the creation rule. | **Missing.** The silent replacement hides the loss of records. The registry lets Circuit tell a new team from a team whose file has gone. A restore of the app's main database from before the file's creation drops the registry row, and Circuit would then create an empty file, which the drill must show. |
| TEAM-57 | The group suspension does not exist yet. | 231 (a) and TEAM-49: the group suspension lapses after 24 hours and the home page lists it. | **Missing.** Nothing warns before the lapse, so a group suspension that the incident still needs can lapse unnoticed, and a lapse restores access to everyone it removed. |
| TEAM-58 | A person who holds a team role and later appears in `ADMIN_EMAILS` keeps the role. | None. | Withdrawn 8 Dec 2026, see decision 9. Becoming an administrator now changes no membership (TEAM-59). |
| TEAM-59 | Today a team member list has no mark, and an administrator who is a member holds an ordinary membership. G99 gives no role by being an administrator. | TEAM-13 refuses the actor's own ID, and TEAM-51, TEAM-53 and TEAM-58 would have refused, limited or ended an administrator's membership. | **Missing.** The member list needs the derived mark, and the tests must show that the mark is never stored and that becoming an administrator moves nothing. The owner decided on 8 December 2026 that an administrator may work in a team as an ordinary member or lead. |
| TEAM-60 | `wsDone` emails the other administrators after a change, and nothing asks an administrator for a reason when they add themselves. | Not proposed. | **Missing.** Visibility needs a reason, its own audit action and the notice. The notice goes to the team's other leads and the other administrators, and the page states that the audit record alone suffices when nobody else exists. |
| TEAM-61 | No temporary role exists. | TEAM-12 to TEAM-16. | Missing: the order of the two routes in the forms. |

### Conflicts with the principles, and how each is settled

The first seven are fixed in pull requests 230 and 231, and the owner decided
the eighth's open point.

1. **230, Lifecycle, first bullet.** The temporary role was "recorded in the audit
   like any other grant". Pull request 230 now says that a temporary role is
   temporary, needs a reason, has its own audit record and is always emailed
   to the other administrators and the team's lead.
2. **231 (b), `roles.Explain`.** Pull request 231 drops it. `Decide` returns
   the stage and the sources, and the confirmation renders those.
3. **231 (a), the suspension filter after `roles.Held`.** Suspension is now the
   first stage of `Decide`, in the order suspended, app, team, roles, record.
4. **231 (a), suspension of a domain, a network or one app's public access at
   run time.** The owner kept it, as a group suspension with limits: only an
   administrator who has just confirmed with their authenticator may apply
   it, it lapses after 24 hours unless the repository is changed, and the home
   page shows it prominently. The lapse removes the second, permanent source of
   policy that this page feared, and the reconciliation rows for these
   suspensions go. A person's suspension stays immediate and lasts until
   lifted.
5. **231 (e), the lead's Give access form.** A lead gives only delegable roles
   and adds only people whom the Theatre already admits (TEAM-17, TEAM-18).
6. **230 and 231 (e), Appoint a lead.** A lead may appoint another lead from
   the team's current members, and an administrator may too (TEAM-19).
7. **231 (c), the effective-changes summary.** The deploy computes it before
   the release switch with `-simulate-access`, and Interlock only delivers it
   (TEAM-27).
8. **231 (d), seven days of shadow running.** This is acceptable as a
   one-off, provided it is a migration build and leaves no setting behind.

### Gaps that needed a design choice

- **G-6, how Circuit learns that a team has closed.** The owner decided on 8
  December 2026 that Circuit asks Interlock whether a team is open just before
  it runs a team's background job, and that Interlock pushes nothing. Every team
  job therefore depends on the gateway being up, which the owner accepted. The
  same check runs before Circuit deletes a retired team's file.
- **Orphaned team files.** Without the `team-created` ledger kind, a
  restore of Interlock from before a team was made forgets the team, and its
  file in Circuit is never named by a claim again and never reaches a
  retention clock. The fix is for Circuit's sweep to list on the operator's
  Monitor any team file that has had no claim for longer than the retention
  period, rather than delete it. TEAM-54 to TEAM-56 now cover a file whose team
  Interlock does not know, and a team whose file is missing.

## Proposed regression tests

The mutation IDs for new entries are written as `SM-B01` and so on, and
receive catalogue numbers when the work lands. Each new entry names the
invariant whose test must kill it.

### Interlock unit and property tests

| Test | Purpose | Mutations it must kill |
|---|---|---|
| `TestTeamMembershipSurvivesAddressChange` | A change of a person's address keeps every membership, lead appointment and team role. | SM-B01: team tables joined on the address instead of the person ID. |
| `TestTeamIDsAreGeneratedAndNeverTyped` | The create handler refuses a supplied ID and draws one of the fixed length. | SM-B02: the handler takes the form's ID. Replaces SM439, SM449, SM466, SM467. |
| `TestDecideNamesStageAndSources` | Every decision names its stage, and an admission names one source per role. | SM-B03: a source dropped from `Decision.Sources`. |
| `TestSuspensionIsTheFirstStage` | A suspended person who holds every grant is refused with `suspended`, not `no_role`. | SM-B04: the suspension stage moved after role resolution. |
| `TestSuspensionRefusesSignIn` | A suspended address cannot request a code, use a passkey or accept an invitation. | SM-B05: `MaySignIn` skips the suspension check. |
| `TestSuspensionOnlyRemoves` (property) | Over the reference model's inputs, any set of suspensions admits a subset of what no suspension admits, and lifting restores the original. | SM-B06: the suspension stage admits on lift of an unrelated source. |
| `TestCannotSuspendSelfOrLastAdministrator` | Both refusals hold. | SM-B07, SM-B08. |
| `TestGroupSuspensionNeedsFreshAuthenticatorAndLapses` (clock-driven) | A group suspension on a group, domain, network or public app is refused without an authenticator confirmation made just before, stops applying after 24 hours unless the repository makes it permanent, appears on the home page while active, and a person's suspension does not lapse. | SM-B35: confirmation skipped. SM-B36: expiry ignored. SM-B39: the home page omits an active group suspension. |
| `TestGroupSuspensionOnlyRemoves` (property) | Over the reference model's inputs, applying any set of group suspensions admits a subset of what no group suspension admits, and the lapse restores the original. | SM-B37: the group suspension stage admits on a lapse of an unrelated source. |
| `TestRestoreAndGroupSuspension` | A restore from before a group suspension's lapse leaves the group suspension lapsed, and a restore from before an active group suspension's application makes it again with its original end. | SM-B38: the restore revives an expired group suspension. SM-B40: the restore drops an active group suspension. |
| `TestExplanationIsTheDecision` | The removal confirmation's lines equal `Decide`'s sources for the same subject and guard. | SM-B03. |
| `TestLeadSeesOnlyTeamSources` | A lead's confirmation omits sources outside the team. | SM-B09: the lead filter removed. |
| `TestAdministratorHoldsNoTeamRole` | Kept from today. | SM422, SM424. |
| `TestTemporaryRoleNeedsReasonAndEnds` | A temporary role with no reason, or beyond 12 hours, is refused, and the default is 8 hours. | SM-B10: reason check removed. SM-B11: ceiling raised. |
| `TestAdministratorCannotAddThemselves` | The ordinary member and role forms refuse the actor's own person ID and name the temporary role and the join route. | SM-B12. |
| `TestTemporaryRoleIsAuditedAndMailedInOneTransaction` | The grant, its distinct audit action and its notification to the other administrators and the leads commit together. | SM-B13: ordinary audit action used. SM-B14: leads omitted. SM-B15: notification sent after commit. |
| `TestTemporaryRoleNeedsAdminStepAndPerson` | A card session, or an expired admin step, cannot take a temporary role. | SM-B16. |
| `TestLeadAddsOnlyAdmittedPeople` | A lead cannot add or invite an address that the admission policy does not admit without teams, and an administrator can add one only as a direct grant with an end date. | SM-B17: the lead path uses `Teams.MaySignIn`. |
| `TestLeadGivesOnlyDelegableRoles` | A lead's give of a non-delegable role is refused; an administrator's is not. | SM-B18. |
| `TestDelegableCardRoleRefused` | The manifest parser and the deploy check refuse a card role marked delegable. | SM-B19. |
| `TestLeadAppointsLeadWithinTeam` | A lead appoints a current member and cannot appoint a non-member or act in another team. | SM-B20: the guard checks lead of any team. |
| `TestEveryLeadRouteUsesTheLeadGuard` | A table of every lead route, each called by a lead of another team, is refused. | SM-B20. |
| `TestLastLeadCannotGo` | Removal, departure and the review all leave one lead. | SM-B21. |
| `TestLeadNeedsRecentOwnSignIn` | A lead's change from a session older than 15 minutes, or from a card, is refused. | SM-B22. |
| `TestOneRuleRefusesAppWideInTeamApp` | Every source of an app-wide grant gives nothing in a team app. | SM-B23, which replaces SM433 and SM434. |
| `TestRemovalStopsNextRequest` | Each removal kind, the lead's included, refuses the next `/verify`. | SM452, SM463. |
| `TestGroupMembershipGivesAdministratorNoTeamRole` (property) | Over the reference model's inputs, adding an administrator to any group leaves their team roles unchanged. | SM-B44: a group source resolves in a team app. |
| `TestAdministratorMemberListMark` | The member list shows the mark against an administrator who is a member or a lead, in the administrators' view and the lead's view, derived from current status, and a person whose administrator status ends loses the mark with no write to the store. | SM-B60: the mark is stored on the membership. SM-B61: the mark remains after administrator status ends. SM-B62: the lead's view omits the mark. |
| `TestBecomingAnAdministratorChangesNoMembership` | Adding a person to `ADMIN_EMAILS` leaves their memberships, roles and lead appointments as they were, and an administrator who leads counts towards the last-lead rule. | SM-B63: administrator status removes or alters a membership. SM-B21 also applies to the last-lead count. |
| `TestAdministratorJoinNeedsReason` | An administrator who adds themselves to a team, or appoints themselves its lead, is refused without a reason. | SM-B64: the reason check removed. |
| `TestAdministratorJoinNoticeRecipients` | The join is recorded under its own audit action and emailed to the team's other leads and the other administrators in the same transaction. When no other lead and no other administrator exists, the join succeeds with the audit record alone and no email. | SM-B65: the ordinary audit action used. SM-B66: the other leads omitted. SM-B67: the join refused when nobody else exists. |
| `TestGrantByAnotherToAdministratorIsOrdinary` | When another person adds an administrator or appoints one as lead, the change needs no reason, takes the ordinary audit action and notices, and the member list shows the mark. | SM-B68: the change demands a reason or takes the join route's audit action. |
| `TestTemporaryRoleOfferedFirst` | The administrator's team forms list the 8-hour temporary role before joining. | SM-B69: the order reversed. |
| `TestGroupSuspensionWarningNamesIncidentAndPrecedesLapse` (clock-driven) | One email to every administrator and a home-page notice appear at the lead time before the end, both name the incident, and a group suspension whose warning failed to send still lapses on time. | SM-B49: the incident name omitted. SM-B50: an administrator omitted from the email. SM-B51: the warning blocks the lapse. SM-B52: no home-page notice. |
| `TestGroupSuspensionRenewalAndPermanence` | Renewing needs a fresh authenticator confirmation, extends the end by 24 hours and is audited and emailed, and making the group suspension permanent changes nothing until a signed commit lands. | SM-B53: renewal without confirmation. SM-B54: the action makes the group suspension permanent without a commit. |
| `TestReconcileQuarantinedTeam` | Readopting takes the ID only from Circuit's report, gives no members and one named lead, and retiring starts the retention clock. Each choice is audited and emailed. | SM-B55: the action accepts a typed ID. SM-B56: retiring starts no clock. |
| `TestRestoreNeverRestoresRevocation` | After a restore from before each removal kind, the removal is made again, and a lifted suspension is not replayed. | SM442 to SM445; SM-B24 (lead end); SM-B25 (temporary role shortened); SM-B26 (suspension). |

Withdrawn on 8 December 2026 (decision 9). These IDs are not reused.

- Tests: `TestNoRoleForAnAdministratorFromAnyoneElse`, `TestAdministratorLeadAppointmentIsASelfGrant`, `TestBecomingAnAdministratorEndsTeamRoles` and `TestProxyLeadCannotGiveAdministratorARole`.
- Mutations: SM-B41 to SM-B43, SM-B45 to SM-B48 and SM-B57 to SM-B59.
- Drill: the drill that added a person who held a team role to `ADMIN_EMAILS`.

### Machine and deploy tests

| Test | Purpose | Mutations it must kill |
|---|---|---|
| `TestSimulateAgreesWithRuntime` (property) | For generated stores and files, `-simulate-access` and the running gateway give the same decisions. | SM-B27: the simulator loads the file differently. |
| `TestSimulationSummaryGolden` | The summary separates classes from observed identities and lists new non-User roles and public changes. | SM-B28. |
| `TestSimulationRefusals` | Each refusal in TEAM-29 refuses, and each other change is reported but passes. | One entry per refusal, SM-B29 to SM-B33. |
| `TestAccessFileReadOnlyAtStart` | A running gateway keeps the file it started with. | SM-B34. |

### Circuit tests

| Test | Purpose | Kitmutate entries it must kill |
|---|---|---|
| `TestTeamFileFromClaimOnly` | No request input changes the file selected. | KM-B01: path taken from a query value. |
| `FuzzTeamPath` | Every accepted ID maps inside the teams directory. | KM-B02: pattern check removed. |
| `TestRetainedHandleRefused` | A handle kept past its request or job refuses use. | KM-B03. |
| `TestSixWrongQueries` | The experiment's six wrong queries find nothing in another team. | KM-B04: file selection replaced by a shared file. |
| `TestStaleFormAfterSwitch` | Ported from #102. | Its existing entry. |
| `TestOpenFileBound` | Past the bound, a new team open answers 503. | KM-B05. |
| `TestMainHandleOnlyForMarkedTables` | A team request cannot reach an unmarked main table. | KM-B06. |
| `TestJobAsksInterlockBeforeRunning` | Just before a team's job runs, Circuit asks Interlock whether the team is open and refuses the job if it is closed or the answer is missing. | KM-B07: the job runs without asking. |
| `TestJobWriteRefusedAfterClosure` | A job passes its start check, the gateway double closes the team, and the job's next write is refused and rolled back once the lease has ended or Interlock answers closed. | KM-B09: the write skips the lease check. KM-B10: the lease never expires. KM-B11: a missing answer counts as open. |
| `TestUnknownTeamFileQuarantined` | A file for an ID that Interlock reports as unknown is moved to quarantine, is never opened, and is reported to Interlock. A claim naming a quarantined ID is refused. | KM-B12: the sweep opens the file first. KM-B13: the mapping accepts a quarantined ID. |
| `TestRegisteredTeamWithNoFileIsRefused` | A claim for a registered team with no file answers 503, creates nothing and records the team as missing its file. | KM-B14: the file is created anyway. |
| `TestClosedTeamRefusesHandleBeforeDelete` | Once Interlock reports a team closed, handles are refused at once, and the file is deleted only after retention. | KM-B08. |

### Drills on the test VPS

- Start two teams, close one, restore its file and the gateway's database from
  before the closure, and show that the closed team stays closed and its
  members stay removed (TEAM-36, TEAM-37, TEAM-46).
- Run 300 active teams and show that the container stays under the open-file
  limit and that idle files close (TEAM-42).
- Apply a group suspension to a domain on the test VPS and confirm that the
  home page shows it, that it lapses after 24 hours, and that a change to
  `access.yaml` made in that time takes over, and restore the gateway's database from before the lapse and from during the group suspension to show that the first does not revive it and the second does not drop it (TEAM-49).
- Restore the gateway's database from before a team was made, and show that
  Circuit quarantines the team's file, that the home page lists it, and that
  readopting and retiring each behave as TEAM-55 says. Delete a registered team's
  file and show that Circuit refuses the team rather than create an empty one
  (TEAM-54 to TEAM-56).
- Close a team while a job is running against a gateway double that delays its
  answer, and show that the job's write is refused after the lease ends
  (TEAM-50).
- Apply a group suspension and show that the warning email and the home-page notice appear
  at the lead time, that renewing extends the group suspension, and that the group suspension lapses
  on time when the warning has not been sent (TEAM-57).
- Join a team as an administrator with a reason and confirm that the team's other
  leads and the other administrators receive the email, that the member list
  shows the mark, and that the mark disappears when the person is removed from
  `ADMIN_EMAILS` while the membership stands (TEAM-59, TEAM-60).
- Take a temporary role and confirm that the other administrators and the lead
  receive the email, and that the grant ends at its end time (TEAM-12,
  TEAM-14, TEAM-15).

## The state-machine model

Revocation, switching, retirement and restore are sequences, so a test of one
request at a time cannot show them. This page proposes a seeded state-machine
model in Go, beside the reference model of pull request 226, rather than a
separate TLA+ toolchain, because it reuses the reference model's generator
and runs in the ordinary test suite.

The model holds people, teams, memberships, lead appointments, team roles,
temporary roles with ends, suspensions, sessions with a chosen team, Circuit's open
handles and queued jobs, the restore ledger and a backup snapshot. Its
actions are add, remove, give, take, appoint, leave, temporary role, suspend,
lift, apply a group suspension, renew a group suspension, join as an administrator, close, switch, request, start a job, write for a job,
commit a job's write, advance the clock, take a backup, restore, and sweep a team directory. A job's
start, write and commit are three steps, so that the model can interleave a closure
between them. After every action it checks these invariants: TEAM-12, TEAM-15,
TEAM-22, TEAM-31, TEAM-33, TEAM-34, TEAM-35, TEAM-36, TEAM-45, TEAM-47, TEAM-49, TEAM-50, TEAM-54,
TEAM-56 and TEAM-59. A seeded
run of some thousands of random sequences is fast enough for CI, and a
failing seed is replayable.

No TLA+ specification exists in the repository today. One small one is worth writing for a single question: the ordering of closure across the two processes, where Interlock closes a team,
a job asks Interlock whether the team is open just before it runs, the job writes and commits in separate steps under a lease, and a restore
may happen at any point. That question has real concurrency, and the owner's
choice in G-6 now fixes its shape, so the specification can be written.

## Decisions recorded

The owner answered this page's five questions on 8 December 2026.

1. Circuit asks Interlock whether a team is open just before it runs a team's
   background job. Interlock pushes no notice (G-6, TEAM-35).
2. Suspending one person is immediate and lasts until lifted. Suspending a
   whole group, domain, network or public app without a deploy is an emergency
   group suspension: only an administrator who has just confirmed with their
   authenticator may apply it, it lapses after 24 hours unless the repository
   is changed to make it permanent, and the home page shows it prominently
   while it is active (TEAM-49).
3. A temporary role lasts 8 hours by default and 12 at most (TEAM-12).
4. Only an administrator may add someone the Theatre does not otherwise admit,
   as a direct grant to that person with an end date. A lead may not
   (TEAM-17).
5. Interlock builds a stable internal person ID now, with teams, in the same
   signed-claim change as the rename (TEAM-01, TEAM-03, and step 1 of the work
   plan in Teams).

The owner decided three further points on 8 December 2026.

6. A job's write lease is 30 seconds (TEAM-50).
7. Interlock warns administrators 4 hours before a group suspension lapses
   (TEAM-57).
8. A team role that a person already holds ends when that person becomes an
   administrator, and from then on the administrator reaches records only
   through a temporary role (TEAM-58). Decision 9 withdraws this.

The owner reversed one decision on 8 December 2026.

9. An administrator may be a member or lead of a team like anyone else, because
   the small organisations Backbar targets may have only a few people, so an
   administrator must be able to work in a team. This withdraws TEAM-58, the
   refusal of roles for administrators in TEAM-51, and the limits on an
   administrator's lead appointment in TEAM-53. The member list marks each
   administrator (TEAM-59). An administrator who adds themselves or appoints
   themselves lead gives a reason, and the action is audited and emailed
   (TEAM-60). The 8-hour temporary role stays as the way to look into a team without
   joining it, and the forms offer it first (TEAM-61). The last-lead rule is
   unaffected, and becoming an administrator changes no membership.

## Points still open

The owner has not yet decided the following, and this page treats none of it as decided.

1. The reconciliation of quarantined files, which readopts a team without its members (TEAM-55).
2. The wording of the suspension warning, its email and its home-page notice. This page says only what the warning must convey, and the owner approves the final wording separately before anyone writes it.
