---
title: Bays
summary: What a bay is, who owns each part of one, how one is started and closed, how an app stores a bay's records, and the ordered work that brings the code into line.
status: proposed
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 11
lastmod: 2026-12-08
---

On 8 December 2026 the owner renamed a bay to a team, as the [administration pages](proposals/admin-pages/index.md) record. This page keeps the word "bay" until the rename work reaches it.

This page records the owner's decisions of 8 December 2026 and the order of work that follows from them. It describes no running behaviour. The [administration proposal](proposals/admin-simplification.md) sets out the pages and the declared file, and the [bay invariants](proposals/bay-invariants.md) list the guarantees that the work must keep and the tests that hold them. Today's code calls the same idea a workspace in Interlock (the gateway) and a tenant in Circuit (the app kit). The work plan below renames both.

## What a bay is

A bay is a part of one organisation whose members hold their own roles and see only their own records, under the organisation's administrators. The name comes from an anaesthetic bay. A bay is not a security boundary against the organisation's own administrators. Anyone who needs that protection gets a separate Theatre.

Backbar drops "tenant" as a concept. A separate customer or organisation gets a separate Theatre. An app author may choose the word an app shows for a bay, such as "crew" or "department", in the app's code. The word Backbar uses in its own pages, wire names and records stays "bay".

## Scope

A bay spans every app of the organisation that opts in. Today a workspace belongs to one app, and its row is keyed by the app and the workspace ID. That changes: a bay belongs to the organisation, and each opted-in app serves the bay's members within it.

There is one mechanism. The demonstration uses the standard bays. The demonstration build's separate persona-tenant path is removed, which means `tenantFor` and `refuseTenantApps` in `internal/server/build_demo.go`, and the stored session tenant that only that build writes.

## Three places, one owner each

- **App code.** The app author decides five things: the line that opts the app in, which tables hold per-bay records, the word the app shows for a bay, who may start a bay, and which of the app's roles a bay's lead may give. A card role is never one of them.
- **The server's repository.** The sysadmin, working through an agent, decides which apps are installed and how they are wired. Deploy checks the result, and a signed commit followed by a deploy is the approval, with no second factor asked of an administrator.
- **Things people make.** Bays and their membership belong to the people in them, managed by each bay's lead.

Anything that can lock people out lives in code and is checked at deploy. No runtime setting can break access.

## Lifecycle

A person starts a bay and becomes its lead. The demonstration's visitor sign-in starts a bay automatically for each visit.

Seven rules are built in and are not settings.

- The organisation's administrators can always manage every bay: they see its members and leads, add and remove members, appoint a lead, and close it. They hold no standing access to a bay's records, and being an administrator gives no role inside a bay. An administrator may give themselves a role in a bay only for a limited time, eight hours by default and twelve at most, and only with a reason. The audit records the temporary role as its own kind of change, and Interlock always emails the other administrators and the bay's lead. No setting turns that email off.
- A lead acts only after their own sign-in within the last 15 minutes, and needs no authenticator, because nothing a lead does reaches outside the bay.
- A lead gives only the roles that the app's code declares delegable, and only to people whom the Theatre already admits to sign in, apart from any bay membership. Only an administrator may add someone the Theatre does not otherwise admit, and does so as a direct grant to that person with an end date.
- A lead may appoint another lead from the bay's current members, and an administrator may do the same. Appointing a lead gives no app role by itself.
- A bay always keeps at least one lead, so the last lead cannot leave.
- Closing a bay retires it. Its records are kept for a fixed period and are then deleted.
- Nothing a lead does reaches outside the bay.

Membership of a bay does not admit anyone to sign in. A person signs in because the Theatre admits them, and the bay then gives them roles.

Interlock makes each decision in a fixed order, and `policy.Decide` is the only place that does so. The stages are: suspended, may enter the app, may enter the bay, which roles, and, in Circuit, whether the person may touch this record. The first stage that refuses is the reason given, and a suspension always wins. `Decide` also returns the deciding stage and the source of each role it grants, which is the explanation that an administrator or a lead sees.

Apps that use bays take roles from the bay's lead. Interlock's app-wide role assignment gives nothing in them. One rule, at the place where roles are resolved, refuses app-wide grants in a bay app. The many refusals that G99 lists today (manifest load, app page, Give access flow, invitations, `/verify`) collapse into that rule.

Suspension only ever removes access. Suspending one person is immediate and lasts until an administrator lifts it, and a suspended person is also refused at sign-in. Suspending a whole group, domain, network or public app is a group suspension: an administrator applies it after a fresh authenticator confirmation, it lapses after 24 hours unless the repository makes it permanent, and the home page shows it prominently while it is active.

Interlock generates every bay ID at random and never accepts one typed by an administrator.

## Storage in Circuit

Each bay has one SQLite file. Records that belong to the whole organisation stay in the app's main database, in tables the author marks as such.

Circuit creates a bay's file on the first signed claim that names it. Interlock is the sole authority on which bays exist, so a file restored for a closed bay is unreachable. Circuit closes idle bay files, and the app's compose file raises the container's open-file limit.

Circuit asks Interlock whether a bay is open just before it runs the bay's background job and before it deletes a retired bay's file. Interlock sends Circuit no notice when a bay closes. A bay file that no claim has named for longer than the retention period is listed on the operator's Monitor and is not deleted.

One file for each bay stops an app's own query from reaching another bay's records by mistake. It does not stop hostile code in the same process, which can open any file the container can read. Backbar answers hostile code by containing the whole app, not the bay.

The evidence is backbar-dev/examples pull request 36. Its README and results show that row-level isolation leaked on all six wrong raw-SQL queries and that file-per-bay leaked on none. At 300 active bays file-per-bay held about 1,500 files open and used about 85 MB, falling to six files after five seconds idle. Expiry and single-bay restore become deleting and copying a file.

Circuit's row-level tenant predicate machinery in pull request 102 is replaced by file selection. One check stays: the "stale form after a switch" check, because record IDs repeat across bay files and a form posted from one bay must not land in another.

## The bay lead's screens

The lead's screens follow the [administration proposal](proposals/admin-simplification.md), whose section (e) describes the one workflow that administrators and leads share.

## Simplifications adopted

A read-only inventory found these. Each is carried out in the plan below.

- The ID reservation and its `workspace-created` ledger kind go, because generated IDs are never reused. Removals stay in the recovery ledger.
- One role-resolution rule refuses app-wide grants in bay apps.
- Circuit's device cookie uses `device.Write(w, r, v)`. `BindWriter`, `Unwrap` and `ErrUnbound` go.
- The per-bay access-review clock is replaced by one clock for each person in each bay, as the administration proposal decides.
- Interlock builds no second evaluator for explanations: `Decide` returns its own stage and sources.

## Points where the code contradicted a decision, and how each is settled

The coordinator settled these on 8 December 2026.

1. **Administrators and bays.** G99 stands: an administrator holds no app role by being an administrator. Interlock gains no new admission path in `policy.Decide`. The owner approved the built-in rule above, with its reasoned and always-emailed temporary role, on 8 December 2026.
2. **Lead actions.** A lead's membership and role changes go through the same audit records and notification emails as an administrator's, triggered by the lead's action.
3. **Bay role review.** The owner decided on 8 December 2026 that the review keeps one clock for each person in each bay, under the administration proposal's Oversee responsibility.
4. **The demonstration.** The demonstration build uses the persona tenant and `Remote-Tenant` today. Step 1 renames both together and the demonstration host is redeployed in the same change. No external user depends on the names.
5. **Open pull requests.** Circuit pull request 102 is closed, not renamed. Machine pull request 404 is held and renamed as part of step 1.
6. **Members API.** The members API is unchanged. A bay-scoped members read waits for an app that needs one, as pull request 223 already says.

## Work plan

Each step lists the repository, what changes, what is removed and how it is proven.

1. **Rename to bay across the wire names, and add the stable person ID.** The names are the `Remote-Tenant` header, the `@tenant` manifest marker, the `tenant` claim, the `scaffold-tenant` snippet line, `GATEWAY_SENDS_TENANT`, and Circuit's `kit_ws` marker cookie. The same signed-claim change adds a `pid` claim that carries a person's stable internal ID, which Interlock generates and which Circuit uses to key records instead of an address.
   - Interlock adds a `people` table with a random ID and the address as an attribute, and keys every bay membership, lead appointment, bay role, temporary role and suspension by that ID. App-wide grants keep their addresses for now.
   - Interlock changes `App.Tenant`, the header strip in the Caddy contract, the identity contract, G94 and G99.
   - Circuit pull request 102 is closed and not renamed; the new names are first written in step 5.
   - Machine pull request 404 is held and renamed here, with the renderer and `check-app-declarations.py`. The persona tenant and `Remote-Tenant` in the demonstration are renamed together, and the demonstration host is redeployed in the same change.
   - Nothing is removed except the old names. Proof is the existing strip test in `caddy_contract_test.go`, the end-to-end forged-header case in `e2e/chain_test.go` under the new name, a test that a change of address moves no membership, a contract test in both repositories that the claim carries `bay` and `pid`, the Machine golden-manifest tests, and a repository search showing no old name remains. The mutation entries that name the old header are renamed, not retired.
2. **Bays span apps.** Interlock changes the bay's key from (app, ID) to the organisation, adds a per-app opt-in, and moves the choice page and per-session choice to be one choice for all apps. Removed: the per-app ownership of a workspace. Proof is new tests that one member of two bays is admitted to two apps in each, that a bay's roles in one app give nothing in another, and that the note cache keys still differ. SM420 to SM469 are reviewed, and those about per-app ownership are retired and replaced.
3. **The demonstration moves to standard bays.** Interlock removes `tenantFor` and `refuseTenantApps` from `build_demo.go`, the stored session tenant, `TestDemoBuildRefusesATenantManifest` and the persona-tenant text in G94 and G97. A visitor's sign-in starts a bay and makes the persona its lead. Proof is the demonstration's own sign-in tests rewritten against bays, `scripts/check-no-demo.sh`, and a drill: a fresh demonstration visit on the test VPS, then a second visit that cannot see the first's records.
4. **Interlock simplifications.** Interlock generates random IDs and refuses typed ones. It removes `ReserveWorkspaceID` and the `workspace-created` ledger kind, and keeps the removal kinds. It adds the lead role, the last-lead rule, closing with a retention period, and the single role-resolution rule.
   - Administrators hold no standing access. Their management rights add no admission path. A temporary role takes a reason, lasts 8 hours by default and 12 at most, has its own audit record and is emailed to the other administrators and the bay's lead in the same transaction. The member and role forms refuse an administrator's own person ID, and no setting turns the email off.
   - Membership of a bay does not admit anyone to sign in. A lead may add or invite only a person whom the admission policy already admits without bay grants, and may give only a role the app declares delegable. The manifest gains the delegable marker and the start-permission line, and the parser and the deploy check refuse a delegable card role. A lead may appoint another lead from the bay's current members. Only an administrator may add someone the Theatre does not admit, as a direct grant with an end date.
   - `Decide` returns the deciding stage and the sources, with suspension as the first stage.
   - Machine adds the permanent `-simulate-access` mode, run by the deploy before the release switch beside `-check-config`. It computes who gains and loses each app from the manifest, and from `access.yaml` once the administration proposal adds it, and it refuses the outcomes that the invariants list.
   - A lead's membership and role changes use the same audit records and notification emails as an administrator's, triggered by the lead's action. `reviewWorkspaceRoles` waits for the review decided with the admin-simplification proposal. Proof is the restore tests rewritten (a restored database never reuses an ID because none repeats), new tests for each built-in rule, a test that the simulator and the running gateway agree on generated stores, mutations added for the last-lead rule and the app-wide refusal, and the retired mutations for the reservation and the per-bay review listed in the pull request.
5. **Circuit: close pull request 102 and rebuild on file-per-bay.** Circuit ports what survives: the 401 for a missing claim, the refusal of network and card routes in a bay app, the matrix's `OwnerElsewhere` row, and the stale-form check. It removes the tenant predicate machinery in `ownership/`, and `BindWriter`, `Unwrap` and `ErrUnbound` from `device/`. The device cookie uses `device.Write(w, r, v)`. It adds file selection, creation on the first signed claim, idle closing and a compose open-file limit. A handler receives a bay handle that is valid only for its own request, and a job receives one valid only for its own run. Just before it runs a bay's background job, Circuit asks Interlock whether the bay is open, and Interlock sends Circuit no notice of a closure. A bay's jobs live in its own file, so deleting the file deletes them. A bound on open bay files makes Circuit answer 503 before the container's limit is reached. Proof is the experiment's six wrong queries run as tests against the kit, kitmutate entries added for file selection and retired for the predicate, kitgate against the new Interlock image, a test that a retained handle refuses use, a test that a job for a closed bay is refused, and a 300-bay run on the test VPS that stays under the open-file limit.
6. **Gas adoption.** Gas moves to bays through the kit from step 5. It removes any tenant column or predicate it carries. Proof is Gas's own tests, a drill on the test VPS that starts two bays, closes one and restores the file for it, and shows the closed bay unreachable.
