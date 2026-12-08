---
title: Bays
summary: What a bay is, who owns each part of one, how one is started and closed, how an app stores a bay's records, and the ordered work that brings the code into line.
status: proposed
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 11
lastmod: 2026-12-08
---

This page records the owner's decisions of 8 December 2026 and the order of work that follows from them. It describes no running behaviour. Today's code calls the same idea a workspace in Interlock (the gateway) and a tenant in Circuit (the app kit). The work plan below renames both.

## What a bay is

A bay is a part of one organisation whose members hold their own roles and see only their own records, under the organisation's administrators. The name comes from an anaesthetic bay. A bay is not a security boundary against the organisation's own administrators. Anyone who needs that protection gets a separate Theatre.

Backbar drops "tenant" as a concept. A separate customer or organisation gets a separate Theatre. An app author may choose the word an app shows for a bay, such as "crew" or "department", in the app's code. The word Backbar uses in its own pages, wire names and records stays "bay".

## Scope

A bay spans every app of the organisation that opts in. Today a workspace belongs to one app, and its row is keyed by the app and the workspace ID. That changes: a bay belongs to the organisation, and each opted-in app serves the bay's members within it.

There is one mechanism. The demonstration uses the standard bays. The demonstration build's separate persona-tenant path is removed, which means `tenantFor` and `refuseTenantApps` in `internal/server/build_demo.go`, and the stored session tenant that only that build writes.

## Three places, one owner each

- **App code.** The app author decides four things: the line that opts the app in, which tables hold per-bay records, the word the app shows for a bay, and who may start a bay.
- **The server's repository.** The sysadmin, working through an agent, decides which apps are installed and how they are wired. Deploy checks the result.
- **Things people make.** Bays and their membership belong to the people in them, managed by each bay's lead.

Anything that can lock people out lives in code and is checked at deploy. No runtime setting can break access.

## Lifecycle

A person starts a bay and becomes its lead. The demonstration's visitor sign-in starts a bay automatically for each visit.

Four rules are built in and are not settings.

- The organisation's administrators can always reach every bay.
- A bay always keeps at least one lead, so the last lead cannot leave.
- Closing a bay retires it. Its records are kept for a fixed period and are then deleted.
- Nothing a lead does reaches outside the bay.

Apps that use bays take roles from the bay's lead. Interlock's app-wide role assignment gives nothing in them. One rule, at the place where roles are resolved, refuses app-wide grants in a bay app. The many refusals that G99 lists today (manifest load, app page, Give access flow, invitations, `/verify`) collapse into that rule.

Interlock generates every bay ID at random and never accepts one typed by an administrator.

## Storage in Circuit

Each bay has one SQLite file. Records that belong to the whole organisation stay in the app's main database, in tables the author marks as such.

Circuit creates a bay's file on the first signed claim that names it. Interlock is the sole authority on which bays exist, so a file restored for a closed bay is unreachable. Circuit closes idle bay files, and the app's compose file raises the container's open-file limit.

The evidence is backbar-dev/examples pull request 36. Its README and results show that row-level isolation leaked on all six wrong raw-SQL queries and that file-per-bay leaked on none. At 300 active bays file-per-bay held about 1,500 files open and used about 85 MB, falling to six files after five seconds idle. Expiry and single-bay restore become deleting and copying a file.

Circuit's row-level tenant predicate machinery in pull request 102 is replaced by file selection. One check stays: the "stale form after a switch" check, because record IDs repeat across bay files and a form posted from one bay must not land in another.

## The bay lead's screens

The lead's screens follow the separate admin-simplification inventory, which is in progress at `design-docs/proposals/admin-simplification.md` on the branch `admin-inventory`. This section stays short until that inventory lands.

## Simplifications adopted

A read-only inventory found these. Each is carried out in the plan below.

- The ID reservation and its `workspace-created` ledger kind go, because generated IDs are never reused. Removals stay in the recovery ledger.
- One role-resolution rule refuses app-wide grants in bay apps.
- Circuit's device cookie uses `device.Write(w, r, v)`. `BindWriter`, `Unwrap` and `ErrUnbound` go.
- The per-bay access-review clock is deferred.

## Points where the code contradicts a decision

These are recorded, not resolved.

1. **Administrators reaching every bay.** G99 and `administrators.md` say that being an administrator gives no role in any app. In the standard build, `policy.Decide` admits a person only within a workspace of which they are a current member. "Administrators can always reach every bay" therefore needs a new path, and it sits uneasily with refusing app-wide grants. The decision does not say which role an administrator holds inside a bay they have not joined.
2. **Administrators making bays.** Today only gateway administrators create workspaces, add members and give roles. The decision moves all of that to the lead, so the admin-only change audit and the emails to other administrators need a new owner and a new trigger.
3. **The access review.** G99 has the 180-day review run per workspace, role and person (SM-listed mutations cover `reviewWorkspaceRoles`). Deferring it leaves bay roles with no periodic review until the clock returns. The assurance pages that cite it need to say so.
4. **Typed bay IDs.** Today `assertion.ValidTenant` checks an ID that an administrator types. Random IDs make that check a check on Interlock's own output.
5. **The demonstration is live.** The stored session tenant and `Remote-Tenant` are in use by the demonstration build now (pull request 220). The rename step below is therefore not free of a live user, as the plan assumed, and the demonstration must move to standard bays in the same coordinated change.
6. **Pull requests 102 and 404 are open, not merged.** Pull request 102 (Circuit) and pull request 404 (Machine) both carry the old wire names. They are still held, so renaming is cheap, but they must be changed or closed rather than merged first.
7. **Lead-managed roles and the members API.** The members API refuses an app that uses bays, because a group is not scoped to one. The decision does not say whether a bay-scoped members listing is wanted.

## Work plan

Each step lists the repository, what changes, what is removed and how it is proven.

1. **Rename to bay across the wire names.** The names are the `Remote-Tenant` header, the `@tenant` manifest marker, the `tenant` claim, the `scaffold-tenant` snippet line, `GATEWAY_SENDS_TENANT`, and Circuit's `kit_ws` marker cookie.
   - Interlock changes `App.Tenant`, the header strip in the Caddy contract, the identity contract, G94 and G99.
   - Circuit changes the claim reader, the snippet and the cookie in pull request 102 before it closes in step 5.
   - Machine changes the renderer and `check-app-declarations.py` in pull request 404.
   - Nothing is removed except the old names. Proof is the existing strip test in `caddy_contract_test.go`, the end-to-end forged-header case in `e2e/chain_test.go` under the new name, the Machine golden-manifest tests, and a repository search showing no old name remains. The mutation entries that name the old header are renamed, not retired.
2. **Bays span apps.** Interlock changes the bay's key from (app, ID) to the organisation, adds a per-app opt-in, and moves the choice page and per-session choice to be one choice for all apps. Removed: the per-app ownership of a workspace. Proof is new tests that one member of two bays is admitted to two apps in each, that a bay's roles in one app give nothing in another, and that the note cache keys still differ. SM420 to SM469 are reviewed, and those about per-app ownership are retired and replaced.
3. **The demonstration moves to standard bays.** Interlock removes `tenantFor` and `refuseTenantApps` from `build_demo.go`, the stored session tenant, `TestDemoBuildRefusesATenantManifest` and the persona-tenant text in G94 and G97. A visitor's sign-in starts a bay and makes the persona its lead. Proof is the demonstration's own sign-in tests rewritten against bays, `scripts/check-no-demo.sh`, and a drill: a fresh demonstration visit on the test VPS, then a second visit that cannot see the first's records.
4. **Interlock simplifications.** Interlock generates random IDs and refuses typed ones. It removes `ReserveWorkspaceID` and the `workspace-created` ledger kind, and keeps the removal kinds. It adds the lead role, the last-lead rule, the administrators' path (contradiction 1), closing with a retention period, and the single role-resolution rule. It defers `reviewWorkspaceRoles`. Proof is the restore tests rewritten (a restored database never reuses an ID because none repeats), new tests for each built-in rule, mutations added for the last-lead rule and the app-wide refusal, and the retired mutations for the reservation and the per-bay review listed in the pull request.
5. **Circuit: close pull request 102 and rebuild on file-per-bay.** Circuit ports what survives: the 401 for a missing claim, the refusal of network and card routes in a bay app, the matrix's `OwnerElsewhere` row, and the stale-form check. It removes the tenant predicate machinery in `ownership/`, and `BindWriter`, `Unwrap` and `ErrUnbound` from `device/`. The device cookie uses `device.Write(w, r, v)`. It adds file selection, creation on the first signed claim, idle closing and a compose open-file limit. Proof is the experiment's six wrong queries run as tests against the kit, kitmutate entries added for file selection and retired for the predicate, kitgate against the new Interlock image, and a 300-bay run on the test VPS that stays under the open-file limit.
6. **Gas adoption.** Gas moves to bays through the kit from step 5. It removes any tenant column or predicate it carries. Proof is Gas's own tests, a drill on the test VPS that starts two bays, closes one and restores the file for it, and shows the closed bay unreachable.
