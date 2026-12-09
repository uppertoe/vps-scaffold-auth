---
title: Administration pages
summary: The words the administration pages use for access, and the approved designs of a person's page and a team's page.
status: in development
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 14
lastmod: 2026-12-08
---

This page records the owner's decisions of 8 December 2026 on how the administration pages describe access, and the approved designs of two pages. It describes no running behaviour, and nothing in it has been built. The [administration proposal](../admin-simplification.md) sets out the full page map, and the [teams page](../../teams.md) sets out the rules for what this page now calls a team.

## How the pages describe access

The pages explain access the way a hospital explains clinical privileges. A person is first credentialed: the Theatre admits them to sign in as staff, as a visitor or as a guest. A person then holds roles in each app, and every role names the source it comes through and the date it ends. Being credentialed gives no role by itself, and joining a team does not credential anyone.

## Names

The owner chose "team" and kept "group". The other names were agreed in discussion, and their exact strings are put to the owner before they are wired.

| Today | On the pages | Note |
|---|---|---|
| Bay, workspace, tenant | Team | A team runs itself under its own lead and keeps its own records. The rename applies to the pages, the wire names and the records, and replaces "bay" throughout the bays page when the rename work reaches it. |
| List | Group | A group is people an administrator puts together so that roles can be given to all of them at once. |
| Domain group | Trusted organisation | Staff are credentialed because their address is at a trusted organisation's domain. |
| Member, as a kind of sign-in | Visiting | "Member" now means only a member of a team. |
| Emergency brake | Group suspension | A group suspension lapses after 24 hours unless the server repository makes it permanent. |
| An administrator's self-grant in a team | Temporary role | The rules for it are unchanged. |
| Give access | Grant a role | |

Wire names, setting names and code identifiers outside the team rename keep their current names.

## A person's page

![A person's page, showing how the person is credentialed and each role they hold](person.png)

A person's page shows how the person is credentialed and, in a fixed grid, each role they hold: the app, the role, the source it is held through, the end date and the last use. A missing fact is shown as missing. Only a direct grant can be ended from this page. Three panels list the person's groups, their teams and where they are signed in.

## A team's page

![A team's page, as its lead sees it](team.png)

A team's lead sees only the team, without the administration pages. The page lists the leads, the number of members and the roles a lead can give, then each member with their roles in the team, the date they were added and their last use. While an administrator holds a temporary role in the team, a notice names the administrator, the end time and the reason given.

## Approved strings

The owner approved these strings on 8 December 2026, with "team" in place of "bay".

- "Credentialed as", and "Staff, through the trusted organisation example.org"
- "sam.taylor holds roles in 4 of 6 apps"
- "Held through", with "A grant to sam.taylor", "Everyone at example.org", "The fellows group", "The night handover team" and "The hospital network"
- "Theatre audit and Pathology results are not open to sam.taylor."
- "Fellows, filled from the roster", and "Night handover, as a member"
- "Grant a role", "Suspend" and "End"
- "An administrator, j.ng@example.org, holds the Clinician role in this team until 18:00 today. The reason given is the review of a complaint."
- "Roles a lead can give", "Roles in this team", "Add a member", "Appoint a lead" and "Change"
- "Two more members hold no role in this team yet."

The names, addresses and apps are examples. The pages fill in the real ones.

## The mockups

The two mockups are static pages built on the real administration stylesheet and icons, as the gateway rendered them at commit e9dd6e6. Their sources are in the repository at `design/mockups/`, and they open in any browser. The one new icon, two people for a team, is defined in them.
