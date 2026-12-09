---
title: The remaining vocabulary renames
summary: How Interlock's code takes up the owner's words for access, in small stages, without breaking a stored record or an app.
status: in development
contact: Eamonn Upperton
decided-by: Eamonn Upperton
weight: 15
lastmod: 2026-12-09
---

On 8 December 2026 the owner chose new words for access (the [administration pages](../admin-pages/) and Machine's glossary). The rename of workspace to team is done (#248). This page plans the other renames as small pull requests. Each stage adds its retired words to `scripts/retired-terms.json`, so that the old words cannot come back in new lines (retired-term-ok: this page quotes them).

| Old word | New word | Where the old word is today |
|---|---|---|
| list | group | Code, stored values, the contract's grant forms, pages |
| domain group | trusted organisation | Code, stored values, the contract's grant forms, pages |
| member, as a kind of sign-in | visiting | Code, stored session kinds, pages |
| emergency brake | group suspension | Design documents only |
| self-grant | temporary role | Design documents only |

## Two facts that shape the plan

**The word group already has a meaning in the code.** Today a group is either a list or a domain group (`GroupKindList` and `GroupKindDomain`, `internal/store/roles.go:15`), held in the one `groups` table and reached at `/admin/groups`. Under the new words, a group is what was a list, and a trusted organisation is what was a domain group, so the umbrella word goes. The code keeps one table and one kind column, and the pages show groups and trusted organisations as two things.

**The kind of sign-in is not on the wire.** `Remote-Reader` and the `reader` claim carry only `person`, `network` or `card` (`security/app-identity-contract.md:92`, `internal/policy/policy.go:170`). Staff, member and guest sessions all read as `person`. No app reads the word member as a kind of sign-in, so renaming it changes only Interlock's pages, code and stored rows. The word member also means a member of a group or a team, and the member readers (`MEMBER_READERS`); those keep it.

## The stages

Each stage is one pull request, in this order.

1. **The design documents.** Emergency brake becomes group suspension, and self-grant becomes temporary role, in `bays.md`, `bay-invariants.md` and `admin-simplification.md`. No code uses either word, and neither has a stored name yet, so the audit action for a temporary role is named in the new word from the start. Both words join the retired list. <!-- retired-term-ok: file names -->
2. **The pages.** The administration pages say group, trusted organisation and visiting. This changes end-user strings only, and the exact strings go to the owner before they are wired. Many are already approved in the person's and team's page designs. No stored value or wire name changes.
3. **The Go names.** Constants, types and functions take the new words (`GroupKindList` becomes `GroupKindGroup`, `AssignDomainGroup` becomes `AssignTrustedOrg`, `session.KindMember` becomes `KindVisiting`, and so on). Their stored values do not change: a constant named for the new word still holds `"list"`, `"domain"`, `"domain_group"` or `"member"`, with a comment saying so. List, domain group and member (for a sign-in) then join the retired list, scoped to Go and the pages.
4. **The contract's grant forms and the seed file.** The contract lets an app grant a role with `give|<role>|list|<ref>|0` or `domain_group`, create a group with `kind=list` or `kind=domain`, and seed `lists` and `domain_groups`. Interlock accepts the new words (`group`, `trusted_org`, `groups`, `trusted_orgs`) beside the old ones, writes only the new ones in the contract, and marks the old ones deprecated, to be removed with the migration-cleanup. Circuit's kitgate sends no `kind` when it creates a group and grants only to a person or a network (`vps-app-kit/cmd/kitgate/main.go:500`), so Circuit needs no change. The URL `/admin/groups/{name}/domains` keeps working beside its new name.

## What does not change

The stored values keep their old words: the `groups.kind` and `role_assignments.kind` values, the `group_domains` table, the `pending_add_list` columns, the audit actions (`group_domain_add`), the restore ledger's kinds and the `kind` of a live session. Renaming a stored value needs a migration that a rollback must survive, as the demonstration tables showed in #248, and it buys nothing that a reader sees. Machine's glossary records each of these as a place where the code keeps an older word.
