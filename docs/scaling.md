# Scaling

This page records how Interlock, the gateway in this repository, grows with
its users, and why it grows that way. The measurements behind it are in
[benchmarks](benchmarks.md#end-to-end-through-caddy).

## The decision

Each organisation has one authoritative Interlock, on the organisation's own
server (its own installation of the platform). That Interlock holds its
sessions in memory and keeps its state in one SQLite database, which it locks
exclusively, so a second process on the same database refuses to start.

Interlock does not support running two copies at once against shared state
(active-active), and it does not support keeping sessions in a shared store
such as Redis, PostgreSQL, rqlite or Dqlite. These are deliberate omissions.
Interlock is fast because a guarded request is answered from one process's
memory, and every change to a session, a role or a credential is made in one
process's transactions. A guarded request crosses no network and reads no
database; it writes only to record when a session was last seen, at most
once in five minutes. A revocation takes effect at the next request, because
no other copy can still hold the old answer. A shared store would put a
network round trip into every guarded request, and two copies would each need
to learn of the other's revocations before they could refuse a withdrawn
credential. The measurements below show that one small server has a wide
margin, so there is no present need to pay either cost.

## The scaling path

Interlock grows in these steps, in this order. Each step is taken only when
the one before it no longer suffices.

1. **As now.** One Interlock shares a small server with Caddy and the
   organisation's apps.
2. **A larger host.** When the server runs short, Interlock moves to a larger
   server, or to a host of its own. Nothing in Interlock changes.
3. **Active-passive recovery from a continuous copy.** A standby host keeps a
   continuous copy of the database, and starts Interlock on it only when the
   primary is lost. Litestream is the proposed means. It is a ready option
   for Machine, the platform
   ([vps-base-template](https://github.com/uppertoe/vps-base-template)), and
   is recorded now to be built when the first app arrives for which losing an
   hour of data matters, not before. Restore detection
   ([#191](https://github.com/uppertoe/vps-scaffold-auth/pull/191)) makes a
   takeover safe. The platform puts the newest copy of the sealed revocation
   ledger into the standby's guard volume and runs `-after-restore`, and
   Interlock then signs everyone out, cancels every outstanding code and
   invitation, and replays the ledger
   ([Backups and restores](../README.md#backups-and-restores)). Two
   conditions apply.
   - The restore guard's volume is never replicated, and never backed up with
     the database. A guard copied with the database cannot be told apart from
     the live pair, so the takeover would not be detected as a restore.
   - Promotion is fenced, so that only one Interlock ever runs for each
     lineage. The database lock holds only within one host, so the platform
     must stop or cut off the old primary before the standby starts.
4. **More organisations.** A new organisation gets its own Interlock, on its
   own host if need be, rather than a share of another organisation's.

Active-active is re-examined only if a measured need arises.

## The measured ceiling

On the smallest production server, a Hetzner `cpx12` with one shared vCPU
and 2 GB, Caddy and Interlock answered guarded requests over TLS with a p99
under 50 ms at these rates:

- 400 a second with up to 2,000 people signed in;
- 300 a second with 10,000 people signed in;
- 200 a second with 10,000 people signed in, when the requests also include
  Interlock's own pages and sign-ins by code.

These figures include Caddy's production configuration with its access log,
an app on the same CPU, and the Ed25519 assertion. The CPU was the limit, and
Caddy used more of it than Interlock did.

To turn requests into people, assume that a person at work makes one guarded
request every ten seconds on average, which is a page every half-minute or
so with a few requests the browser has not cached. On that assumption,
200 requests a second serves 2,000 people working at the same moment, out of
10,000 signed in. A department of a few hundred clinicians, all working at
once, uses less than a fifth of what the server can answer.

Three things lower the ceiling. The ML-DSA-87 assertion brings it below 200 a
second when people's requests are spread across apps, because its note cache
holds 1,024 notes. Caddy's access log uses about a third of the server. An app
that needs more CPU than the test's echo app takes its share of the same
CPU.

## When to revisit

This decision is revisited if a server's measured load approaches the
ceiling above, if an organisation needs Interlock to survive the loss of a
host without signing everyone out, or if a future measurement shows a
different limit.
