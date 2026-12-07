# Log inventory

This page lists every log the gateway writes, where it goes and how long it is
kept. The records in the database are described in more detail in
[what the gateway holds](../../design-docs/what-the-gateway-holds.md).

| Log | Holds | Format | Kept in | Read by | Kept for |
|---|---|---|---|---|---|
| Process log | Start-up settings, warnings, errors, recovered panics, outages, mail failures, and refused requests within a per-kind allowance (G68) | JSON Lines from Go's `log/slog`: each record has `time` (UTC, RFC 3339; G67), `level`, `msg` and named attributes (G75), written to standard error | The server's journal, through Docker | The server's operator | As the server's journal keeps it |
| Decision log, with `LOG_DECISIONS=all` | Every `/verify` decision: allow or deny, app, role, kind of reader, a keyed hash of the address or card, the reason and the client address (G76) | Records of the process log whose `msg` is `decision` | The server's journal, through Docker | The server's operator | As the server's journal keeps it |
| Sign-in log (`auth_events`) | Address, network address, browser, step, outcome and time of each code, passkey, authenticator and session event | Database rows | The gateway's database | Administrators, on the Access log | One year |
| Access log (`app_access`) | Address, app host, kind of reader and hour of each admission | Database rows, one per combination an hour | The gateway's database | Administrators | One year |
| Card scans (`break_glass_events`) | Card, network address, browser and time of each scan | Database rows | The gateway's database | Administrators | Indefinitely |
| List reads (`member_reads`) | App, group, caller address and hour | Database rows | The gateway's database | Administrators, on App feeds | One year |
| App use (`role_use`) | Address, app and the start of the latest day the person was admitted to it, for the access review (G86) | Database rows, one per person and app | The gateway's database | The gateway, which removes unused person grants | One year from the last use, or longer when `ACCESS_REVIEW_UNUSED` and `ACCESS_REVIEW_NOTICE` with 30 days come to more |
| Admin audit (`admin_events`) | Actor, action, target, detail, network address, browser and time | Database rows | The gateway's database | Administrators | One year |

The gateway writes to no other destination. No log holds an emailed code, a
cookie value, a card's token or an invitation's token (G13). Addresses appear
in every log but the decision log, by design.

The decision log is off unless the deployment turns it on. At full load a
small server makes tens of thousands of decisions a second, so a deployment
that turns it on should first confirm that its journal's size and rate limits
can take that volume. The decision log holds no address or card label, only
a hash keyed by the session secret. That hash is a pseudonym: a refusal in
the same log, which carries the address, can link it to a person.

Each server's Caddy keeps its own access log, which leaves out card scans and
invitation links. Its retention, any shipping of the logs to a separate
system, and the protection of the server's journal belong to the server
platform's register.
