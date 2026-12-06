# Log inventory

This page lists every log the gateway writes, where it goes and how long it is
kept. The records in the database are described in more detail in
[what the gateway holds](../../design-docs/what-the-gateway-holds.md).

| Log | Holds | Format | Kept in | Read by | Kept for |
|---|---|---|---|---|---|
| Process log | Start-up settings, warnings, errors, recovered panics, outages, mail failures, and refused requests within a per-kind allowance (G68) | One line of text each, from Go's `log` package, starting with its time in UTC as RFC 3339 (G67), written to standard output | The server's journal, through Docker | The server's operator | As the server's journal keeps it |
| Sign-in log (`auth_events`) | Address, network address, browser, step, outcome and time of each code, passkey, authenticator and session event | Database rows | The gateway's database | Administrators, on the Access log | One year |
| Access log (`app_access`) | Address, app host, kind of reader and hour of each admission | Database rows, one per combination an hour | The gateway's database | Administrators | One year |
| Card scans (`break_glass_events`) | Card, network address, browser and time of each scan | Database rows | The gateway's database | Administrators | Indefinitely |
| List reads (`member_reads`) | App, group, caller address and hour | Database rows | The gateway's database | Administrators, on App feeds | One year |
| Admin audit (`admin_events`) | Actor, action, target, detail, network address, browser and time | Database rows | The gateway's database | Administrators | One year |

The gateway writes to no other destination. No log holds an emailed code, a
cookie value, a card's token or an invitation's token (G13). Addresses appear
in every log, by design.

Each server's Caddy keeps its own access log, which leaves out card scans and
invitation links. Its retention, any shipping of the logs to a separate
system, and the protection of the server's journal belong to the server
platform's register.
