# Passive detectors

A passive detector is any program that reads signals outside the request
path (access logs, application events, threat intelligence, a SIEM) and
turns them into Repsheet decisions. It needs nothing from nginx: it talks to
the same Valkey/Redis (with the Repsheet module loaded) that nginx syncs
from.

## The contract

**Write decisions with the Repsheet commands.**

```
REPSHEET.BLOCK <actor> REASON <why> TTL <seconds> BY <detector>
REPSHEET.MARK  <actor> REASON <why> TTL <seconds> BY <detector>
```

* **Actor.** An address or network (`203.0.113.9`, `198.51.100.0/24`,
  `2001:db8::/48`) or `<type>:<value>` for anything nginx can see through
  `repsheet_actor` (`session:…`, `api_key:…`). The module canonicalizes it.
* **Always set a TTL.** Detectors are wrong sometimes; decisions should age
  out unless the detector keeps seeing the behavior and writes again.
* **`BY` is the detector's name** (`log-404-scanner`, `credential-stuffing`).
  It is stored with the decision and in the change log, and the admin UI
  shows it. Keep it short and stable.
* **`REASON` says what was seen**, briefly, for whoever reviews it later:
  `"312 404s in 60s"`, not `"bad"`.
* **Prefer `MARK` when unsure.** A mark lets the request through and tells
  nginx and the application (`$repsheet_status`, `$repsheet_reason`); pair it
  with `limit_req` to slow an actor down instead of shutting it out.
* **Do not write `ALLOW`** unless the detector is the source of truth for
  trusted actors. An allow overrides every block, including other
  detectors'.
* **Writing again is fine.** A new decision replaces the previous one for
  that actor and restarts its TTL. To lift one early, `REPSHEET.CLEAR <actor>
  BY <detector>`.
* **Write to the primary.** nginx may sync from replicas; replicas refuse
  writes.

**Reading.** `REPSHEET.CHECK <actor>` shows what nginx would do for an
actor, including network matches. `{repsheet}:changes` is a stream of every
change (with `by` and `at`) if a detector needs to react to others' decisions
or avoid repeating them.

## Getting traffic from nginx

```mermaid
flowchart LR
    nginx["nginx"] -- "JSON access log<br/>(one line per request)" --> collector["repsheet-collector<br/>(one per nginx host)"]
    collector -- "events over TCP" --> analyzer["repsheet-status-codes,<br/>repsheet-bad-requests<br/>(and other analyzers)"]
    analyzer -- "REPSHEET.BLOCK ... BY status-codes" --> valkey[("Valkey")]
    valkey -- "sync" --> nginx
```

nginx writes a second access log with one JSON object per request. A
**collector** next to each nginx follows that file and forwards every
request, as an event, to one or more **analyzers**. Analyzers decide and
write to Valkey; every nginx then enforces the decision through its normal
sync. Nothing here is on the request path: if the collector or an analyzer
is down, nginx serves requests exactly as before.

### nginx

```nginx
# http {}: print this with `repsheet-collector --print-log-format`
log_format repsheet_events escape=json '{"time":$msec,"addr":"$remote_addr","status":$status,"method":"$request_method","host":"$host","uri":"$request_uri","ua":"$http_user_agent","repsheet":"$repsheet_status"}';

# server {} (or http {}), next to your usual access log
access_log /var/log/repsheet/events.log repsheet_events;
```

`$remote_addr` is the client address after the realip module, so set
`set_real_ip_from`/`real_ip_header` if nginx is behind a load balancer.
`$request_uri` is the path (and query string) exactly as the client sent it;
nginx's `$uri` would show the error page instead for any request answered
through `error_page`.
`$repsheet_status` tells analyzers what Repsheet itself decided for the
request. Rotate the file as usual (rename, then `nginx -s reopen`, or
copytruncate); the collector follows either.

### The log collector

```sh
repsheet-collector --file /var/log/repsheet/events.log --forward analyzer.internal:7400
```

| Flag | Environment | Default | |
|------|-------------|---------|-|
| `--file` | `REPSHEET_COLLECTOR_FILE` | | The `repsheet_events` log. |
| `--forward` | `REPSHEET_COLLECTOR_FORWARD` | | An analyzer, `host:port`. Repeat (or comma-separate) to send every event to several. |
| `--queue` | `REPSHEET_COLLECTOR_QUEUE` | `100000` | Events held per analyzer while it is unreachable; beyond that the oldest are dropped (and counted). |
| `--metrics` | `REPSHEET_COLLECTOR_METRICS` | `127.0.0.1:7402` | Prometheus `/metrics` and `/healthz`. |
| `--from-start` | | off | Also send the lines already in the file. By default only new lines are sent, so a restart does not replay old traffic. |

It validates each line (lines that are not events are counted and skipped)
and reconnects to analyzers on its own. An analyzer that restarts misses
nothing as long as its queue does not fill, apart from events in flight at
the moment it stops. Metrics: `repsheet_collector_lines_total`,
`_parse_errors_total`, `_rotations_total`, and per analyzer
`_events_forwarded_total`, `_events_dropped_total`, `_queue_events`,
`_connected`.

**Protocol.** One JSON object per line over TCP, the same fields nginx
logs (`time`, `addr`, `status`, `method`, `host`, `uri`, `ua`, `repsheet`).
Analyzers never write back. Any program that accepts this can be an
analyzer, in any language; the `event` crate here has the types for Rust.
The connection is plain TCP with no authentication, so keep it on a private
network.

## Status codes

`repsheet-status-codes` blocks addresses that get too many error
responses: scanners probing for paths that do not exist, brute force against
a login that answers 401, clients hammering an endpoint that fails. Every
event whose status is in the configured set counts against its address; when
an address reaches the threshold within the window, it records:

```
REPSHEET.BLOCK 203.0.113.9 REASON "50 responses with status 400-599 in 1m" TTL 3600 BY status-codes
```

```sh
repsheet-status-codes --redis redis://valkey.internal:6379 --listen 0.0.0.0:7400
```

| Flag | Environment | Default | |
|------|-------------|---------|-|
| `--threshold` | `REPSHEET_STATUS_CODES_THRESHOLD` | `50` | Responses within the window that trigger a decision. |
| `--window` | `REPSHEET_STATUS_CODES_WINDOW` | `60s` | The sliding window (`30s`, `5m`, `1h`). |
| `--statuses` | `REPSHEET_STATUS_CODES_STATUSES` | `400-599` | Statuses that count: ranges and lists, such as `404,429` or `100-199,201-599` (everything but 200). |
| `--action` | `REPSHEET_STATUS_CODES_ACTION` | `block` | `block` or `mark`. |
| `--ttl` | `REPSHEET_STATUS_CODES_TTL` | `1h` | How long the decision lasts. |
| `--name` | `REPSHEET_STATUS_CODES_NAME` | `status-codes` | The author (`BY`). |
| `--redis` | `REPSHEET_REDIS` | `redis://127.0.0.1:6379` | Valkey/Redis with the module: the primary. |
| `--listen` | `REPSHEET_STATUS_CODES_LISTEN` | `127.0.0.1:7400` | Where collectors connect. |
| `--metrics` | `REPSHEET_STATUS_CODES_METRICS` | `127.0.0.1:7401` | Prometheus `/metrics` and `/healthz`. |
| `--buckets` | | `12` | The window is counted in this many slices; an event leaves the count within one slice of the window's length. |
| `--max-tracked` | `REPSHEET_STATUS_CODES_MAX_TRACKED` | `1000000` | Most addresses counted at once; new addresses beyond this are not counted until idle ones age out. |

* **The default leaves out redirects and 304s.** Browsers get those all the
  time; counting them would block ordinary visitors. Use
  `--statuses 100-199,201-599` to count everything but 200.
* **Repsheet's own answers do not count.** Requests Repsheet blocked (its
  403s) and requests from allowed actors are skipped, so a blocked address
  is not re-blocked over and over and an allowed one is never blocked.
* **Counts are per analyzer.** Point every collector at the same analyzer so
  an address's requests to all your nginx servers add up. Its counts are in
  memory: a restart starts them from zero.
* **The window uses nginx's timestamps,** so a backlog delivered late (after
  an analyzer restart) is counted in the window it happened in, and events
  older than the window are ignored.

Metrics: `repsheet_status_codes_events_total`, `_counted_total`,
`_skipped_total` (already blocked or allowed), `_stale_total`,
`_untracked_total`, `_parse_errors_total`, `_decisions_total{action}`,
`_decision_errors_total`, `_collectors`, `_tracked_addresses`. The Docker
example (`make docker-up`) runs the collector and this detector, with a
dashboard row in Grafana.

## Bad requests

`repsheet-bad-requests` decides about an address on its first request that
no visitor sends. There is nothing to count: browsers, crawlers and API
clients never send these, scanners send little else, and most scanners make
too few requests to reach the status-codes detector's threshold.

| Rule | A request… | Default |
|------|------------|---------|
| `host` | for a Host that is an IP address (`203.0.113.9`, `[2001:db8::1]`), or, with `--hosts`, for any name not in that list | block |
| `method` | with a method not in `--methods`, or a request line nginx could not parse (TLS or garbage sent to a plain HTTP port) | block |
| `path` | for a path matching `--paths`: by default, files no site serves (`/.env`, `/.git/config`, `/.aws/credentials`, `wp-config.php`) | block |
| `user_agent` | without a User-Agent header | mark |

```
REPSHEET.BLOCK 203.0.113.9 REASON "Host \"198.51.100.4\" is an IP address" TTL 3600 BY bad-requests
```

```sh
repsheet-bad-requests --hosts example.com,www.example.com --methods GET,HEAD \
    --redis redis://valkey.internal:6379 --listen 0.0.0.0:7403
```

| Flag | Environment | Default | |
|------|-------------|---------|-|
| `--hosts` | `REPSHEET_BAD_REQUESTS_HOSTS` | | The names the site answers to, comma-separated. Without it, only a Host that is an IP address is wrong. |
| `--host-action` | `REPSHEET_BAD_REQUESTS_HOST_ACTION` | `block` | `block`, `mark` or `off`. |
| `--methods` | `REPSHEET_BAD_REQUESTS_METHODS` | `GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS` | The methods the site accepts. A static site needs only `GET,HEAD`. |
| `--method-action` | `REPSHEET_BAD_REQUESTS_METHOD_ACTION` | `block` | `block`, `mark` or `off`. |
| `--paths` | `REPSHEET_BAD_REQUESTS_PATHS` | `default` | Path patterns, comma-separated (see below). |
| `--path-action` | `REPSHEET_BAD_REQUESTS_PATH_ACTION` | `block` | `block`, `mark` or `off`. |
| `--no-user-agent-action` | `REPSHEET_BAD_REQUESTS_NO_USER_AGENT_ACTION` | `mark` | `block`, `mark` or `off`. |
| `--ttl` | `REPSHEET_BAD_REQUESTS_TTL` | `1h` | How long the decision lasts. |
| `--name` | `REPSHEET_BAD_REQUESTS_NAME` | `bad-requests` | The author (`BY`). |
| `--redis` | `REPSHEET_REDIS` | `redis://127.0.0.1:6379` | Valkey/Redis with the module: the primary. |
| `--listen` | `REPSHEET_BAD_REQUESTS_LISTEN` | `127.0.0.1:7403` | Where collectors connect. |
| `--metrics` | `REPSHEET_BAD_REQUESTS_METRICS` | `127.0.0.1:7404` | Prometheus `/metrics` and `/healthz`. |

* **List every name the site answers to,** including the ones it only
  redirects from (`www.`), in `--hosts`. Monitoring that requests the site by
  address must be allowed (`REPSHEET.ALLOW`) or kept out of the events log.
* **Paths.** Patterns are globs matched against the whole path, where `*`
  matches anything (`/` included). The path is the one the client sent
  (`$request_uri` in the log format), without its query string,
  percent-decoded, lowercased, with `//`, `.` and `..` resolved, so
  `/%2Eenv` and `/.well-known/../.env` are both `/.env`. `!pattern` exempts a
  path; as in .gitignore, the last pattern that matches decides. `default`
  stands for:

  ```
  */.*                       dotfiles and dot directories (.env, .git/, .aws/, .ssh/) ...
  !/.well-known/*            ... except RFC 8615's (ACME, security.txt)
  */wp-config.php*
  */phpunit/*eval-stdin.php
  */etc/passwd*
  */proc/self/*
  ```

  Add what your site does not have, after `default`: a site without PHP can
  use `default,*.php*,*/wp-*`, which also catches `/.well-known/shell.php`.
  If your platform serves a dot path (`/.auth/` on Azure Static Web Apps),
  exempt it: `default,!/.auth/*`.
* **When several rules match,** the strongest action wins and the reason
  lists them all. A request whose line nginx could not parse is judged on
  that alone: nginx read no headers, so their absence means nothing.
* **Existing decisions are kept.** Requests from allowed addresses, and from
  addresses Repsheet already treats at least as strictly, are skipped. Before
  each write the detector also asks `REPSHEET.CHECK`, because the events can
  run ahead of nginx's sync: a mark never replaces a block, and nothing
  replaces an allow. A mark is raised to a block when the address sends a
  worse request.
* **One decision per address a minute.** Later bad requests from an address
  it just decided about are counted, not written again.

Metrics: `repsheet_bad_requests_events_total`, `_matched_total{rule}` (`host`,
`method`, `path`, `user_agent`),
`_already_decided_total`, `_repeats_total`, `_parse_errors_total`,
`_decisions_total{action}`, `_decision_errors_total`, `_collectors`.

## Threat feeds

`repsheet-feeds` loads published lists of bad addresses and networks into
Repsheet. It reads no events: it downloads each feed on a schedule and
brings the decisions in Valkey in line with it. nginx enforces them like any
other decision, network entries included.

| Feed | Flag | Default | What it lists |
|------|------|---------|---------------|
| `spamhaus-drop` | `--spamhaus-drop` | `block`, every 12h | [Spamhaus DROP](https://www.spamhaus.org/drop/), IPv4 and IPv6: networks run by criminals or hijacked from their owners (about 1,800). Check its [terms](https://www.spamhaus.org/drop/terms/) for your use. |
| `tor-exits` | `--tor-exits` | `off`, every 1h | [Tor exit nodes](https://check.torproject.org/torbulkexitlist) (about 1,300). Real people use Tor: `mark` and rate limit rather than block. |

```
REPSHEET.BLOCK 1.10.16.0/20 REASON "Spamhaus DROP SBL256894" TTL 129600 BY feed:spamhaus-drop
REPSHEET.MARK 171.25.193.25 REASON "Tor exit" TTL 86400 BY feed:tor-exits
```

```sh
repsheet-feeds --redis redis://valkey.internal:6379 --tor-exits mark \
    --protect /etc/nginx/bot_ranges
```

| Flag | Environment | Default | |
|------|-------------|---------|-|
| `--spamhaus-drop`, `--tor-exits` | `REPSHEET_FEEDS_SPAMHAUS_DROP`, `REPSHEET_FEEDS_TOR_EXITS` | `block`, `off` | `block`, `mark` or `off`. |
| `--spamhaus-drop-refresh`, `--tor-exits-refresh` | `REPSHEET_FEEDS_SPAMHAUS_DROP_REFRESH`, `REPSHEET_FEEDS_TOR_EXITS_REFRESH` | `12h`, `1h` | How often to download (Spamhaus asks for no more than once an hour). |
| `--spamhaus-drop-urls`, `--tor-exits-urls` | `REPSHEET_FEEDS_SPAMHAUS_DROP_URLS`, `REPSHEET_FEEDS_TOR_EXITS_URLS` | the publishers' | Where to download from instead, comma-separated (a mirror). |
| `--protect` | `REPSHEET_FEEDS_PROTECT` | | Networks no feed may decide about: CIDRs, and list or JSON files or directories of them, comma-separated. |
| `--min-prefix-v4`, `--min-prefix-v6` | `REPSHEET_FEEDS_MIN_PREFIX_V4`, `_V6` | `8`, `19` | The broadest network a feed may decide about. |
| `--min-ttl` | `REPSHEET_FEEDS_MIN_TTL` | `24h` | Shortest decision TTL (see below). |
| `--retry` | `REPSHEET_FEEDS_RETRY` | `10m` | Wait after a failed refresh. While Valkey is loading its data after a restart, a refresh waits for it (up to 5 minutes) instead. |
| `--redis` | `REPSHEET_REDIS` | `redis://127.0.0.1:6379` | Valkey/Redis with the module: the primary. |
| `--metrics` | `REPSHEET_FEEDS_METRICS` | `127.0.0.1:7405` | Prometheus `/metrics` and `/healthz`. |
| `--once` | | | Refresh every feed once and exit, non-zero if any failed. |

* **Only changes are written.** Each feed keeps the actors it owns in a set,
  `repsheet-feeds:<feed>`. A refresh records new entries, clears entries the
  feed dropped, and rewrites the rest only when they are past half their
  TTL, so a refresh of an unchanged list writes nothing.
* **Decisions last three refreshes, and at least `--min-ttl`** (36 hours for
  DROP, 24 for Tor), so a missed download or two changes nothing, and if the
  loader stops, its decisions age out on their own. The floor keeps renewals
  rare: entries a feed drops are cleared at the next refresh whatever their
  TTL, so a short one would only rewrite every entry more often.
* **A download that looks broken removes nothing.** A failed download changes
  nothing at all. A download that is missing Spamhaus's `; EOF` line, has
  fewer entries than a real list (500 for DROP, 300 for Tor), or has less
  than half the entries the feed owns still adds and renews, but holds back
  removals until a normal download.
* **Other authors' decisions win.** An entry whose exact actor already has
  someone else's decision (an operator's allow, another detector's block) is
  skipped and never cleared by the feed. An operator who replaces a feed
  decision takes it over. To exempt part of a listed network, `ALLOW` it:
  allow beats block.
* **Guardrails.** Entries that overlap private, loopback, documentation,
  multicast or other reserved ranges, entries broader than the minimum
  prefix, and entries that overlap a `--protect` network are skipped and
  counted. Protect the bot verifier's crawler ranges so no feed blocks a
  search engine: the `feeds` Docker image includes them as of its build and
  protects them by default.

Metrics, each labelled `feed` and `action`: `repsheet_feeds_entries`,
`_decisions` (owned), `_invalid_entries`, `_rejected_reserved`,
`_rejected_too_broad`, `_rejected_protected`, `_removals_held`,
`_added_total`, `_renewed_total`, `_cleared_total`, `_conflicts_total`,
`_failures_total`, `_last_success_timestamp_seconds`.

## Layout

Put each passive detector in its own directory here
(`detectors/passive/<name>/`) with its own README, configuration and tests.
It may be written in any language; it only needs a Redis client.

The included ones are a Cargo workspace (`make passive`,
`make test-passive`):

| Directory | What it is |
|-----------|------------|
| `event/` | The event type, status sets and the metrics endpoint, shared by the others. |
| `collector/` | `repsheet-collector`. |
| `status-codes/` | `repsheet-status-codes`. |
| `bad-requests/` | `repsheet-bad-requests`. |
| `feeds/` | `repsheet-feeds`. |
