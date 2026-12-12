# Event schema v1

Input files are **JSON Lines** (`.jsonl`): one JSON object per line. Blank lines and lines
starting with `#` are ignored. Every other line is either imported or recorded as a reject
with its reason; nothing is dropped silently.

## Event record (`kind` omitted or `"event"`)

| field | required | type | meaning |
|---|---|---|---|
| `ts` | yes | ISO-8601 string **with timezone** (`Z` or `+hh:mm`) | when the edge was observed. Timestamps without a timezone are rejected, never guessed. Stored to microseconds. |
| `branch` | yes | string | network branch, i.e. the site/location the observation came from (e.g. `branch-north`). Not a git branch. |
| `service` | yes | string | logical service being called (e.g. `payments-api`) |
| `phase` | yes | `dns` \| `tcp` \| `app` | DNS resolution, TCP connection establishment, application response (request sent to response received) |
| `edge` | yes | `start` \| `end` | which end of the phase this record marks |
| `event_id` | no | string | ID assigned by the source. When present it is the deduplication key. |
| `request_id` | no | string | reliable per-request identifier (trace ID, X-Request-ID, ...) |
| `conn_id` | no | string | per-connection identifier (proxy/socket connection ID) |
| `host` | no | string | name or address being resolved / connected to |
| `detail` | no | string | free text from the source (answer, status code, ...), shown but never interpreted |

Unknown fields are rejected so that typos (`requestid`) are caught instead of ignored.

## Claim record (`"kind": "claim"`)

Statements made during an incident (chat, ticket, pager notes). Stored apart from events and
never used as timing evidence; the report only checks whether the observed timings are
consistent with them.

| field | required | meaning |
|---|---|---|
| `ts`, `branch`, `service` | yes | as above |
| `author` | yes | who made the claim |
| `text` | yes | the claim, verbatim |
| `request_id` | no | the request the claim is about (otherwise: all requests in scope) |
| `asserted_phase` | no | `dns` \| `tcp` \| `app`, the phase the claim blames |

## Traceability

Each stored event keeps the source file path (relative to where `import` ran), its line
number, and the raw line exactly as read. Every reported duration names the `file:line` of
its start and end evidence.

## Deduplication

* With `event_id`: a later line with the same `event_id` is a duplicate. If its content
  differs, it is still not used but is flagged `PAYLOAD DIFFERS` for review.
* Without `event_id`: a line whose normalised content (all fields, timestamp as microseconds)
  matches an earlier line is a duplicate. `09:00:00Z` and `11:00:00+02:00` are the same time.
* Duplicates are kept in a `duplicates` table pointing at the kept row; they never contribute
  to durations.
* Re-importing a file with the same SHA-256 is skipped.

## Correlation (join) rules

Applied per branch + service, most reliable first:

1. `request_id` present: joined to that request.
2. Only `conn_id`, and exactly one request is bound to that connection (some event carries
   both the `request_id` and that `conn_id`): joined via the binding.
3. Only `conn_id`, bound to more than one request (connection reuse): **not joined**, reported
   as ambiguous with the candidate requests.
4. No identifier, or an unbound `conn_id`: **not joined**. Requests within `--proximity`
   seconds are listed as candidates, as a hint for a human only.

Time proximity never joins a record.

## Measurements

For each request and phase:

* exactly one `start` and one `end`, end not before start: **observed**, `duration = end - start`
* a `start` or `end` missing: **unknown** (no estimate is made)
* more than one distinct `start` or `end`, or end before start: **ambiguous** (no value picked)

A phase is *slow* when its observed duration exceeds its threshold (defaults: dns 100 ms,
tcp 100 ms, app 1000 ms; override with `--threshold app=500`). The **observed delay starts**
in the slow phase with the earliest start time. If an earlier phase is unknown or ambiguous,
the report says the delay could have started earlier. This is where time was spent, not a root
cause.
