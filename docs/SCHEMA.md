# Event schema v1.10

Input files are **JSON Lines** (`.jsonl`): one JSON object per line. Blank lines and lines
starting with `#` are ignored. Every other line is either imported or recorded as a reject
with its reason; nothing is dropped silently.

## Event record (`kind` omitted or `"event"`)

| field | required | type | meaning |
|---|---|---|---|
| `ts` | yes | ISO-8601 string **with timezone** (`Z` or `+hh:mm`) | when the edge was observed. Timestamps without a timezone are rejected, never guessed. Stored to microseconds. |
| `branch` | yes | string | network branch, i.e. the site/location the observation came from (e.g. `branch-north`). Not a git branch. |
| `service` | yes | string | logical service being called (e.g. `payments-api`) |
| `phase` | yes | `dns` \| `tcp` \| `tls` \| `app` \| `transfer` | DNS resolution; TCP connect (SYN to SYN-ACK); TLS handshake; application response = request sent to **first** response byte; transfer = first to last response byte |
| `edge` | yes | `start` \| `end` \| `skipped` | which end of the phase this record marks; `skipped` = the source shows the phase did not happen (put the reason in `detail`) |
| `event_id` | no | string | ID assigned by the source. When present it is the deduplication key. |
| `request_id` | no | string | reliable per-request identifier (trace ID, X-Request-ID, ...) |
| `conn_id` | no | string | per-connection identifier (proxy/socket connection ID) |
| `host` | no | string | name or address being resolved / connected to |
| `detail` | no | string | free text from the source (answer, status code, frame number, ...), shown but never interpreted |
| `observer` | no | string | which source saw it (`curl`, `pcap:<file>`, ...). Each observer is measured separately. |
| `correlation` | no | string | set when the `request_id` was attached by inference rather than an identifier; explains how. Shown as `~`. |
| `caveat` | no | string | (since 1.2) a limit of the evidence the source knows about, e.g. a capture that ends mid-packet. Listed under data quality in every report. It does not change a measurement: edges missing because of it simply leave the phase `unknown`. Kept in the raw line only (no database column); absent => the event hashes exactly as in 1.1. |
| `gap` | no | string | (since 1.3) set on the `start`/`end` events of a phase when the source knows its capture missed data inside that phase (the pcap converter sets it from TShark's `lost_segment` / `ack_lost_segment` flags). The text names the evidence, e.g. `segment(s) missing before frame 5 (TShark lost_segment)`. Stored in the raw line only; absent => no change in any measurement. |
| `failure` | no | string | (since 1.4) set on the `end` edge of a phase when the source reports that the step ended in an error. Today: a DNS answer whose response code is not NOERROR, with the code's name (`SERVFAIL`, `NXDOMAIN`, `REFUSED`, ...; pcap and Zeek converters, same wording). The measured duration is kept, because it is a real elapsed time, but the phase is shown as `<n> ms FAIL`, the finding starts with `DNS resolution: lookup failed: SERVFAIL after <n> ms`, and the summary counts it under `failed`. Stored in the raw line only. Since 1.6 also on a `tcp` edge of a pcap connection that never opened: on the `end` edge when the server refused it (`connection refused`), on the `start` edge when nothing came back (`no reply to <n> attempts in <x> ms`, only after at least one resent SYN). The later phases of that connection are then `skipped`. Since 1.10 also on the `start` edge of `dns` (`no reply to ...`, only after the question was asked again), and of `tcp`, `dns`, `tls` or `app` with one of these fixed sentences, written by `nir/schema.py`: `unreachable (<network, host, port or filtered>), told by <address>` (an ICMP answer), `<reset or closed> by the <server or client> after <n> ms with no answer`, and `TLS alert <name> from the <server or client> after <n> ms`. Any other text is shown as it is and not interpreted. |
| `server` | no | string | (since 1.7) on the `start` edge of a `tcp` phase from a pcap: the address and port the connection was opened to, e.g. `10.0.0.2:443` or `[2001:db8::1]:443`. Used only to show repeated failures to one server as one line; without it they stay separate lines. It never changes a measurement. Stored in the raw line only. |
| `program` | no | string | (since 1.8) the program that made the request, as `name (PID n)`; from a Wireshark 5 recording or Sysmon Event 3. Name and process ID only, never the path, command line or user. Written once per request, on its first event. Shown, never used in a measurement. Raw line only. |
| `program_note` | no | string | (since 1.8) instead of `program`, why it is unknown: `not recorded`, `missed`, `old tshark`, `one end`, or `server: <program>` (the recording was made on the server). The words shown for each are in `nir/programs.py`. |
| `trip` | no | object | (since 1.9) only on an `app` `start` edge: the round trip that stands for this request's network travel, used for the estimate below. `ms` and `from` (where it was measured) are required; optional: `age_s` (measured this long before the request), `ack_ms` (request sent to the server's TCP acknowledgement of it) and `client_leg_ms` (the capture was taken this far away from the client). When there is no usable trip the object is `{"unknown": <key>}`; the keys are in `nir/schema.py`. Stored in the raw line only. |
| `http_status` | no | string | (since 1.10) on the `end` edge of a `transfer` phase: the status code of the answer, three digits. 400 and above is shown as an error the server answered with; it never makes a step slow or failed. Raw line only. |
| `pending_ms` | no | number | (since 1.10) on the `start` edge of `tls` or `app`: the recording ended this long after the question was sent, and no answer had come. A lower bound, always worded "at least", never a duration. Raw line only. |
| `opened` | no | object | (since 1.10) on the `end` edge of the `tcp` phase of a connection that shows no readable request. `traffic` is `none` (nothing was sent) or `other` (data that is neither HTTP nor TLS). Optional: `ended_by` (`server`, `client`) with `ended_ms`, and `wait_ms` with `wait_from`: the longest silence before the server sent something, a clue and not a measurement. Raw line only. |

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
| `asserted_phase` | no | one of the phases above, the phase the claim blames |

## Network record (`"kind": "network"`, since 1.5)

How the connection to one server behaved in one capture. Written by the pcap converter, stored apart
from events, never used as timing evidence for a request. It answers "is the connection itself weak?".
The fields and their checks are in `nir/schema.py`; the rules that turn them into an answer are in
`nir/network.py`. Files without such records import exactly as before.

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
* One exception: a line that is exactly the stored event plus optional fields (1.2 and later) the stored one lacks
  takes its place. So a recording added with an older version is completed when it is added again.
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

For each request, phase and observer:

* exactly one `start` and one `end`, end not before start: **observed**, `duration = end - start`
* only `skipped`: **not performed** (shown `skipped`)
* a `start` or `end` missing: **unknown** (no estimate is made)
* more than one distinct `start` or `end`, end before start, or `skipped` plus edges: **ambiguous**
* an `end` edge carrying `failure` (schema 1.4) does not change status or duration; it adds the
  text `lookup failed: <code> after <n> ms` to the phase, the finding and the report
* both edges present but one of them carries a `gap` (schema 1.3): **ambiguous**, reason
  `capture incomplete: <gap text>`; no duration is given. With an edge missing the phase stays
  `unknown` and the reason also names the gap.
* no events for an optional phase (`tls`, `transfer`): **not recorded** (shown `-`); for a core
  phase (`dns`, `tcp`, `app`): **unknown**

### Network travel and the server's own work (1.9, `nir/waiting.py`)

An observed `app` time is also divided in two. It never changes the phase or its limit.

* **measured**: the server timed itself (an OpenTelemetry SERVER span); the rest passed outside it.
* **estimate**: travel = `trip.ms`, server = the rest. With `ack_ms`, travel is the range from the shorter to the
  longer of the two: an acknowledgement cannot arrive before one trip has passed, but a server may send it late. One side
  is named only when it has at least two thirds of the wait at both ends of the range.
* **unknown**, with a reason: the opening of the connection is not in the evidence, a packet was sent again while it opened
  or during the wait, the source times the connect together with other work, or the trip is longer than the wait.

The estimate cannot see an answer that was slower on its way back, or one that was lost and sent again: at the client both
look like server time. Behind a CDN or proxy the trip is the trip to that machine. `python3 lab/network_lab.py split`
shows all of these cases with known delays.

Across observers: observed beats not performed, which beats ambiguous, which beats unknown. A
packet capture is preferred over other observed sources. Observed by one source but skipped
by another is **ambiguous**. Observed durations differing by more than max(5 ms, 10 %) are
flagged as a disagreement, and all values are kept. The clock offset between observers
(median over shared edges) is reported. It never changes a duration, because durations are
computed within one observer.

QUIC (HTTP/3) needs no schema change: a QUIC connection gives `tcp` `skipped` (there is no TCP),
`tls` for the QUIC handshake (which is a TLS 1.3 handshake that also sets up the connection). With a
TLS key log each HTTP/3 request also gets `app` and `transfer`; without one there are no such edges,
so `app` is **unknown**. See findings Q1-Q4 and H1-H4 in `docs/UPSTREAM_FINDINGS.md`.

A phase is *slow* when its observed duration exceeds its threshold (defaults: dns 100 ms,
tcp 100 ms, tls 200 ms, app 1000 ms, transfer 1000 ms; override with `--threshold app=500`). The **observed delay starts**
in the slow phase with the earliest start time. If an earlier phase is unknown or ambiguous,
the report says the delay could have started earlier. This is where time was spent, not a root
cause.
