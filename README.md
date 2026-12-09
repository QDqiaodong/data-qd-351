# Live probe gateway

An HTTP probe endpoint for a node health agent. The gateway serves a revisioned local sampling delay. An operator installs a complete JSON profile (`revision` and `delay_ms`) by atomic rename, then signals the original process with `SIGHUP`. A bad or stale profile leaves the active revision unchanged. `/status` reports the last refresh result. `/probe` returns the revision it observed at entry. The service binds loopback and persists across refreshes.

Python 3.11, standard library only. All input used by the test is synthetic.

```sh
python3 -B -m unittest -v
docker build --pull=false -f Dockerfile.trace -t solo-lite-systems-trace:bookworm-strace-6.1 .
docker run --pull never --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -e TRACE_GATEWAY=1 -v "$PWD:/project:ro" -w /project \
  solo-lite-systems-trace:bookworm-strace-6.1 -m unittest -v
```

The Linux test starts the gateway as a child of `strace`. It verifies that a rejected profile preserves service, the old PID and TCP connection survive a successful refresh, the probe latency drops, and the trace contains the delay syscall and activity on the profile file. The optional image targets `linux/arm64`. Building it downloads a checksum-pinned Debian package. Rerunning the test uses the cached image offline.

## Durable journal and incident snapshots

Pass `--journal DIR` to persist probe results and the incident view in a local
directory (created if missing). The plain `GET /probe` (no `seq`),
`/status`, and SIGHUP profile refresh keep their original behavior; the
journal only adds the `seq` contract:

- `GET /probe?key=a&seq=1` — `key` follows the original pattern (default
  `default`), `seq` is a decimal integer in `1..2147483647`, and each of
  `key`/`seq` may appear at most once. The first or a larger sequence runs a
  real entry-profile sampling (same delay, deadline and 502/504 responses) and
  the 200 response — the original fields plus `seq` — is atomically committed
  before the reply is sent. At most 4096 distinct keys are retained; a new
  key beyond that returns `507 journal_full`. A seq probe against a profile
  without a sampler returns `409 sampler_required`; malformed parameters
  return `400`. Failed sampling never advances the sequence.
- `seq` equal to the committed one replays the exact stored JSON (sample,
  revision and the original PID) without touching the sampler; a smaller seq
  returns `409 stale_seq`. Both rules hold while a newer sampling for the same
  key is in flight. Concurrent same key+seq requests share one sampling and
  its exact result; another seq on the same key while one is running returns
  `409 probe_busy`. Other keys keep sampling, committing and returning on the
  multiplexed connection.
- `PUT /snapshots/<id>` (id uses the key format; `incident` is the usual id)
  captures every key's latest already-persisted successful response into one
  view and returns `201`. Re-submitting the same id returns `200` and keeps
  the view; a different id returns `409`. `GET /snapshots/<id>?after=k`
  returns `{"items":[...]}` with at most 64 original responses, ASCII-key
  sorted and strictly after `after` (omit `after` to start at the beginning;
  a cursor past the end yields `[]`). `DELETE /snapshots/<id>` returns `204`;
  reading or deleting a missing view returns `404`. Views and records survive
  process restart.
- Every key keeps exactly one atomically replaced file and the view is one
  file, so repeated overwrites cannot grow the directory; all files, logs and
  temporary artifacts inside `DIR` stay far below the 24 MiB budget.
- `PROBE_EXIT_AFTER_COMMIT=key:seq` (test-only) makes the matching fresh
  commit persist and then exits the process before the HTTP response,
  reproducing a lost reply; restarting and re-requesting that seq replays the
  committed sample and PID with no new sampler request.

```sh
python3 -B gateway.py profile.json --journal ./journal
```

## Online journal disk move

Pass both `--journal OLD` and `--journal-spare NEW` (two distinct,
non-containing local directories; `NEW` is pre-created empty by the
operator and may live on another filesystem) to move the live journal to the
spare without interrupting `/probe`, `/snapshots` or `/status`.

- `PUT /journal-moves/<id>` (id follows the probe key pattern; a bad id is
  `400`) accepts the one move for this `OLD`/`NEW` pair and returns `202`
  `{"state":"copying"}` while a background worker copies the complete journal
  baseline (`keys/`, `snapshots/` and the move record) onto `NEW`. Repeating
  the same id returns `200` with the current state; a different id returns
  `409 move_conflict`; the same pair is accepted only once, including across
  restarts.
- `GET /journal-moves/<id>` returns `200` with `{"state":"copying"}`,
  `{"state":"prepared"}` (the spare holds a complete durable baseline usable
  for the switch; inspection continues against `OLD`) or
  `{"state":"released"}`. An unknown id returns `404`
  (`move_not_found`).
- While `prepared`, a short spare outage does not affect the original disk:
  new seq probes still commit to `OLD`, and snapshot create/delete/re-take
  keep working. `POST /journal-moves/<id>/release` starts the handover at the
  removal window. Unknown id -> `404`; still `copying` -> `409
  move_not_ready`; `prepared` with an unusable spare -> `503
  spare_unavailable` (the move stays `prepared` and the identical request
  retries). On a healthy spare the request performs the final reconciled
  copy (new/changed key records and the current single view; views deleted
  before the switch are removed on the spare too), persists the released
  credential `NEW/moves/<id>.json`, repoints the live journal at `NEW` and
  returns `200 {"state":"released"}` without waiting for in-flight samples;
  the same process PID and established HTTP connections keep serving.
- Once `released`, later `GET` and release retries return the same credential
  idempotently. `OLD` may be removed immediately; all subsequent writes and
  seq replays go to `NEW`. Restarting with the same
  `--journal OLD --journal-spare NEW` arguments discovers the released
  credential on `NEW`, adopts it as the journal and never recreates `OLD`,
  even if `OLD` reappears with its old data. A move interrupted before
  release (including a restart while `copying` or `prepared`) is recovered
  from `OLD/moves/<id>.json` and can be queried and continued with the same
  id.
- `JOURNAL_MOVE_EXIT_AFTER_RELEASE=<id>` (test-only) exits the process after
  the released credential is durable on `NEW` and before the first release
  HTTP response, reproducing a lost handover reply. Restarting and retrying
  `POST /journal-moves/<id>/release` returns the credential; an already
  effective handover never triggers the exit again.
- Each disk keeps at most one replaced file per key plus the single view and
  the tiny move record; copy temporary files live in the target directory
  and are reaped, so both disks stay far below the 24 MiB budget.

```sh
python3 -B gateway.py profile.json --journal ./journal-old --journal-spare ./journal-spare
```

## Station checks and cancellation

The operator can occupy one physical station with a check and cancel it
while it is still running, without closing the HTTP connection that issued it.
A check id and key use the probe key pattern; the id is retained per process.

- `PUT /checks/<id>?key=k` starts a check and returns `202`. `key` is required
  and may appear exactly once. Re-submitting the same id and key returns
  `200` with the current state; the same id with another key returns
  `409 check_conflict`. A new id while the station is busy returns
  `409 station_busy` and does not retain the id. Without a sampler the
  request returns `409 sampler_required`; at most 64 received ids are kept and
  a new one beyond that returns `507`. Malformed parameters return `400`.
- `GET /checks/<id>` returns `200 {"state":...}` where state is `running`,
  `releasing`, `cancelled`, `done` or `failed`. Only `done` also carries
  `sample`. An unknown id returns `404`, with the code in the JSON `error`
  field.
- `DELETE /checks/<id>` accepts cancellation of a `running` check and returns
  `202` with state `releasing` without waiting for the sampler. Repeating it
  while `releasing` returns `202`, an already `cancelled` check returns `200`,
  any other terminal state returns `409`, and an unknown id returns `404`.
- A check uses the entry revision's sampler. The gateway sends
  `{"op":"check","id":...,"key":...,"lease":false}` and holds the station. On
  cancellation it sends `{"op":"stop","id":...,"check_id":...}` on the same
  established sampler connection and waits for the reply carrying
  `released:true`. Only that release proof moves the check to `cancelled`
  and admits the next check; a timeout or connection error alone does not.
  A sample arriving after cancellation is dropped.
- A check that completes normally becomes `done` with the real sample and
  frees the station. A failure known before the request left the gateway
  becomes `failed` and frees the station; a failure after it was sent leaves
  the check `releasing` until a release proof arrives. Ordinary probes keep
  using the established sampler connection throughout, and at most two TCP
  connections to a sampler are open while one check and up to two ordinary
  probes are in flight.

## Probe change feed and online export

Pass `--feed-slots N` together with `--journal DIR` (`N` is 1–4096; it cannot
be combined with `--journal-spare`) to keep a durable feed of probe changes
inside `DIR/feed`. Enabling it on an existing journal leaves the keys and the
incident view usable and starts the feed empty; restarting with the same
arguments resumes it. Plain probes, the incident view and the seq replay
contract are unchanged.

- Every freshly committed seq success appends
  `{"position":N,"result":<original 200 JSON>}` to `changes.ndjson`, with
  positions growing consecutively from 1 in commit order. Same-seq retries,
  failed samplings and seq-less probes record nothing. The change and the
  key's replay record are durable together before the first 200 is sent, so a
  restart recovers both sides (a change whose key record was lost to a crash
  is re-committed from the feed at startup). `PROBE_EXIT_AFTER_COMMIT`
  applies to the combined commit.
- `GET /probe-feed?after=P` returns `200 {"items":[...]}` with up to 64
  changes strictly after `P`. `PUT /probe-feed/ack?through=P` durably records
  the archiver's confirmed prefix and returns `200 {"through":N}`; the
  confirmed position is monotonic, so a stale or repeated ack echoes the
  current value. Both cursors are required exactly once and must be
  non-negative decimal integers (`400`); a cursor beyond the last commit is
  `409 feed_future`; a read cursor below the confirmed prefix is `410
  feed_acked`. Both positions start at 0.
- While unacked changes reach `N`, a new seq cannot commit and returns `507
  feed_full` (a committed seq still replays); contending leaders for the last
  slot produce at most one new success, and a confirmed prefix frees its
  slots immediately. Errors carry the code in the JSON `error` field.
- `GET /probe-feed/export?after=P` (same cursor rules) answers `200` with
  NDJSON, one change per line. The delivered interval is fixed when the
  response starts, so later acks and commits neither remove nor extend it.
  At most one export runs per process (`409 export_busy`); once it ends or
  the client disconnects another may start. Acks, new commits and `/status`
  keep working while an export client pauses.
- All regular files in `DIR` (including temporaries) stay below 96 MiB, and a
  full export streams from disk in bounded chunks, keeping the gateway's
  Python heap growth under 1 MiB for the 1536-change load.

```sh
python3 -B gateway.py profile.json --journal ./journal --feed-slots 1024
```

