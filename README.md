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

