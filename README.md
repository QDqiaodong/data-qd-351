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
