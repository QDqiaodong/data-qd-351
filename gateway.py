"""Live probe gateway with an atomic in-process profile refresh.

The gateway serves a revisioned local sampling delay. An operator installs a
complete JSON profile (``revision`` and ``delay_ms``, optionally the paired
``sampler_port``/``sampler_id``) by atomic rename, then signals the original
process with ``SIGHUP``. A bad or stale profile leaves the active revision
unchanged.

When a sampler pair is configured, ``GET /probe?key=x`` multiplexes JSON-lines
sample requests over one persistent TCP connection per sampler generation.
Replies are correlated by request ``id`` and may arrive out of order, so a
blocked key never holds up another completed key. A reload candidate only
becomes active after its connection completes a ready handshake whose echoed
``id`` and ``sampler_id`` match the candidate profile within one second.

With the optional ``--journal DIR`` startup argument the gateway additionally
persists the latest successful response of every ``key`` (at most 4096 keys)
and the single ``PUT /snapshots/<id>`` incident view inside ``DIR``. A
``GET /probe?key=k&seq=n`` request replays the exact stored JSON when ``n``
equals the committed sequence (without contacting the sampler), rejects
smaller sequences with ``409 stale_seq``, coalesces concurrent identical
key+seq attempts, and samples for a larger/new sequence only after the result
is durably committed. ``PROBE_EXIT_AFTER_COMMIT=key:seq`` reproduces a
committed-but-unanswered response loss by exiting immediately after the
durable commit and before the HTTP response. Without ``seq`` (or without
``--journal``) the original live probe behavior is unchanged.

Python 3.11, standard library only.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import tempfile
import threading
import time
import urllib.parse
import uuid


HOST = '127.0.0.1'
MAX_PROFILE_BYTES = 4096
MAX_LINE_BYTES = 4096
MAX_SAMPLE_CHARS = 256
KEY_PATTERN = re.compile(r'^[A-Za-z0-9_-]{1,32}$')
READY_TIMEOUT_SECONDS = 1.0
SAMPLE_DEADLINE_SECONDS = 8.0
DEFAULT_KEY = 'default'

# Durable journal (--journal DIR) limits and wire rules.
SEQ_MIN = 1
SEQ_MAX = 2147483647
SEQ_PATTERN = re.compile(r'^[0-9]+$')
JOURNAL_KEY_LIMIT = 4096
SNAPSHOT_PAGE_LIMIT = 64
EXIT_TRIGGER_ENV = 'PROBE_EXIT_AFTER_COMMIT'


class ProfileError(ValueError):
    """The profile file is missing, too large, or fails validation."""


class SampleFailed(Exception):
    """The sampler could not produce a valid sample (HTTP 502)."""


class SampleTimeout(Exception):
    """The sample did not complete before the probe deadline (HTTP 504)."""


class SampleConnectionError(SampleFailed):
    """The sampler connection itself failed; a safe re-read may be retried."""


def valid_revision(value):
    return type(value) is int and not isinstance(value, bool) and value >= 1


class Profile:
    """An immutable validated profile snapshot."""

    __slots__ = ('revision', 'delay_ms', 'sampler_port', 'sampler_id')

    def __init__(self, revision, delay_ms, sampler_port=None, sampler_id=None):
        self.revision = revision
        self.delay_ms = delay_ms
        self.sampler_port = sampler_port
        self.sampler_id = sampler_id

    @property
    def has_sampler(self):
        return self.sampler_port is not None

    def __repr__(self):
        return (f'Profile(revision={self.revision!r}, delay_ms={self.delay_ms!r}, '
                f'sampler_port={self.sampler_port!r}, sampler_id={self.sampler_id!r})')


def read_profile_document(path):
    """Read and JSON-decode the profile, enforcing the 4096-byte size rule."""
    with Path(path).open('rb') as source:
        raw = source.read(MAX_PROFILE_BYTES + 1)
    if len(raw) > MAX_PROFILE_BYTES:
        raise ProfileError('profile exceeds 4096 bytes')
    try:
        document = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfileError('profile is not valid UTF-8 JSON') from exc
    if not isinstance(document, dict):
        raise ProfileError('profile must be a JSON object')
    return document


def parse_profile(document):
    """Validate a parsed profile document and return an immutable Profile."""
    fields = set(document)
    legacy_fields = {'revision', 'delay_ms'}
    sampler_fields = {'sampler_port', 'sampler_id'}
    if fields == legacy_fields:
        sampler_port = None
        sampler_id = None
    elif fields == legacy_fields | sampler_fields:
        sampler_port = document['sampler_port']
        sampler_id = document['sampler_id']
        if type(sampler_port) is not int or isinstance(sampler_port, bool):
            raise ProfileError('invalid sampler_port')
        if not 1 <= sampler_port <= 65535:
            raise ProfileError('sampler_port out of range')
        if not isinstance(sampler_id, str) or not KEY_PATTERN.match(sampler_id):
            raise ProfileError('invalid sampler_id')
    else:
        raise ProfileError('invalid profile fields')

    revision = document['revision']
    delay_ms = document['delay_ms']
    if not valid_revision(revision):
        raise ProfileError('invalid revision')
    if type(delay_ms) is not int or isinstance(delay_ms, bool):
        raise ProfileError('invalid delay_ms')
    if not 0 <= delay_ms <= 1000:
        raise ProfileError('delay_ms out of range')
    return Profile(revision, delay_ms, sampler_port, sampler_id)


def load_profile(path):
    """Backward-compatible helper returning ``(revision, delay_ms)``."""
    profile = parse_profile(read_profile_document(path))
    return profile.revision, profile.delay_ms


class _PendingReply:
    __slots__ = ('event', 'reply', 'error')

    def __init__(self):
        self.event = threading.Event()
        self.reply = None
        self.error = None


class SamplerClient:
    """A multiplexed UTF-8 JSON-lines connection to one sampler endpoint.

    All requests on one connection carry unique ``id`` values. A reader thread
    demultiplexes replies by ``id``, so callers may wait independently and
    replies may arrive out of order.
    """

    def __init__(self, port, sampler_id):
        self.port = port
        self.sampler_id = sampler_id
        self.sock = None
        self._send_lock = threading.Lock()
        self._pending = {}
        self._pending_lock = threading.Lock()
        self._buffer = bytearray()
        self._reader_thread = None
        self._close_lock = threading.Lock()
        self._closed = False
        self.retired = False

    # ------------------------------------------------------------------ setup
    @classmethod
    def connect(cls, port, sampler_id, deadline=None):
        """Open the connection and complete the matching ready handshake.

        ``deadline`` is an absolute ``time.monotonic`` deadline for the whole
        handshake; the reload path passes ``now + 1`` second. On any failure
        the socket is closed and :class:`SampleFailed`/:class:`SampleTimeout`
        is raised. On success the returned client already owns a running reader.
        """
        if deadline is None:
            deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        client = cls(port, sampler_id)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SampleTimeout('ready deadline already expired')

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connect_timeout = max(0.01, min(remaining, 2.0))
        sock.settimeout(connect_timeout)
        try:
            sock.connect((HOST, port))
        except (OSError, socket.timeout) as exc:
            sock.close()
            if isinstance(exc, socket.timeout) or time.monotonic() >= deadline:
                raise SampleTimeout('sampler connect timed out') from exc
            raise SampleConnectionError(f'cannot connect to sampler: {exc}') from exc
        sock.settimeout(None)

        client.sock = sock
        client._reader_thread = threading.Thread(
            target=client._read_loop, name=f'sampler-reader-{port}', daemon=True)
        client._reader_thread.start()

        ready_id = client._new_id('ready')
        try:
            reply = client._exchange(
                ready_id, {'op': 'ready', 'id': ready_id}, deadline)
        except BaseException:
            client.close()
            raise
        if (not isinstance(reply, dict)
                or reply.get('id') != ready_id
                or reply.get('sampler_id') != sampler_id):
            client.close()
            raise SampleFailed('ready reply identity does not match candidate')
        return client

    @staticmethod
    def _new_id(prefix):
        # Well within the 1-64 printable-ASCII request id limit.
        return f'{prefix}-{uuid.uuid4().hex}'

    # --------------------------------------------------------------- transport
    def _send_frame(self, message):
        frame = json.dumps(message, separators=(',', ':')).encode('utf-8') + b'\n'
        if len(frame) > MAX_LINE_BYTES:
            raise SampleFailed('outgoing sampler line exceeds 4096 bytes')
        with self._send_lock:
            if self._closed or self.sock is None:
                raise SampleConnectionError('sampler connection is closed')
            try:
                self.sock.sendall(frame)
            except OSError as exc:
                raise SampleConnectionError(f'send failed: {exc}') from exc

    def _register(self, request_id):
        pending = _PendingReply()
        with self._pending_lock:
            self._pending[request_id] = pending
        return pending

    def _exchange(self, request_id, message, deadline):
        """Send one request and wait for its correlated reply."""
        pending = self._register(request_id)
        try:
            self._send_frame(message)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not pending.event.wait(remaining):
                raise SampleTimeout('sampler reply deadline exceeded')
            if pending.error is not None:
                raise pending.error
            return pending.reply
        finally:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            self._note_request_finished()

    def request_sample(self, key, deadline):
        """Issue a sample request for ``key`` and return the validated sample."""
        request_id = self._new_id('sample')
        reply = self._exchange(
            request_id, {'op': 'sample', 'id': request_id, 'key': key}, deadline)
        if not isinstance(reply, dict):
            raise SampleFailed('sampler reply is not a JSON object')
        if reply.get('id') != request_id:
            raise SampleFailed('sampler reply id does not match request')
        if reply.get('sampler_id') != self.sampler_id:
            raise SampleFailed('sampler reply identity mismatch')
        sample = reply.get('sample')
        if not isinstance(sample, str) or len(sample) > MAX_SAMPLE_CHARS:
            raise SampleFailed('sampler reply has an invalid sample string')
        return sample

    # ----------------------------------------------------------------- reader
    def _extract_line(self):
        """Return one complete line including its newline, or None for a partial."""
        newline = self._buffer.find(b'\n')
        if newline >= 0:
            line = bytes(self._buffer[:newline + 1])
            del self._buffer[:newline + 1]
            if len(line) > MAX_LINE_BYTES:
                raise SampleFailed('sampler line exceeds 4096 bytes')
            return line
        if len(self._buffer) > MAX_LINE_BYTES:
            raise SampleFailed('sampler line exceeds 4096 bytes')
        return None

    def _handle_line(self, line):
        text = line[:-1].decode('utf-8', errors='replace') if line.endswith(b'\n') else line.decode(
            'utf-8', errors='replace')
        if text.endswith('\r'):
            text = text[:-1]
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            # An unparseable line cannot be correlated; ignore it. A peer that
            # only sends garbage will time out or fail identity validation.
            return
        if not isinstance(message, dict):
            return
        reply_id = message.get('id')
        if not isinstance(reply_id, str):
            return
        with self._pending_lock:
            pending = self._pending.pop(reply_id, None)
        if pending is not None:
            pending.reply = message
            pending.event.set()

    def _read_loop(self):
        try:
            while True:
                try:
                    chunk = self.sock.recv(4096)
                except OSError as exc:
                    raise SampleConnectionError(f'recv failed: {exc}') from exc
                if not chunk:
                    raise SampleConnectionError('sampler closed the connection')
                self._buffer.extend(chunk)
                while True:
                    line = self._extract_line()
                    if line is None:
                        break
                    self._handle_line(line)
        except SampleFailed as exc:
            self._fail_all_pending(exc)
            self.close()

    def _fail_all_pending(self, error):
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for item in pending:
            item.error = error
            item.event.set()

    # ------------------------------------------------------------- retirement
    def retire(self):
        """Mark this generation as no longer active.

        The connection stays alive while probes still hold pending replies;
        once the last request drains it is closed, bounding the number of
        live gateway-to-sampler connections across generations.
        """
        self.retired = True
        with self._pending_lock:
            idle = not self._pending
        if idle:
            self.close()

    def _note_request_finished(self):
        if self.retired:
            with self._pending_lock:
                idle = not self._pending
            if idle:
                self.close()

    def close(self):
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            sock = self.sock
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


class ActiveState:
    """A published profile snapshot together with its validated client."""

    __slots__ = ('profile', 'client', '_create_lock')

    def __init__(self, profile, client=None):
        self.profile = profile
        # The reload path publishes a client whose ready handshake already
        # succeeded; the initial profile's client is created lazily.
        self.client = client
        self._create_lock = threading.Lock()

    def get_client(self, deadline):
        client = self.client
        if client is not None and not client._closed:
            return client
        with self._create_lock:
            if self.client is None or self.client._closed:
                self.client = SamplerClient.connect(
                    self.profile.sampler_port, self.profile.sampler_id, deadline)
            return self.client

    def reconnect_client(self, deadline):
        """Close a dead client and establish a fresh validated connection."""
        with self._create_lock:
            old = self.client
            if old is not None:
                old.close()
            self.client = SamplerClient.connect(
                self.profile.sampler_port, self.profile.sampler_id, deadline)
            return self.client


def _fsync_directory(directory):
    """Best-effort fsync of a directory so a rename is durable."""
    flags = os.O_RDONLY
    if hasattr(os, 'O_DIRECTORY'):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path, data):
    """Write ``data`` to ``path`` atomically with a durable replace.

    The temporary file lives in the same directory so ``os.replace`` is
    atomic. A leftover ``.tmp-*`` file from a crashed process is reaped at
    journal startup.
    """
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(prefix='.tmp-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        _fsync_directory(path.parent)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class InFlight:
    """A coalesced sampling attempt shared by same key+seq requests."""

    __slots__ = ('event', 'status', 'body')

    def __init__(self):
        self.event = threading.Event()
        self.status = 0
        self.body = b''


class KeyJournalState:
    """In-memory view of one key's latest committed record and attempts."""

    __slots__ = ('key', 'seq', 'body', 'inflight')

    def __init__(self, key):
        self.key = key
        # Latest successfully committed sequence number, or None.
        self.seq = None
        # Exact bytes of the committed 200 response (the key file contents).
        self.body = None
        # seq -> InFlight for sampling attempts currently running.
        self.inflight = {}


class JournalStore:
    """Durable per-key latest responses plus the single incident view.

    Layout inside ``DIR``::

        keys/<key>.json        exact 200 response body of the latest success
        snapshots/<id>.json    one captured incident view

    Each key has exactly one regular file: repeated overwrites atomically
    replace it, so storage stays bounded regardless of overwrite count.
    """

    def __init__(self, directory):
        self.root = Path(directory)
        self.keys_dir = self.root / 'keys'
        self.snapshots_dir = self.root / 'snapshots'
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)

        # Guards _keys, _reserved, _committed_count and every KeyJournalState
        # field. Critical sections are pure memory work; sampling and disk
        # IO happen outside this lock.
        self._lock = threading.Lock()
        self._keys = {}
        # Keys whose first (uncommitted) sampling attempt is running.
        self._reserved = set()
        self._committed_count = 0

        # Guards the single retained snapshot identity/file replacement.
        self._snapshot_lock = threading.Lock()
        self._snapshot_id = None

        self._load()

    # ------------------------------------------------------------- startup
    def _reap_temp_files(self, directory):
        for stale in directory.glob('.tmp-*'):
            try:
                stale.unlink()
            except OSError:
                pass

    def _load(self):
        self._reap_temp_files(self.keys_dir)
        self._reap_temp_files(self.snapshots_dir)

        for path in sorted(self.keys_dir.glob('*.json')):
            key = path.name[:-len('.json')]
            if not KEY_PATTERN.match(key):
                continue
            try:
                raw = path.read_bytes()
                document = json.loads(raw.decode('utf-8'))
                seq = document.get('seq') if isinstance(document, dict) else None
                if type(seq) is not int or isinstance(seq, bool):
                    continue
                if not SEQ_MIN <= seq <= SEQ_MAX:
                    continue
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                # Leave an unreadable record in place; it simply is not
                # served as a committed key.
                continue
            state = KeyJournalState(key)
            state.seq = seq
            state.body = raw
            self._keys[key] = state
            self._committed_count += 1

        snapshots = sorted(self.snapshots_dir.glob('*.json'))
        if snapshots:
            # The invariant is at most one view; recover its id after restart.
            self._snapshot_id = snapshots[0].name[:-len('.json')]

    # ------------------------------------------------------------ probe API
    def admit(self, key, seq):
        """Decide how a seq-bearing probe request should be handled.

        Returns a tuple ``(kind, payload)`` where kind is one of:

        * ``('replay', body_bytes)``  - equal to the stored seq
        * ``('stale',)``             - smaller than the stored seq
        * ``('busy',)``              - another seq for this key is running
        * ``('full',)``              - 4096 distinct key capacity reached
        * ``('join', InFlight)``     - join an identical running attempt
        * ``('lead', InFlight)``     - this caller owns the sampling attempt
        """
        with self._lock:
            state = self._keys.get(key)
            if state is None:
                state = KeyJournalState(key)
                self._keys[key] = state

            if state.seq is not None:
                if seq == state.seq:
                    return ('replay', state.body)
                if seq < state.seq:
                    return ('stale',)

            flight = state.inflight.get(seq)
            if flight is not None:
                return ('join', flight)
            if state.inflight:
                # A different sequence for the same key is already sampling.
                return ('busy',)

            if state.seq is None:
                distinct = self._committed_count + len(self._reserved)
                if distinct >= JOURNAL_KEY_LIMIT:
                    return ('full',)
                self._reserved.add(key)

            flight = InFlight()
            state.inflight[seq] = flight
            return ('lead', flight)

    def persist_key_record(self, key, body):
        """Durably replace the key's latest record with ``body``."""
        atomic_write_bytes(self.keys_dir / f'{key}.json', body)

    def finish_attempt(self, key, seq, flight, status, body):
        """Publish the outcome of a leader attempt and release waiters."""
        with self._lock:
            state = self._keys.get(key)
            if state is not None:
                state.inflight.pop(seq, None)
            if status == 200 and state is not None:
                state.seq = seq
                state.body = body
                if key in self._reserved:
                    self._reserved.discard(key)
                    self._committed_count += 1
            else:
                # Failed attempts never advance the sequence or key count.
                self._reserved.discard(key)
            flight.status = status
            flight.body = body
            flight.event.set()

    # ---------------------------------------------------------- snapshot API
    def put_snapshot(self, snapshot_id):
        """Create the single incident view or keep the existing one.

        Returns ``(outcome, detail)`` with outcome in
        ``created``/``exists``/``conflict``; detail is the item count for
        created/exists or the existing snapshot id for conflict.
        """
        with self._snapshot_lock:
            existing_id = self._snapshot_id
            if existing_id is not None:
                if existing_id == snapshot_id:
                    return 'exists', self._snapshot_item_count(snapshot_id)
                return 'conflict', existing_id

            items = []
            with self._lock:
                states = [state for state in self._keys.values()
                          if state.seq is not None]
                for state in states:
                    try:
                        response = json.loads(state.body.decode('utf-8'))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if isinstance(response, dict):
                        items.append(response)
            items.sort(key=lambda item: str(item.get('key', '')))

            document = {'id': snapshot_id, 'items': items}
            body = json.dumps(document, separators=(',', ':')).encode('utf-8')
            atomic_write_bytes(self.snapshots_dir / f'{snapshot_id}.json', body)
            self._snapshot_id = snapshot_id
            return 'created', len(items)

    def _snapshot_path(self, snapshot_id):
        return self.snapshots_dir / f'{snapshot_id}.json'

    def _snapshot_item_count(self, snapshot_id):
        try:
            document = json.loads(self._snapshot_path(snapshot_id).read_bytes())
            return len(document.get('items', []))
        except (OSError, ValueError, AttributeError):
            return 0

    def snapshot_page(self, snapshot_id, after):
        """Return up to 64 stored responses with keys strictly after ``after``.

        Returns ``None`` when the view does not exist.
        """
        path = self._snapshot_path(snapshot_id)
        if not path.is_file():
            return None
        try:
            document = json.loads(path.read_bytes().decode('utf-8'))
            items = document.get('items', [])
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if after is not None:
            items = [item for item in items
                     if isinstance(item, dict) and str(item.get('key', '')) > after]
        return items[:SNAPSHOT_PAGE_LIMIT]

    def delete_snapshot(self, snapshot_id):
        with self._snapshot_lock:
            path = self._snapshot_path(snapshot_id)
            if not path.is_file():
                return False
            path.unlink()
            _fsync_directory(self.snapshots_dir)
            if self._snapshot_id == snapshot_id:
                self._snapshot_id = None
            return True


class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, profile_path, journal_dir=None):
        self.profile_path = Path(profile_path)
        initial = parse_profile(read_profile_document(self.profile_path))
        self.state = ActiveState(initial)
        self.journal = JournalStore(journal_dir) if journal_dir else None
        self._status_lock = threading.Lock()
        self.reload_status = 'ready'
        self.reload_revision = None
        self._reload_event = threading.Event()
        self._reload_thread = threading.Thread(
            target=self._reload_loop, name='reload-worker', daemon=True)
        super().__init__((HOST, 0), Handler)
        self._reload_thread.start()

    # ------------------------------------------------------------ reload path
    def request_reload(self):
        # Signal handler runs in the main thread; just wake the worker.
        self._reload_event.set()

    def _reload_loop(self):
        while True:
            self._reload_event.wait()
            self._reload_event.clear()
            try:
                self.perform_reload()
            except Exception as exc:  # noqa: BLE001 - the worker must survive
                with self._status_lock:
                    self.reload_status = 'rejected'
                print(f'gateway: reload attempt failed: {exc}', flush=True)

    def _finish_attempt(self, status, revision):
        with self._status_lock:
            self.reload_status = status
            if revision is not None:
                self.reload_revision = revision

    def perform_reload(self):
        attempt_revision = None
        try:
            document = read_profile_document(self.profile_path)
            raw_revision = document.get('revision') if isinstance(document, dict) else None
            if valid_revision(raw_revision):
                attempt_revision = raw_revision
            candidate = parse_profile(document)
        except ProfileError:
            self._finish_attempt('rejected', attempt_revision)
            return

        current = self.state.profile
        if candidate.revision <= current.revision:
            # Rejected attempts never advance the active revision, so the same
            # candidate revision may be retried after a rejection.
            self._finish_attempt('rejected', candidate.revision)
            return

        candidate_client = None
        if candidate.has_sampler:
            deadline = time.monotonic() + READY_TIMEOUT_SECONDS
            try:
                candidate_client = SamplerClient.connect(
                    candidate.sampler_port, candidate.sampler_id, deadline=deadline)
            except (SampleFailed, SampleTimeout, OSError):
                self._finish_attempt('rejected', candidate.revision)
                return

        new_state = ActiveState(candidate, client=candidate_client)
        old_state = self.state
        # Atomic publication of the whole entry snapshot.
        self.state = new_state
        with self._status_lock:
            self.reload_status = 'applied'
            self.reload_revision = candidate.revision

        old_client = old_state.client
        if old_client is not None:
            # In-flight probes keep using this generation's connection; it is
            # closed once their replies drain.
            old_client.retire()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    # Response headers and body are written separately; without TCP_NODELAY
    # Nagle plus the client's delayed ACK adds a ~40ms floor to every local
    # request, which makes the journal's thousands of sequential overwrites
    # unnecessarily slow. HTTP semantics are unchanged.
    disable_nagle_algorithm = True

    def log_message(self, *_):
        pass

    def _send_json(self, status, payload):
        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        self._send_raw(status, body)

    def _send_raw(self, status, body, content_type='application/json; charset=utf-8'):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _send_empty(self, status):
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _send_journal_error(self, status, code, profile=None):
        payload = {'error': code}
        if profile is not None:
            payload['pid'] = os.getpid()
            payload['revision'] = profile.revision
        self._send_json(status, payload)

    def _drain_request_body(self):
        """Consume a request body so keep-alive connections stay in sync."""
        length_header = self.headers.get('Content-Length')
        if length_header is None:
            return
        try:
            remaining = int(length_header)
        except (TypeError, ValueError):
            return
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)

    def _sample_once(self, profile, state, key):
        """Run the entry-profile sampling path.

        Returns ``(status, payload)`` using the exact legacy response shapes:
        the configured local delay first, then the multiplexed sampler with
        one reconnect retry on a connection failure, and the original
        502/504 error bodies and deadline.
        """
        entry_monotonic = time.monotonic()
        # delay_ms is the local delay belonging to the entry revision.
        if profile.delay_ms:
            time.sleep(profile.delay_ms / 1000.0)

        if not profile.has_sampler:
            return 200, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'probe': 'ready',
            }

        deadline = entry_monotonic + SAMPLE_DEADLINE_SECONDS
        try:
            client = state.get_client(deadline)
            try:
                sample = client.request_sample(key, deadline)
            except SampleConnectionError:
                # The key is idempotent on the same sampler; re-read once
                # on a fresh connection within the probe deadline.
                client = state.reconnect_client(deadline)
                sample = client.request_sample(key, deadline)
        except SampleTimeout:
            return 504, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'sample_timeout',
            }
        except SampleFailed:
            return 502, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'sample_failed',
            }
        except Exception:  # noqa: BLE001 - never leak a broken connection
            return 502, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'sample_failed',
            }

        return 200, {
            'pid': os.getpid(),
            'revision': profile.revision,
            'probe': 'ready',
            'key': key,
            'sampler_id': profile.sampler_id,
            'sample': sample,
        }

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        server = self.server

        if path == '/status':
            state = server.state
            with server._status_lock:
                reload_status = server.reload_status
                reload_revision = server.reload_revision
            payload = {
                'pid': os.getpid(),
                'revision': state.profile.revision,
                'reload': reload_status,
            }
            if reload_revision is not None:
                payload['reload_revision'] = reload_revision
            self._send_json(200, payload)
            return

        if path == '/probe':
            self._handle_probe_get(parsed)
            return

        if path.startswith('/snapshots/'):
            self._handle_snapshot_get(parsed)
            return

        self.send_error(404)

    def _probe_legacy(self, parsed, profile, state):
        """The original always-live ``/probe`` behavior (no seq contract)."""
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        key = query.get('key', [DEFAULT_KEY])[0]
        if not KEY_PATTERN.match(key):
            self._send_json(400, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'invalid_key',
            })
            return
        status, payload = self._sample_once(profile, state, key)
        self._send_json(status, payload)

    def _handle_probe_get(self, parsed):
        server = self.server
        # The entry snapshot fixes revision and sampler for this probe.
        state = server.state
        profile = state.profile

        # Without --journal, or for a seq-less probe even with the journal,
        # the original behavior is preserved exactly.
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if server.journal is None or 'seq' not in query:
            self._probe_legacy(parsed, profile, state)
            return

        # Seq mode: key and seq each appear at most once. Parse raw pairs so
        # duplicated parameters are visible (parse_qs would hide the count).
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        key_values = [value for name, value in pairs if name == 'key']
        seq_values = [value for name, value in pairs if name == 'seq']

        if len(key_values) > 1 or len(seq_values) > 1:
            self._send_journal_error(400, 'duplicate_parameter', profile)
            return

        key = key_values[0] if key_values else DEFAULT_KEY
        if not KEY_PATTERN.match(key):
            self._send_json(400, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'invalid_key',
            })
            return

        seq_text = seq_values[0]
        if not SEQ_PATTERN.match(seq_text):
            self._send_journal_error(400, 'invalid_seq', profile)
            return
        try:
            seq = int(seq_text)  # also rejects astronomically long digit runs
        except ValueError:
            self._send_journal_error(400, 'invalid_seq', profile)
            return
        if not SEQ_MIN <= seq <= SEQ_MAX:
            self._send_journal_error(400, 'invalid_seq', profile)
            return

        journal = server.journal
        decision = journal.admit(key, seq)
        kind = decision[0]

        if kind == 'replay':
            # Exact stored JSON, including the sample, revision and the
            # PID observed at the original sampling; never call the sampler.
            self._send_raw(200, decision[1])
            return

        if kind == 'stale':
            self._send_journal_error(409, 'stale_seq', profile)
            return

        if kind == 'busy':
            self._send_journal_error(409, 'probe_busy', profile)
            return

        if kind == 'full':
            self._send_journal_error(507, 'journal_full', profile)
            return

        if kind == 'join':
            flight = decision[1]
            if not flight.event.wait(SAMPLE_DEADLINE_SECONDS + 5.0):
                payload = {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'sample_timeout',
                }
                self._send_json(504, payload)
                return
            # Share the leader's exact response (success or failure).
            self._send_raw(flight.status, flight.body)
            return

        # This request is the leader for a new key/seq sampling attempt.
        flight = decision[1]
        try:
            if not profile.has_sampler:
                status = 409
                payload = {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'sampler_required',
                }
                raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
                journal.finish_attempt(key, seq, flight, status, raw)
                self._send_raw(status, raw)
                return

            status, payload = self._sample_once(profile, state, key)
            if status == 200:
                # The success response keeps every original field and adds seq.
                payload['seq'] = seq
                raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
                # Durable commit must complete before any 200 is sent.
                journal.persist_key_record(key, raw)
                _maybe_exit_after_commit(key, seq)
            else:
                raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')

            journal.finish_attempt(key, seq, flight, status, raw)
            self._send_raw(status, raw)
        except Exception:  # noqa: BLE001 - disk/unexpected failure must not hang waiters
            raw = json.dumps({
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'journal_error',
            }, separators=(',', ':')).encode('utf-8')
            try:
                journal.finish_attempt(key, seq, flight, 500, raw)
            except Exception:  # noqa: BLE001
                flight.status = 500
                flight.body = raw
                flight.event.set()
            self._send_raw(500, raw)

    # ----------------------------------------------------------- snapshots
    def _snapshot_id_from_path(self, parsed):
        match = re.fullmatch(r'/snapshots/([^/]+)', parsed.path)
        if match is None:
            return None
        return urllib.parse.unquote(match.group(1))

    def _handle_snapshot_get(self, parsed):
        journal = self.server.journal
        if journal is None:
            self.send_error(404)
            return
        snapshot_id = self._snapshot_id_from_path(parsed)
        if snapshot_id is None or not KEY_PATTERN.match(snapshot_id):
            self._send_json(400, {'error': 'invalid_snapshot'})
            return

        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        after_values = query.get('after')
        after = None
        if after_values:
            after = after_values[0]
            if not KEY_PATTERN.match(after):
                self._send_json(400, {'error': 'invalid_after'})
                return

        items = journal.snapshot_page(snapshot_id, after)
        if items is None:
            self._send_json(404, {
                'error': 'snapshot_not_found',
                'snapshot': snapshot_id,
            })
            return
        self._send_json(200, {'items': items})

    def do_PUT(self):
        self._drain_request_body()
        parsed = urllib.parse.urlsplit(self.path)
        journal = self.server.journal
        if journal is None:
            self.send_error(404)
            return
        snapshot_id = self._snapshot_id_from_path(parsed)
        if snapshot_id is None or not KEY_PATTERN.match(snapshot_id):
            self._send_json(400, {'error': 'invalid_snapshot'})
            return

        outcome, detail = journal.put_snapshot(snapshot_id)
        if outcome == 'created':
            self._send_json(201, {'snapshot': snapshot_id, 'items': detail})
        elif outcome == 'exists':
            # Re-submitting the same id keeps the original view untouched.
            self._send_json(200, {
                'snapshot': snapshot_id,
                'items': detail,
                'reused': True,
            })
        else:
            self._send_json(409, {
                'error': 'snapshot_exists',
                'snapshot': detail,
            })

    def do_DELETE(self):
        self._drain_request_body()
        parsed = urllib.parse.urlsplit(self.path)
        journal = self.server.journal
        if journal is None:
            self.send_error(404)
            return
        snapshot_id = self._snapshot_id_from_path(parsed)
        if snapshot_id is None or not KEY_PATTERN.match(snapshot_id):
            self._send_json(400, {'error': 'invalid_snapshot'})
            return

        if journal.delete_snapshot(snapshot_id):
            self._send_empty(204)
        else:
            self._send_json(404, {
                'error': 'snapshot_not_found',
                'snapshot': snapshot_id,
            })


def _maybe_exit_after_commit(key, seq):
    """Reproduce a lost HTTP response after a durable commit.

    When ``PROBE_EXIT_AFTER_COMMIT=key:seq`` matches the just-committed
    fresh sampling, exit the process immediately -- the record is already
    durable, but no HTTP response has been sent.
    """
    trigger = os.environ.get(EXIT_TRIGGER_ENV)
    if not trigger:
        return
    trigger_key, separator, trigger_seq = trigger.partition(':')
    if not separator or trigger_key != key:
        return
    if not SEQ_PATTERN.match(trigger_seq):
        return
    if int(trigger_seq) == seq:
        os._exit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    parser.add_argument(
        '--journal', default=None, type=Path,
        help='directory for the durable probe journal and incident snapshots')
    args = parser.parse_args()
    with Gateway(args.profile, journal_dir=args.journal) as server:
        def on_reload(*_signum):
            server.request_reload()

        signal.signal(signal.SIGHUP, on_reload)
        print(json.dumps({'pid': os.getpid(), 'port': server.server_port}), flush=True)
        server.timeout = 0.05
        while True:
            server.handle_request()


if __name__ == '__main__':
    main()
