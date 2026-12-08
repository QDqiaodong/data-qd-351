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


class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, profile_path):
        self.profile_path = Path(profile_path)
        initial = parse_profile(read_profile_document(self.profile_path))
        self.state = ActiveState(initial)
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

    def log_message(self, *_):
        pass

    def _send_json(self, status, payload):
        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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
            # The entry snapshot fixes revision and sampler for this probe.
            state = server.state
            profile = state.profile

            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            key = query.get('key', [DEFAULT_KEY])[0]
            if not KEY_PATTERN.match(key):
                self._send_json(400, {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'invalid_key',
                })
                return

            entry_monotonic = time.monotonic()
            # delay_ms is the local delay belonging to the entry revision.
            if profile.delay_ms:
                time.sleep(profile.delay_ms / 1000.0)

            if not profile.has_sampler:
                self._send_json(200, {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'probe': 'ready',
                })
                return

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
                self._send_json(504, {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'sample_timeout',
                })
                return
            except SampleFailed:
                self._send_json(502, {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'sample_failed',
                })
                return
            except Exception:  # noqa: BLE001 - never leak a broken connection
                self._send_json(502, {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'sample_failed',
                })
                return

            self._send_json(200, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'probe': 'ready',
                'key': key,
                'sampler_id': profile.sampler_id,
                'sample': sample,
            })
            return

        self.send_error(404)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    args = parser.parse_args()
    with Gateway(args.profile) as server:
        def on_reload(*_signum):
            server.request_reload()

        signal.signal(signal.SIGHUP, on_reload)
        print(json.dumps({'pid': os.getpid(), 'port': server.server_port}), flush=True)
        server.timeout = 0.05
        while True:
            server.handle_request()


if __name__ == '__main__':
    main()
