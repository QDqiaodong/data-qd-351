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

With the optional ``--survey-tmp DIR`` startup argument the gateway also
accepts ``POST /survey``: an offline inspection package (magic ``PSV1``,
segment count, and per-segment key, gzip length and declared plaintext
length) is validated in place, its ``ok`` segments are delivered as the
response body, and at most one ``empty`` key named by ``?onsite=`` is
re-read from the entry revision's sampler. The package body is streamed to
a temporary file inside ``DIR`` so the Python heap stays bounded.

With ``--journal OLD --journal-spare NEW`` the gateway additionally serves
the online journal-move contract: ``PUT /journal-moves/<id>`` accepts the
single move for the pair (202 ``copying``), ``GET`` reports
``copying``/``prepared``/``released``, and ``POST
/journal-moves/<id>/release`` reconciles the complete journal (keys, sequence
numbers and the one incident view, with deletions propagated) onto the
pre-created empty spare, persists a durable released credential on ``NEW``
and repoints the live journal there without waiting for in-flight samples.
A restart with the same arguments adopts ``NEW`` through that credential and
never recreates ``OLD``. ``JOURNAL_MOVE_EXIT_AFTER_RELEASE=<id>`` reproduces
a lost first release reply by exiting after the credential is durable and
before the response.

With ``--feed-slots N`` (requires ``--journal DIR``, incompatible with
``--journal-spare``) the gateway additionally keeps a durable probe change
feed inside ``DIR/feed``: every freshly committed seq success appends
``{"position":N,"result":<original 200 JSON>}`` to ``changes.ndjson`` with
positions growing consecutively from 1 in commit order, committed durably
together with the key's replay record. ``GET /probe-feed?after=P`` pages up
to 64 changes strictly after ``P``; ``PUT /probe-feed/ack?through=P``
durably records the archiver's confirmed prefix (monotonic, re-acknowledging
returns the current value). While unacked changes reach N, new seq commits
fail with ``507 feed_full`` (replays still work); a read cursor below the
acked prefix is ``410 feed_acked`` and one beyond the last commit is ``409
feed_future``. ``GET /probe-feed/export?after=P`` streams a fixed snapshot
of the changes after ``P`` as NDJSON; at most one export runs per process
(``409 export_busy``) and later acks/commits never change its content.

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
import struct
import tempfile
import threading
import time
import tracemalloc
import urllib.parse
import uuid
import zlib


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

# Online journal disk move (--journal OLD --journal-spare NEW).
MOVE_STATE_COPYING = 'copying'
MOVE_STATE_PREPARED = 'prepared'
MOVE_STATE_RELEASED = 'released'
MOVE_EXIT_AFTER_RELEASE_ENV = 'JOURNAL_MOVE_EXIT_AFTER_RELEASE'
MOVE_RECORD_SUBDIR = 'moves'

# Offline survey package (POST /survey with --survey-tmp DIR).
SURVEY_MAGIC = b'PSV1'
SURVEY_MAX_BODY = 20 * 1024 * 1024
SURVEY_MAX_PLAIN = 20 * 1024 * 1024
SURVEY_MAX_SEGMENTS = 64
SURVEY_ONSITE_LIMIT = 16
SURVEY_MAX_LINE_DIGITS = 32
SURVEY_FRAME_HEADER = len(SURVEY_MAGIC) + 2
SURVEY_SEGMENT_FIXED = 1 + 4 + 4
SURVEY_READ_CHUNK = 64 * 1024
SURVEY_INFLATE_CHUNK = 64 * 1024
SURVEY_TEMP_PREFIX = '.survey-'

# Durable probe change feed (--feed-slots N with --journal DIR).
FEED_SLOTS_MIN = 1
FEED_SLOTS_MAX = 4096
FEED_PAGE_LIMIT = 64
FEED_SUBDIR = 'feed'
FEED_LOG_NAME = 'changes.ndjson'
FEED_STATE_NAME = 'state.json'
FEED_CURSOR_PATTERN = re.compile(r'^[0-9]+$')
FEED_STREAM_CHUNK = 64 * 1024
# The acked prefix is trimmed lazily: compaction rewrites the log only once
# the dead prefix exceeds either threshold, so the directory stays bounded.
FEED_COMPACT_MIN_DEAD_BYTES = 256 * 1024
FEED_COMPACT_MIN_DEAD_COUNT = 256
# Test-only: enable tracemalloc so an export's Python heap delta is visible.
FEED_HEAP_TRACE_ENV = 'FEED_EXPORT_HEAP_TRACE'


class ProfileError(ValueError):
    """The profile file is missing, too large, or fails validation."""


class SampleFailed(Exception):
    """The sampler could not produce a valid sample (HTTP 502)."""


class SampleTimeout(Exception):
    """The sample did not complete before the probe deadline (HTTP 504)."""


class SampleConnectionError(SampleFailed):
    """The sampler connection itself failed; a safe re-read may be retried."""


class SurveyError(Exception):
    """A survey package is rejected with the given HTTP status and code."""

    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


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

    # --------------------------------------------------------------- checks
    def begin_check(self, key):
        """Send a check request that occupies the physical station.

        The returned ``(request_id, pending)`` pair lets the caller wait for
        the check's sample reply (or for a cancellation to be requested)
        without blocking the shared connection's other users. No deadline is
        installed: an accepted check keeps the station until the sampler
        answers or the gateway explicitly releases it. A send failure means
        the request never reached the sampler and raises
        :class:`SampleConnectionError`.
        """
        request_id = self._new_id('check')
        pending = self._register(request_id)
        try:
            self._send_frame({
                'op': 'check',
                'id': request_id,
                'key': key,
                'lease': False,
            })
        except BaseException:
            self.abandon(request_id)
            raise
        return request_id, pending

    def send_stop(self, check_request_id):
        """Request release of a lease-false check on this connection.

        The reply is sent by the sampler only once the station is free; it
        carries the stop request ``id``, the sampler identity and the
        originating check request id. Returns ``(stop_id, pending)``.
        """
        stop_id = self._new_id('stop')
        pending = self._register(stop_id)
        try:
            self._send_frame({
                'op': 'stop',
                'id': stop_id,
                'check_id': check_request_id,
            })
        except BaseException:
            self.abandon(stop_id)
            raise
        return stop_id, pending

    @staticmethod
    def wait_pending(pending, poll_seconds, still_wanted):
        """Wait for a reply while ``still_wanted()`` remains true.

        Returns ``(True, reply)`` when the reply arrived, ``(False, None)`` when
        waiting was abandoned because ``still_wanted()`` became false, and
        re-raises the connection error recorded by the reader. ``poll_seconds``
        bounds the reaction time to an abandoned request without imposing a
        sample deadline.
        """
        while True:
            if pending.event.wait(poll_seconds):
                break
            if not still_wanted():
                return False, None
        if pending.error is not None:
            raise pending.error
        return True, pending.reply

    def abandon(self, request_id):
        """Forget a pending request whose caller no longer waits for it."""
        with self._pending_lock:
            self._pending.pop(request_id, None)
        self._note_request_finished()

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


# Single-occupancy station checks (PUT/GET/DELETE /checks/<id>).
CHECK_ID_LIMIT = 64
CHECK_POLL_SECONDS = 0.05
CHECK_RUNNING = 'running'
CHECK_RELEASING = 'releasing'
CHECK_CANCELLED = 'cancelled'
CHECK_DONE = 'done'
CHECK_FAILED = 'failed'


class CheckRecord:
    """One accepted check id and its lifecycle state."""

    __slots__ = ('check_id', 'key', 'state', 'sample', 'cancelled',
                 'request_id', 'pending', 'sent_event')

    def __init__(self, check_id, key):
        self.check_id = check_id
        self.key = key
        self.state = CHECK_RUNNING
        # The real sample, delivered only while the check finishes ``done``.
        self.sample = None
        # Set once DELETE has accepted cancellation; a later sample must not
        # turn the check into ``done``.
        self.cancelled = False
        self.request_id = None
        self.pending = None
        # Lets PUT answer only after the check request left the gateway (or is
        # known to have failed before leaving it).
        self.sent_event = threading.Event()

    def payload(self):
        if self.state == CHECK_DONE:
            return {'state': self.state, 'sample': self.sample}
        return {'state': self.state}


class CheckManager:
    """Tracks the single occupied station and at most 64 received check ids.

    One physical station is shared gateway-wide: a check occupies it from
    acceptance until the sampler confirms the station is free (``done``,
    ``failed`` before send, or ``cancelled`` after a release proof). All
    record state transitions happen under ``_lock`` so a concurrently accepted
    cancellation can never be overwritten by a late sample.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._records = {}
        self._active_id = None

    # ------------------------------------------------------------- creation
    def put(self, check_id, key, entry_state):
        """Admit a new check or report an existing id's current state."""
        with self._lock:
            record = self._records.get(check_id)
            if record is not None:
                if record.key != key:
                    return 409, {'error': 'check_conflict'}
                return 200, record.payload()

            profile = entry_state.profile
            if not profile.has_sampler:
                return 409, {'error': 'sampler_required'}
            if len(self._records) >= CHECK_ID_LIMIT:
                return 507, {'error': 'checks_full'}
            if self._active_id is not None:
                # A busy station rejects the new id without retaining it.
                return 409, {'error': 'station_busy'}

            record = CheckRecord(check_id, key)
            self._records[check_id] = record
            self._active_id = check_id

        thread = threading.Thread(
            target=self._run_check, args=(record, entry_state),
            name=f'check-{check_id}', daemon=True)
        thread.start()
        # Answer once the request was sent (or definitively failed pre-send).
        record.sent_event.wait(SAMPLE_DEADLINE_SECONDS + 1.0)
        with self._lock:
            return 202, record.payload()

    def _run_check(self, record, entry_state):
        try:
            self._run_check_steps(record, entry_state)
        except Exception:  # noqa: BLE001 - never leave the station occupied
            with self._lock:
                if record.state == CHECK_RUNNING and not record.cancelled:
                    self._finish_locked(record, CHECK_FAILED)
        finally:
            record.sent_event.set()

    def _run_check_steps(self, record, entry_state):
        profile = entry_state.profile
        deadline = time.monotonic() + SAMPLE_DEADLINE_SECONDS
        try:
            client = entry_state.get_client(deadline)
        except (SampleFailed, SampleTimeout, OSError):
            self._settle_unsent(record)
            return

        with self._lock:
            if record.cancelled:
                # DELETE arrived while the connection was being established;
                # nothing was sent, so cancellation completes directly.
                self._finish_locked(record, CHECK_CANCELLED)
                return

        try:
            request_id, pending = client.begin_check(record.key)
        except SampleFailed:
            # The frame could not be written; the request never occupied the
            # station. A cancellation accepted meanwhile also completes
            # directly.
            self._settle_unsent(record)
            return

        release = False
        with self._lock:
            record.request_id = request_id
            record.pending = pending
            if record.cancelled:
                # DELETE arrived while the request was leaving the gateway.
                # Whether the sampler saw it is unknown, so a release proof
                # is required.
                release = True
        record.sent_event.set()

        if release:
            self._release(record, client)
            return

        try:
            delivered, reply = client.wait_pending(
                record.pending, CHECK_POLL_SECONDS,
                lambda: not self._cancel_requested(record))
        except SampleFailed:
            # The connection died after the request was sent: remote
            # occupation is unknown, so the check must stay ``releasing``
            # until an explicit release proof arrives.
            self._mark_releasing(record)
            return
        if not delivered:
            self._release(record, client)
            return

        sample = self._validate_sample(reply, record, client)
        release = False
        with self._lock:
            if record.cancelled:
                release = True
            elif record.state == CHECK_RUNNING:
                if sample is not None:
                    record.sample = sample
                    self._finish_locked(record, CHECK_DONE)
                else:
                    self._finish_locked(record, CHECK_FAILED)
        if release:
            # Cancellation was accepted while the sample was in flight; the
            # late sample is dropped and an explicit release proof is awaited.
            self._release(record, client)

    def _settle_unsent(self, record):
        with self._lock:
            if record.cancelled:
                self._finish_locked(record, CHECK_CANCELLED)
            else:
                self._finish_locked(record, CHECK_FAILED)

    def _validate_sample(self, reply, record, client):
        if not isinstance(reply, dict):
            return None
        if reply.get('id') != record.request_id:
            return None
        if reply.get('sampler_id') != client.sampler_id:
            return None
        sample = reply.get('sample')
        if not isinstance(sample, str) or len(sample) > MAX_SAMPLE_CHARS:
            return None
        return sample

    def _cancel_requested(self, record):
        with self._lock:
            return record.cancelled

    def _mark_releasing(self, record):
        with self._lock:
            if record.state == CHECK_RUNNING:
                record.state = CHECK_RELEASING
            # A cancelled check already is ``releasing``.

    def _finish(self, record, state):
        with self._lock:
            self._finish_locked(record, state)

    def _finish_locked(self, record, state):
        record.state = state
        if self._active_id == record.check_id:
            self._active_id = None

    # ---------------------------------------------------------- cancellation
    def delete(self, check_id):
        """Accept or report cancellation of one check."""
        with self._lock:
            record = self._records.get(check_id)
            if record is None:
                return 404, {'error': 'check_not_found'}
            if record.state == CHECK_RUNNING:
                # Accept immediately; the worker observes the flag and sends
                # the stop request on the established sampler connection.
                record.cancelled = True
                record.state = CHECK_RELEASING
                return 202, record.payload()
            if record.state == CHECK_RELEASING or record.cancelled:
                # Already releasing, or a failed check whose cancellation was
                # accepted while its stop proof is still pending.
                return 202, record.payload()
            if record.state == CHECK_CANCELLED:
                return 200, record.payload()
            return 409, {'error': 'check_state', 'state': record.state}

    def _release(self, record, client):
        """Send the stop request and wait for the sampler's release proof."""
        try:
            stop_id, stop_pending = client.send_stop(record.request_id)
        except SampleFailed:
            # Without a delivered stop there is no proof; remain releasing.
            self._drop_pending(record, client)
            return
        self._drop_pending(record, client)
        try:
            delivered, reply = client.wait_pending(
                stop_pending, CHECK_POLL_SECONDS, lambda: True)
        except SampleFailed:
            # A timeout or connection error is not proof of release.
            return
        if delivered and self._valid_release(reply, stop_id, record, client):
            self._finish(record, CHECK_CANCELLED)

    @staticmethod
    def _drop_pending(record, client):
        if record.pending is not None:
            client.abandon(record.request_id)
            record.pending = None

    def _valid_release(self, reply, stop_id, record, client):
        return (isinstance(reply, dict)
                and reply.get('id') == stop_id
                and reply.get('sampler_id') == client.sampler_id
                and reply.get('check_id') == record.request_id
                and reply.get('released') is True)

    # ----------------------------------------------------------------- reads
    def get(self, check_id):
        with self._lock:
            record = self._records.get(check_id)
            if record is None:
                return 404, {'error': 'check_not_found'}
            return 200, record.payload()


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
        # Optional change feed; set by the gateway when --feed-slots is on.
        # admit() consults it (journal lock -> feed lock) for slot capacity.
        self.feed = None

        # Guards every mutation of the journal directories and the active
        # root pointer used by an online disk move. RLock so the release
        # critical section can reconcile and switch the root atomically.
        self._disk_lock = threading.RLock()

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

            feed = self.feed
            if feed is not None and not feed.try_reserve():
                # The unacked change backlog is full; the commit slot is
                # refused before any sampling attempt is registered.
                return ('feed_full',)

            flight = InFlight()
            state.inflight[seq] = flight
            return ('lead', flight)

    def persist_key_record(self, key, body):
        """Durably replace the key's latest record with ``body``.

        The directory is resolved and the write performed under the disk
        lock so an online move's final reconciliation either includes this
        record on the old disk or the write lands on the switched spare.
        """
        with self._disk_lock:
            atomic_write_bytes(self.keys_dir / f'{key}.json', body)

    def restore_key_record(self, key, seq, body):
        """Re-commit a key record recovered from the change feed at startup.

        A crash can leave a change durably appended to the feed while the
        matching key file was not yet replaced; the feed entry carries the
        full response, so the replay record is rebuilt from it here. A key
        file that already holds this or a newer seq is left untouched.
        """
        with self._lock:
            state = self._keys.get(key)
            current = state.seq if state is not None else None
            if current is not None and current >= seq:
                return
            with self._disk_lock:
                atomic_write_bytes(self.keys_dir / f'{key}.json', body)
            if state is None:
                state = KeyJournalState(key)
                self._keys[key] = state
            if state.seq is None:
                self._committed_count += 1
            state.seq = seq
            state.body = body

    def switch_root(self, new_root):
        """Repoint all journal directory operations at the released spare."""
        with self._disk_lock:
            self.root = Path(new_root)
            self.keys_dir = self.root / 'keys'
            self.snapshots_dir = self.root / 'snapshots'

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
            with self._disk_lock:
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
            with self._disk_lock:
                path.unlink()
                _fsync_directory(self.snapshots_dir)
            if self._snapshot_id == snapshot_id:
                self._snapshot_id = None
            return True


# --------------------------------------------------------- probe change feed
class FeedEntry:
    """The position and byte extent of one committed change in the log."""

    __slots__ = ('position', 'offset', 'length')

    def __init__(self, position, offset, length):
        self.position = position
        self.offset = offset
        self.length = length


class FeedStore:
    """Durable probe change feed living in ``DIR/feed`` (--feed-slots N).

    ``changes.ndjson`` holds one line per freshly committed seq success,
    ``{"position":N,"result":<original 200 JSON>}``, positions numbered
    consecutively from 1 in commit order. ``state.json`` persists the
    archiver's acknowledged prefix (monotonic). A change and its key replay
    record are durable together before the first 200 is sent, so a restart
    recovers both sides; any change whose key record was lost to a crash is
    re-committed from the feed at startup. Unacked changes are bounded by
    ``slots``: admission reserves a slot, a failed attempt releases it, a
    committed one converts it. The acked prefix is trimmed lazily so the
    directory stays far below the disk budget.
    """

    def __init__(self, journal_root, slots):
        self.slots = slots
        self.dir = Path(journal_root) / FEED_SUBDIR
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.dir / FEED_LOG_NAME
        self.state_path = self.dir / FEED_STATE_NAME
        # Guards ack, entries, last, in_flight, export_active and the log
        # file pointer. Sections hold it only for bounded local IO.
        self._lock = threading.Lock()
        self.ack = 0
        self.entries = []
        self.last = 0
        self.in_flight = 0
        self.export_active = False
        self._file_end = 0
        self._log_fd = None
        self._restores = []
        self._load()
        with self._lock:
            self._maybe_compact_locked()
        self._log_fd = os.open(
            self.log_path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)

    # ------------------------------------------------------------- startup
    def _reap_temp_files(self):
        for stale in self.dir.glob('.tmp-*'):
            try:
                stale.unlink()
            except OSError:
                pass

    def _load(self):
        self._reap_temp_files()
        try:
            document = json.loads(self.state_path.read_bytes().decode('utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            document = None
        if isinstance(document, dict):
            through = document.get('through')
            if type(through) is int and not isinstance(through, bool) and through >= 0:
                self.ack = through

        try:
            raw = self.log_path.read_bytes()
        except OSError:
            raw = b''

        entries = []
        restores = []
        offset = 0
        previous = None
        for line in raw.splitlines(keepends=True):
            if not line.endswith(b'\n'):
                break  # partial tail from a crash mid-append
            try:
                record = json.loads(line[:-1].decode('utf-8'))
            except (UnicodeDecodeError, json.JSONDecodeError):
                break
            position = record.get('position') if isinstance(record, dict) else None
            result = record.get('result') if isinstance(record, dict) else None
            if (type(position) is not int or isinstance(position, bool)
                    or position < 1 or not isinstance(result, dict)):
                break
            if previous is not None and position != previous + 1:
                break
            entries.append(FeedEntry(position, offset, len(line)))
            offset += len(line)
            previous = position
            if position > self.ack:
                key = result.get('key')
                seq = result.get('seq')
                if (isinstance(key, str) and KEY_PATTERN.match(key)
                        and type(seq) is int and not isinstance(seq, bool)):
                    body = json.dumps(result, separators=(',', ':')).encode('utf-8')
                    restores.append((key, seq, body))

        if offset < len(raw):
            # Drop a corrupt or partial tail so later appends stay aligned.
            try:
                os.truncate(self.log_path, offset)
            except OSError:
                pass
        self.entries = entries
        self._file_end = offset
        self.last = max(entries[-1].position if entries else 0, self.ack)
        self._restores = restores
        if entries and entries[0].position > self.ack + 1:
            # Defensive: the acked prefix must stay a prefix of the log.
            self.ack = entries[0].position - 1

    def reconcile_into(self, journal):
        """Re-commit live feed changes whose key record a crash dropped."""
        restores, self._restores = self._restores, []
        for key, seq, body in restores:
            journal.restore_key_record(key, seq, body)

    # ---------------------------------------------------------- admission
    def try_reserve(self):
        """Reserve one commit slot; the caller pairs it with commit/abandon."""
        with self._lock:
            if (self.last - self.ack) + self.in_flight >= self.slots:
                return False
            self.in_flight += 1
            return True

    def abandon(self):
        """Release a reservation whose sampling did not commit."""
        with self._lock:
            self.in_flight -= 1

    def commit(self, raw_result):
        """Append the change for a reserved slot and make it durable."""
        with self._lock:
            position = self.last + 1
            line = (b'{"position":' + str(position).encode('ascii')
                    + b',"result":' + raw_result + b'}\n')
            offset = self._file_end
            try:
                _write_all(self._log_fd, line)
                os.fsync(self._log_fd)
            except BaseException:
                # Roll back a partially written tail so later appends and the
                # in-memory offsets stay aligned with the file.
                try:
                    os.ftruncate(self._log_fd, self._file_end)
                except OSError:
                    pass
                raise
            self.entries.append(FeedEntry(position, offset, len(line)))
            self._file_end += len(line)
            self.last = position
            self.in_flight -= 1

    # -------------------------------------------------------------- queries
    def page(self, after):
        """Return ``(status, payload)`` for the page strictly after ``after``."""
        with self._lock:
            if after > self.last:
                return 409, {'error': 'feed_future'}
            if after < self.ack:
                return 410, {'error': 'feed_acked'}
            items = []
            for entry in self._slice_locked(after, FEED_PAGE_LIMIT):
                line = os.pread(self._log_fd, entry.length, entry.offset)
                items.append(line[:-1] if line.endswith(b'\n') else line)
            return 200, items

    def acknowledge(self, through):
        """Persist a monotonic archiver confirmation and trim lazily."""
        with self._lock:
            if through > self.last:
                return 409, {'error': 'feed_future'}
            if through <= self.ack:
                return 200, {'through': self.ack}
            self.ack = through
            atomic_write_bytes(
                self.state_path,
                json.dumps({'through': through}, separators=(',', ':')).encode('utf-8'))
            self._maybe_compact_locked()
            return 200, {'through': self.ack}

    def begin_export(self, after):
        """Fix the export interval and hand out a private read descriptor.

        Returns ``(status, payload)``; on 200 the payload is
        ``(fd, start_offset, total_bytes)`` covering exactly the changes in
        ``(after, last]`` as committed right now. Later acks, compactions and
        commits can neither remove nor extend this interval: the descriptor
        pins the current file even after a compaction rename.
        """
        with self._lock:
            if self.export_active:
                return 409, {'error': 'export_busy'}
            if after > self.last:
                return 409, {'error': 'feed_future'}
            if after < self.ack:
                return 410, {'error': 'feed_acked'}
            start = self._file_end
            for entry in self.entries:
                if entry.position > after:
                    start = entry.offset
                    break
            total = self._file_end - start
            fd = os.open(self.log_path, os.O_RDONLY)
            self.export_active = True
            return 200, (fd, start, total)

    def end_export(self):
        with self._lock:
            self.export_active = False

    # --------------------------------------------------------------- intern
    def _slice_locked(self, after, limit):
        if not self.entries:
            return []
        start = after - self.entries[0].position + 1
        if start < 0:
            start = 0
        return self.entries[start:start + limit]

    def _maybe_compact_locked(self):
        dead_bytes = 0
        dead_count = 0
        for entry in self.entries:
            if entry.position > self.ack:
                break
            dead_bytes += entry.length
            dead_count += 1
        if (dead_bytes >= FEED_COMPACT_MIN_DEAD_BYTES
                or dead_count >= FEED_COMPACT_MIN_DEAD_COUNT):
            self._compact_locked()

    def _compact_locked(self):
        """Drop the acked prefix by atomically replacing the log file.

        An in-flight export keeps its own descriptor to the old inode, so
        trimming never disturbs a running delivery.
        """
        live = [entry for entry in self.entries if entry.position > self.ack]
        if len(live) == len(self.entries):
            return
        trim = live[0].offset if live else self._file_end
        fd, tmp_name = tempfile.mkstemp(prefix='.tmp-', dir=str(self.dir))
        try:
            with os.fdopen(fd, 'wb') as handle:
                with open(self.log_path, 'rb') as source:
                    source.seek(trim)
                    remaining = self._file_end - trim
                    while remaining > 0:
                        chunk = source.read(min(FEED_STREAM_CHUNK, remaining))
                        if not chunk:
                            raise OSError('feed log truncated during compaction')
                        handle.write(chunk)
                        remaining -= len(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.log_path)
            _fsync_directory(self.dir)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        self.entries = [FeedEntry(e.position, e.offset - trim, e.length)
                        for e in live]
        self._file_end -= trim
        if self._log_fd is not None:
            os.close(self._log_fd)
            self._log_fd = os.open(
                self.log_path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _feed_cursor_value(parsed, name):
    """Return the single non-negative decimal cursor value, or None if invalid."""
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    values = [value for key, value in pairs if key == name]
    if len(values) != 1:
        return None
    text = values[0]
    if not FEED_CURSOR_PATTERN.match(text):
        return None
    try:
        return int(text)
    except ValueError:
        # Absurdly long digit runs trip the interpreter's conversion limit.
        return None


# ------------------------------------------------------------- journal move
class MoveRecord:
    """The single accepted move for one ``OLD``/``NEW`` directory pair."""

    __slots__ = ('move_id', 'state', 'old_dir', 'new_dir')

    def __init__(self, move_id, state, old_dir, new_dir):
        self.move_id = move_id
        self.state = state
        self.old_dir = Path(old_dir)
        self.new_dir = Path(new_dir)


def find_released_move_credential(spare_dir, old_dir):
    """Find a durable ``released`` credential on the spare matching the pair.

    The credential is the disk-removal proof: after release the spare carries
    the complete journal and this record. A restart started with the same
    ``--journal OLD --journal-spare NEW`` arguments adopts ``NEW`` through it,
    even when ``OLD`` has been moved away or reappears with stale data.
    Returns the parsed document or ``None``.
    """
    moves_dir = Path(spare_dir) / MOVE_RECORD_SUBDIR
    if not moves_dir.is_dir():
        return None
    expected_old = Path(old_dir).resolve()
    expected_new = Path(spare_dir).resolve()
    for path in sorted(moves_dir.glob('*.json')):
        try:
            document = json.loads(path.read_bytes().decode('utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(document, dict):
            continue
        if document.get('state') != MOVE_STATE_RELEASED:
            continue
        move_id = document.get('id')
        if not isinstance(move_id, str) or not KEY_PATTERN.fullmatch(move_id):
            continue
        try:
            recorded_old = Path(str(document.get('old_dir', ''))).resolve()
            recorded_new = Path(str(document.get('new_dir', ''))).resolve()
        except OSError:
            continue
        if recorded_old == expected_old and recorded_new == expected_new:
            return document
    return None


class JournalMoveManager:
    """Owns the one online journal move exposed under ``/journal-moves``.

    Lifecycle::

        PUT <id>  -> 202 copying   (background baseline copy OLD -> NEW)
        GET <id>  -> 200 prepared (NEW holds a complete durable baseline)
        POST <id>/release -> 200 released

    During ``copying``/``prepared`` the live journal stays on ``OLD``; probe
    and snapshot writes never touch the spare, so a short spare outage cannot
    fail an original-disk commit. Release performs a final reconciled copy
    (including deletion propagation), persists the released credential on
    ``NEW`` and only then repoints the shared :class:`JournalStore` at
    ``NEW``. The record is durable in ``moves/<id>.json`` so the move survives
    restart and the same id can be queried or retried.
    """

    def __init__(self, journal, old_dir, new_dir):
        self.journal = journal
        self.old_dir = Path(old_dir).resolve()
        self.new_dir = Path(new_dir).resolve()
        # Guards self.record and its state read by the HTTP handlers.
        self._lock = threading.Lock()
        # Serializes release finalization (and its idempotent retries).
        self._release_lock = threading.Lock()
        self._worker_started = False
        self._stop = threading.Event()
        self.record = None
        self._load()

    # ----------------------------------------------------------- persistence
    def _record_path(self, root, move_id):
        return Path(root) / MOVE_RECORD_SUBDIR / f'{move_id}.json'

    def _write_state(self, move_id, state, root):
        """Atomically persist one move state document under ``root/moves``."""
        path = self._record_path(root, move_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            'id': move_id,
            'state': state,
            'old_dir': str(self.old_dir),
            'new_dir': str(self.new_dir),
        }
        data = json.dumps(document, separators=(',', ':')).encode('utf-8')
        atomic_write_bytes(path, data)

    @staticmethod
    def _reap_temp_files(directory):
        directory = Path(directory)
        if not directory.is_dir():
            return
        for stale in directory.glob('.tmp-*'):
            try:
                stale.unlink()
            except OSError:
                pass

    def _load(self):
        """Recover the single accepted move from the active journal root.

        At construction the active root is ``OLD`` unless boot already adopted
        ``NEW`` through a released credential.
        """
        moves_dir = self.journal.root / MOVE_RECORD_SUBDIR
        self._reap_temp_files(moves_dir)
        if not moves_dir.is_dir():
            return
        for path in sorted(moves_dir.glob('*.json')):
            try:
                document = json.loads(path.read_bytes().decode('utf-8'))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(document, dict):
                continue
            move_id = document.get('id')
            state = document.get('state')
            if (not isinstance(move_id, str)
                    or not KEY_PATTERN.fullmatch(move_id)
                    or state not in (MOVE_STATE_COPYING,
                                     MOVE_STATE_PREPARED,
                                     MOVE_STATE_RELEASED)):
                continue
            old_dir = document.get('old_dir') or self.old_dir
            new_dir = document.get('new_dir') or self.new_dir
            self.record = MoveRecord(move_id, state, old_dir, new_dir)
            break
        if self.record is not None and self.record.state == MOVE_STATE_COPYING:
            # A restart interrupted the baseline copy; resume it.
            self._start_copy_worker()

    # ------------------------------------------------------------- mirroring
    def _mirror_tree(self, src_root, dst_root):
        """Reconcile ``keys/`` and ``snapshots/`` from ``src`` to ``dst``.

        Files whose bytes already match are left untouched (so a release after
        a quiet prepared phase is cheap). Source files are copied atomically
        and durably; destination ``*.json`` files absent from the source are
        removed so views deleted before the switch cannot resurrect on the
        spare. The spare root itself must already exist (the operator creates
        the empty spare); a missing root is an outage, never silently
        recreated here.
        """
        src_root = Path(src_root)
        dst_root = Path(dst_root)
        if not dst_root.is_dir():
            raise FileNotFoundError(f'spare journal directory unavailable: {dst_root}')

        for subdirectory in ('keys', 'snapshots'):
            src_dir = src_root / subdirectory
            dst_dir = dst_root / subdirectory
            dst_dir.mkdir(parents=True, exist_ok=True)
            self._reap_temp_files(dst_dir)

            source_files = {}
            if src_dir.is_dir():
                for source_path in src_dir.glob('*.json'):
                    if source_path.is_file():
                        source_files[source_path.name] = source_path

            for name, source_path in source_files.items():
                target_path = dst_dir / name
                data = source_path.read_bytes()
                try:
                    current = target_path.read_bytes()
                except OSError:
                    current = None
                if current != data:
                    # atomic_write_bytes puts its temp file inside dst_dir,
                    # so the replace stays on the spare's own filesystem.
                    atomic_write_bytes(target_path, data)

            for target_path in dst_dir.glob('*.json'):
                if target_path.is_file() and target_path.name not in source_files:
                    target_path.unlink()
                    _fsync_directory(dst_dir)

    # ------------------------------------------------------------ copy phase
    def _start_copy_worker(self):
        with self._lock:
            if self._worker_started:
                return
            self._worker_started = True
        thread = threading.Thread(
            target=self._copy_loop, name='journal-move-copy', daemon=True)
        thread.start()

    def _copy_loop(self):
        record = self.record
        move_id = record.move_id
        while not self._stop.is_set():
            try:
                # The live journal is still OLD until release.
                self._mirror_tree(self.journal.root, self.new_dir)
                # Persist prepared on the original disk first, then leave a
                # prepared marker on the spare as well.
                self._write_state(move_id, MOVE_STATE_PREPARED, self.old_dir)
                try:
                    self._write_state(move_id, MOVE_STATE_PREPARED, self.new_dir)
                except OSError:
                    # The spare marker is optional; release re-syncs and the
                    # data baseline itself is already durable.
                    pass
                with self._lock:
                    record.state = MOVE_STATE_PREPARED
                return
            except OSError:
                # Spare briefly offline (or busy): keep the accepted move in
                # copying and retry without touching the original journal.
                if self._stop.wait(0.2):
                    return

    # --------------------------------------------------------------- API
    def put(self, move_id):
        """Accept the one move for this pair or report the existing id."""
        with self._lock:
            record = self.record
            if record is not None:
                if record.move_id == move_id:
                    return 200, {'state': record.state}
                return 409, {'error': 'move_conflict'}

            record = MoveRecord(move_id, MOVE_STATE_COPYING,
                                self.old_dir, self.new_dir)
            self.record = record
            # Persist acceptance before answering 202 so a crash still leaves
            # the id queryable and resumable after restart.
            self._write_state(move_id, MOVE_STATE_COPYING, self.old_dir)

        self._start_copy_worker()
        return 202, {'state': MOVE_STATE_COPYING}

    def get(self, move_id):
        with self._lock:
            record = self.record
            if record is None or record.move_id != move_id:
                return 404, {'error': 'move_not_found'}
            return 200, {'state': record.state}

    def release(self, move_id):
        """Hand over to the spare at the operator's removal window."""
        with self._lock:
            record = self.record
            if record is None or record.move_id != move_id:
                return 404, {'error': 'move_not_found'}
            if record.state == MOVE_STATE_RELEASED:
                # An already effective handover is its own credential; retries
                # must be idempotent and never trigger the exit reproducer.
                return 200, {'state': MOVE_STATE_RELEASED}
            if record.state == MOVE_STATE_COPYING:
                return 409, {'error': 'move_not_ready'}

        with self._release_lock:
            with self._lock:
                record = self.record
                if record is None or record.move_id != move_id:
                    return 404, {'error': 'move_not_found'}
                if record.state == MOVE_STATE_RELEASED:
                    return 200, {'state': MOVE_STATE_RELEASED}
                if record.state == MOVE_STATE_COPYING:
                    return 409, {'error': 'move_not_ready'}

            try:
                self._finalize_release(record)
            except OSError:
                # Spare unusable: the original journal is untouched and the
                # move stays prepared so the identical request can retry.
                return 503, {'error': 'spare_unavailable'}

            with self._lock:
                record.state = MOVE_STATE_RELEASED
            return 200, {'state': MOVE_STATE_RELEASED}

    def _finalize_release(self, record):
        """Reconcile, persist the spare credential and switch the live root."""
        journal = self.journal

        # Hold both snapshot identity and the disk mutation lock across the
        # reconciliation so no probe/snapshot commit lands in between the
        # copy and the root switch. The critical section only performs small
        # local file IO; it never waits for a sampler.
        with journal._snapshot_lock:
            with journal._disk_lock:
                self._mirror_tree(journal.root, self.new_dir)

                # The disk-removal credential: once this atomic record is
                # durable on NEW, a restart with the same arguments adopts
                # the spare and can continue every key/seq and the view.
                record.state = MOVE_STATE_RELEASED
                self._write_state(record.move_id, MOVE_STATE_RELEASED,
                                  self.new_dir)

                # Reproduce a lost first handover response: the credential is
                # durable but the HTTP reply has not been sent.
                if os.environ.get(MOVE_EXIT_AFTER_RELEASE_ENV) == record.move_id:
                    os._exit(1)

                # Best-effort twin on OLD for operators inspecting the old
                # path; NEW's credential is the authoritative boot marker.
                try:
                    self._write_state(record.move_id, MOVE_STATE_RELEASED,
                                      self.old_dir)
                except OSError:
                    pass

                # From this instant all journal writes (including a probe
                # whose sampling completes after the switch) go to NEW.
                journal.switch_root(self.new_dir)


# --------------------------------------------------------------- survey core
class SurveySegment:
    """The validation outcome and byte location of one package segment."""

    __slots__ = ('key', 'state', 'bytes', 'start', 'gzip_len', 'plain_len')

    def __init__(self, key, state, bytes_, start, gzip_len, plain_len):
        self.key = key
        self.state = state
        self.bytes = bytes_
        self.start = start
        self.gzip_len = gzip_len
        self.plain_len = plain_len


class _LineGrammar:
    """Streaming validator for ``(1..32 ASCII digits + LF)+`` plaintext.

    State is just the pending digit run of the current (unterminated) line, so
    validation never retains plaintext.
    """

    __slots__ = ('digit_run', 'valid')

    def __init__(self):
        self.digit_run = 0
        self.valid = True

    def feed(self, chunk):
        if not self.valid:
            return
        pos = 0
        length = len(chunk)
        while pos < length:
            newline = chunk.find(b'\n', pos)
            if newline < 0:
                tail = chunk[pos:]
                if not tail.isdigit():
                    self.valid = False
                    return
                self.digit_run += len(tail)
                if self.digit_run > SURVEY_MAX_LINE_DIGITS:
                    self.valid = False
                return
            line = chunk[pos:newline]
            if not line.isdigit():
                self.valid = False
                return
            total = self.digit_run + len(line)
            if not 1 <= total <= SURVEY_MAX_LINE_DIGITS:
                self.valid = False
                return
            self.digit_run = 0
            pos = newline + 1

    def finish(self):
        return self.valid and self.digit_run == 0


def _read_field(handle, count):
    data = handle.read(count)
    if len(data) != count:
        raise SurveyError(422, 'survey_frame')
    return data


def _parse_content_length(value):
    """Return a single decimal Content-Length, or reject the framing.

    Returns the integer value; callers compare it against the size limit.
    Leading zeroes are tolerated but a value with more significant digits
    than the limit is reported as over-limit without building a huge int
    (Python also caps decimal string conversion, so this stays safe).
    """
    if value is None:
        raise SurveyError(400, 'survey_length')
    if not value or any(char not in '0123456789' for char in value):
        raise SurveyError(400, 'survey_length')
    significant = value.lstrip('0')
    if not significant:
        return 0
    limit_digits = len(str(SURVEY_MAX_BODY))
    if len(significant) > limit_digits:
        # Certainly larger than the 20 MiB limit; avoid int() on huge strings.
        return SURVEY_MAX_BODY + 1
    return int(significant)


def survey_query_onsite(query):
    """Validate the optional ``?onsite=`` preference list.

    ``parse_qsl`` is used so a repeated or empty parameter is visibly invalid
    (``parse_qs`` would silently collapse duplicates). Returns ``None`` when
    the parameter is omitted.
    """
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    onsite_values = [value for name, value in pairs if name == 'onsite']
    if not onsite_values:
        return None
    if len(onsite_values) > 1:
        raise SurveyError(400, 'survey_query')
    text = onsite_values[0]
    if not text:
        raise SurveyError(400, 'survey_query')
    keys = text.split(',')
    if len(keys) > SURVEY_ONSITE_LIMIT:
        raise SurveyError(400, 'survey_query')
    seen = set()
    for key in keys:
        if not KEY_PATTERN.fullmatch(key) or key in seen:
            raise SurveyError(400, 'survey_query')
        seen.add(key)
    return keys


def parse_survey_frame(handle):
    """Parse the outer frame and return ordered segment descriptors.

    Each descriptor is ``(key, gzip_len, declared_plain, data_start)``. The
    declared lengths must tile the file exactly; anything else is a frame
    error. No plaintext is decoded here.
    """
    file_size = os.fstat(handle.fileno()).st_size
    handle.seek(0)
    if _read_field(handle, len(SURVEY_MAGIC)) != SURVEY_MAGIC:
        raise SurveyError(422, 'survey_frame')
    count = int.from_bytes(_read_field(handle, 2), 'big')
    if not 1 <= count <= SURVEY_MAX_SEGMENTS:
        raise SurveyError(422, 'survey_frame')

    descriptors = []
    seen = set()
    position = SURVEY_FRAME_HEADER
    for _ in range(count):
        handle.seek(position)
        key_length = _read_field(handle, 1)[0]
        if key_length == 0:
            raise SurveyError(422, 'survey_frame')
        raw_key = _read_field(handle, key_length)
        try:
            key = raw_key.decode('ascii')
        except UnicodeDecodeError:
            raise SurveyError(422, 'survey_frame') from None
        if not KEY_PATTERN.fullmatch(key):
            raise SurveyError(422, 'survey_frame')
        if key in seen:
            raise SurveyError(422, 'survey_frame')
        seen.add(key)
        gzip_len = int.from_bytes(_read_field(handle, 4), 'big')
        declared_plain = int.from_bytes(_read_field(handle, 4), 'big')
        if gzip_len == 0:
            raise SurveyError(422, 'survey_frame')
        if declared_plain > SURVEY_MAX_PLAIN:
            raise SurveyError(422, 'survey_frame')
        position += 1 + key_length + 8
        if position + gzip_len > file_size:
            # The declared gzip extent runs past the received body.
            raise SurveyError(422, 'survey_frame')
        descriptors.append((key, gzip_len, declared_plain, position))
        position += gzip_len

    if position != file_size:
        # Unconsumed bytes after the final segment (or file shorter than the
        # header sizes already covered above).
        raise SurveyError(422, 'survey_frame')
    return descriptors


def validate_survey_segment(handle, key, gzip_len, declared_plain, start):
    """Validate one segment without retaining any plaintext.

    Stops early as soon as the segment is known to be ``bad`` (wrong line
    grammar, overlong output, or a second/trailing gzip member). The caller
    must not use output from a ``bad`` segment even if a valid prefix decoded.
    """
    handle.seek(start)
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    grammar = _LineGrammar()
    plain_len = 0
    bad = False
    eof = False
    remaining = gzip_len
    while remaining > 0 and not bad and not eof:
        chunk = handle.read(min(remaining, SURVEY_READ_CHUNK))
        if not chunk:
            bad = True
            break
        remaining -= len(chunk)
        data = chunk
        while data and not bad and not eof:
            try:
                out = inflater.decompress(data, SURVEY_INFLATE_CHUNK)
            except zlib.error:
                bad = True
                break
            tail = inflater.unconsumed_tail
            if out:
                plain_len += len(out)
                grammar.feed(out)
                if plain_len > declared_plain or plain_len > SURVEY_MAX_PLAIN:
                    # Further output can never match the declared length.
                    bad = True
                    break
            if inflater.eof:
                eof = True
                if tail or inflater.unused_data:
                    bad = True
                break
            if not out and len(tail) == len(data):
                # Defensive: no progress and no end-of-member.
                bad = True
                break
            data = tail

    if eof and remaining > 0:
        # Bytes declared as part of this segment remained after the member end.
        bad = True
    if bad or not eof or not grammar.finish() or plain_len != declared_plain:
        return SurveySegment(key, 'bad', 0, start, gzip_len, 0)
    if plain_len == 0:
        return SurveySegment(key, 'empty', 0, start, gzip_len, 0)
    return SurveySegment(key, 'ok', plain_len, start, gzip_len, plain_len)


def classify_survey(handle, descriptors):
    """Validate every segment; return a key-sorted ``(dict, ok_total)``.

    Raises ``SurveyError(413, 'survey_too_large')`` when the combined
    plaintext of the ``ok`` segments exceeds the 20 MiB delivery limit.
    """
    segments = {}
    ok_total = 0
    for key, gzip_len, declared_plain, start in descriptors:
        segment = validate_survey_segment(handle, key, gzip_len, declared_plain, start)
        segments[key] = segment
        if segment.state == 'ok':
            ok_total += segment.plain_len
            if ok_total > SURVEY_MAX_PLAIN:
                raise SurveyError(413, 'survey_too_large')
    return segments, ok_total


def choose_onsite(onsite_keys, segments):
    """Return the first listed key whose segment was classified ``empty``."""
    if not onsite_keys:
        return None
    for key in onsite_keys:
        segment = segments.get(key)
        if segment is not None and segment.state == 'empty':
            return key
    return None


def write_survey_plaintexts(handle, segments, wfile):
    """Re-decompress and stream the ``ok`` segments in key order.

    Re-decompression keeps the process heap bounded: the raw package stays in
    the temporary file and only small chunks live in Python memory.
    """
    for segment in segments:
        if segment.state != 'ok':
            continue
        handle.seek(segment.start)
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        remaining = segment.gzip_len
        written = 0
        while remaining > 0 and not inflater.eof:
            chunk = handle.read(min(remaining, SURVEY_READ_CHUNK))
            if not chunk:
                raise OSError('survey temporary file was truncated')
            remaining -= len(chunk)
            data = chunk
            while data and not inflater.eof:
                out = inflater.decompress(data, SURVEY_INFLATE_CHUNK)
                data = inflater.unconsumed_tail
                if out:
                    wfile.write(out)
                    written += len(out)
        if written != segment.plain_len:
            raise OSError('survey plaintext length changed during delivery')


def reap_survey_temp_files(directory):
    """Remove stale survey temporary files left by an earlier process."""
    for stale in Path(directory).glob(SURVEY_TEMP_PREFIX + '*'):
        try:
            stale.unlink()
        except OSError:
            pass



class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, profile_path, journal_dir=None, survey_dir=None,
                 journal_spare_dir=None, feed_slots=None):
        if feed_slots is not None and journal_dir is None:
            raise ValueError('--feed-slots requires --journal')
        if feed_slots is not None and journal_spare_dir is not None:
            raise ValueError('--feed-slots cannot be combined with --journal-spare')
        self.profile_path = Path(profile_path)
        initial = parse_profile(read_profile_document(self.profile_path))
        self.state = ActiveState(initial)
        self.checks = CheckManager()

        # Select the journal root for this process. A released move credential
        # on the spare makes NEW the active journal even when OLD is absent;
        # in that case OLD is never created.
        self.journal = None
        self.moves = None
        self.feed = None
        if journal_dir is not None:
            active_journal_dir = Path(journal_dir)
            if journal_spare_dir is not None:
                credential = find_released_move_credential(
                    journal_spare_dir, journal_dir)
                if credential is not None:
                    active_journal_dir = Path(journal_spare_dir)
            self.journal = JournalStore(active_journal_dir)
            if feed_slots is not None:
                self.feed = FeedStore(active_journal_dir, feed_slots)
                # A crash can leave a change durable in the feed while its key
                # replay record was not yet replaced; restore those records so
                # both sides of every committed change recover together.
                self.feed.reconcile_into(self.journal)
                self.journal.feed = self.feed
        if journal_spare_dir is not None:
            if self.journal is None:
                raise ValueError('--journal-spare requires --journal')
            self.moves = JournalMoveManager(
                self.journal, Path(journal_dir), Path(journal_spare_dir))

        self.survey_dir = Path(survey_dir) if survey_dir else None
        if self.survey_dir is not None:
            self.survey_dir.mkdir(parents=True, exist_ok=True)
            reap_survey_temp_files(self.survey_dir)
        self.heap_trace = bool(os.environ.get(FEED_HEAP_TRACE_ENV))
        if self.heap_trace:
            tracemalloc.start()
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

    # --------------------------------------------------------------- survey
    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        server = self.server

        if parsed.path == '/survey':
            if server.survey_dir is None:
                # Without --survey-tmp the original unimplemented-method
                # behavior is preserved.
                self._drain_request_body()
                self.send_error(501)
                return
            self._handle_survey_post(parsed)
            return

        release_match = re.fullmatch(
            r'/journal-moves/([^/]+)/release', parsed.path)
        if release_match is not None:
            self._drain_request_body()
            self._handle_move_release(
                urllib.parse.unquote(release_match.group(1)))
            return

        # The gateway has no other POST endpoint; keep the connection sane and
        # answer with the existing 501 shape.
        self._drain_request_body()
        self.send_error(501)

    def _survey_reject(self, status, code):
        """Reject a whole package without delivering reads or sampling."""
        self._send_json(status, {'error': code})

    def _read_survey_body(self):
        """Stream the request body to a temporary file inside ``DIR``.

        Returns ``(handle, temp_path)``. The body is never held in the Python
        heap; ``Content-Length`` is the only framing and any redundant header
        is rejected as ``survey_length``.
        """
        length_headers = self.headers.get_all('Content-Length')
        if not length_headers:
            raise SurveyError(400, 'survey_length')
        if len(length_headers) > 1:
            # Duplicate Content-Length is ambiguous framing.
            raise SurveyError(400, 'survey_length')
        try:
            body_length = _parse_content_length(length_headers[0].strip())
        except SurveyError:
            raise
        if body_length > SURVEY_MAX_BODY:
            # The caller declared more than the limit; do not consume the body.
            raise SurveyError(413, 'survey_too_large')

        fd, temp_path = tempfile.mkstemp(
            prefix=SURVEY_TEMP_PREFIX, suffix='.bin', dir=str(self.server.survey_dir))
        handle = os.fdopen(fd, 'wb')
        try:
            written = 0
            while written < body_length:
                chunk = self.rfile.read(min(body_length - written, SURVEY_READ_CHUNK))
                if not chunk:
                    # A truncated transport body is a frame error, not a
                    # length error: the header itself was well-formed.
                    raise SurveyError(422, 'survey_frame')
                written += len(chunk)
                handle.write(chunk)
            handle.close()
        except BaseException:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        return temp_path

    def _handle_survey_post(self, parsed):
        temp_path = None
        body_consumed = False
        response_started = False
        try:
            onsite_keys = survey_query_onsite(parsed.query)
            # The entry revision is fixed before the (possibly slow) body read.
            entry_state = self.server.state
            entry_profile = entry_state.profile
            temp_path = self._read_survey_body()
            body_consumed = True
            with open(temp_path, 'rb') as handle:
                descriptors = parse_survey_frame(handle)
                segments, _ = classify_survey(handle, descriptors)

            onsite_key = choose_onsite(onsite_keys, segments)
            onsite = None
            if onsite_key is not None:
                # Exactly one re-read consumes this opportunity; a failure is
                # recorded like an ordinary probe result.
                status, payload = self._sample_onsite(entry_profile, entry_state, onsite_key)
                onsite = {'key': onsite_key, 'status': status, 'result': payload}

            ordered = [segments[key] for key in sorted(segments)]
            header = {
                'segments': [
                    {'key': segment.key, 'state': segment.state, 'bytes': segment.bytes}
                    for segment in ordered
                ],
                'onsite': onsite,
            }
            header_bytes = (json.dumps(header, separators=(',', ':'), ensure_ascii=False)
                            + '\n').encode('utf-8')

            self.send_response(200)
            response_started = True
            self.send_header('Content-Type', 'application/x-ndjson; charset=utf-8')
            self.send_header('Content-Length', str(
                len(header_bytes) + sum(s.plain_len for s in ordered if s.state == 'ok')))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(header_bytes)
                with open(temp_path, 'rb') as handle:
                    write_survey_plaintexts(handle, ordered, self.wfile)
        except SurveyError as error:
            if not body_consumed:
                # The request body was not fully read; the connection framing
                # is now unusable, so do not reuse it.
                self.close_connection = True
            if not response_started:
                self._survey_reject(error.status, error.code)
        except Exception:  # noqa: BLE001 - never leak a broken survey handler
            self.close_connection = True
            if not response_started:
                self._survey_reject(500, 'survey_failed')
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def _sample_onsite(self, profile, state, key):
        """One onsite re-read with ordinary probe timing and error shapes."""
        if not profile.has_sampler:
            return 409, {
                'pid': os.getpid(),
                'revision': profile.revision,
                'error': 'sampler_required',
            }
        return self._sample_once(profile, state, key)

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

        if path == '/probe-feed':
            self._handle_feed_page(parsed)
            return

        if path == '/probe-feed/export':
            self._handle_feed_export(parsed)
            return

        if path.startswith('/snapshots/'):
            self._handle_snapshot_get(parsed)
            return

        move_match = re.fullmatch(r'/journal-moves/([^/]+)', path)
        if move_match is not None:
            self._handle_move_get(urllib.parse.unquote(move_match.group(1)))
            return

        match = re.fullmatch(r'/checks/([^/]+)', path)
        if match is not None:
            self._handle_check_get(parsed, urllib.parse.unquote(match.group(1)))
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

        if kind == 'feed_full':
            self._send_journal_error(507, 'feed_full', profile)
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
        feed = server.feed
        # With the change feed enabled, admit already reserved a commit slot;
        # exactly one of commit/abandon consumes it below.
        reserved = feed is not None
        try:
            if not profile.has_sampler:
                status = 409
                payload = {
                    'pid': os.getpid(),
                    'revision': profile.revision,
                    'error': 'sampler_required',
                }
                raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
                if reserved:
                    feed.abandon()
                    reserved = False
                journal.finish_attempt(key, seq, flight, status, raw)
                self._send_raw(status, raw)
                return

            status, payload = self._sample_once(profile, state, key)
            if status == 200:
                # The success response keeps every original field and adds seq.
                payload['seq'] = seq
                raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
                # The change record and the replay record commit together,
                # durably, before any 200 is sent.
                if reserved:
                    feed.commit(raw)
                    reserved = False
                journal.persist_key_record(key, raw)
                _maybe_exit_after_commit(key, seq)
            else:
                raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
                if reserved:
                    feed.abandon()
                    reserved = False

            journal.finish_attempt(key, seq, flight, status, raw)
            self._send_raw(status, raw)
        except Exception:  # noqa: BLE001 - disk/unexpected failure must not hang waiters
            if reserved:
                try:
                    feed.abandon()
                except Exception:  # noqa: BLE001
                    pass
                reserved = False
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

    # ---------------------------------------------------------- change feed
    def _handle_feed_page(self, parsed):
        feed = self.server.feed
        if feed is None:
            self.send_error(404)
            return
        after = _feed_cursor_value(parsed, 'after')
        if after is None:
            self._send_json(400, {'error': 'invalid_cursor'})
            return
        status, payload = feed.page(after)
        if status != 200:
            self._send_json(status, payload)
            return
        # Each stored line already is the change object; join them raw.
        self._send_raw(200, b'{"items":[' + b','.join(payload) + b']}')

    def _handle_feed_ack(self, parsed):
        feed = self.server.feed
        if feed is None:
            self.send_error(404)
            return
        through = _feed_cursor_value(parsed, 'through')
        if through is None:
            self._send_json(400, {'error': 'invalid_cursor'})
            return
        status, payload = feed.acknowledge(through)
        self._send_json(status, payload)

    def _handle_feed_export(self, parsed):
        server = self.server
        feed = server.feed
        if feed is None:
            self.send_error(404)
            return
        after = _feed_cursor_value(parsed, 'after')
        if after is None:
            self._send_json(400, {'error': 'invalid_cursor'})
            return
        status, payload = feed.begin_export(after)
        if status != 200:
            self._send_json(status, payload)
            return
        fd, start, total = payload
        # The interval is fixed; stream it from the private descriptor in
        # bounded chunks so the Python heap stays flat regardless of size.
        trace_heap = server.heap_trace
        if trace_heap:
            baseline, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'application/x-ndjson; charset=utf-8')
            self.send_header('Content-Length', str(total))
            self.end_headers()
            if self.command != 'HEAD':
                offset = start
                remaining = total
                while remaining > 0:
                    chunk = os.pread(fd, min(FEED_STREAM_CHUNK, remaining), offset)
                    if not chunk:
                        break
                    offset += len(chunk)
                    remaining -= len(chunk)
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            # The archiver went away; the slot frees below so a later export
            # may start. Nothing is logged for a routine disconnect.
            self.close_connection = True
        finally:
            if trace_heap:
                _, peak = tracemalloc.get_traced_memory()
                print(json.dumps({'feed_export_heap': {
                    'baseline': baseline,
                    'peak': peak,
                    'delta': peak - baseline,
                }}, separators=(',', ':')), flush=True)
            os.close(fd)
            feed.end_export()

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

    # ---------------------------------------------------------- journal moves
    def _handle_move_put(self, move_id):
        if not KEY_PATTERN.fullmatch(move_id):
            self._send_json(400, {'error': 'invalid_move'})
            return
        moves = self.server.moves
        if moves is None:
            self._send_json(404, {'error': 'move_not_found'})
            return
        try:
            status, payload = moves.put(move_id)
        except OSError:
            self._send_json(500, {'error': 'move_error'})
            return
        self._send_json(status, payload)

    def _handle_move_get(self, move_id):
        if not KEY_PATTERN.fullmatch(move_id):
            self._send_json(400, {'error': 'invalid_move'})
            return
        moves = self.server.moves
        if moves is None:
            self._send_json(404, {'error': 'move_not_found'})
            return
        status, payload = moves.get(move_id)
        self._send_json(status, payload)

    def _handle_move_release(self, move_id):
        if not KEY_PATTERN.fullmatch(move_id):
            self._send_json(400, {'error': 'invalid_move'})
            return
        moves = self.server.moves
        if moves is None:
            self._send_json(404, {'error': 'move_not_found'})
            return
        status, payload = moves.release(move_id)
        self._send_json(status, payload)

    # --------------------------------------------------------------- checks
    @staticmethod
    def _check_put_query(parsed):
        """Return the single ``key`` query value or a sentinel.

        The key is mandatory and must appear exactly once; a missing or
        repeated parameter is an invalid parameter (400).
        """
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        key_values = [value for name, value in pairs if name == 'key']
        if len(key_values) != 1:
            return None
        key = key_values[0]
        if not KEY_PATTERN.fullmatch(key):
            return None
        return key

    def _handle_check_put(self, parsed, check_id):
        if not KEY_PATTERN.fullmatch(check_id):
            self._send_json(400, {'error': 'invalid_check'})
            return
        key = self._check_put_query(parsed)
        if key is None:
            self._send_json(400, {'error': 'invalid_key'})
            return
        # The entry snapshot fixes the sampler used for the whole check.
        entry_state = self.server.state
        status, payload = self.server.checks.put(check_id, key, entry_state)
        self._send_json(status, payload)

    def _handle_check_get(self, parsed, check_id):
        if not KEY_PATTERN.fullmatch(check_id):
            self._send_json(400, {'error': 'invalid_check'})
            return
        status, payload = self.server.checks.get(check_id)
        self._send_json(status, payload)

    def _handle_check_delete(self, parsed, check_id):
        if not KEY_PATTERN.fullmatch(check_id):
            self._send_json(400, {'error': 'invalid_check'})
            return
        status, payload = self.server.checks.delete(check_id)
        self._send_json(status, payload)

    def do_PUT(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == '/probe-feed/ack':
            self._drain_request_body()
            self._handle_feed_ack(parsed)
            return
        move_match = re.fullmatch(r'/journal-moves/([^/]+)', parsed.path)
        if move_match is not None:
            self._drain_request_body()
            self._handle_move_put(urllib.parse.unquote(move_match.group(1)))
            return
        check_match = re.fullmatch(r'/checks/([^/]+)', parsed.path)
        if check_match is not None:
            self._drain_request_body()
            self._handle_check_put(parsed, urllib.parse.unquote(check_match.group(1)))
            return
        self._drain_request_body()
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
        parsed = urllib.parse.urlsplit(self.path)
        check_match = re.fullmatch(r'/checks/([^/]+)', parsed.path)
        if check_match is not None:
            self._drain_request_body()
            self._handle_check_delete(parsed, urllib.parse.unquote(check_match.group(1)))
            return
        self._drain_request_body()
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
    parser.add_argument(
        '--journal-spare', default=None, type=Path,
        help='empty pre-created spare directory for an online journal move; '
             'enables PUT/GET /journal-moves/<id> and POST .../release')
    parser.add_argument(
        '--survey-tmp', default=None, type=Path,
        help='directory for offline survey package temporary data (enables POST /survey)')
    parser.add_argument(
        '--feed-slots', default=None, type=int, metavar='N',
        help='enable the durable probe change feed with N unacked slots '
             '(1-4096); requires --journal, incompatible with --journal-spare')
    args = parser.parse_args()
    if args.journal_spare is not None and args.journal is None:
        parser.error('--journal-spare requires --journal')
    if args.feed_slots is not None:
        if args.journal is None:
            parser.error('--feed-slots requires --journal')
        if args.journal_spare is not None:
            parser.error('--feed-slots cannot be combined with --journal-spare')
        if not FEED_SLOTS_MIN <= args.feed_slots <= FEED_SLOTS_MAX:
            parser.error('--feed-slots must be between 1 and 4096')
    with Gateway(args.profile, journal_dir=args.journal,
                 journal_spare_dir=args.journal_spare,
                 survey_dir=args.survey_tmp,
                 feed_slots=args.feed_slots) as server:
        def on_reload(*_signum):
            server.request_reload()

        signal.signal(signal.SIGHUP, on_reload)
        print(json.dumps({'pid': os.getpid(), 'port': server.server_port}), flush=True)
        server.timeout = 0.05
        while True:
            server.handle_request()


if __name__ == '__main__':
    main()
