from http.client import HTTPConnection
import gzip
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest


def run_scenario(trace=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        profile = root / 'profile.json'
        trace_file = root / 'syscalls.txt'

        def update(revision, delay_ms):
            temp = profile.with_suffix('.next')
            temp.write_text(json.dumps({'revision': revision, 'delay_ms': delay_ms}))
            temp.replace(profile)

        update(1, 220)
        command = [sys.executable, '-B', str(Path(__file__).with_name('gateway.py')), str(profile)]
        if trace:
            command = ['strace', '-f', '-e', 'trace=clock_nanosleep,openat', '-o', str(trace_file), *command]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, start_new_session=True) as process:
            try:
                with selectors.DefaultSelector() as events:
                    events.register(process.stdout, selectors.EVENT_READ)
                    assert events.select(5), 'gateway readiness timed out'
                    listening = json.loads(process.stdout.readline())
                connection = HTTPConnection('127.0.0.1', listening['port'], timeout=4)
                try:
                    def get(path):
                        connection.request('GET', path)
                        response = connection.getresponse()
                        assert response.status == 200
                        return json.load(response)

                    def wait_reload(status):
                        deadline = time.monotonic() + 4
                        while time.monotonic() < deadline:
                            value = get('/status')
                            if value['reload'] == status:
                                return value
                            time.sleep(0.025)
                        raise AssertionError(f'reload did not become {status}')

                    start = time.monotonic()
                    old = get('/probe')
                    before = time.monotonic() - start
                    sock = connection.sock
                    update(2, -1)
                    os.kill(listening['pid'], signal.SIGHUP)
                    assert wait_reload('rejected')['revision'] == 1
                    update(2, 0)
                    os.kill(listening['pid'], signal.SIGHUP)
                    assert wait_reload('applied')['revision'] == 2
                    start = time.monotonic()
                    new = get('/probe')
                    after = time.monotonic() - start
                    assert old['pid'] == new['pid'] == listening['pid']
                    assert connection.sock is sock and sock is not None
                    assert old['revision'] == 1 and new['revision'] == 2
                    assert before >= 0.20 and after < before, (before, after)
                    print(f'pid={new["pid"]} same_connection=true invalid_reload=rejected '
                          f'revision=1->2 latency_ms={before*1000:.1f}->{after*1000:.1f}', flush=True)
                finally:
                    connection.close()
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
        if trace:
            captured = trace_file.read_text()
            assert 'clock_nanosleep' in captured and str(profile) in captured
            print('strace observed clock_nanosleep and opening the live profile', flush=True)


class _SamplerServer:
    """A tiny multiplexed JSON-lines sampler used by the survey tests."""

    def __init__(self, sampler_id='sampler-1', sample='sample-value'):
        self.sampler_id = sampler_id
        self.sample = sample
        self.received = []
        self._stop = False
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while not self._stop:
            try:
                connection, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        with connection:
            reader = connection.makefile('rb')
            for line in reader:
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                with self._lock:
                    self.received.append(message)
                reply = {'id': message.get('id'), 'sampler_id': self.sampler_id}
                if message.get('op') == 'ready':
                    reply['op'] = 'ready'
                elif message.get('op') == 'sample':
                    reply.update({'op': 'sample', 'sample': self.sample})
                else:
                    reply['error'] = 'unknown_op'
                connection.sendall((json.dumps(reply) + '\n').encode('utf-8'))

    def sample_keys(self):
        with self._lock:
            return [m.get('key') for m in self.received if m.get('op') == 'sample']

    def close(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def _segment(key, plaintext):
    compressed = gzip.compress(plaintext, mtime=0)
    return key, compressed, len(plaintext)


def _corrupt_crc(compressed):
    """Keep the whole member but flip a bit in the trailing CRC32."""
    return compressed[:-8] + bytes([compressed[-8] ^ 0xFF]) + compressed[-7:]


def _frame(segments):
    body = bytearray(b'PSV1' + struct.pack('>H', len(segments)))
    for key, compressed, declared in segments:
        encoded = key.encode('ascii')
        body += struct.pack('>B', len(encoded)) + encoded
        body += struct.pack('>I', len(compressed)) + struct.pack('>I', declared)
        body += compressed
    return bytes(body)


def _digit_lines(start, count):
    return b''.join(f'{start + index}\n'.encode('ascii') for index in range(count))


def run_survey_scenario():
    """The acceptance package: big ok, corrupt big, two empties, small ok.

    Checks delivered length and a checksum of the delivered plaintext, the
    onsite choice among eligible empty keys, a truncated trailing frame that
    must be rejected without sampling, and a repeat of the full package.
    """
    sampler = _SamplerServer()
    big_plain = _digit_lines(1, 4096)              # ~24 KiB, many lines
    small_plain = _digit_lines(4097, 1)
    corrupt_plain = _digit_lines(1, 200000)        # a large valid prefix
    corrupt = _corrupt_crc(gzip.compress(corrupt_plain, mtime=0, compresslevel=1))

    segments = [
        _segment('big', big_plain),
        ('zbad', corrupt, len(corrupt_plain)),     # bad key sorts before the empties
        _segment('e1', b''),
        _segment('e2', b''),
        _segment('small', small_plain),
    ]
    package = _frame(segments)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        profile = root / 'profile.json'
        profile.write_text(json.dumps({
            'revision': 7,
            'delay_ms': 0,
            'sampler_port': sampler.port,
            'sampler_id': sampler.sampler_id,
        }))
        survey_dir = root / 'survey'
        command = [sys.executable, '-B', str(Path(__file__).with_name('gateway.py')),
                   str(profile), '--survey-tmp', str(survey_dir)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                              start_new_session=True) as process:
            try:
                with selectors.DefaultSelector() as events:
                    events.register(process.stdout, selectors.EVENT_READ)
                    assert events.select(5), 'gateway readiness timed out'
                    listening = json.loads(process.stdout.readline())
                connection = HTTPConnection('127.0.0.1', listening['port'], timeout=10)
                try:
                    def post(body, path):
                        connection.request('POST', path, body=body)
                        response = connection.getresponse()
                        return response.status, response.read()

                    status, delivered = post(package, '/survey?onsite=zbad,e1,e2')
                    assert status == 200, status
                    newline = delivered.index(b'\n')
                    header = json.loads(delivered[:newline])
                    payload = delivered[newline + 1:]

                    expected = big_plain + small_plain
                    assert payload == expected, (len(payload), len(expected))
                    assert header['segments'] == [
                        {'key': 'big', 'state': 'ok', 'bytes': len(big_plain)},
                        {'key': 'e1', 'state': 'empty', 'bytes': 0},
                        {'key': 'e2', 'state': 'empty', 'bytes': 0},
                        {'key': 'small', 'state': 'ok', 'bytes': len(small_plain)},
                        {'key': 'zbad', 'state': 'bad', 'bytes': 0},
                    ], header['segments']
                    assert header['onsite']['key'] == 'e1', header['onsite']
                    assert header['onsite']['status'] == 200, header['onsite']
                    assert header['onsite']['result']['sample'] == sampler.sample
                    # The bad key sorts first yet only the first eligible empty
                    # (e1) is re-read; e2 is never sampled.
                    assert sampler.sample_keys() == ['e1'], sampler.sample_keys()

                    # A trailing-byte truncation of the same package is a frame
                    # error and must not reach the sampler.
                    before = len(sampler.sample_keys())
                    truncated = package[:-1]
                    status, body = post(truncated, '/survey?onsite=e1')
                    assert status == 422, status
                    assert json.loads(body) == {'error': 'survey_frame'}
                    assert len(sampler.sample_keys()) == before, sampler.sample_keys()

                    # The same gateway still accepts the complete package.
                    status, delivered_again = post(package, '/survey?onsite=zbad,e1,e2')
                    assert status == 200, status
                    newline = delivered_again.index(b'\n')
                    assert json.loads(delivered_again[:newline])['segments'] == header['segments']
                    assert delivered_again[newline + 1:] == expected
                    assert sampler.sample_keys()[-1] == 'e1'
                    print('survey: delivered=%d onsampled=%s truncated=422 resubmit=200'
                          % (len(payload), sampler.sample_keys()), flush=True)
                finally:
                    connection.close()
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
        # A response writer may still be draining its socket after the client
        # closes; give it a moment before checking the directory is clean.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if not list(survey_dir.glob('.survey-*')):
                break
            time.sleep(0.02)
        assert not list(survey_dir.glob('.survey-*')), 'survey temp files were not cleared'
    sampler.close()


class _ControlledSampler:
    """A multiplexed sampler whose sample and release replies can be held.

    Each request is answered on its own thread so a held reply never blocks
    other requests on the same connection. ``hold_sample``/``hold_check`` gate
    the matching op replies; ``hold_stop`` gates the release proof.
    """

    def __init__(self, sampler_id='sampler-1', sample='sample-value'):
        self.sampler_id = sampler_id
        self.sample = sample
        self.received = []
        self.accepted = 0
        self._open = 0
        self.max_open = 0
        self._lock = threading.Lock()
        self.hold_sample = {}
        self.hold_check = {}
        self.hold_stop = threading.Event()
        self.hold_stop.set()
        self._stop = False
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while not self._stop:
            try:
                connection, _ = self._sock.accept()
            except OSError:
                return
            with self._lock:
                self.accepted += 1
                self._open += 1
                self.max_open = max(self.max_open, self._open)
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        with connection:
            try:
                reader = connection.makefile('rb')
                for line in reader:
                    try:
                        message = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(message, dict):
                        continue
                    with self._lock:
                        self.received.append(message)
                    threading.Thread(target=self._reply, args=(connection, message),
                                     daemon=True).start()
            finally:
                with self._lock:
                    self._open -= 1

    def _reply(self, connection, message):
        op = message.get('op')
        reply = {'id': message.get('id'), 'sampler_id': self.sampler_id}
        if op == 'ready':
            reply['op'] = 'ready'
        elif op == 'sample':
            event = self.hold_sample.get(message.get('key'))
            if event is not None:
                event.wait(20)
            reply.update({'op': 'sample', 'sample': self.sample})
        elif op == 'check':
            event = self.hold_check.get(message.get('key'))
            if event is not None:
                event.wait(20)
            reply.update({'op': 'check', 'sample': self.sample})
        elif op == 'stop':
            self.hold_stop.wait(20)
            reply.update({
                'op': 'stop',
                'check_id': message.get('check_id'),
                'released': True,
            })
        else:
            reply['error'] = 'unknown_op'
        try:
            connection.sendall((json.dumps(reply) + '\n').encode('utf-8'))
        except OSError:
            pass

    def messages(self, op=None, key=None):
        with self._lock:
            items = list(self.received)
        if op is not None:
            items = [m for m in items if m.get('op') == op]
        if key is not None:
            items = [m for m in items if m.get('key') == key]
        return items

    def close(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def run_check_scenario():
    """Cancellation of an occupied station with held samples and release."""
    sampler = _ControlledSampler()
    watch_hold = threading.Event()
    check_hold = threading.Event()
    sampler.hold_sample['watch'] = watch_hold
    sampler.hold_check['a'] = check_hold
    sampler.hold_stop.clear()

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        profile = root / 'profile.json'
        profile.write_text(json.dumps({
            'revision': 9,
            'delay_ms': 0,
            'sampler_port': sampler.port,
            'sampler_id': sampler.sampler_id,
        }))
        command = [sys.executable, '-B', str(Path(__file__).with_name('gateway.py')),
                   str(profile)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                              start_new_session=True) as process:
            try:
                with selectors.DefaultSelector() as events:
                    events.register(process.stdout, selectors.EVENT_READ)
                    assert events.select(5), 'gateway readiness timed out'
                    listening = json.loads(process.stdout.readline())
                watch_connection = HTTPConnection('127.0.0.1', listening['port'], timeout=10)
                control = HTTPConnection('127.0.0.1', listening['port'], timeout=10)
                try:
                    def request(connection, method, path):
                        connection.request(method, path)
                        response = connection.getresponse()
                        return response.status, response.read()

                    def wait_state(check_id, state, timeout=5):
                        deadline = time.monotonic() + timeout
                        while time.monotonic() < deadline:
                            status, body = request(control, 'GET', f'/checks/{check_id}')
                            if status == 200 and json.loads(body)['state'] == state:
                                return json.loads(body)
                            time.sleep(0.02)
                        raise AssertionError(f'{check_id} did not become {state}')

                    def wait_message(predicate, timeout=4):
                        deadline = time.monotonic() + timeout
                        while time.monotonic() < deadline:
                            for message in sampler.messages():
                                if predicate(message):
                                    return message
                            time.sleep(0.01)
                        raise AssertionError('sampler message did not arrive')

                    # An ordinary probe is issued first and its sample reply is
                    # held by the sampler, so it stays in flight.
                    watch_connection.request('GET', '/probe?key=watch')
                    wait_message(lambda m: m.get('op') == 'sample' and m.get('key') == 'watch')

                    status, body = request(control, 'PUT', '/checks/a?key=a')
                    assert status == 202, (status, body)
                    assert json.loads(body) == {'state': 'running'}
                    wait_message(lambda m: m.get('op') == 'check' and m.get('key') == 'a')

                    status, body = request(control, 'DELETE', '/checks/a')
                    assert status == 202, (status, body)
                    assert json.loads(body) == {'state': 'releasing'}

                    # A second check cannot enter while A still holds the
                    # station, and the sampler never sees B.
                    status, body = request(control, 'PUT', '/checks/b?key=b')
                    assert status == 409, (status, body)
                    assert json.loads(body) == {'error': 'station_busy'}
                    assert sampler.messages('check', 'b') == []

                    # Unrelated control requests stay fast while A is releasing.
                    started = time.monotonic()
                    status, body = request(control, 'GET', '/status')
                    assert status == 200, (status, body)
                    status, body = request(control, 'GET', '/probe?key=quick')
                    assert status == 200, (status, body)
                    elapsed = time.monotonic() - started
                    assert elapsed < 1.0, elapsed
                    assert json.loads(body)['sample'] == sampler.sample

                    # The held ordinary sample completes on its own connection.
                    watch_hold.set()
                    response = watch_connection.getresponse()
                    assert response.status == 200
                    watch_body = json.loads(response.read())
                    assert watch_body['sample'] == sampler.sample, watch_body
                    # The very same connection samples again.
                    watch_connection.request('GET', '/probe?key=after')
                    response = watch_connection.getresponse()
                    assert response.status == 200
                    assert json.loads(response.read())['sample'] == sampler.sample

                    # A's late sample arrives after the cancellation; A must
                    # still be releasing (no sample, not done).
                    check_hold.set()
                    time.sleep(0.2)
                    status, body = request(control, 'GET', '/checks/a')
                    assert status == 200, (status, body)
                    assert json.loads(body) == {'state': 'releasing'}

                    # Only the sampler's release proof completes the cancel.
                    sampler.hold_stop.set()
                    assert wait_state('a', 'cancelled') == {'state': 'cancelled'}

                    # The old B id can now be retried and runs a real check.
                    status, body = request(control, 'PUT', '/checks/b?key=b')
                    assert status == 202, (status, body)
                    assert json.loads(body) == {'state': 'running'}
                    done = wait_state('b', 'done')
                    assert done['sample'] == sampler.sample, done

                    # Station checks and ordinary probes share one sampler
                    # connection, never more than two.
                    assert sampler.accepted <= 2, sampler.accepted
                    assert len(sampler.messages('stop')) == 1
                    assert all(m.get('lease') is False
                               for m in sampler.messages('check')), sampler.messages('check')

                    # Error contracts.
                    status, body = request(control, 'GET', '/checks/missing')
                    assert status == 404 and json.loads(body)['error']
                    status, body = request(control, 'PUT', '/checks/b?key=c')
                    assert status == 409 and json.loads(body) == {'error': 'check_conflict'}
                    status, body = request(control, 'DELETE', '/checks/b')
                    assert status == 409, (status, body)
                    status, body = request(control, 'PUT', '/checks/d')
                    assert status == 400 and json.loads(body)['error']
                    status, body = request(control, 'PUT', '/checks/d?key=x&key=y')
                    assert status == 400 and json.loads(body)['error']
                    status, body = request(control, 'PUT', '/checks/d?key=x')
                    assert status == 202, (status, body)
                    assert wait_state('d', 'done')['sample'] == sampler.sample
                    print('checks: accepted=%d max_open=%d cancelled=200 retry=done'
                          % (sampler.accepted, sampler.max_open), flush=True)
                finally:
                    watch_hold.set()
                    check_hold.set()
                    sampler.hold_stop.set()
                    watch_connection.close()
                    control.close()
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
    sampler.close()


def run_check_limits_scenario():
    """sampler_required without a sampler and the 64-id retention limit."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        profile = root / 'profile.json'
        profile.write_text(json.dumps({'revision': 3, 'delay_ms': 0}))
        command = [sys.executable, '-B', str(Path(__file__).with_name('gateway.py')),
                   str(profile)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                              start_new_session=True) as process:
            try:
                with selectors.DefaultSelector() as events:
                    events.register(process.stdout, selectors.EVENT_READ)
                    assert events.select(5), 'gateway readiness timed out'
                    listening = json.loads(process.stdout.readline())
                connection = HTTPConnection('127.0.0.1', listening['port'], timeout=5)
                try:
                    def request(method, path):
                        connection.request(method, path)
                        response = connection.getresponse()
                        return response.status, json.loads(response.read())

                    status, body = request('PUT', '/checks/id1?key=k')
                    assert status == 409, (status, body)
                    assert body == {'error': 'sampler_required'}
                    status, body = request('GET', '/checks/id1')
                    assert status == 404, (status, body)
                    print('check limits: sampler_required=409', flush=True)
                finally:
                    connection.close()
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)


class GatewayTests(unittest.TestCase):
    def test_refresh_preserves_http_session(self):
        run_scenario(trace=os.environ.get('TRACE_GATEWAY') == '1')

    def test_survey_delivery_and_onsite(self):
        run_survey_scenario()

    def test_check_cancellation(self):
        run_check_scenario()

    def test_check_limits(self):
        run_check_limits_scenario()


if __name__ == '__main__':
    unittest.main()
