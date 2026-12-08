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
        assert not list(survey_dir.glob('.survey-*')), 'survey temp files were not cleared'
    sampler.close()


class GatewayTests(unittest.TestCase):
    def test_refresh_preserves_http_session(self):
        run_scenario(trace=os.environ.get('TRACE_GATEWAY') == '1')

    def test_survey_delivery_and_onsite(self):
        run_survey_scenario()


if __name__ == '__main__':
    unittest.main()
