from http.client import HTTPConnection
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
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


class GatewayTests(unittest.TestCase):
    def test_refresh_preserves_http_session(self):
        run_scenario(trace=os.environ.get('TRACE_GATEWAY') == '1')


if __name__ == '__main__':
    unittest.main()
