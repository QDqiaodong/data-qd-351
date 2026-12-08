"""A live probe gateway with an atomic in-process profile refresh."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import threading
import time


def load_profile(path):
    with path.open('rb') as source:
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError('profile exceeds 4096 bytes')
    profile = json.loads(raw)
    if not isinstance(profile, dict) or set(profile) != {'revision', 'delay_ms'}:
        raise ValueError('invalid profile fields')
    revision, delay = profile['revision'], profile['delay_ms']
    if type(revision) is not int or revision < 1 or type(delay) is not int or not 0 <= delay <= 1000:
        raise ValueError('invalid revision or delay')
    return revision, delay


class Gateway(ThreadingHTTPServer):
    def __init__(self, profile_path):
        self.profile_path = profile_path
        self.profile = load_profile(profile_path)
        self.reload_status = 'ready'
        self.lock = threading.Lock()
        super().__init__(('127.0.0.1', 0), Handler)

    def reload(self):
        with self.lock:
            try:
                candidate = load_profile(self.profile_path)
                if candidate[0] <= self.profile[0]:
                    raise ValueError('revision must advance')
            except (OSError, ValueError):
                self.reload_status = 'rejected'
            else:
                self.profile = candidate
                self.reload_status = 'applied'


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        with self.server.lock:
            revision, delay = self.server.profile
            reload_status = self.server.reload_status
        if self.path == '/probe':
            time.sleep(delay / 1000)
            data = {'pid': os.getpid(), 'revision': revision, 'probe': 'ready'}
        elif self.path == '/status':
            data = {'pid': os.getpid(), 'revision': revision, 'reload': reload_status}
        else:
            self.send_error(404)
            return
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    args = parser.parse_args()
    with Gateway(args.profile) as server:
        refresh = False

        def on_reload(*_):
            nonlocal refresh
            refresh = True

        signal.signal(signal.SIGHUP, on_reload)
        print(json.dumps({'pid': os.getpid(), 'port': server.server_port}), flush=True)
        server.timeout = 0.05
        while True:
            server.handle_request()
            if refresh:
                refresh = False
                server.reload()


if __name__ == '__main__':
    main()
