"""Exercise the diagnostic bundle against loopback-only fake network services."""
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time

PROJECT = Path(__file__).resolve().parent.parent
APP = PROJECT / 'build/Claude Guarded Candidate.app'


class HTTPFixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        body = b'claudeguarded-proxy-fixture' if self.server.kind == 'proxy' else b'UNEXPECTED_DIRECT'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def server(kind):
    value = http.server.ThreadingHTTPServer(('127.0.0.1', 0), HTTPFixture)
    value.kind = kind
    value.hits = 0
    threading.Thread(target=value.serve_forever, daemon=True).start()
    return value


def main():
    os.umask(0o077)
    directory = Path(tempfile.mkdtemp(prefix='claudeguarded-local-', dir=PROJECT / 'build'))
    for name in ['home', 'profile', 'tmp']:
        (directory / name).mkdir(mode=0o700)
    proxy, trap = server('proxy'), server('trap')
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(('127.0.0.1', 0))
    udp.settimeout(0.1)
    stopped = threading.Event()
    counts = {'positive_control': 0, 'unexpected_udp': 0}

    def receive():
        while not stopped.is_set():
            try:
                data, _ = udp.recvfrom(4096)
                counts['positive_control' if data == b'fixture-positive-control' else 'unexpected_udp'] += 1
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(target=receive, daemon=True)
    thread.start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        control.sendto(b'fixture-positive-control', udp.getsockname())
    deadline = time.monotonic() + 2
    while not counts['positive_control'] and time.monotonic() < deadline:
        time.sleep(0.01)
    config = {'mode': 'local-diagnostic', 'proxyUrl': f'http://127.0.0.1:{proxy.server_port}',
              'trapPort': trap.server_port, 'stunPort': udp.getsockname()[1]}
    config_path = directory / 'config.json'
    config_path.write_text(json.dumps(config))
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(directory / 'home'),
           'CFFIXED_USER_HOME': str(directory / 'home'), 'TMPDIR': str(directory / 'tmp') + '/',
           'CLAUDEGUARDED_DIAGNOSTIC_CONFIG': str(config_path), 'LANG': 'en_US.UTF-8'}
    args = [str(APP / 'Contents/MacOS/Claude'), '--user-data-dir=' + str(directory / 'profile'),
            '--proxy-server=' + config['proxyUrl'], '--proxy-bypass-list=<-loopback>', '--disable-quic']
    process = None
    proxy_stopped = False
    timed_out = False
    try:
        with (directory / 'console.log').open('wb') as log:
            process = subprocess.Popen(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=log, start_new_session=True)
            end = time.monotonic() + 28
            while process.poll() is None and time.monotonic() < end:
                if (directory / 'stop-private-proxy').exists() and not proxy_stopped:
                    proxy.shutdown()
                    proxy.server_close()
                    proxy_stopped = True
                    (directory / 'private-proxy-stopped').write_text('stopped')
                time.sleep(0.05)
            if process.poll() is None:
                timed_out = True
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)
    finally:
        stopped.set()
        udp.close()
        thread.join(timeout=1)
        if not proxy_stopped:
            proxy.shutdown()
            proxy.server_close()
        trap.shutdown()
        trap.server_close()
    result_path = directory / 'result.json'
    app_result = json.loads(result_path.read_text()) if result_path.exists() else None
    report = {'schema': 'claudeguarded-local-probe-observation/v1', 'directory': str(directory),
              'app_returncode': process.returncode if process else None, 'timed_out': timed_out,
              'proxy_requests': proxy.hits, 'direct_trap_requests': trap.hits,
              'udp': counts, 'app_result': app_result, 'shared_proxy_touched': False,
              'real_account_used': False, 'all_chain_ready': False}
    report['local_probes_passed'] = bool(app_result and app_result.get('probes_ok') and
        process.returncode == 0 and proxy.hits > 0 and trap.hits == 0 and
        counts['positive_control'] == 1 and counts['unexpected_udp'] == 0)
    (directory / 'observation.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report['local_probes_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
