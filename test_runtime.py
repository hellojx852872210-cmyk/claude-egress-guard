import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import controller
import core
from relay import Relay


class Echo(socketserver.StreamRequestHandler):
    rbufsize = 0  # keep bytes sent with the headers in the socket for the echo loop

    def handle(self):
        header = b''
        while not header.endswith(b'\r\n\r\n'):
            line = self.rfile.readline(4096)
            if not line:
                return
            header += line
        self.server.headers.append(header)
        self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
        while data := self.connection.recv(4096):
            self.connection.sendall(data)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.upstream = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo)
        self.upstream.daemon_threads = True
        self.upstream.headers = []
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.events = []
        self.relay = Relay(lambda *a: self.events.append(a), self.upstream.server_address)
        self.relay.start()

    def tearDown(self):
        self.relay.stop()
        self.upstream.shutdown()
        self.upstream.server_close()

    def connect(self, target):
        client = socket.create_connection(self.relay.server_address, timeout=2)
        client.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: test-only-secret\r\n\r\n'.encode())
        response = client.recv(4096)
        return client, response

    def test_blocked_domain_never_reaches_upstream(self):
        client, response = self.connect('192.0.2.10:443')
        client.close()
        self.assertIn(b'403', response)
        self.assertEqual(self.upstream.headers, [])

    def test_opaque_tunnel_strips_proxy_credentials_and_closes(self):
        client, response = self.connect('claude.ai:443')
        self.assertIn(b'200', response)
        client.sendall(b'opaque-test-payload')
        self.assertEqual(client.recv(100), b'opaque-test-payload')
        self.assertNotIn(b'test-only-secret', self.upstream.headers[0])
        self.relay.drop_connections()
        self.assertEqual(client.recv(100), b'')
        client.close()

    def test_upstream_connect_keeps_client_http_version(self):
        # macOS /usr/bin/nc (ssh ProxyCommand) sends HTTP/1.0 and only accepts a
        # 1.0 reply; the upstream answers in the version it was asked in.
        client = socket.create_connection(self.relay.server_address, timeout=2)
        client.sendall(b'CONNECT github.com:22 HTTP/1.0\r\n\r\n')
        client.recv(4096)
        client.close()
        time.sleep(0.2)
        self.assertTrue(self.upstream.headers[-1].startswith(b'CONNECT github.com:22 HTTP/1.0\r\n'),
                        self.upstream.headers[-1])

    def plain_http(self, raw, until):
        client = socket.create_connection(self.relay.server_address, timeout=3)
        client.sendall(raw)
        received, deadline = b'', time.time() + 3
        while time.time() < deadline:
            try:
                chunk = client.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            received += chunk
            if received.endswith(until):
                break
        client.close()
        return received

    def test_plain_http_goes_through_a_pinned_tunnel(self):
        # The upstream (mihomo) routes plain proxy requests by the Host header, so the
        # relay first CONNECTs to the validated target and then sends origin-form.
        echoed = self.plain_http(b'POST http://example.com/form?q=1 HTTP/1.1\r\nHost: example.com\r\n'
                                 b'Proxy-Authorization: test-only-secret\r\nConnection: keep-alive\r\n'
                                 b'Content-Length: 11\r\n\r\nhello=world', b'hello=world')
        self.assertTrue(self.upstream.headers[-1].startswith(b'CONNECT example.com:80 HTTP/1.1\r\n'))
        request = echoed.split(b'Connection established\r\n\r\n', 1)[-1]
        self.assertTrue(request.startswith(b'POST /form?q=1 HTTP/1.1\r\n'), echoed)
        self.assertIn(b'Host: example.com\r\n', request)
        self.assertIn(b'Connection: close\r\n', request)
        self.assertNotIn(b'test-only-secret', request)
        self.assertNotIn(b'keep-alive', request)
        self.assertTrue(request.endswith(b'hello=world'))  # body sent with the headers is not lost

    def test_plain_http_host_header_cannot_redirect_the_target(self):
        echoed = self.plain_http(b'GET http://example.com/ HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n'
                                 b'host: 192.168.1.1\r\n\r\n', b'Connection: close\r\n\r\n')
        self.assertTrue(self.upstream.headers[-1].startswith(b'CONNECT example.com:80 '))
        request = echoed.split(b'Connection established\r\n\r\n', 1)[-1]
        self.assertIn(b'Host: example.com\r\n', request)
        self.assertNotIn(b'127.0.0.1', request)
        self.assertNotIn(b'192.168.1.1', request)

    def test_slow_header_drip_is_cut_at_the_deadline(self):
        import relay as relay_module
        with patch.object(relay_module, 'HEADER_DEADLINE', 1.0):
            client = socket.create_connection(self.relay.server_address, timeout=5)
            client.settimeout(0.05)
            started, closed = time.monotonic(), False
            client.sendall(b'CONNECT example.com:443 HTTP/1.1\r\n')
            while time.monotonic() - started < 4 and not closed:
                try:
                    client.sendall(b'X')  # drip one header byte at a time
                    closed = client.recv(16) == b''
                except socket.timeout:
                    time.sleep(0.15)
                except OSError:
                    closed = True
            client.close()
        self.assertTrue(closed)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(self.upstream.headers, [])

    def test_relay_holds_many_tunnels_and_reports_saturation(self):
        import relay as relay_module
        clients = []
        try:
            for _ in range(100):  # the old cap was 64
                client, response = self.connect('example.com:443')
                self.assertIn(b'200', response)
                clients.append(client)
        finally:
            for client in clients:
                client.close()
        events = []
        with patch.object(relay_module, 'MAX_CONNECTIONS', 2):
            small = Relay(lambda *a: events.append(a), self.upstream.server_address)
        small.start()
        held = []
        try:
            for _ in range(2):
                client = socket.create_connection(small.server_address, timeout=3)
                client.sendall(b'CONNECT example.com:443 HTTP/1.1\r\n\r\n')
                client.recv(100)
                held.append(client)
            extra = socket.create_connection(small.server_address, timeout=3)
            self.assertIn(b'503', extra.recv(100))
            extra.close()
        finally:
            for client in held:
                client.close()
            small.stop()
        self.assertIn(('saturated', ''), events)

    def test_pause_cuts_tunnels_and_refuses_until_resumed(self):
        client, response = self.connect('example.com:443')
        self.assertIn(b'200', response)
        self.relay.pause()
        client.settimeout(2)
        try:
            cut = client.recv(16) == b''
        except OSError:
            cut = True
        client.close()
        self.assertTrue(cut)  # existing tunnel is gone
        refused, response = self.connect('example.com:443')
        refused.close()
        self.assertIn(b'503 Egress paused', response)
        self.relay.resume()
        again, response = self.connect('example.com:443')
        again.close()
        self.assertIn(b'200', response)

    def test_truncated_header_line_is_refused(self):
        client = socket.create_connection(self.relay.server_address, timeout=3)
        client.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nX-Long: ' + b'a' * 9000 + b'\r\n\r\n')
        try:
            client.recv(4096)
        except OSError:
            pass
        client.close()
        self.assertEqual(self.upstream.headers, [])

    def test_plain_http_to_private_or_https_absolute_is_refused(self):
        for line in [b'GET http://10.0.0.1/ HTTP/1.1', b'GET https://example.com/ HTTP/1.1', b'GET / HTTP/1.1']:
            client = socket.create_connection(self.relay.server_address, timeout=3)
            client.sendall(line + b'\r\nHost: x\r\n\r\n')
            response = client.recv(4096)
            client.close()
            self.assertRegex(response, rb'^HTTP/1\.1 40[35] ', line)
        self.assertEqual(self.upstream.headers, [])

    def test_actual_lsof_connection_attribution(self):
        client, response = self.connect('claude.ai:443')
        rows = controller.active_connections({os.getpid()})
        self.assertTrue(any(r['protocol'] == 'TCP' and r['host'] == '127.0.0.1' for r in rows), rows)
        client.close()

    def test_unconnected_udp_is_not_invisible(self):
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            receiver.bind(('127.0.0.1', 0))
            receiver.settimeout(2)
            sender.bind(('127.0.0.1', 0))
            sender.sendto(b'local-egress-fixture', receiver.getsockname())
            self.assertEqual(receiver.recvfrom(64)[0], b'local-egress-fixture')
            rows = controller.active_connections({os.getpid()})
            udp = [row for row in rows if row['protocol'] == 'UDP']
            self.assertTrue(udp)
            # Visible with its bound address; loopback-bound UDP cannot leave the host.
            self.assertTrue(all(r.get('local', '').startswith('127.0.0.1:') for r in udp), udp)
            self.assertFalse(any(core.connection_is_unexpected(r['host'], r['port'], r['protocol'], local=r['local'])
                                 for r in udp))
        finally:
            sender.close()
            receiver.close()

    def test_loopback_exit_listener_is_a_violation(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        try:
            port = server.getsockname()[1]
            self.assertFalse(core.connection_is_unexpected('127.0.0.1', port))
            with patch.object(controller, 'is_exit_listener', lambda command, p: p == port):
                self.assertIn(port, controller.exit_listener_ports())
            self.assertTrue(core.connection_is_unexpected('127.0.0.1', port, 'TCP', {port}))
            self.assertTrue(core.connection_is_unexpected('127.0.0.1', 58412))
        finally:
            server.close()

    def test_ssh_includes_route_only_inside_claudeguarded(self):
        # ssh finds ~/.ssh via passwd, so routing lives in the real config and is
        # scoped by Match exec on Claude Guarded's HOME/CLI config dir (2026-10-18 leak fix).
        with tempfile.TemporaryDirectory() as base:
            base = Path(base).resolve()
            support = base / 'support'
            (support / 'home').mkdir(parents=True)
            pre_text, post_text = core.claudeguarded_ssh_includes(support)
            (base / 'pre.conf').write_text(pre_text)
            (base / 'post.conf').write_text(post_text)
            config = base / 'config'
            config.write_text(f'Include {base}/pre.conf\n'
                              'Host *\n  ControlMaster auto\n  ControlPath ~/.ssh/cm/%r@%h\n'
                              'Host jumpbox\n  HostName 203.0.113.5\n'
                              'Host inner\n  HostName 10.1.2.3\n  ProxyJump jumpbox\n'
                              f'\nMatch all\nInclude {base}/post.conf\n')
            def resolved(host, home):
                out = subprocess.run(['/usr/bin/ssh', '-F', str(config), '-G', host], capture_output=True, text=True,
                                     env={'HOME': str(home), 'PATH': '/usr/bin:/bin'})
                return dict(line.split(' ', 1) for line in out.stdout.splitlines() if ' ' in line)
            inside, outside = resolved('jumpbox', support / 'home'), resolved('jumpbox', base)
            self.assertIn(str(support / 'relay.addr'), inside.get('proxycommand', ''))
            self.assertIsNone(inside.get('controlpath'))
            self.assertNotIn('proxycommand', outside)
            self.assertIn('/.ssh/cm/', outside.get('controlpath', ''))  # user multiplexing untouched outside
            self.assertEqual(resolved('inner', support / 'home').get('proxyjump'), 'jumpbox')
            # No relay.addr: the hop fails instead of going direct.
            failed = subprocess.run(['/usr/bin/ssh', '-F', str(config), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=3',
                                     'jumpbox', 'true'], capture_output=True, text=True, timeout=20,
                                    env={'HOME': str(support / 'home'), 'PATH': '/usr/bin:/bin'})
            self.assertEqual(failed.returncode, 255)
            # Real run: the first hop arrives at the relay as CONNECT host:22.
            proxy = socket.socket()
            proxy.bind(('127.0.0.1', 0))
            proxy.listen(1)
            proxy.settimeout(8)
            (support / 'relay.addr').write_text(f'127.0.0.1:{proxy.getsockname()[1]}\n')
            client = subprocess.Popen(['/usr/bin/ssh', '-F', str(config), '-o', 'BatchMode=yes',
                                       '-o', 'ConnectTimeout=5', 'jumpbox', 'true'],
                                      env={'HOME': str(support / 'home'), 'PATH': '/usr/bin:/bin'},
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                connection, _ = proxy.accept()
                request = connection.recv(256)
                connection.close()
            finally:
                proxy.close()
                client.kill()
                client.wait()
            self.assertTrue(request.startswith(b'CONNECT 203.0.113.5:22 '), request)

    def test_controller_refuses_start_without_ssh_includes(self):
        import pwd as pwd_module
        with tempfile.TemporaryDirectory() as base:
            home = Path(base)
            (home / '.ssh').mkdir()
            fake = pwd_module.struct_passwd(('u', 'x', os.getuid(), os.getgid(), '', str(home), '/bin/sh'))
            with patch.object(controller.pwd, 'getpwuid', return_value=fake):
                (home / '.ssh' / 'config').write_text('Host *\n  User x\n')
                with self.assertRaises(RuntimeError):
                    controller.Controller.ssh_configuration(object())
                for name in ('claudeguarded-pre.conf', 'claudeguarded-post.conf'):
                    (home / '.ssh' / name).write_text('Match all\n')
                (home / '.ssh' / 'config').write_text(f'Include {home}/.ssh/claudeguarded-pre.conf\nHost *\n  User x\n'
                                                      f'\nMatch all\nInclude {home}/.ssh/claudeguarded-post.conf\n')
                self.assertEqual(len(controller.Controller.ssh_configuration(object())), 2)

    def test_external_links_go_to_dedicated_browser_only(self):
        launched = []
        fake = controller.Controller.__new__(controller.Controller)
        fake.state = {'browser_blocked_count': 0}
        fake.external_locked = True
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(controller, 'SUPPORT', Path(directory)), \
                patch.object(controller.subprocess, 'Popen', side_effect=lambda argv, **kw: launched.append((argv, kw))):
            fake.open_in_dedicated_browser('https://claude.ai/settings?code=secret')
            for bad in ['file:///etc/passwd', 'claude://x', None, 'https://' + 'a' * 9000]:
                fake.open_in_dedicated_browser(bad)
            for _ in range(12):
                fake.open_in_dedicated_browser('https://example.com/')
            fake.external_locked = False
            fake.open_in_dedicated_browser('https://example.com/unlocked')
        argv, kwargs = launched[0]
        self.assertEqual(argv[1:], [str(controller.PARENT / 'browser_guard.py'), 'open',
                                    'https://claude.ai/settings?code=secret'])
        self.assertTrue(kwargs['start_new_session'])
        self.assertEqual(len(launched), 10)  # rate limit: 10 per minute
        self.assertEqual(fake.state['browser_opened_count'], 10)
        self.assertEqual(fake.state['browser_blocked_count'], 4 + 3 + 1)
        self.assertNotIn('secret', json.dumps(fake.state))

    def test_browser_handoff_script_writes_open_url_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'commands').mkdir()
            (root / 'state.json').write_text(json.dumps({'session': 'abc'}))
            script = root / 'browser_hold.py'
            script.write_text((Path(controller.__file__).parent / 'browser_hold.py').read_text())
            ok = subprocess.run(['/usr/bin/python3', str(script), 'https://claude.ai/x'], capture_output=True)
            bad = subprocess.run(['/usr/bin/python3', str(script), 'file:///etc/passwd'], capture_output=True)
            commands = [json.loads(p.read_text()) for p in (root / 'commands').glob('*.json')]
        self.assertEqual((ok.returncode, bad.returncode), (0, 1))
        self.assertIn({'session': 'abc', 'action': 'open_url', 'host': 'claude.ai', 'url': 'https://claude.ai/x'}, commands)
        self.assertIn({'session': 'abc', 'action': 'browser_blocked', 'host': '<unknown>'}, commands)

    def test_long_link_survives_handoff_and_partial_files_are_ignored(self):
        url = 'https://claude.ai/login?code=' + 'x' * 8000
        opened = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'commands').mkdir()
            (root / 'state.json').write_text(json.dumps({'session': 'abc'}))
            script = root / 'browser_hold.py'
            script.write_text((Path(controller.__file__).parent / 'browser_hold.py').read_text())
            self.assertEqual(subprocess.run(['/usr/bin/python3', str(script), url]).returncode, 0)
            (root / 'commands' / 'partial.tmp').write_text('{"session": "abc", "act')
            fake = controller.Controller.__new__(controller.Controller)
            fake.state = {'session': 'abc', 'browser_blocked_count': 0}
            fake.open_in_dedicated_browser = opened.append
            with patch.object(controller, 'SUPPORT', root):
                fake.commands()
            self.assertTrue((root / 'commands' / 'partial.tmp').exists())
        self.assertEqual(opened, [url])

    def test_exit_problems_pause_egress_and_resume_automatically(self):
        from concurrent.futures import ThreadPoolExecutor
        class GuardFailure(Exception):
            def __init__(self, code, message):
                super().__init__(message)
                self.code = code
        outcomes = [GuardFailure('exit_ip_unverifiable', 'down'), {'exit_ip': '203.0.113.20'}]
        class Health:
            def __call__(self, full):
                outcome = outcomes.pop(0)
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome
        calls = []
        fake = controller.Controller.__new__(controller.Controller)
        fake.guard = SimpleNamespace(GuardFailure=GuardFailure)
        fake.state = {'session': 's', 'phase': 'active'}
        fake.relay = SimpleNamespace(pause=lambda: calls.append('pause'), resume=lambda: calls.append('resume'))
        fake.child = object()
        fake.executor = ThreadPoolExecutor(max_workers=1)
        fake.resume_future, fake.next_resume_check, fake.next_ip = None, 0, 0
        fake.new_health = Health
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)):
            self.assertTrue(fake.is_egress_failure(GuardFailure('proxy_unavailable', 'x')))
            self.assertFalse(fake.is_egress_failure(GuardFailure('configuration_changed', 'x')))
            fake.pause_egress(GuardFailure('exit_ip_unverifiable', 'exit unverifiable'))
            fake.pause_egress(GuardFailure('exit_ip_unverifiable', 'again'))  # idempotent
            self.assertEqual((fake.state['phase'], calls), ('paused', ['pause']))
            for _ in range(50):  # first re-check fails, the next one succeeds
                fake.poll_resume(time.monotonic() + 1000)
                if fake.state['phase'] == 'active':
                    break
                time.sleep(0.02)
            events = [json.loads(l)['kind'] for l in (Path(directory) / 'events.jsonl').read_text().splitlines()]
        fake.executor.shutdown()
        self.assertEqual(fake.state['phase'], 'active')
        self.assertEqual(calls, ['pause', 'resume'])
        self.assertEqual(events, ['egress_paused', 'egress_resumed'])

    def scanning_controller(self, directory):
        """A Controller mid-run whose 'App' is a harmless sleep in its own group."""
        child = subprocess.Popen(['/bin/sleep', '60'], start_new_session=True)
        self.addCleanup(child.wait)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        fake = controller.Controller.__new__(controller.Controller)
        fake.state = {'session': 's', 'phase': 'active', 'message': '固定 203.0.113.20 出口运行监测', 'blocked_count': 0}
        fake.lock = threading.Lock()
        fake.child, fake.relay, fake.health = child, None, (lambda full: {})
        fake.owned = {child.pid: controller.birth(child.pid)}
        fake.want_start, fake.retry_start_at, fake.quitting, fake.generation = False, None, False, 0
        fake.policy_paths, fake.policy_hashes, fake.exit_ports = [], {}, set()
        fake.next_ip = fake.next_usage = float('inf')
        fake.ip_future = fake.usage_future = fake.resume_future = None
        fake.scan_failures, fake.scan_failed_since = 0, None
        (Path(directory) / 'commands').mkdir(exist_ok=True)
        return fake

    def test_scan_timeout_skips_round_instead_of_stopping_app(self):
        # 2026-10-19 04:53Z: ps timed out after a wake from hibernation and the App was stopped.
        real_run = subprocess.run
        slow = [True]
        def run(argv, *args, **kwargs):
            if slow[0] and argv[:2] == ['/bin/ps', '-axo']:
                raise subprocess.TimeoutExpired(argv, kwargs.get('timeout'))
            return real_run(argv, *args, **kwargs)
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)), \
                patch.object(controller, 'USE_CANDIDATE', False), \
                patch.object(controller, 'exit_listener_ports', return_value=set()), \
                patch.object(controller, 'active_connections', return_value=[]), \
                patch.object(controller.subprocess, 'run', side_effect=run):
            fake = self.scanning_controller(directory)
            stale = 4194304  # above any macOS PID: an old entry for a process long gone
            fake.owned[stale] = 'Thu Jan 1 00:00:00 1970'
            fake.poll()
            self.assertEqual(fake.state['phase'], 'active')
            self.assertIsNone(fake.child.poll())  # the App keeps running
            self.assertIn('进程扫描暂缓', fake.state['message'])
            slow[0] = False
            fake.poll()
            events = [json.loads(l) for l in (Path(directory) / 'events.jsonl').read_text().splitlines()]
        self.assertEqual(fake.state['phase'], 'active')
        self.assertEqual([e['kind'] for e in events], ['scan_unavailable', 'scan_recovered'])
        self.assertEqual(events[1]['failures'], 1)
        self.assertEqual(fake.state['scan_failures'], 0)
        self.assertEqual(fake.state['message'], '固定 203.0.113.20 出口运行监测')
        self.assertEqual(set(fake.owned), {fake.child.pid})  # the complete scan dropped the gone entry

    def test_scan_failures_stop_app_only_after_60s_and_3_rounds(self):
        # Each step: 'fail' / 'ok' a poll round, or a number = seconds of awake time passing.
        scenarios = {'3 rounds in under 60s, then 60s': (['fail', 'fail', 'fail', 61, 'fail'], 4),
                     '60s but only 2 rounds, then a 3rd': (['fail', 61, 'fail', 'fail'], 3),
                     'a success restarts the clock': (['fail', 61, 'fail', 'ok', 'fail', 'fail', 'fail'], None)}
        for name, (steps, blocked_at) in scenarios.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory, \
                    patch.object(controller, 'SUPPORT', Path(directory)), \
                    patch.object(controller, 'USE_CANDIDATE', False), \
                    patch.object(controller, 'exit_listener_ports', return_value=set()), \
                    patch.object(controller, 'active_connections', return_value=[]):
                fake = self.scanning_controller(directory)
                child = fake.child
                table = {child.pid: (os.getpid(), fake.owned[child.pid], '/bin/sleep')}
                rounds = 0
                for step in steps:
                    if not isinstance(step, str):
                        fake.scan_failed_since -= step
                        continue
                    failing = controller.ScanUnavailable('ps 超过 3 秒未完成')
                    with patch.object(controller, 'process_table',
                                      side_effect=failing if step == 'fail' else (lambda: table)):
                        fake.poll()
                    rounds += 1
                    self.assertEqual(fake.state['phase'] == 'blocked', rounds == blocked_at, (rounds, fake.state))
                    if fake.state['phase'] == 'blocked':
                        break
                if blocked_at:
                    self.assertIn('进程扫描连续', fake.state['last_failure']['message'])
                    self.assertIsNotNone(child.wait(timeout=5))  # the App was stopped
                else:
                    self.assertEqual(fake.state['phase'], 'active')
                    self.assertIsNone(child.poll())

    def test_violations_and_policy_changes_still_stop_at_once_while_scans_fail(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)), \
                patch.object(controller, 'USE_CANDIDATE', False), \
                patch.object(controller, 'exit_listener_ports', return_value=set()):
            fake = self.scanning_controller(directory)
            child = fake.child
            table = {child.pid: (os.getpid(), fake.owned[child.pid], '/bin/sleep')}
            with patch.object(controller, 'process_table', side_effect=controller.ScanUnavailable('busy')):
                fake.poll()
            self.assertEqual((fake.state['phase'], fake.scan_failures), ('active', 1))
            # First completed scan sees an App connection straight to the internet: stop now.
            direct = [{'pid': child.pid, 'host': '93.184.216.34', 'port': 443, 'protocol': 'TCP'}]
            with patch.object(controller, 'process_table', return_value=table), \
                    patch.object(controller, 'active_connections', return_value=direct):
                fake.poll()
            self.assertEqual(fake.state['phase'], 'blocked')
            self.assertEqual(fake.state['last_failure']['message'], '检测到本次App的非预期网络连接，已停止')
            self.assertIsNotNone(child.wait(timeout=5))

            fake = self.scanning_controller(directory)
            policy = Path(directory) / 'policy.json'
            policy.write_text('{}')
            fake.policy_paths = [policy]
            fake.policy_hashes = {str(policy): controller.hashlib.sha256(b'{}').hexdigest()}
            with patch.object(controller, 'process_table', side_effect=controller.ScanUnavailable('busy')):
                fake.poll()
                self.assertEqual(fake.state['phase'], 'active')
                policy.write_text('{"egressProxyUrl": "http://elsewhere"}')
                fake.poll()  # mid failure streak: a policy change still stops the App at once
            self.assertEqual(fake.state['phase'], 'blocked')
            self.assertEqual(fake.state['last_failure']['message'], '本次App的守卫或代理策略发生变化')

    def test_busy_ps_does_not_end_guard_or_strand_start(self):
        busy = controller.ScanUnavailable('ps 超过 2 秒未完成')
        for side_effect in [subprocess.TimeoutExpired(['/bin/ps'], 3), OSError(35, 'Resource temporarily unavailable')]:
            with patch.object(controller.subprocess, 'run', side_effect=side_effect):
                with self.assertRaises(controller.ScanUnavailable):
                    controller.process_table()
        with patch.object(controller.subprocess, 'run', return_value=SimpleNamespace(returncode=2, stdout='')):
            with self.assertRaises(controller.ScanUnavailable):  # lsof exits 1 when nothing matched
                controller.exit_listener_ports()
        fake = controller.Controller.__new__(controller.Controller)
        fake.parent_pid, fake.parent_birth = 1, 'Mon Oct 19 04:00:00 2026'
        with patch.object(controller, 'birth', side_effect=busy):
            self.assertFalse(fake.parent_gone())  # unknown this round: keep running
        with patch.object(controller, 'birth', return_value=None):
            self.assertTrue(fake.parent_gone())
        for error, retried in [(busy, True), (RuntimeError('App签名校验失败'), False)]:
            with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)):
                fake = self.scanning_controller(directory)
                fake.child.kill(); fake.child.wait()
                fake.child, fake.owned, fake.want_start = None, {}, True
                fake.guard = SimpleNamespace(GuardFailure=type('GuardFailure', (Exception,), {}))
                with patch.object(fake, 'start_app', side_effect=error):
                    fake.poll()
                self.assertEqual(fake.state['phase'], 'blocked')
                self.assertEqual(fake.retry_start_at is not None, retried, error)

    def test_stop_while_ps_is_busy_tracks_unverified_processes_instead_of_crashing(self):
        busy = controller.ScanUnavailable('ps 超过 2 秒未完成')
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)), \
                patch.object(controller, 'USE_CANDIDATE', False):
            fake = self.scanning_controller(directory)
            child = fake.child
            detached = subprocess.Popen(['/bin/sleep', '60'], start_new_session=True)  # left the App's group
            self.addCleanup(detached.wait)
            self.addCleanup(lambda: detached.poll() is None and detached.kill())
            fake.owned[detached.pid] = controller.birth(detached.pid)
            fake.scan_failures, fake.scan_failed_since = 2, time.monotonic() - 61  # grace used up
            with patch.object(controller, 'process_table', side_effect=busy), \
                    patch.object(controller, 'birth', side_effect=busy):
                fake.poll()  # must not raise out of poll()/run()
            self.assertEqual(fake.state['phase'], 'blocked')
            self.assertIn('进程扫描连续 3 次', fake.state['last_failure']['message'])
            self.assertIsNotNone(child.wait(timeout=5))  # the App's own group was still stopped
            self.assertIsNone(detached.poll())  # identity unverifiable: not signalled
            self.assertEqual(fake.state['stop_incomplete'], [detached.pid])  # the reaped App is known gone
            fake.poll()  # ps answers again: the leftover is verified and stopped
            events = [json.loads(l)['kind'] for l in (Path(directory) / 'events.jsonl').read_text().splitlines()]
        self.assertIsNotNone(detached.wait(timeout=5))
        self.assertEqual(fake.owned, {})
        self.assertNotIn('stop_incomplete', fake.state)
        self.assertIn('blocked', events)

    def test_terminate_still_escalates_when_ps_stalls_after_the_signal(self):
        stubborn = subprocess.Popen(['/usr/bin/python3', '-c',
                                     'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])
        try:
            time.sleep(0.3)
            started = controller.birth(stubborn.pid)
            real, calls = controller.birth, []
            def birth(pid):
                calls.append(pid)
                if len(calls) == 1:
                    return real(pid)  # identity verified before any signal
                raise controller.ScanUnavailable('ps 超过 2 秒未完成')
            with patch.object(controller, 'birth', side_effect=birth):
                left = controller.Controller.terminate({stubborn.pid: started})
            self.assertEqual(left, {stubborn.pid: started})  # exit not confirmed: keep tracking
            self.assertEqual(stubborn.wait(timeout=3), -9)
        finally:
            if stubborn.poll() is None:
                stubborn.kill()
                stubborn.wait()

    def test_stop_wait_timeouts_keep_guard_alive_and_retry_cleanup(self):
        # 2026-11-08: scans exhausted their grace, then both waits timed out.
        # Model the scheduler stall without suspending or killing the real App.
        busy = controller.ScanUnavailable('ps unavailable')
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)), \
                patch.object(controller, 'USE_CANDIDATE', False):
            fake = self.scanning_controller(directory)
            child = fake.child
            fake.scan_failures, fake.scan_failed_since = 7, time.monotonic() - 62
            fake.guard = SimpleNamespace(GuardFailure=type('GuardFailure', (Exception,), {}))
            relay_stopped = []
            fake.relay = SimpleNamespace(stop=lambda: relay_stopped.append(True))
            with patch.object(controller, 'process_table', side_effect=busy), \
                    patch.object(controller, 'birth', side_effect=busy), \
                    patch.object(controller.os, 'killpg') as killpg, \
                    patch.object(child, 'wait', side_effect=subprocess.TimeoutExpired('fixture', 3)):
                try:
                    fake.poll()
                except subprocess.TimeoutExpired:
                    self.fail('stop wait timeout escaped and killed the controller')
            self.assertEqual(relay_stopped, [True])
            self.assertEqual([call.args[1] for call in killpg.call_args_list],
                             [controller.signal.SIGTERM, controller.signal.SIGKILL])
            self.assertEqual(fake.state['phase'], 'blocked')
            self.assertIsNone(fake.child)
            self.assertEqual(fake.state['stop_incomplete'], [child.pid])
            self.assertIn(child.pid, fake.owned)
            self.assertTrue((Path(directory) / 'state.json').is_file())
            fake.want_start = True
            with patch.object(controller, 'birth', side_effect=busy), \
                    patch.object(controller.subprocess, 'Popen') as spawn:
                fake.poll()
            spawn.assert_not_called()  # unverified survivors forbid a second App
            self.assertIn(child.pid, fake.owned)
            fake.poll()  # system queries recover: finish stopping only our fixture
            self.assertEqual(fake.owned, {})
            self.assertNotIn('stop_incomplete', fake.state)
            self.assertIsNotNone(child.wait(timeout=5))

    def test_stop_handles_process_group_disappearing_before_sigkill(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)):
            fake = self.scanning_controller(directory)
            child = fake.child
            with patch.object(controller.os, 'killpg', side_effect=[None, ProcessLookupError]), \
                    patch.object(child, 'wait', side_effect=subprocess.TimeoutExpired('fixture', 3)):
                try:
                    fake.stop_app()
                except ProcessLookupError:
                    self.fail('process-group exit race escaped and killed the controller')
            self.assertIsNone(fake.child)
            self.assertEqual(fake.owned, {})
            self.assertIsNotNone(child.wait(timeout=5))

    @unittest.skipUnless(__import__('sys').platform == 'darwin', 'macOS zombie group behavior')
    def test_stop_handles_real_macos_zombie_group_after_wait_timeout(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)):
            fake = self.scanning_controller(directory)
            child = fake.child
            def wait_after_exit(timeout):
                # SIGTERM really exits our fixture. Observe Z without wait/poll,
                # leaving macOS's real killpg(EPERM) race for the escalation.
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    state = subprocess.run(['/bin/ps', '-p', str(child.pid), '-o', 'stat='],
                                           capture_output=True, text=True, timeout=1).stdout.strip()
                    if state.startswith('Z'):
                        raise subprocess.TimeoutExpired('fixture', timeout)
                    time.sleep(.01)
                self.fail('fixture did not enter unreaped zombie state')
            with patch.object(child, 'wait', side_effect=wait_after_exit):
                try:
                    fake.stop_app()
                except PermissionError:
                    self.fail('real macOS zombie-group EPERM escaped stop_app')
            self.assertIsNotNone(child.returncode)
            self.assertIsNone(fake.child)
            self.assertEqual(fake.owned, {})
            self.assertEqual(fake.state['phase'], 'stopped')

    def test_run_survives_parent_check_while_ps_is_busy(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as directory, patch.object(controller, 'SUPPORT', Path(directory)):
            fake = self.scanning_controller(directory)
            fake.child.kill(); fake.child.wait()
            fake.child, fake.owned = None, {}
            fake.state['run_outcome'] = 'running'
            fake.parent_pid, fake.parent_birth = 1, 'Mon Oct 19 04:00:00 2026'
            fake.executor = ThreadPoolExecutor(max_workers=1)
            polls = []
            def poll():
                polls.append(1)
                fake.quitting = True
            with patch.object(controller, 'birth', side_effect=controller.ScanUnavailable('busy')), \
                    patch.object(fake, 'poll', side_effect=poll):
                fake.run()
            self.assertEqual(polls, [1])  # the busy parent check neither raised nor ended the loop
            self.assertEqual(fake.state['phase'], 'closed')

    def test_terminate_escalates_to_sigkill(self):
        stubborn = subprocess.Popen(['/usr/bin/python3', '-c',
                                     'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])
        try:
            time.sleep(0.3)
            left = controller.Controller.terminate({stubborn.pid: controller.birth(stubborn.pid)})
            self.assertEqual(left, {})
            self.assertEqual(stubborn.wait(timeout=3), -9)
        finally:
            if stubborn.poll() is None:
                stubborn.kill()

    def test_stop_does_not_kill_unrelated_process(self):
        owned = subprocess.Popen(['/bin/sleep', '60'], start_new_session=True)
        other = subprocess.Popen(['/bin/sleep', '60'], start_new_session=True)
        manager = controller.Controller()
        manager.child = owned
        manager.owned = {owned.pid: controller.birth(owned.pid)}
        try:
            manager.stop_app()
            self.assertIsNotNone(owned.poll())
            self.assertIsNone(other.poll())
        finally:
            if owned.poll() is None:
                owned.terminate(); owned.wait()
            other.terminate(); other.wait()
            manager.executor.shutdown(wait=True)

    def test_failure_remains_visible_after_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(controller, 'SUPPORT', Path(temporary)):
            manager = controller.Controller()
            try:
                self.assertTrue(hasattr(manager, 'block'))
                manager.block('synthetic proxy failure')
                manager.stop_app('test cleanup')
                self.assertEqual(manager.state['last_failure']['message'], 'synthetic proxy failure')
                self.assertEqual(manager.state['run_outcome'], 'blocked')
            finally:
                manager.executor.shutdown(wait=True)

    def test_swift_popup_policy_matches_safe_cases(self):
        cases = [
            {'text': "What's new in Claude", 'buttons': ['Not now', 'Learn more']},
            {'text': 'Sign in to Claude', 'buttons': ['Skip', 'Continue']},
            {'text': 'Keychain permission required', 'buttons': ['Cancel', 'Always Allow']},
            {'text': '发现新版本', 'buttons': ['稍后', '安装']},
            {'text': 'Review terms and privacy', 'buttons': ['Dismiss', 'Accept']},
            {'text': 'Unknown question', 'buttons': ['OK', 'Cancel']},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'cases.json'
            path.write_text(json.dumps(cases))
            result = subprocess.run(['build/ClaudeOfficialGuard', '--policy-test', str(path)], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), [core.dismiss_action(c['text'], c['buttons']) for c in cases])

    def test_second_instance_secondary_is_strictly_isolated_from_primary(self):
        import instances
        primary = instances.get_instance('primary')
        secondary = instances.get_instance('secondary')
        self.assertNotEqual(primary.support, secondary.support)
        self.assertNotEqual(primary.proxy_support, secondary.proxy_support)
        self.assertNotEqual(primary.proxy_port, secondary.proxy_port)
        self.assertNotEqual(primary.relay_port, secondary.relay_port)
        self.assertNotEqual(primary.expected_ip, secondary.expected_ip)
        self.assertNotEqual(primary.keychain_service, secondary.keychain_service)
        self.assertNotEqual(primary.launchd_label, secondary.launchd_label)
        self.assertEqual((primary.proxy_port, primary.relay_port, primary.expected_ip), (17902, 17912, '203.0.113.20'))
        self.assertEqual((secondary.proxy_port, secondary.relay_port, secondary.expected_ip), (17903, 17913, '203.0.113.39'))
        # Both instances forbid each other's proxy and relay ports and raw xray ports.
        c20 = controller.Controller.__new__(controller.Controller)
        c20.instance = primary
        c20.exit_ports = set()
        c20.external_locked = True
        c39 = controller.Controller.__new__(controller.Controller)
        c39.instance = secondary
        c39.exit_ports = set()
        c39.external_locked = True
        self.assertTrue({17902, 17903, 17913, 7898, 7899}.issubset(c20.peer_forbidden_ports()))
        self.assertTrue({17902, 17903, 17912, 7898, 7899}.issubset(c39.peer_forbidden_ports()))
        env20 = c20.environment('http://127.0.0.1:17912')
        env39 = c39.environment('http://127.0.0.1:17913')
        self.assertIn('17913', env20['CLAUDEGUARDED_DENY_LOOPBACK_PORTS'])
        self.assertIn('17903', env20['CLAUDEGUARDED_DENY_LOOPBACK_PORTS'])
        self.assertIn('17912', env39['CLAUDEGUARDED_DENY_LOOPBACK_PORTS'])
        self.assertIn('17902', env39['CLAUDEGUARDED_DENY_LOOPBACK_PORTS'])
        self.assertNotEqual(env20['HOME'], env39['HOME'])
        self.assertNotEqual(env20['CLAUDE_CONFIG_DIR'], env39['CLAUDE_CONFIG_DIR'])
        for p in (17902, 17903, 7898, 7899):
            self.assertTrue(core.connection_is_unexpected('127.0.0.1', p))
        self.assertTrue(core.connection_is_unexpected('127.0.0.1', 17912, 'TCP', c39.peer_forbidden_ports()))
        self.assertTrue(core.connection_is_unexpected('127.0.0.1', 17913, 'TCP', c20.peer_forbidden_ports()))

    def test_relay_peer_pid_auth_rejects_foreign_or_unverifiable_clients(self):
        from relay import loopback_client_pid
        events = []
        allowed_pids = set()
        guarded = None
        def check_peer(client_port):
            pid = loopback_client_pid(client_port, guarded.server_address[1])
            return pid is not None and pid in allowed_pids
        guarded = Relay(lambda *a: events.append(a), self.upstream.server_address, port=0, peer_authorized=check_peer)
        guarded.start()
        try:
            # 1) Foreign PID (current test process not in allowed_pids) -> 403 rejected, never reaches upstream.
            c1 = socket.create_connection(guarded.server_address, timeout=2)
            c1.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n')
            r1 = c1.recv(4096)
            c1.close()
            self.assertIn(b'403 Foreign process rejected', r1)
            self.assertEqual(self.upstream.headers, [])
            self.assertTrue(any(e[0] == 'peer_rejected' for e in events))

            # 2) Authorized PID -> 200 tunnel established.
            allowed_pids.add(os.getpid())
            c2 = socket.create_connection(guarded.server_address, timeout=2)
            c2.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n')
            r2 = c2.recv(4096)
            c2.close()
            self.assertIn(b'200', r2)
            self.assertEqual(len(self.upstream.headers), 1)
        finally:
            guarded.stop()

    def test_cross_instance_ip_collision_and_account_mismatch_pause_egress(self):
        import instances
        from exit_health import GuardFailure as InstanceGuardFailure
        with tempfile.TemporaryDirectory() as base:
            base = Path(base)
            s20, s39 = base / 'app20', base / 'app39'
            for root in (s20, s39):
                for sub in ('profile-guarded', 'cli', 'home', 'commands'):
                    (root / sub).mkdir(parents=True)
            fake20 = instances.InstanceConfig(**{**instances.PRIMARY.__dict__, 'support': s20, 'cli_config': s20 / 'cli'})
            fake39 = instances.InstanceConfig(**{**instances.SECONDARY.__dict__, 'support': s39, 'cli_config': s39 / 'cli'})
            with patch.dict(instances.INSTANCES, {'primary': fake20, 'secondary': fake39}):
                c39 = controller.Controller.__new__(controller.Controller)
                c39.instance = fake39
                c39.state = {'session': 's39', 'phase': 'active'}
                # 1) secondary accidentally gets primary's expected IP -> exit_ip_collision.
                with self.assertRaises(InstanceGuardFailure) as ctx:
                    c39.verify_cross_instance_ip('203.0.113.20')
                self.assertEqual(ctx.exception.code, 'exit_ip_collision')
                # 2) Peer state reports the same live IP -> exit_ip_collision.
                (s20 / 'state.json').write_text(json.dumps({'exit_ip': '203.0.113.39'}))
                with self.assertRaises(InstanceGuardFailure) as ctx2:
                    c39.verify_cross_instance_ip('203.0.113.39')
                self.assertEqual(ctx2.exception.code, 'exit_ip_collision')
                (s20 / 'state.json').write_text(json.dumps({'exit_ip': '203.0.113.20'}))
                c39.verify_cross_instance_ip('203.0.113.39')  # distinct -> ok
                # 3) Logging primary's pinned account into secondary -> account_mismatch.
                (s39 / 'profile-guarded/config.json').write_text(json.dumps({'lastKnownAccountUuid': fake20.pinned_account_uuid}))
                with self.assertRaises(InstanceGuardFailure) as ctx3:
                    c39.verify_account_isolation()
                self.assertEqual(ctx3.exception.code, 'account_mismatch')
                self.assertTrue(c39.is_egress_failure(ctx3.exception))
                # 4) Fresh second account binds on first login, then rejects switching to a third account.
                (s39 / 'profile-guarded/config.json').write_text(json.dumps({'lastKnownAccountUuid': '11111111-2222-3333-4444-555555555555'}))
                c39.verify_account_isolation()
                self.assertTrue((s39 / 'account-binding.json').is_file())
                # Intra-instance Desktop vs CLI UUID mismatch is rejected immediately.
                (s39 / 'cli/.claude.json').write_text(json.dumps({'oauthAccount': {'accountUuid': '22222222-3333-4444-5555-666666666666'}}))
                with self.assertRaises(InstanceGuardFailure) as ctx_intra:
                    c39.verify_account_isolation()
                self.assertEqual(ctx_intra.exception.code, 'account_mismatch')
                (s39 / 'cli/.claude.json').unlink()
                (s39 / 'profile-guarded/config.json').write_text(json.dumps({'lastKnownAccountUuid': '99999999-8888-7777-6666-555555555555'}))
                with self.assertRaises(InstanceGuardFailure) as ctx4:
                    c39.verify_account_isolation()
                self.assertEqual(ctx4.exception.code, 'account_mismatch')

    def test_other_app_running_for_same_profile_ignores_peer_crashpad_and_disclaimer(self):
        import instances
        c39 = controller.Controller.__new__(controller.Controller)
        c39.instance = instances.get_instance('secondary')
        app_root = str(controller.APP)
        peer_profile = str(instances.get_instance('primary').support / 'profile-guarded')
        my_profile = str(c39.profile)
        rows = [
            (101, 1, f'{app_root}/Contents/MacOS/Claude'),
            (102, 101, f'{app_root}/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler'),
            (103, 101, f'{app_root}/Contents/Helpers/disclaimer'),
        ]
        cmds = {
            101: f'{app_root}/Contents/MacOS/Claude --user-data-dir={peer_profile} --proxy-server=http://127.0.0.1:17912',
            102: f'{app_root}/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler --database={peer_profile}/Crashpad',
            103: f'{app_root}/Contents/Helpers/disclaimer --pgroup -- {peer_profile}/claude-code/claude',
        }
        with patch.object(controller, 'probe', side_effect=lambda argv, *a, **kw: SimpleNamespace(returncode=0, stdout=cmds[int(argv[argv.index('-p') + 1])])):
            self.assertFalse(c39.other_app_running_for_same_profile(rows))
            # If a helper or main process belongs to secondary's own profile, it is detected:
            cmds[102] = f'{app_root}/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler --database={my_profile}/Crashpad'
            self.assertTrue(c39.other_app_running_for_same_profile(rows))
            # An unmanaged main Claude binary (no --user-data-dir) is also detected:
            cmds[102] = f'{app_root}/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler --database={peer_profile}/Crashpad'
            cmds[101] = f'{app_root}/Contents/MacOS/Claude'
            self.assertTrue(c39.other_app_running_for_same_profile(rows))

    def test_exit_health_validates_secondary_vless_and_rejects_wrong_ip_or_node(self):
        import instances, exit_health
        with tempfile.TemporaryDirectory() as base:
            ps = Path(base)
            inst = instances.InstanceConfig(**{**instances.SECONDARY.__dict__, 'proxy_support': ps})
            good_yaml = {
                "mixed-port": 17903, "bind-address": "127.0.0.1", "allow-lan": False,
                "mode": "rule", "ipv6": False, "tun": {"enable": False}, "dns": {"enable": False},
                "proxies": [{
                    "name": "SECONDARY-UPSTREAM", "type": "vless", "server": "198.51.100.31", "port": 24445,
                    "uuid": "test-uuid", "network": "tcp", "tls": True, "udp": False,
                    "flow": "xtls-rprx-vision", "servername": "203.0.113.39", "skip-cert-verify": False,
                    "alpn": ["h2", "http/1.1"]
                }],
                "rules": ["MATCH,SECONDARY-UPSTREAM"],
                "port": 0, "socks-port": 0, "redir-port": 0, "tproxy-port": 0,
                "external-controller": "", "external-controller-unix": "", "external-ui": ""
            }
            good_json = {"proxy_url": "http://127.0.0.1:17903", "expected_exit_ip": "203.0.113.39",
                         "node": "SECONDARY-UPSTREAM", "label": "local.claude-egress-guard.proxy.secondary"}
            (ps / 'proxy.yaml').write_text(json.dumps(good_yaml))
            (ps / 'proxy.json').write_text(json.dumps(good_json))
            h = exit_health.InstanceNetworkHealth(inst)
            with patch.object(exit_health, 'verify_launchd_proxy_owner', return_value=20280), \
                    patch.object(exit_health.subprocess, 'run',
                                 return_value=SimpleNamespace(returncode=0, stdout='203.0.113.39\n')):
                self.assertEqual(h(True)['exit_ip'], '203.0.113.39')
            # Wrong exit IP -> exit_ip_changed.
            with patch.object(exit_health, 'verify_launchd_proxy_owner', return_value=20280), \
                    patch.object(exit_health.subprocess, 'run',
                                 return_value=SimpleNamespace(returncode=0, stdout='203.0.113.20\n')):
                with self.assertRaises(exit_health.GuardFailure) as ctx:
                    h(True)
                self.assertEqual(ctx.exception.code, 'exit_ip_changed')
            # Tampered SNI -> unexpected_configuration on init.
            bad_yaml = json.loads(json.dumps(good_yaml))
            bad_yaml['proxies'][0]['servername'] = '203.0.113.20'
            (ps / 'proxy.yaml').write_text(json.dumps(bad_yaml))
            with self.assertRaises(exit_health.GuardFailure) as ctx2:
                exit_health.InstanceNetworkHealth(inst)
            self.assertEqual(ctx2.exception.code, 'unexpected_configuration')

    def test_secondary_external_links_go_to_secondary_browser_guard_never_17902(self):
        import instances
        launched = []
        fake = controller.Controller.__new__(controller.Controller)
        fake.instance = instances.get_instance('secondary')
        fake.state = {'browser_blocked_count': 0}
        fake.external_locked = True
        with tempfile.TemporaryDirectory() as directory:
            fake.instance = instances.InstanceConfig(**{**fake.instance.__dict__, 'support': Path(directory)})
            with patch.object(controller.subprocess, 'Popen', side_effect=lambda argv, **kw: launched.append((argv, kw))):
                fake.open_in_dedicated_browser('https://claude.ai/login?x=1')
        self.assertEqual(len(launched), 1)
        argv, _ = launched[0]
        self.assertIn('instance_browser_guard.py', argv[1])
        self.assertEqual(argv[2:], ['--instance', 'secondary', 'open', 'https://claude.ai/login?x=1'])
        self.assertNotIn(str(controller.PARENT / 'browser_guard.py'), argv)


if __name__ == '__main__':
    unittest.main()
