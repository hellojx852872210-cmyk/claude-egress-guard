"""Run the official main bundle account-free behind a refusing fixture proxy.

Run from Terminal.app (not a sandboxed agent session). Nothing leaves the
machine: every CONNECT is refused; sockets of the whole process tree are
sampled; mDNSResponder logs are checked for DNS queries from those PIDs.
"""
import datetime
import http.server
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zoneinfo

from isolation import keychain

PROJECT = Path(__file__).resolve().parent.parent
APP = PROJECT / 'build/Claude Guarded Candidate.app'
LOOPBACK = {'127.0.0.1', '::1', 'localhost', '*'}


class RefusingProxy(http.server.BaseHTTPRequestHandler):
    def _refuse(self):
        target = self.path if self.command == 'CONNECT' else (self.headers.get('Host') or self.path)
        with self.server.lock:
            self.server.targets[target] = self.server.targets.get(target, 0) + 1
        self.send_response(403)
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()

    do_CONNECT = do_GET = do_POST = do_HEAD = do_PUT = do_OPTIONS = _refuse

    def log_message(self, *_args):
        pass


def process_tree(root):
    rows = subprocess.run(['/bin/ps', '-axo', 'pid=,ppid=,comm='], capture_output=True, text=True).stdout
    children = {}
    names = {}
    for line in rows.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3:
            children.setdefault(int(parts[1]), []).append(int(parts[0]))
            names[int(parts[0])] = Path(parts[2]).name
    found, stack = {}, [root]
    while stack:
        pid = stack.pop()
        if pid in names and pid not in found:
            found[pid] = names[pid]
            stack.extend(children.get(pid, []))
    return found


def sockets(pids):
    if not pids:
        return []
    out = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-p', ','.join(map(str, pids)), '-i', '-FpPn'],
                         capture_output=True, text=True).stdout
    rows, pid, proto = [], None, None
    for line in out.splitlines():
        if line.startswith('p'):
            pid = int(line[1:])
        elif line.startswith('P'):
            proto = line[1:]
        elif line.startswith('n'):
            local, _, remote = line[1:].partition('->')
            rows.append({'pid': pid, 'protocol': proto, 'local': local, 'remote': remote or None})
    return rows


def host_of(endpoint):
    return endpoint.rpartition(':')[0].strip('[]') if endpoint else None


def dns_log_evidence(start, end, pids, control_pid):
    """Best effort: mDNSResponder logs client PIDs as PID[n]. Absence is only
    meaningful when the positive control (our own lookup) is visible."""
    fmt = '%Y-%m-%d %H:%M:%S'
    result = subprocess.run(['/usr/bin/log', 'show', '--style', 'ndjson', '--info',
                             '--start', start.strftime(fmt), '--end', end.strftime(fmt),
                             '--predicate', 'process == "mDNSResponder"'],
                            capture_output=True, text=True, timeout=180)
    if result.returncode:
        return {'status': 'UNVERIFIED', 'reason': 'log show failed: ' + result.stderr[:200]}
    hits, control = {}, 0
    for line in result.stdout.splitlines():
        try:
            message = json.loads(line).get('eventMessage', '')
        except ValueError:
            continue
        if f'PID[{control_pid}]' in message:
            control += 1
        for pid in pids:
            if f'PID[{pid}]' in message:
                hits[pid] = hits.get(pid, 0) + 1
    if not control:
        return {'status': 'UNVERIFIED', 'reason': 'positive control not visible in mDNSResponder log',
                'app_pid_hits': hits}
    return {'status': 'FAIL' if hits else 'PASS', 'positive_control_lines': control, 'app_pid_hits': hits}


def main():
    os.umask(0o077)
    find = ['/usr/bin/find', str(APP), '-xattrname', 'com.apple.quarantine', '-exec',
            '/usr/bin/xattr', '-s', '-d', 'com.apple.quarantine', '{}', ';']
    subprocess.run(find, check=True)
    directory = Path(tempfile.mkdtemp(prefix='claudeguarded-official-', dir=PROJECT / 'build'))
    for name in ['home', 'profile', 'tmp']:
        (directory / name).mkdir(mode=0o700)
    proxy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), RefusingProxy)
    proxy.targets, proxy.lock = {}, threading.Lock()
    proxy.daemon_threads = True
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    argv = [value for value in sys.argv[1:] if not value.startswith('--')]
    # --mock-keychain: isolate keychain effects (temporary HOME has no login keychain).
    mock_keychain = '--mock-keychain' in sys.argv[1:]
    # --production: launch through the real entry (no diagnostic hooks); evidence
    # is external only (sockets, proxy log, utility markers, log timestamps).
    production = '--production' in sys.argv[1:]
    seconds = int(argv[0]) if argv else 45
    timezone = argv[1] if len(argv) > 1 else ('America/Chicago' if production else None)
    config = {'mode': 'official-modules', 'proxyUrl': f'http://127.0.0.1:{proxy.server_port}', 'seconds': seconds}
    if timezone:
        config['timezone'] = timezone
    config_path = directory / 'config.json'
    config_path.write_text(json.dumps(config))
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(directory / 'home'),
           'CFFIXED_USER_HOME': str(directory / 'home'), 'TMPDIR': str(directory / 'tmp') + '/',
           'CLAUDEGUARDED_DIAGNOSTIC_CONFIG': str(config_path), 'LANG': 'en_US.UTF-8'}
    real_keychain_before = keychain.real_configuration()
    isolated_keychain = None
    if production and not mock_keychain:
        # Dedicated keychain inside the isolated HOME; password only in memory.
        isolated_keychain = keychain.ensure(directory / 'home', secrets.token_hex(16))
    # As the controller does: Node http/https/fetch follow the proxy env.
    env.update(HTTPS_PROXY=config['proxyUrl'], HTTP_PROXY=config['proxyUrl'], NO_PROXY='localhost,127.0.0.1,::1',
               NODE_USE_ENV_PROXY='1')
    if production:
        del env['CLAUDEGUARDED_DIAGNOSTIC_CONFIG']
        env.update(CLAUDEGUARDED_TIMEZONE=timezone, CLAUDEGUARDED_UTILITY_MARKER_DIR=str(directory))
    args = [str(APP / 'Contents/MacOS/Claude'), '--user-data-dir=' + str(directory / 'profile'),
            '--proxy-server=' + config['proxyUrl'], '--proxy-bypass-list=<-loopback>', '--disable-quic']
    if mock_keychain:
        args.append('--use-mock-keychain')
    started = datetime.datetime.now() - datetime.timedelta(seconds=2)
    # Positive control for the DNS log channel: an mDNS-only (.local) name, never sent to a public resolver.
    control = subprocess.Popen([sys.executable, '-c', 'import socket,sys\ntry: socket.getaddrinfo(sys.argv[1], 443)\nexcept OSError: pass',
                                f'claudeguarded-control-{secrets.token_hex(4)}.local'])
    control.wait(timeout=30)
    seen_pids, violations, udp_sockets, udp_seen, listeners, samples = {}, [], [], set(), set(), 0
    control_local_ports = set()
    other_loopback = []
    with (directory / 'console.log').open('wb') as log:
        process = subprocess.Popen(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, start_new_session=True)
        deadline = time.monotonic() + seconds + (0 if production else 20)
        while process.poll() is None and time.monotonic() < deadline:
            tree = process_tree(process.pid)
            seen_pids.update(tree)
            for row in sockets(sorted(tree)):
                samples += 1
                remote = host_of(row['remote'])
                if row['pid'] == process.pid and row['remote'] == f'127.0.0.1:{proxy.server_port}':
                    control_local_ports.add(row['local'].rpartition(':')[2])
                if row['protocol'] == 'UDP':
                    key = (row['pid'], row['local'], row['remote'])
                    if key not in udp_seen:
                        udp_seen.add(key)
                        udp_sockets.append({'pid': row['pid'], 'local': row['local'], 'remote': row['remote'],
                                            'process': tree.get(row['pid'])})
                if remote is None:
                    if row['protocol'] == 'TCP':
                        listeners.add(row['local'])
                    continue
                if remote in LOOPBACK and row['remote'].rpartition(':')[2] != str(proxy.server_port):
                    # Loopback is only fine towards the fixture proxy; another local
                    # port (e.g. a user's Clash on 7897) would be a second exit.
                    item = {'pid': row['pid'], 'process': tree.get(row['pid']), 'protocol': row['protocol'],
                            'remote': row['remote']}
                    if item not in other_loopback:
                        other_loopback.append(item)
                if remote not in LOOPBACK:
                    item = {'pid': row['pid'], 'process': tree.get(row['pid']), 'protocol': row['protocol'],
                            'remote': row['remote']}
                    if item not in violations:
                        violations.append(item)
            time.sleep(0.25)
        timed_out = process.poll() is None
        if timed_out:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
    proxy.shutdown()
    proxy.server_close()
    if isolated_keychain:
        keychain.remove(directory / 'home')
    real_keychain_untouched = keychain.real_configuration() == real_keychain_before
    ended = datetime.datetime.now() + datetime.timedelta(seconds=2)
    time.sleep(2)
    app_result_path = directory / 'result.json'
    app_result = json.loads(app_result_path.read_text()) if app_result_path.exists() else None
    dns = dns_log_evidence(started, ended, sorted(seen_pids), control.pid)
    contents = (app_result or {}).get('contents', {})
    expected = (app_result or {}).get('expected_proxy')
    forks = (app_result or {}).get('utility_forks') or []
    markers = {path.name for path in directory.glob('utility-*.json')}
    control_port = (app_result or {}).get('sampler_control_port')
    parity = (app_result or {}).get('parity') or {}
    main_log = next(directory.glob('home/Library/Logs/*/main.log'), None)
    log_text = main_log.read_text(errors='replace') if main_log else ''
    vm_lines = [line[:200] for line in log_text.splitlines() if '[VM]' in line or '[startVM]' in line][:12]
    boot_lines = [line for line in log_text.splitlines() if '[bootPreconnect] proxy for' in line]
    boot_not_direct = all('(direct)' not in line for line in boot_lines)
    if production:
        last_stamp = None
        for line in reversed(log_text.splitlines()):
            try:
                last_stamp = datetime.datetime.strptime(line[:19], '%Y-%m-%d %H:%M:%S')
                break
            except ValueError:
                continue
        zone_now = datetime.datetime.now(zoneinfo.ZoneInfo(timezone)).replace(tzinfo=None)
        marker_pids = {int(name[8:-5]) for name in markers}
        checks = {
            'ran_until_deadline': timed_out,
            'proxy_saw_requests': sum(proxy.targets.values()) > 0,
            'no_non_loopback_sockets': not violations,
            'no_udp_sockets': not udp_sockets,
            'loopback_only_fixture_proxy': not other_loopback,
            'utility_guard_markers': bool(marker_pids) and marker_pids <= set(seen_pids),
            'no_modified_install_warning': 'appears to be invalid or has been modified' not in log_text,
            'boot_preconnect_not_direct': boot_not_direct,
            'safe_storage_available': 'isEncryptionAvailable=false' not in log_text,
            'real_keychain_untouched': real_keychain_untouched,
            # main.log is written in process-local time: it must follow TZ, not the Mac's zone.
            'timezone_applied': last_stamp is not None and abs((zone_now - last_stamp).total_seconds()) < 300,
        }
    else:
        checks = {
        'node_fetch_uses_proxy': 'claudeguarded-node-fetch.invalid:443' in proxy.targets,
        'parity_host_loop_flags': parity.get('host_loop_flags') is True,
        'parity_swift_patched': parity.get('swiftPatched') is True,
        'no_modified_install_warning': 'appears to be invalid or has been modified' not in log_text,
        'boot_preconnect_not_direct': boot_not_direct,
        'sampler_saw_control': control_port is not None and str(control_port) in control_local_ports,
        'utility_forks_seen': len(forks) > 0,
        'utility_guard_loaded': bool(forks) and all(f'utility-{fork["pid"]}.json' in markers for fork in forks),
        'official_loaded': bool(app_result and app_result.get('official_loaded')),
        'no_guard_failures': bool(app_result) and not app_result.get('guard_failures'),
        'contents_seen': len(contents) > 0,
        'all_webrtc_policy_locked': bool(contents) and all(c['webrtc_policy'] == 'disable_non_proxied_udp' for c in contents.values()),
        'all_sessions_on_fixture_proxy': bool(contents) and all(c['session_proxy'] == expected for c in contents.values()),
        'no_non_loopback_sockets': not violations,
        # Unconnected UDP (sendto) has no remote in lsof, so any UDP socket fails.
        'no_udp_sockets': not udp_sockets,
        'loopback_only_fixture_proxy': not other_loopback,
        'proxy_saw_requests': sum(proxy.targets.values()) > 0,
    }
    # 07:38 run: Squirrel reached api.anthropic.com directly yet this log check
    # reported no PID hits, so it is informational only (false negatives proven).
    dns['reliability'] = 'informational-only: false negative observed 2026-10-17'
    report = {'schema': 'claudeguarded-official-probe-observation/v1', 'mode': 'production' if production else 'diagnostic',
              'mock_keychain': mock_keychain,
              'directory': str(directory),
              'app_returncode': process.returncode, 'timed_out': timed_out, 'socket_rows_sampled': samples,
              'process_names': sorted(set(seen_pids.values())), 'connect_targets': proxy.targets,
              'violations': violations, 'other_loopback': other_loopback, 'udp_sockets': udp_sockets, 'tcp_listeners': sorted(listeners),
              'dns_evidence': dns, 'app_result': app_result, 'checks': checks,
              'real_account_used': False, 'shared_proxy_touched': False, 'all_chain_ready': False}
    report['official_probe_passed'] = all(v is True for v in checks.values())
    report['native_dns'] = 'UNVERIFIED'
    (directory / 'observation.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    summary = {k: report[k] for k in ['directory', 'app_returncode', 'timed_out', 'checks', 'official_probe_passed']}
    summary['connect_targets'] = proxy.targets
    summary['violations'] = violations[:10]
    summary['utility_forks'] = (app_result or {}).get('utility_forks')
    summary['blocked_side_effects'] = (app_result or {}).get('blocked_side_effects', [])[:20]
    summary['guard_blocked'] = (app_result or {}).get('guard_blocked', [])[:20]
    summary['dns_log_informational'] = dns.get('status')
    summary['parity'] = parity
    summary['vm_log'] = vm_lines
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if report['official_probe_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
