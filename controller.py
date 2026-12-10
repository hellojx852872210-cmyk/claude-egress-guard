"""Own one pristine Desktop process tree and a per-App forwarding listener."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import random
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import uuid

from core import (browser_guard_profile, connection_is_unexpected, descendants,
                  is_exit_listener, proxy_directive_files, ssh_proxycommand_findings)
from exit_health import GuardFailure as InstanceGuardFailure, InstanceNetworkHealth
from instances import (CONFIG_ERROR, DEFAULT_NAME, FORBIDDEN_LOCAL_PORTS, INSTANCES, PRIMARY, get_instance,
                       peer_instances)
from relay import Relay, loopback_client_pid

SUPPORT = Path(__file__).resolve().parent
ORIGINAL_APP = SUPPORT / 'Claude.app'
# Guarded clone: ad-hoc re-signed copy of the official app plus an
# app-level network guard. The weaker original package only runs on explicit
# rollback (marker file), never as a silent fallback when the clone is missing.
CANDIDATE_APP = SUPPORT / 'Claude Guarded.app'
CANDIDATE_MANIFEST = SUPPORT / 'claudeguarded-candidate-manifest.json'
ROLLBACK_MARKER = SUPPORT / 'use-original-app'
USE_CANDIDATE = not ROLLBACK_MARKER.exists()
APP = CANDIDATE_APP if USE_CANDIDATE else ORIGINAL_APP
# Separate profile: the original package's data stays intact for rollback.
PROFILE = SUPPORT / ('profile-guarded' if USE_CANDIDATE else 'profile')
NATIVE_HOME = SUPPORT / 'home'
# Exit problems pause egress (relay cuts every tunnel) instead of stopping the App;
# integrity/configuration problems still stop it.
EGRESS_FAILURES = {'exit_ip_unverifiable', 'exit_ip_changed', 'proxy_unavailable', 'proxy_replaced',
                   'exit_ip_collision', 'account_mismatch'}
RESUME_CHECK_SECONDS = 15
START_RETRY_SECONDS = 30
# A process/connection scan that could not run (ps/lsof timed out right after a wake
# from hibernation, 2026-10-19) saw nothing, so it is not a violation: skip that round
# and retry. Stop the App only after this long with no successful scan.
SCAN_GRACE_SECONDS = 60
SCAN_GRACE_FAILURES = 3
# Terminal CLI guard dir (launcher.py / guard.py / browser_guard.py), shared with the primary instance.
PARENT = PRIMARY.proxy_support if PRIMARY else Path('/nonexistent')


def load_module(name, path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path, value):
    temporary = path.with_name(path.name + '.new')
    with temporary.open('w') as stream:
        os.chmod(temporary, 0o600)
        json.dump(value, stream, ensure_ascii=False)
    os.replace(temporary, path)


# ps output (notably lstart) is localized: pin the C locale so parsing is stable.
PS_ENV = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}


class ScanUnavailable(RuntimeError):
    """A ps/lsof probe did not complete: nothing was observed either way."""


def probe(argv, timeout, **options):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **options)
    except subprocess.TimeoutExpired:
        raise ScanUnavailable(f'{Path(argv[0]).name} 超过 {timeout} 秒未完成') from None
    except OSError as error:
        raise ScanUnavailable(f'{Path(argv[0]).name} 无法运行（{error.strerror or error}）') from None


def process_rows():
    result = probe(['/bin/ps', '-axo', 'pid=,ppid=,comm='], 3, env=PS_ENV)
    if result.returncode:
        raise ScanUnavailable('进程范围无法核对')
    rows = []
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3:
            rows.append((int(parts[0]), int(parts[1]), parts[2]))
    return rows


def parse_process_table(text):
    """pid -> (ppid, start time, executable); zombies count as exited."""
    table = {}
    for line in text.splitlines():
        parts = line.split(None, 8)  # pid ppid stat Dow Mon DD HH:MM:SS YYYY comm (C locale)
        if len(parts) == 9 and parts[0].isdigit() and parts[1].isdigit() and not parts[2].startswith('Z'):
            table[int(parts[0])] = (int(parts[1]), ' '.join(parts[3:8]), parts[8])
    return table


def process_table():
    result = probe(['/bin/ps', '-axo', 'pid=,ppid=,stat=,lstart=,comm='], 3, env=PS_ENV)
    if result.returncode:
        raise ScanUnavailable('进程范围无法核对')
    return parse_process_table(result.stdout)


def birth(pid):
    """Start time of a live process (None if gone or a zombie), C locale."""
    result = probe(['/bin/ps', '-p', str(pid), '-o', 'stat=,lstart='], 2, env=PS_ENV)
    parts = result.stdout.split(None, 1) if result.returncode == 0 else []
    if len(parts) != 2 or parts[0].startswith('Z'):
        return None
    return ' '.join(parts[1].split())


def still_alive(processes):
    """Split pid -> start time into (still running, unverifiable). Once ps stops
    answering, the remaining PIDs count as unverifiable without waiting on it again."""
    running, unverified = {}, {}
    for pid, started in processes.items():
        if unverified:
            unverified[pid] = started
            continue
        try:
            if birth(pid) == started:
                running[pid] = started
        except ScanUnavailable:
            unverified[pid] = started
    return running, unverified


def active_connections(pids):
    if not pids:
        return []
    result = probe(['/usr/sbin/lsof', '-nP', '-a', '-p', ','.join(map(str, sorted(pids))), '-i', '-FpcfPnT'], 4)
    if result.returncode not in (0, 1):
        raise ScanUnavailable('连接状态无法核对')
    pid = None
    protocol = None
    rows = []
    for line in result.stdout.splitlines():
        if line.startswith('p'):
            pid = int(line[1:])
        elif line.startswith('f'):
            protocol = None
        elif line.startswith('P'):
            protocol = line[1:]
        elif line.startswith('n') and '->' in line:
            endpoint = line.split('->', 1)[1]
            host, _, port = endpoint.rpartition(':')
            if port.isdigit():
                rows.append({'pid': pid, 'host': host.strip('[]'), 'port': int(port), 'protocol': protocol})
        elif line.startswith('n') and protocol == 'UDP':
            # Unconnected UDP (sendto) has no '->' remote; it must not be invisible.
            rows.append({'pid': pid, 'host': '*', 'port': 0, 'protocol': 'UDP', 'local': line[1:]})
    return rows


def exit_listener_ports():
    """Loopback ports served by proxies/tunnels (Clash, mitmproxy, ssh -L,
    lima...): reaching them would be a second exit besides the guard relay."""
    result = probe(['/usr/sbin/lsof', '-nP', '-iTCP', '-sTCP:LISTEN', '-FcnT'], 6)
    if result.returncode not in (0, 1):
        raise ScanUnavailable('本机监听端口无法核对')
    ports, command = set(), ''
    for line in result.stdout.splitlines():
        if line.startswith('c'):
            command = line[1:]
        elif line.startswith('n'):
            port = line.rpartition(':')[2]
            if port.isdigit() and is_exit_listener(command, int(port)):
                ports.add(int(port))
    return ports


def read_observed_account(profile, cli_dir):
    """Return {'account_uuid': ..., 'profile_uuid': ..., 'cli_uuid': ..., 'email': ...}
    observed in this instance's profile or cli dir."""
    profile_uuid = ''
    cli_uuid = ''
    email = ''
    cfg_file = Path(profile) / 'config.json'
    if cfg_file.is_file() and not cfg_file.is_symlink():
        try:
            data = json.loads(cfg_file.read_text())
            val = data.get('lastKnownAccountUuid')
            if isinstance(val, str) and val.strip():
                profile_uuid = val.strip()
        except (OSError, ValueError):
            pass
    cli_file = Path(cli_dir) / '.claude.json'
    if cli_file.is_file() and not cli_file.is_symlink():
        try:
            oauth = json.loads(cli_file.read_text()).get('oauthAccount', {})
            if isinstance(oauth, dict):
                if isinstance(oauth.get('accountUuid'), str) and oauth['accountUuid'].strip():
                    cli_uuid = oauth['accountUuid'].strip()
                if isinstance(oauth.get('emailAddress'), str) and oauth['emailAddress'].strip():
                    email = oauth['emailAddress'].strip()
        except (OSError, ValueError):
            pass
    return {'account_uuid': profile_uuid or cli_uuid, 'profile_uuid': profile_uuid,
            'cli_uuid': cli_uuid, 'email': email}


def read_peer_account(peer):
    """Merge pinned, bound, and observed account identifiers for a peer instance."""
    obs = read_observed_account(peer.support / 'profile-guarded', peer.support / 'cli')
    uuids = {u for u in (peer.pinned_account_uuid, obs['profile_uuid'], obs['cli_uuid']) if u}
    emails = {e.lower() for e in (peer.pinned_email, obs['email']) if e}
    binding_file = peer.support / 'account-binding.json'
    if binding_file.is_file() and not binding_file.is_symlink():
        try:
            bound = json.loads(binding_file.read_text())
            if isinstance(bound.get('account_uuid'), str) and bound['account_uuid'].strip():
                uuids.add(bound['account_uuid'].strip())
            if isinstance(bound.get('email'), str) and bound['email'].strip():
                emails.add(bound['email'].strip().lower())
        except (OSError, ValueError):
            pass
    return uuids, emails


class Controller:
    def __init__(self, parent_pid=None, instance_name=None):
        self.instance = get_instance(instance_name)
        self.parent_pid = parent_pid
        self.parent_birth = birth(parent_pid) if parent_pid else None
        self.launcher = load_module('official_cli_launcher_readonly', PARENT / 'launcher.py')
        self.guard = load_module('official_cli_guard_readonly', PARENT / 'guard.py')
        self.health = None
        self.relay = None
        self.child = None
        self.owned = {}
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.ip_future = None
        self.usage_future = None
        self.next_ip = 0
        self.next_usage = 0
        self.last_manual = 0
        self.want_start = True
        self.quitting = False
        self.generation = 0
        self.external_locked = True
        self.lock = threading.Lock()
        self.policy_paths = []
        self.exit_ports = set()
        self.resume_future = None
        self.next_resume_check = 0
        self.retry_start_at = None
        self.scan_failures = 0
        self.scan_failed_since = None
        self.policy_hashes = {}
        inst = getattr(self, 'instance', PRIMARY)
        self.state = {'session': uuid.uuid4().hex, 'instance': inst.name, 'title': inst.title,
                      'guard_pid': os.getpid(), 'phase': 'checking',
                      'message': f'正在核对原包与{inst.expected_ip}出口', 'expected_ip': inst.expected_ip,
                      'app_pid': None, 'app_path': str(APP), 'blocked_count': 0,
                      'browser_blocked_count': 0, 'popup_count': 0,
                      'quota_source': '官方终端账号' if inst.has_cli_quota else '未配置终端凭证',
                      'app_login_verified': False, 'quota': None, 'external_locked': True,
                      'run_outcome': 'not_started', 'last_failure': None}

    @property
    def inst(self):
        return getattr(self, 'instance', PRIMARY)

    @property
    def support(self):
        # Honour unittest patches on module-level SUPPORT when running the default instance.
        if self.inst.name == DEFAULT_NAME and SUPPORT != PRIMARY.support:
            return SUPPORT
        return self.inst.support

    @property
    def profile(self):
        if self.inst.name == DEFAULT_NAME and SUPPORT != PRIMARY.support:
            return SUPPORT / ('profile-guarded' if USE_CANDIDATE else 'profile')
        return self.support / ('profile-guarded' if USE_CANDIDATE else 'profile')

    @property
    def native_home(self):
        return self.support / 'home'

    @property
    def timezone(self):
        return self.inst.timezone

    @property
    def keychain_service(self):
        return self.inst.keychain_service

    @property
    def expected_ip(self):
        return self.inst.expected_ip

    @property
    def proxy_url(self):
        return self.inst.proxy_url

    @property
    def active_message(self):
        return f'固定 {self.expected_ip} 出口运行监测'

    def peer_forbidden_ports(self):
        """Ports belonging to any other instance (upstream proxy + relay) or raw xray;
        always forbidden to this instance so two accounts can never cross-connect."""
        ports = {self.inst.proxy_port, *FORBIDDEN_LOCAL_PORTS}
        for peer in peer_instances(self.inst.name):
            ports.add(peer.proxy_port)
            ports.add(peer.relay_port)
        return ports

    def record(self, kind, **fields):
        with (self.support / 'events.jsonl').open('a') as stream:
            stream.write(json.dumps({'at': time.time(), 'session': self.state['session'],
                                     'instance': self.inst.name, 'kind': kind, **fields},
                                    ensure_ascii=False) + '\n')

    def block(self, reason):
        self.stop_app(reason)
        self.state.update(phase='blocked', run_outcome='blocked',
                          last_failure={'at': time.time(), 'message': reason})
        self.record('blocked', reason=reason)

    def event(self, kind, host):
        with self.lock:
            if kind == 'blocked':
                self.state['blocked_count'] += 1
                self.state['last_blocked_host'] = host
            elif kind == 'peer_rejected':
                self.state['peer_rejected_count'] = self.state.get('peer_rejected_count', 0) + 1
            elif kind == 'saturated':
                self.state['relay_saturated_count'] = self.state.get('relay_saturated_count', 0) + 1
            else:
                self.state['connection_count'] = self.state.get('connection_count', 0) + 1

    def snapshot(self):
        with self.lock:
            return dict(self.state, updated_at=time.time())

    def verify_directory_isolation(self):
        """Ensure this instance's support/profile/home/cli directories never overlap
        or symlink into another instance's directories."""
        my_support = self.support.resolve()
        for peer in peer_instances(self.inst.name):
            peer_root = peer.support.resolve()
            if my_support == peer_root or peer_root in my_support.parents or my_support in peer_root.parents:
                raise RuntimeError(f'实例目录与 {peer.name} 重叠，拒绝启动')
            for sub in ('', 'profile-guarded', 'profile', 'home', 'cli', 'tmp', 'commands'):
                candidate = self.support / sub if sub else self.support
                if candidate.exists() or candidate.is_symlink():
                    if candidate.is_symlink():
                        raise RuntimeError(f'独立目录不能是符号链接：{candidate.name}')
                    resolved = candidate.resolve()
                    if resolved == peer_root or peer_root in resolved.parents:
                        raise RuntimeError(f'实例子目录指向 {peer.name}，拒绝启动')

    def verify_account_isolation(self):
        """Enforce 1-to-1 account <-> instance binding and forbid logging the same
        account into both instances."""
        observed = read_observed_account(self.profile, self.support / 'cli')
        if observed['profile_uuid'] and observed['cli_uuid'] and observed['profile_uuid'] != observed['cli_uuid']:
            raise InstanceGuardFailure('account_mismatch',
                                       '本实例 Desktop 与 CLI 账号 UUID 不一致，严禁混用')
        my_uuid = observed['account_uuid']
        my_email = observed['email']
        self.state['account_uuid'] = my_uuid or None
        self.state['account_email'] = my_email or None
        for peer in peer_instances(self.inst.name):
            peer_uuids, peer_emails = read_peer_account(peer)
            if my_uuid and my_uuid in peer_uuids:
                raise InstanceGuardFailure('account_mismatch',
                                           f'账号与实例 {peer.name} 重复，严禁同号双出口或串号')
            if my_email and my_email.lower() in peer_emails:
                raise InstanceGuardFailure('account_mismatch',
                                           f'邮箱与实例 {peer.name} 重复，严禁串号')
        binding_file = self.support / 'account-binding.json'
        pinned_uuid = self.inst.pinned_account_uuid
        pinned_email = self.inst.pinned_email
        bound_data = None
        if binding_file.is_file():
            if binding_file.is_symlink():
                raise RuntimeError('账号绑定文件不能是符号链接')
            try:
                bound_data = json.loads(binding_file.read_text())
                pinned_uuid = pinned_uuid or bound_data.get('account_uuid', '')
                pinned_email = pinned_email or bound_data.get('email', '')
            except (OSError, ValueError):
                raise RuntimeError('账号绑定文件损坏，拒绝放行') from None
        if pinned_uuid and my_uuid and my_uuid != pinned_uuid:
            raise InstanceGuardFailure('account_mismatch',
                                       f'当前登录账号 {my_uuid[:8]} 与本实例绑定账号 {pinned_uuid[:8]} 不符')
        if pinned_email and my_email and my_email.lower() != pinned_email.lower():
            raise InstanceGuardFailure('account_mismatch',
                                       f'当前登录邮箱 {my_email} 与本实例绑定邮箱不符')
        if my_uuid and not binding_file.is_file():
            write_json(binding_file, {'instance': self.inst.name, 'account_uuid': my_uuid,
                                      'email': my_email, 'expected_ip': self.expected_ip,
                                      'bound_at': time.time()})
        elif bound_data is not None and my_email and not bound_data.get('email'):
            bound_data['email'] = my_email
            write_json(binding_file, bound_data)

    def verify_cross_instance_ip(self, my_ip):
        """Ensure two instances never resolve to the same exit IP."""
        if not my_ip:
            return
        for peer in peer_instances(self.inst.name):
            if my_ip == peer.expected_ip:
                raise InstanceGuardFailure('exit_ip_collision',
                                           f'实测出口 {my_ip} 命中另一实例 {peer.name} 的专属 IP')
            peer_state = peer.support / 'state.json'
            if peer_state.is_file() and not peer_state.is_symlink():
                try:
                    data = json.loads(peer_state.read_text())
                    peer_ip = data.get('exit_ip')
                    if peer_ip and peer_ip == my_ip:
                        raise InstanceGuardFailure('exit_ip_collision',
                                                   f'实测出口 {my_ip} 与实例 {peer.name} 当前出口相同')
                except (OSError, ValueError):
                    pass

    def configuration(self, proxy):
        self.verify_directory_isolation()
        for path in [self.profile, self.native_home, self.support / 'cli', self.support / 'tmp', self.support / 'commands']:
            if path.is_symlink():
                raise RuntimeError('独立目录不能是符号链接')
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        library = Path(str(self.profile) + '-3p') / 'configLibrary'
        library.mkdir(mode=0o700, parents=True, exist_ok=True)
        policy_id = '5b98d0da-247c-4ad5-8fe8-9ebc48d6482d'
        policy = library / (policy_id + '.json')
        metadata = library / '_meta.json'
        write_json(policy, {'egressProxyUrl': proxy, 'disableAutoUpdates': True})
        write_json(metadata, {'appliedId': policy_id})
        gate = self.support / 'browser.sb'
        gate.write_text(browser_guard_profile(APP))
        ssh_configs = self.ssh_configuration() if USE_CANDIDATE else []
        code_root = SUPPORT
        self.policy_paths = [policy, metadata, code_root / 'controller.py', code_root / 'relay.py',
                             code_root / 'core.py', code_root / 'usage.py', self.support / 'browser_hold.py', gate]
        for extra in ('instances.py', 'egress_config.py', 'exit_health.py', 'instance_browser_guard.py'):
            if (code_root / extra).is_file():
                self.policy_paths.append(code_root / extra)
        self.policy_paths += ssh_configs
        self.policy_hashes = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in self.policy_paths}

    def ssh_configuration(self):
        """ssh locates ~/.ssh through the passwd entry, not $HOME, so the isolated
        HOME cannot carry an ssh config (observed 2026-10-18: a Code `ssh` went
        direct and was killed). The real ~/.ssh/config instead includes two blocks
        that only match inside Claude Guarded: multiplexing off first, then every first
        hop through the relay address written in relay.addr. Refuse to start if
        they are missing; return them so changes during the session are noticed."""
        ssh = Path(pwd.getpwuid(os.getuid()).pw_dir) / '.ssh'
        config = (ssh / 'config').read_text() if (ssh / 'config').is_file() else ''
        lines = [line.strip() for line in config.splitlines() if line.strip() and not line.strip().startswith('#')]
        pre, post = ssh / 'claudeguarded-pre.conf', ssh / 'claudeguarded-post.conf'
        if (not lines or lines[0] != f'Include {pre}' or lines[-2:] != ['Match all', f'Include {post}']
                or not pre.is_file() or not post.is_file()):
            raise RuntimeError('ssh 改道配置缺失（~/.ssh/config 首尾的 claudeguarded 引入），拒绝启动')
        inst = getattr(self, 'instance', None) if isinstance(self, Controller) else None
        if inst is not None and (inst.name != DEFAULT_NAME or SUPPORT == PRIMARY.support):
            support_str = str(self.support)
            if support_str not in pre.read_text() or f'{support_str}/relay.addr' not in post.read_text():
                raise RuntimeError(f'ssh 改道配置缺少实例 {inst.name} 的规则，拒绝启动')
        return [pre, post]

    def new_health(self):
        if self.inst.name == DEFAULT_NAME:
            health = self.guard.NetworkHealth(self.launcher)
            # Watch the pinned proxy configuration only, not the terminal CLI's source files:
            # an unrelated edit to the CLI launcher must not stop this App (2026-10-17).
            health.paths = [self.launcher.PROXY_FILE, self.launcher.SUPPORT / 'proxy.yaml']
            health.digests = health._digests()
            return health
        return InstanceNetworkHealth(self.inst)

    def is_egress_failure(self, error):
        guard_cls = getattr(getattr(self, 'guard', None), 'GuardFailure', InstanceGuardFailure)
        return isinstance(error, (guard_cls, InstanceGuardFailure)) and getattr(error, 'code', None) in EGRESS_FAILURES

    def pause_egress(self, error):
        if self.state.get('phase') != 'paused':
            if self.relay:
                self.relay.pause()
            self.state.update(phase='paused', egress_paused_at=time.time(),
                              message=f'{str(error)[:80]}；已切断出口，App保持运行，确认{self.expected_ip}后自动恢复')
            self.record('egress_paused', reason=getattr(error, 'code', 'unknown'))
            self.next_resume_check = time.monotonic()

    def verified_health(self):
        health = self.new_health()
        status = health(True)
        self.verify_cross_instance_ip(status.get('exit_ip'))
        self.verify_account_isolation()
        return health, status

    def poll_resume(self, now):
        """While paused, re-verify the exit with a fresh check; resume only on success."""
        if self.resume_future is None and now >= self.next_resume_check:
            self.resume_future = self.executor.submit(self.verified_health)
        if self.resume_future and self.resume_future.done():
            try:
                health, status = self.resume_future.result()
            except Exception:
                self.next_resume_check = time.monotonic() + RESUME_CHECK_SECONDS
            else:
                self.health = health
                if self.relay:
                    self.relay.resume()
                self.state.update(status, phase='active', message=self.active_message, egress_paused_at=None)
                self.record('egress_resumed')
                self.next_ip = now + 60
            self.resume_future = None

    def scan_unavailable(self, error):
        """Skip this round's process scan; raise (stop the App) only when no scan has
        succeeded for SCAN_GRACE_SECONDS of awake time and SCAN_GRACE_FAILURES rounds."""
        now = time.monotonic()  # mach_absolute_time: sleep does not count
        if not self.scan_failures:
            self.scan_failed_since = now
            self.state['scan_unavailable_since'] = time.time()
            self.record('scan_unavailable', reason=str(error)[:120])
        self.scan_failures += 1
        self.state['scan_failures'] = self.scan_failures
        blind = now - self.scan_failed_since
        if self.scan_failures >= SCAN_GRACE_FAILURES and blind >= SCAN_GRACE_SECONDS:
            raise RuntimeError(f'进程扫描连续 {self.scan_failures} 次、{int(blind)} 秒未能完成（{error}），已停止')
        if self.state.get('phase') == 'active':
            self.state['message'] = f'系统繁忙，进程扫描暂缓重试（第 {self.scan_failures} 次）'

    def scan_recovered(self):
        if self.scan_failures:
            self.record('scan_recovered', failures=self.scan_failures,
                        seconds=round(time.monotonic() - self.scan_failed_since, 1))
            if self.state.get('phase') == 'active':
                self.state['message'] = self.active_message
        self.scan_failures = 0
        self.scan_failed_since = None
        self.state.update(scan_failures=0, scan_unavailable_since=None)

    def parent_gone(self):
        try:
            return birth(self.parent_pid) != self.parent_birth
        except ScanUnavailable:
            return False  # unknown this round (system busy): ask again next round

    def verify_app(self):
        if USE_CANDIDATE and not CANDIDATE_APP.exists():
            raise RuntimeError('Claude Guarded 副本缺失，拒绝启动（回退原包需显式创建 use-original-app）')
        signature = subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(APP)],
                                   capture_output=True, timeout=40)
        if signature.returncode:
            raise RuntimeError('App签名校验失败')
        if not USE_CANDIDATE:
            return
        manifest = json.loads(CANDIDATE_MANIFEST.read_text())
        asar = APP / 'Contents/Resources/app.asar'
        if hashlib.sha256(asar.read_bytes()).hexdigest() != manifest['output_sha256']:
            raise RuntimeError('Claude Guarded 补丁包与清单不一致，拒绝启动')
        details = subprocess.run(['/usr/bin/codesign', '-dv', str(APP)], capture_output=True, text=True, timeout=20)
        if 'flags=0x2(adhoc)' not in details.stderr or 'Identifier=local.claude-egress-guard.claudeguarded\n' not in details.stderr:
            raise RuntimeError('Claude Guarded 签名标识不符，拒绝启动')

    def unlock_keychain(self):
        # Dedicated keychain in the isolated HOME; its password lives in one item
        # of the real login keychain .
        keychain = load_module('claudeguarded_keychain', SUPPORT / 'keychain.py')
        real = {'PATH': '/usr/bin:/bin', 'HOME': pwd.getpwuid(os.getuid()).pw_dir}
        account = os.environ.get('USER', 'claudeguarded')
        def security(*args):
            try:
                return subprocess.run(['/usr/bin/security', *args], env=real, capture_output=True,
                                      text=True, timeout=30)
            except (subprocess.TimeoutExpired, OSError):
                # Exception text would include argv (the password): replace it.
                raise RuntimeError('钥匙串命令失败或超时') from None
        found = security('find-generic-password', '-s', self.keychain_service, '-a', account, '-w')
        password = found.stdout.strip() if found.returncode == 0 else ''
        if not password:
            if keychain.keychain_path(self.native_home).exists():
                raise RuntimeError('专用钥匙串密码缺失，拒绝启动')
            password = secrets.token_hex(24)
            added = security('add-generic-password', '-s', self.keychain_service, '-a', account,
                             '-l', f'Claude Guarded ({self.inst.name}) isolated keychain', '-w', password)
            if added.returncode:
                raise RuntimeError('无法保存专用钥匙串密码')
        if keychain.ensure_open_safe_storage(self.native_home, password):
            # One-time migration: earlier logins were encrypted with the old key.
            self.record('keychain_recreated')
        if keychain.migrate_safe_storage_name(self.native_home):
            self.record('safe_storage_renamed')  # "Claude Guarded" item copied to the official name
        # Each rebuild changes the ad-hoc cdhash (= keychain partition): allow this build.
        details = subprocess.run(['/usr/bin/codesign', '-dvvv', str(APP)], capture_output=True, text=True, timeout=20)
        cdhash = next((line.split('=', 1)[1].strip() for line in details.stderr.splitlines()
                       if line.startswith('CDHash=')), '')
        keychain.allow_app_partition(self.native_home, password, cdhash)

    def environment(self, proxy):
        env = {k: os.environ[k] for k in ['USER', 'LOGNAME', 'LANG', 'LC_CTYPE'] if k in os.environ}
        env.update({'HOME': str(self.native_home), 'CFFIXED_USER_HOME': str(self.native_home),
                    'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'TMPDIR': str(self.support / 'tmp') + '/',
                    'CLAUDE_CONFIG_DIR': str(self.support / 'cli'),
                    'ANTHROPIC_CONFIG_DIR': str(self.support / 'cli/anthropic'),
                    'CLAUDE_CODE_PROXY_RESOLVES_HOSTS': '1',
                    'HTTP_PROXY': proxy, 'HTTPS_PROXY': proxy, 'http_proxy': proxy, 'https_proxy': proxy,
                    'ALL_PROXY': proxy, 'all_proxy': proxy,
                    'NO_PROXY': 'localhost,127.0.0.1,::1', 'no_proxy': 'localhost,127.0.0.1,::1'})
        if USE_CANDIDATE:
            deny_ports = set(self.exit_ports) | self.peer_forbidden_ports()
            # Set before exec so native layers (Swift, Chromium) also start in it.
            env.update({'TZ': self.timezone, 'CLAUDEGUARDED_TIMEZONE': self.timezone,
                        # Node guard refuses these loopback ports before connecting.
                        'CLAUDEGUARDED_DENY_LOOPBACK_PORTS': ','.join(map(str, sorted(deny_ports))),
                        # Node http/https/fetch use HTTP(S)_PROXY instead of direct sockets.
                        'NODE_USE_ENV_PROXY': '1',
                        'CLAUDEGUARDED_RELAY': proxy.split('//', 1)[-1]})
        if self.external_locked:
            env['BROWSER'] = str(self.support / 'browser_hold.py')
        return env

    def authorize_relay_peer(self, client_port):
        """Verify that a client connecting to this instance's relay belongs to this
        instance's own App process tree (never the other instance's App or an external tool)."""
        child = self.child
        if child is None or child.poll() is not None or not self.relay:
            return False
        pid = loopback_client_pid(client_port, self.relay.server_address[1])
        if pid is None:
            return False
        with self.lock:
            if pid == child.pid or pid in self.owned:
                return True
            roots = {child.pid} | set(self.owned)
        try:
            rows = process_rows()
        except ScanUnavailable:
            return False
        tree = descendants(roots, rows)
        return pid in tree

    def other_app_running_for_same_profile(self, rows):
        """True if another Claude process is already running with this instance's profile,
        or an unmanaged main Claude binary from our APP bundle is running."""
        profile_pattern = re.compile(re.escape(str(self.profile)) + r'(?:$|[\s/])')
        main_exe = str(APP / 'Contents/MacOS/Claude')
        for pid, _, exe in rows:
            if not exe.startswith(str(APP) + '/'):
                continue
            try:
                cmd = probe(['/bin/ps', '-ww', '-p', str(pid), '-o', 'command='], 2, env=PS_ENV).stdout
            except ScanUnavailable:
                return True
            if profile_pattern.search(cmd):
                return True
            if exe == main_exe and '--type=' not in cmd and '--user-data-dir=' not in cmd:
                return True
        return False

    def start_app(self):
        self.generation += 1
        if self.owned:
            raise RuntimeError('上次App仍有进程未停止，暂不启动')
        self.scan_failures, self.scan_failed_since = 0, None
        self.state.update(scan_failures=0, scan_unavailable_since=None)
        self.verify_directory_isolation()
        rows = process_rows()
        if self.other_app_running_for_same_profile(rows):
            raise RuntimeError('检测到本实例另一份托管App，请先关闭它再从守卫启动')
        self.verify_app()
        if USE_CANDIDATE:
            findings = proxy_directive_files(self.native_home, real_ssh=Path(pwd.getpwuid(os.getuid()).pw_dir) / '.ssh')
            if findings:
                raise RuntimeError('检测到会被加载的代理配置，拒绝启动：' + '、'.join(findings)[:120])
            self.unlock_keychain()
        self.exit_ports = exit_listener_ports() | self.peer_forbidden_ports()
        self.health = self.new_health()
        status = self.health(True)
        self.verify_cross_instance_ip(status.get('exit_ip'))
        self.verify_account_isolation()
        try:
            self.relay = Relay(self.event, upstream=('127.0.0.1', self.inst.proxy_port),
                               port=self.inst.relay_port, peer_authorized=self.authorize_relay_peer)
        except OSError as error:
            raise RuntimeError(f'本实例固定中继端口 {self.inst.relay_port} 被占用（{error.strerror or error}），拒绝启动') from None
        self.relay.start()
        # ssh ProxyCommand reads the relay address from here (see ssh_configuration).
        relay_addr = self.support / 'relay.addr'
        relay_addr.write_text(self.relay.url.split('//', 1)[-1] + '\n')
        relay_addr.chmod(0o600)
        self.configuration(self.relay.url)
        if self.quitting or (self.parent_pid and birth(self.parent_pid) != self.parent_birth):
            raise RuntimeError('守卫窗口已退出，取消启动')
        argv = [str(APP / 'Contents/MacOS/Claude'), '--user-data-dir=' + str(self.profile),
                '--proxy-server=' + self.relay.url, '--disable-quic']
        if self.external_locked:
            argv = ['/usr/bin/sandbox-exec', '-f', str(self.support / 'browser.sb'), *argv]
        log = (self.support / 'app-console.log').open('ab')
        os.chmod(self.support / 'app-console.log', 0o600)
        try:
            self.child = subprocess.Popen(argv, cwd=self.support, env=self.environment(self.relay.url),
                                          stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                          start_new_session=True)
        finally:
            log.close()
        with self.lock:
            self.owned = {self.child.pid: birth(self.child.pid)}
        self.state.update(status, phase='active', message=self.active_message, app_pid=self.child.pid,
                          external_locked=self.external_locked,
                          run_outcome='running', last_failure=None,
                          app_birth=self.owned[self.child.pid], front_port=self.relay.server_address[1])
        self.record('started', app_pid=self.child.pid, external_locked=self.external_locked,
                    front_port=self.relay.server_address[1], exit_ip=status.get('exit_ip'))
        self.next_ip = time.monotonic() + 60

    def stop_app(self, reason='已停止本次App'):
        self.generation += 1
        if self.relay:
            self.relay.stop()
            (self.support / 'relay.addr').unlink(missing_ok=True)
            self.relay = None
        child = self.child
        if child and child.poll() is None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(child.pid, sig)
                except (ProcessLookupError, PermissionError):
                    # macOS returns EPERM for an unreaped zombie-only group.
                    # Still verify/reap the child and track recorded survivors below.
                    break
                try:
                    child.wait(timeout=3)
                    break
                except subprocess.TimeoutExpired:
                    # Even SIGKILL can take time under system pressure. Preserve
                    # PID/birth tracking below; poll() retries unfinished cleanup.
                    continue
        if child:
            child.poll()  # reap a child that exited during a timed-out wait
        if child and child.returncode is not None:
            self.owned.pop(child.pid, None)  # reaped here: known gone, nothing for ps to verify
        # A previously observed child may have detached. Never use a name-wide kill;
        # only processes whose start time still matches, escalating if they linger.
        alive = self.terminate(self.owned)
        self.child = None
        self.owned = alive  # keep tracking anything that refused to exit
        self.state.update(phase='stopped', message=reason, app_pid=None,
                          last_app_exit_code=child.returncode if child else self.state.get('last_app_exit_code'))
        if alive:
            self.state.update(phase='blocked', message=f'{len(alive)} 个本次App进程未能停止，持续处理中',
                              stop_incomplete=sorted(alive))
        else:
            self.state.pop('stop_incomplete', None)

    @staticmethod
    def terminate(processes):
        """SIGTERM, then SIGKILL, processes identified by (pid, start time). A process
        whose start time cannot be read now (ps busy) is not signalled, since its PID
        could be someone else's by now; it is returned as still alive so the caller
        keeps tracking it (stop_incomplete) and tries again on a later round."""
        alive, unverified = still_alive({pid: started for pid, started in processes.items() if started})
        for sig in (signal.SIGTERM, signal.SIGKILL):
            for pid in alive:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
            deadline = time.monotonic() + 3
            while alive and time.monotonic() < deadline:
                running, unknown = still_alive(alive)
                alive = {**running, **unknown}  # verified and signalled moments ago: escalate
                time.sleep(0.1)
            if not alive:
                break
        return {**alive, **unverified}

    def query_usage(self):
        if not self.inst.has_cli_quota:
            return {'ok': False, 'error': 'credential_unavailable', 'checked_at': time.time()}
        args = ['/usr/bin/sandbox-exec', '-p', self.launcher.sandbox_profile(self.inst.proxy_port),
                sys.executable, '-B', str(SUPPORT / 'usage.py')]
        result = subprocess.run(args, cwd=self.support,
                                env=self.launcher.clean_environment(os.environ, self.proxy_url),
                                capture_output=True, text=True, timeout=18)
        if result.returncode:
            return {'ok': False, 'error': 'query_unavailable', 'checked_at': time.time()}
        return json.loads(result.stdout)

    def open_in_dedicated_browser(self, url):
        """Open an App link in this instance's dedicated browser (each instance
        uses its own proxy port), outside the App's process tree."""
        from urllib.parse import urlsplit
        now = time.monotonic()
        self.open_times = [t for t in getattr(self, 'open_times', []) if now - t < 60]
        try:
            parts = urlsplit(url) if isinstance(url, str) and len(url) <= 8192 else None
        except ValueError:
            parts = None
        if (not parts or parts.scheme not in ('http', 'https') or not parts.hostname
                or len(self.open_times) >= 10 or not self.external_locked):
            self.state['browser_blocked_count'] += 1
            return
        self.open_times.append(now)
        log = os.open(str(self.support / 'browser-open.log'), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            if self.inst.name == DEFAULT_NAME:
                argv = ['/usr/bin/python3', str(PARENT / 'browser_guard.py'), 'open', url]
                cwd = PARENT
            else:
                argv = ['/usr/bin/python3', str(SUPPORT / 'instance_browser_guard.py'),
                        '--instance', self.inst.name, 'open', url]
                cwd = self.support
            subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                             start_new_session=True, close_fds=True)
        finally:
            os.close(log)
        self.state['browser_opened_count'] = self.state.get('browser_opened_count', 0) + 1
        self.state['last_opened_host'] = parts.hostname  # host only: URLs may carry auth codes

    def commands(self):
        # Only published *.json files (writers rename from a temporary name).
        for path in sorted((self.support / 'commands').glob('*.json'))[:30]:
            try:
                if path.is_symlink() or path.stat().st_size > 16384:  # room for long login links
                    continue
                command = json.loads(path.read_text())
                if command.get('session') != self.state['session']:
                    continue
                action = command.get('action')
                if action == 'quit':
                    self.quitting = True
                elif action == 'stop':
                    self.want_start = False
                    self.stop_app()
                elif action == 'start' and not self.child:
                    self.want_start = True
                elif action in ('external_block_on', 'external_block_off'):
                    self.external_locked = action == 'external_block_on'
                    self.state['external_locked'] = self.external_locked
                    self.stop_app('外链模式已切换，正在重新核对')
                    self.want_start = True
                elif action == 'refresh' and time.monotonic() - self.last_manual >= 30:
                    self.last_manual = time.monotonic()
                    self.next_usage = 0
                    self.next_ip = 0
                elif action == 'popup_dismissed':
                    self.state['popup_count'] += 1
                elif action == 'browser_blocked':
                    self.state['browser_blocked_count'] += 1
                elif action == 'open_url':
                    self.open_in_dedicated_browser(command.get('url'))
            except (OSError, ValueError):
                pass
            finally:
                path.unlink(missing_ok=True)

    def poll(self):
        self.commands()
        if self.child is None and self.owned:
            self.owned = self.terminate(self.owned)
            if not self.owned:
                self.state.pop('stop_incomplete', None)
        if self.want_start and self.child is None:
            self.want_start = False
            try:
                self.start_app()
                self.retry_start_at = None
            except Exception as error:
                self.block(str(error)[:180])
                if self.is_egress_failure(error) or isinstance(error, ScanUnavailable):
                    # The exit may come back on its own (flaky upstream), and a busy system
                    # (ps/lsof timing out after a wake) settles: retry the start.
                    self.retry_start_at = time.monotonic() + START_RETRY_SECONDS
        if self.child is None and self.retry_start_at and time.monotonic() >= self.retry_start_at:
            self.retry_start_at = None
            self.want_start = True
        if self.child:
            if self.child.poll() is not None:
                code = self.child.returncode
                if code:
                    self.block(f'App异常退出（代码 {code}）')
                else:
                    self.stop_app('App已退出')
                    self.state['run_outcome'] = 'app_exited'
            else:
                try:
                    if self.state.get('phase') != 'paused':
                        try:
                            self.state.update(self.health(False))
                            self.verify_cross_instance_ip(self.state.get('exit_ip'))
                            self.verify_account_isolation()
                        except Exception as error:
                            if not self.is_egress_failure(error):
                                raise
                            self.pause_egress(error)
                    for path in self.policy_paths:
                        if hashlib.sha256(path.read_bytes()).hexdigest() != self.policy_hashes[str(path)]:
                            raise RuntimeError('本次App的守卫或代理策略发生变化')
                    if USE_CANDIDATE:
                        self.ssh_configuration()  # the claudeguarded includes must stay first/last
                        real_ssh = Path(pwd.getpwuid(os.getuid()).pw_dir) / '.ssh'
                        if ssh_proxycommand_findings(real_ssh):
                            raise RuntimeError('ssh 配置出现会抢先于守卫改道的 ProxyCommand，已停止')
                    try:
                        table = process_table()
                        with self.lock:
                            # Keep watching processes that detached from the tree (same start time);
                            # forget those this complete table shows gone or reused, so a later stop
                            # (possibly while ps is busy) only has live processes to account for.
                            self.owned = {pid: started for pid, started in self.owned.items()
                                          if pid in table and table[pid][1] == started}
                            roots = {self.child.pid} | set(self.owned)
                        owned = descendants(roots,
                                            [(pid, ppid, exe) for pid, (ppid, _, exe) in table.items()])
                        with self.lock:
                            for pid in owned:
                                if pid in table:
                                    self.owned[pid] = table[pid][1]  # refresh: a reused PID is a new process
                            owned |= set(self.owned)
                        exits = exit_listener_ports() | self.exit_ports | self.peer_forbidden_ports()
                        connections = active_connections(owned)
                    except ScanUnavailable as error:
                        self.scan_unavailable(error)  # raises once the grace is used up
                        connections = []
                    else:
                        self.scan_recovered()
                    # What a completed scan saw is acted on at once, as before.
                    for connection in connections:
                        if not connection_is_unexpected(connection['host'], connection['port'],
                                                        connection['protocol'], exits, connection.get('local')):
                            continue
                        executable = table.get(connection['pid'], (0, '', ''))[2]
                        self.state['network_violation'] = dict(connection, process=Path(executable).name)
                        if connection['pid'] == self.child.pid or executable.startswith(str(APP) + '/'):
                            raise RuntimeError('检测到本次App的非预期网络连接，已停止')
                        # A tool/child process (e.g. a shell command in Code): stop only it.
                        left = self.terminate({connection['pid']: table[connection['pid']][1]})
                        if left:
                            raise RuntimeError('违规子进程无法停止，已停止整个App')
                        self.state['killed_processes'] = self.state.get('killed_processes', 0) + 1
                        self.record('process_killed', pid=connection['pid'], process=Path(executable).name,
                                    remote=f"{connection['host']}:{connection['port']}", protocol=connection['protocol'])
                except Exception as error:
                    self.block(str(error)[:180])
        now = time.monotonic()
        if self.state.get('phase') == 'paused' and self.child:
            self.poll_resume(now)
        if self.health and now >= self.next_ip and self.ip_future is None and self.state.get('phase') != 'paused':
            self.ip_generation = self.generation
            self.ip_future = self.executor.submit(self.health, True)
            self.next_ip = now + 60
        if self.ip_future and self.ip_future.done():
            try:
                result = self.ip_future.result()
                if self.ip_generation == self.generation:
                    self.verify_cross_instance_ip(result.get('exit_ip'))
                    self.state.update(result)
                    # Keep a scan-trouble notice (scan_unavailable) until the scan recovers.
                    if self.state.get('phase') == 'active' and not self.scan_failures:
                        self.state['message'] = self.active_message
            except Exception as error:
                if self.ip_generation == self.generation:
                    if self.is_egress_failure(error) and self.child:
                        self.pause_egress(error)
                    else:
                        self.block(str(error)[:180])
            self.ip_future = None
        if (self.inst.has_cli_quota and self.health and self.state['phase'] in ('active', 'stopped')
                and now >= self.next_usage and self.usage_future is None):
            self.usage_future = self.executor.submit(self.query_usage)
            self.next_usage = now + random.SystemRandom().uniform(300, 600)
        if self.usage_future and self.usage_future.done():
            try:
                value = self.usage_future.result()
            except Exception:
                value = {'ok': False, 'error': 'query_unavailable', 'checked_at': time.time()}
            if value.get('ok'):
                self.state['quota'] = value
                self.state['quota_error'] = None
            else:
                self.state['quota_error'] = value.get('error', 'query_unavailable')
                self.next_usage = max(self.next_usage, now + value.get('retry_after', 300))
            self.usage_future = None
        write_json(self.support / 'state.json', self.snapshot())

    def run(self, smoke_seconds=None):
        start = time.monotonic()
        try:
            while not self.quitting:
                if self.parent_pid and self.parent_gone():
                    break
                if smoke_seconds and time.monotonic() - start > smoke_seconds:
                    break
                self.poll()
                time.sleep(2)
        finally:
            self.stop_app('守卫已退出，本次App已关闭')
            if self.owned:
                # Do not claim a clean close while App processes are still alive.
                self.state.update(phase='stop_incomplete', stop_incomplete=sorted(self.owned),
                                  message=f'守卫已退出，但仍有 {len(self.owned)} 个本次App进程未能停止')
                self.record('stop_incomplete', pids=sorted(self.owned))
            else:
                self.state['phase'] = 'closed'
                if self.state.get('last_failure'):
                    self.state['message'] = self.state['last_failure']['message'] + '（守卫已退出）'
                self.record('closed', run_outcome=self.state['run_outcome'])
            write_json(self.support / 'state.json', self.snapshot())
            self.executor.shutdown(wait=True, cancel_futures=True)


def raise_open_file_limit(wanted=4096):
    """The relay needs two sockets per tunnel; macOS starts processes at 256."""
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
    if soft < target:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))


def main():
    os.umask(0o077)
    raise_open_file_limit()
    parser = argparse.ArgumentParser()
    parser.add_argument('--instance', default=DEFAULT_NAME, choices=sorted(INSTANCES) or None)
    parser.add_argument('--all-status', action='store_true')
    parser.add_argument('--parent-pid', type=int)
    parser.add_argument('--smoke-seconds', type=int)
    parser.add_argument('--status', action='store_true')
    args = parser.parse_args()
    if CONFIG_ERROR:
        raise SystemExit('claude-official-app: ' + CONFIG_ERROR)
    if args.all_status:
        out = {}
        for name, cfg in INSTANCES.items():
            state_file = cfg.support / 'state.json'
            out[name] = json.loads(state_file.read_text()) if state_file.exists() else {}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    instance = get_instance(args.instance)
    if args.status:
        state_file = instance.support / 'state.json'
        print(state_file.read_text() if state_file.exists() else '{}')
        return
    (instance.support / 'commands').mkdir(mode=0o700, parents=True, exist_ok=True)
    with (instance.support / 'controller.lock').open('w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(f'官方App守卫 ({instance.name}) 已在运行')
        controller = Controller(args.parent_pid, instance_name=instance.name)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, lambda *_: setattr(controller, 'quitting', True))
        controller.run(args.smoke_seconds)


if __name__ == '__main__':
    main()
