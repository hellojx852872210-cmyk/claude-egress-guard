"""Instance-parameterized fixed-exit health verifier (mirrors CLI guard semantics)."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit

import egress_config
from instances import FORBIDDEN_LOCAL_PORTS

REJECT_PORTS = set(FORBIDDEN_LOCAL_PORTS)
# Exit lookup: through a residential exit the TLS handshake to a lookup service can take
# 0.8-6.4 s, so a short timeout reads a correct but slow exit as "unverifiable" and keeps
# the App blocked. Wait longer, and ask both services once more before giving up. Any
# answer that is not the fixed exit still fails at once.
# Same values as the CLI guard (guard.py), which the primary instance uses.
PROBE_ENDPOINTS = ('https://api.ipify.org', 'https://checkip.amazonaws.com')
PROBE_CONNECT_SECONDS = 8
PROBE_MAX_SECONDS = 10
PROBE_ROUNDS = 2
PROBE_ROUND_PAUSE_SECONDS = 1.0
# No new lookup starts once this much of the check has passed: a blackholed line
# costs about 2 x PROBE_MAX_SECONDS, not every round (the App start and the CLI
# loop wait for the check). The second round only runs after quick failures.
PROBE_BUDGET_SECONDS = 20
class GuardFailure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def validate_proxy(value, expected_port=None):
    if not isinstance(value, str) or not value:
        raise ValueError('尚未绑定专用代理；不会启动联网或回退到其他出口。')
    try:
        u = urlsplit(value)
        port = u.port
    except ValueError:
        raise ValueError('代理地址无效。') from None
    if (u.scheme != 'http' or u.hostname != '127.0.0.1' or not port
            or u.username is not None or u.password is not None
            or u.path not in ('', '/') or u.query or u.fragment
            or port in REJECT_PORTS
            or (expected_port is not None and port != expected_port)):
        raise ValueError(f'仅接受专用 http://127.0.0.1:{expected_port or "端口"}；禁止回退或 URL 凭据。')
    return port


def clean_probe_environment(inherited, proxy, cli_config):
    keep = {'HOME', 'USER', 'LOGNAME', 'TERM', 'COLORTERM', 'LANG', 'LC_ALL',
            'LC_CTYPE', 'TMPDIR'}
    env = {k: v for k, v in inherited.items() if k in keep}
    env.update({
        'PATH': '/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin',
        'CLAUDE_CONFIG_DIR': str(cli_config),
        'ANTHROPIC_CONFIG_DIR': str(Path(cli_config) / 'anthropic'),
        'CLAUDE_CODE_CERT_STORE': 'bundled',
        'CLAUDE_CODE_PROXY_RESOLVES_HOSTS': '1',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1',
        'CLAUDE_AUTO_BACKGROUND_TASKS': '0',
        'DISABLE_AUTOUPDATER': '1',
        'BROWSER': '/usr/bin/false',
        'NODE_USE_ENV_PROXY': '1',
    })
    target = proxy or 'http://127.0.0.1:9'
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
        env[key] = target
    env['NO_PROXY'] = env['no_proxy'] = 'localhost,127.0.0.1,::1,[::1]'
    return env


def probe_sandbox_profile(port, proxy_support):
    proxy_support = Path(proxy_support)
    lines = [
        '(version 1)',
        '(allow default)',
        '(deny network-outbound)',
        '(deny appleevent-send)',
        '(deny mach-lookup (global-name "com.apple.lsd.open")'
        ' (global-name "com.apple.coreservices.launchservicesd"))',
        f'(allow network-outbound (remote tcp "localhost:{int(port)}"))',
        f'(deny file-write* (subpath {json.dumps(str(proxy_support))}))',
        f'(deny file-read* (literal {json.dumps(str(proxy_support / "proxy.yaml"))}))',
    ]
    for p in ['/usr/bin/open', '/usr/bin/osascript', '/bin/launchctl']:
        lines.append(f'(deny process-exec (literal "{p}"))')
    return '\n'.join(lines)


def verify_launchd_proxy_owner(label, port):
    full_label = f'gui/{os.getuid()}/{label}'
    try:
        service = subprocess.run(['/bin/launchctl', 'print', full_label],
                                 capture_output=True, text=True, timeout=3)
        match = re.search(r'^\s*pid = (\d+)\s*$', service.stdout, re.MULTILINE)
        if service.returncode or not match:
            raise ValueError(f'专用代理服务 {label} 未运行；不会回退。')
        pid = match.group(1)
        listener = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-p', pid,
                                   f'-iTCP:{int(port)}', '-sTCP:LISTEN', '-Fp'],
                                  capture_output=True, text=True, timeout=3)
        if listener.returncode or 'p' + pid not in listener.stdout.splitlines():
            raise ValueError(f'{port} 未由专用代理服务 {label} 监听；不会连接其他进程。')
        return int(pid)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError('无法确认专用代理进程身份，已停止。') from None


def validate_mihomo_config(raw, instance):
    return egress_config.valid_mihomo_config(raw, instance)


class InstanceNetworkHealth:
    """Exit health check parameterized by InstanceConfig."""

    def __init__(self, instance):
        self.instance = instance
        self.proxy_pid = None
        self.exit_ip = None
        self.last_ip_at = None
        self.proxy_file = instance.proxy_support / 'proxy.json'
        self.yaml_file = instance.proxy_support / 'proxy.yaml'
        if self.proxy_file.is_symlink() or self.yaml_file.is_symlink():
            raise GuardFailure('unexpected_configuration', '专用代理配置不能是符号链接。')
        self.paths = [self.proxy_file, self.yaml_file]
        try:
            self.digests = self._digests()
            data = json.loads(self.proxy_file.read_text())
            raw = json.loads(self.yaml_file.read_text())
        except (OSError, ValueError):
            raise GuardFailure('unexpected_configuration', '无法读取独立代理配置，已停止。') from None
        if (data.get('expected_exit_ip') != instance.expected_ip
                or data.get('proxy_url') != instance.proxy_url
                or data.get('label') != instance.launchd_label
                or data.get('node') != instance.node_name):
            raise GuardFailure('unexpected_configuration', '固定出口配置不符，已停止。')
        self.url = data.get('proxy_url')
        try:
            validate_proxy(self.url, expected_port=instance.proxy_port)
        except ValueError as exc:
            raise GuardFailure('unexpected_configuration', str(exc)) from None
        if not validate_mihomo_config(raw, instance):
            raise GuardFailure('unexpected_configuration', '专用代理规则不符合固定出口要求，已停止。')

    def _digests(self):
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in self.paths}

    def _probe_ip(self):
        env = clean_probe_environment(os.environ, self.url, self.instance.cli_config)
        profile = probe_sandbox_profile(self.instance.proxy_port, self.instance.proxy_support)
        started = time.monotonic()
        for round_index in range(PROBE_ROUNDS):
            if round_index:
                if time.monotonic() - started + PROBE_ROUND_PAUSE_SECONDS >= PROBE_BUDGET_SECONDS:
                    break
                time.sleep(PROBE_ROUND_PAUSE_SECONDS)
            for endpoint in PROBE_ENDPOINTS:
                if time.monotonic() - started >= PROBE_BUDGET_SECONDS:
                    break
                args = ['/usr/bin/sandbox-exec', '-p', profile,
                        '/usr/bin/curl', '-q', '--silent', '--show-error', '--fail',
                        '--connect-timeout', str(PROBE_CONNECT_SECONDS),
                        '--max-time', str(PROBE_MAX_SECONDS), '--proto', '=https',
                        '--proxy', self.url, '--noproxy', '', endpoint]
                try:
                    response = subprocess.run(args, env=env, capture_output=True, text=True,
                                              timeout=PROBE_MAX_SECONDS + 2)
                    if response.returncode < 0:
                        # curl was killed by a signal (Ctrl+C reaches the whole foreground group):
                        # stop here instead of asking the next service. Still a failure.
                        raise GuardFailure('proxy_unavailable', '出口查询被中断，无法确认出口。')
                    if response.returncode:
                        continue
                    ip = str(ipaddress.ip_address(response.stdout.strip()))
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    continue
                if ip != self.instance.expected_ip:
                    raise GuardFailure('exit_ip_changed',
                                       f'出口变成 {ip}，与固定出口 {self.instance.expected_ip} 不符。')
                return ip
        raise GuardFailure('exit_ip_unverifiable', '两个查询服务均无法确认出口，已按保护优先停止。')

    def __call__(self, full):
        try:
            if self._digests() != self.digests:
                raise GuardFailure('configuration_changed', '守卫或代理配置在会话中发生变化。')
            pid = verify_launchd_proxy_owner(self.instance.launchd_label, self.instance.proxy_port)
            if self.proxy_pid is not None and pid != self.proxy_pid:
                raise GuardFailure('proxy_replaced', '专用代理进程已被替换或重启。')
            self.proxy_pid = pid
            if full:
                self.exit_ip = self._probe_ip()
                self.last_ip_at = time.time()
            return {'proxy_pid': pid, 'exit_ip': self.exit_ip, 'last_ip_check_at': self.last_ip_at}
        except GuardFailure:
            raise
        except (OSError, ValueError, KeyError, TypeError):
            raise GuardFailure('proxy_unavailable', '代理归属或配置无法确认。') from None
