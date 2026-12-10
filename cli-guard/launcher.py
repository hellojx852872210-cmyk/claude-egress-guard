#!/usr/bin/python3
"""Foreground Claude entry point with independent state and fail-closed egress."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from urllib.parse import urlsplit

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.append(_HERE)  # append: a host process (the App guard) keeps its own modules first
import egress_config  # noqa: E402

USER_ROOT = egress_config.user_home()
try:
    GUARD_CONFIG = egress_config.load()
    CONFIG_ERROR = None
except egress_config.ConfigError as error:
    GUARD_CONFIG = None
    CONFIG_ERROR = str(error)
# The terminal CLI is bound to the first instance's dedicated proxy and exit.
INSTANCE = GUARD_CONFIG.primary if GUARD_CONFIG else None
CONFIG = INSTANCE.cli_config if INSTANCE else USER_ROOT / '.claude-official'
SUPPORT = INSTANCE.proxy_support if INSTANCE else USER_ROOT / '.local/share/claude-official'
PROXY_FILE = SUPPORT / 'proxy.json'
OFFICIAL = GUARD_CONFIG.official_cli if GUARD_CONFIG else USER_ROOT / '.local/bin/claude'
EXPECTED_IP = INSTANCE.expected_ip if INSTANCE else None
PROXY_URL = INSTANCE.proxy_url if INSTANCE else None
PROXY_PORT = INSTANCE.proxy_port if INSTANCE else None
BROWSER_APP = Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
LEGACY = [USER_ROOT / '.claude', USER_ROOT / '.claude.json', USER_ROOT / '.config/anthropic',
          USER_ROOT / 'Library/Application Support/Claude',
          USER_ROOT / 'Library/Application Support/Google/Chrome']
# Other local proxies (Clash, mitmproxy, a second account's exit...): never accepted as the proxy.
REJECT_PORTS = set(GUARD_CONFIG.forbidden_local_ports) if GUARD_CONFIG else set()
BACKGROUND_COMMANDS = {'agents', 'attach', 'logs', 'respawn', 'rm', 'stop', 'kill',
                       'daemon', 'remote-control', 'gateway', 'install', 'update',
                       'upgrade', 'setup-token'}
REJECT_FLAGS = {'--settings', '--setting-sources', '--bg', '--background',
                '--remote-control', '--remote', '--cloud', '--console'}


def validate_proxy(value):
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
            or port in REJECT_PORTS):
        raise ValueError('仅接受专用 http://127.0.0.1:端口；禁止使用 forbidden_local_ports 中的端口或 URL 凭据。')
    return port


def validate_args(args):
    if args and args[0] in BACKGROUND_COMMANDS:
        raise ValueError('此入口仅支持前台 CLI，暂不支持后台、桌面、更新或 Remote Control。')
    if any(a.split('=', 1)[0] in REJECT_FLAGS for a in args):
        raise ValueError('该参数会覆盖隔离设置或离开前台范围，已拒绝。')


def is_offline(args):
    return args in (['auth', 'status'], ['--version'], ['--help'], ['-h'],
                    ['auth', '--help'], ['auth', 'login', '--help'])


def clean_environment(inherited, proxy):
    keep = {'HOME', 'USER', 'LOGNAME', 'TERM', 'COLORTERM', 'LANG', 'LC_ALL',
            'LC_CTYPE', 'TMPDIR', 'SSH_AUTH_SOCK'}
    env = {k: v for k, v in inherited.items() if k in keep}
    env.update({
        'PATH': '/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:' + str(USER_ROOT / '.local/bin'),
        'CLAUDE_CONFIG_DIR': str(CONFIG),
        'ANTHROPIC_CONFIG_DIR': str(CONFIG / 'anthropic'),
        'CLAUDE_CODE_CERT_STORE': 'bundled',
        'CLAUDE_CODE_PROXY_RESOLVES_HOSTS': '1',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1',
        'CLAUDE_AUTO_BACKGROUND_TASKS': '0',
        'DISABLE_AUTOUPDATER': '1',
        'BROWSER': '/usr/bin/false',
        # Node's built-in fetch/https ignore HTTPS_PROXY unless this is set (needs a Node release that
        # supports it). Compatibility only, not an egress boundary: clients with their own agent/dispatcher,
        # an explicit proxy setting or a scrubbed env are not covered.
        'NODE_USE_ENV_PROXY': '1',
    })
    # Even offline introspection gets a non-working proxy, in addition to deny-all networking.
    target = proxy or 'http://127.0.0.1:9'
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
        env[key] = target
    # '[::1]': Node fetch and Python urllib only match the bracketed IPv6 loopback form.
    env['NO_PROXY'] = env['no_proxy'] = 'localhost,127.0.0.1,::1,[::1]'
    return env


def sandbox_profile(port=None, protected=None, isolate=True):
    # isolate=False (interactive CLI, 2026-10-17): Anthropic egress is pinned by HTTPS_PROXY only;
    # network and legacy-config denials are dropped, browser/launch denials stay.
    paths = (LEGACY if protected is None else protected) if isolate else []
    lines = ['(version 1)', '(allow default)']
    if isolate:
        lines.append('(deny network-outbound)')
    lines += ['(deny appleevent-send)',
              '(deny mach-lookup (global-name "com.apple.lsd.open")'
              ' (global-name "com.apple.coreservices.launchservicesd"))']
    if isolate and port is not None:
        lines.append(f'(allow network-outbound (remote tcp "localhost:{int(port)}"))')
    for p in paths:
        # Seatbelt matches canonical paths (notably /var -> /private/var).
        for name in sorted({str(p), str(Path(p).resolve())}):
            quoted = json.dumps(name)
            lines.append(f'(deny file-read* file-write* (literal {quoted}) (subpath {quoted}))')
    # Runtime guard files are owned by the unsandboxed supervisor, never by the CLI child.
    lines.append(f'(deny file-write* (subpath {json.dumps(str(SUPPORT))}))')
    lines.append(f'(deny file-read* (literal {json.dumps(str(SUPPORT / "proxy.yaml"))}))')
    # Never let the login flow open the current default browser or manipulate launch agents.
    for p in ['/usr/bin/open', '/usr/bin/osascript', '/bin/launchctl']:
        lines.append(f'(deny process-exec (literal "{p}"))')
    for app in ['/Applications/Google Chrome.app', '/Applications/Safari.app',
                '/System/Applications/Safari.app', '/Applications/Arc.app',
                '/Applications/Microsoft Edge.app', '/Applications/Firefox.app',
                '/Applications/Brave Browser.app']:
        for path in sorted({app, str(Path(app).resolve())}):
            lines.append(f'(deny process-exec (subpath {json.dumps(path)}))')
    lines.append(f'(deny file-write* (subpath {json.dumps(str(USER_ROOT / ".local/share/claude"))})'
                 f' (literal {json.dumps(str(OFFICIAL))}))')
    return '\n'.join(lines)


def browser_argv(proxy):
    validate_proxy(proxy)
    # Chrome applies its own child-process sandbox; macOS rejects nesting it in Seatbelt.
    return [str(BROWSER_APP),
            '--user-data-dir=' + str(CONFIG / 'browser'), '--proxy-server=' + proxy,
            '--disable-quic', '--disable-background-networking',
            '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost',
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--proxy-bypass-list=localhost;127.0.0.1;[::1]',
            '--no-first-run', '--no-default-browser-check', 'about:blank']


def build_argv(args, proxy):
    port = validate_proxy(proxy) if proxy else None
    env = clean_environment({}, proxy)
    pinned = {k: v for k, v in env.items() if k not in {'PATH', 'BROWSER'}}
    settings = json.dumps({'env': pinned}, separators=(',', ':'))
    profile = sandbox_profile() if port is None else sandbox_profile(port, isolate=False)
    return ['/usr/bin/sandbox-exec', '-p', profile, str(OFFICIAL),
            '--setting-sources', 'user', '--settings', settings, *args]


def read_proxy():
    if PROXY_FILE.is_symlink():
        raise ValueError('专用代理配置不能是符号链接。')
    try:
        data = json.loads(PROXY_FILE.read_text())
    except (OSError, ValueError):
        raise ValueError('无法读取独立代理配置，已停止。') from None
    value = data.get('proxy_url')
    if value is not None:
        validate_proxy(value)
        if value != PROXY_URL:
            raise ValueError(f'本入口只绑定配置中的专用端口 {PROXY_PORT}。')
    return data


def verify_proxy_owner():
    label = f'gui/{os.getuid()}/{INSTANCE.launchd_label}'
    try:
        service = subprocess.run(['/bin/launchctl', 'print', label],
                                 capture_output=True, text=True, timeout=3)
        match = re.search(r'^\s*pid = (\d+)\s*$', service.stdout, re.MULTILINE)
        if service.returncode or not match:
            raise ValueError('专用代理服务未运行；不会回退。')
        pid = match.group(1)
        listener = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-p', pid,
                                   f'-iTCP:{PROXY_PORT}', '-sTCP:LISTEN', '-Fp'],
                                  capture_output=True, text=True, timeout=3)
        if listener.returncode or 'p' + pid not in listener.stdout.splitlines():
            raise ValueError(f'{PROXY_PORT} 未由专用代理服务监听；不会连接其他进程。')
        return int(pid)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError('无法确认专用代理进程身份，已停止。') from None


def verify_browser_exit():
    try:
        from guard import NetworkHealth, GuardFailure
    except ImportError:
        raise ValueError('守卫组件不可用，拒绝打开浏览器。') from None
    try:
        verified = NetworkHealth(sys.modules[__name__])(True)
        if not isinstance(verified, dict) or verified.get('exit_ip') != EXPECTED_IP:
            raise ValueError('浏览器出口核验结果无效，未打开浏览器。')
        return verified
    except GuardFailure as exc:
        raise ValueError('浏览器出口核验失败，未打开浏览器：' + str(exc)) from None


def main():
    args = sys.argv[1:]
    try:
        if GUARD_CONFIG is None:
            raise ValueError(CONFIG_ERROR)
        if CONFIG.is_symlink() or SUPPORT.is_symlink():
            raise ValueError('独立配置目录不能是符号链接。')
        if args == ['--guard-status']:
            try:
                from guard import read_states
            except ImportError:
                raise ValueError('守卫组件不可用。') from None
            print(json.dumps(read_states(SUPPORT / 'guard-state'), ensure_ascii=False, indent=2))
            return 0
        data = read_proxy()
        proxy = data.get('proxy_url')
        if args == ['--doctor']:
            print(json.dumps({'config_directory': str(CONFIG), 'official_binary': str(OFFICIAL),
                              'proxy_url': proxy, 'expected_exit_ip': data.get('expected_exit_ip'),
                              'mode': 'foreground-only', 'automatic_browser': 'blocked',
                              'session_guard': 'enabled for online foreground CLI',
                              'guard_owner_check_seconds': 2, 'guard_ip_check_seconds': 60,
                              'proxy_configured': bool(proxy), 'login_performed_by_setup': False},
                             ensure_ascii=False, indent=2))
            return 0
        validate_args(args)
        if not CONFIG.is_dir() or not OFFICIAL.is_file() or not os.access(OFFICIAL, os.X_OK):
            raise ValueError('独立配置或官方程序缺失，已停止。')
        if is_offline(args):
            proxy = None
        else:
            port = validate_proxy(proxy)
        if args == ['--browser']:
            verified = verify_browser_exit()
            if not BROWSER_APP.is_file():
                raise ValueError('未找到 Google Chrome；没有回退到默认浏览器。')
            log = os.open(str(SUPPORT / 'browser.log'), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                subprocess.Popen(browser_argv(proxy), env=clean_environment(os.environ, proxy),
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True, close_fds=True)
            finally:
                os.close(log)
            print('已核对专用代理出口 ' + verified['exit_ip'] + '，启动专用浏览器进程。'
                  '本项为打开前核验；浏览器不属于前台CLI持续守卫。')
            return 0
        if args[:2] == ['auth', 'login'] and '--help' not in args:
            print('请把终端授权链接复制到独立且使用同一专用代理的浏览器。自动打开系统浏览器已禁用。', file=sys.stderr)
            if '--claudeai' not in args:
                args.append('--claudeai')
        if is_offline(args):
            os.execve('/usr/bin/sandbox-exec', build_argv(args, None), clean_environment(os.environ, None))
        try:
            from guard import NetworkHealth, GuardFailure, supervise
        except ImportError:
            raise ValueError('会话守卫不可用，已停止；没有回退。') from None
        try:
            health = NetworkHealth(sys.modules[__name__])
            return supervise(build_argv(args, proxy), clean_environment(os.environ, proxy),
                             health, SUPPORT / 'guard-state')
        except GuardFailure as exc:
            raise ValueError(str(exc)) from None
    except ValueError as exc:
        print('claude-official: ' + str(exc), file=sys.stderr)
        return 78
    except OSError:
        print('claude-official: 无法启动保护入口；没有回退。', file=sys.stderr)
        return 78


if __name__ == '__main__':
    sys.exit(main())
