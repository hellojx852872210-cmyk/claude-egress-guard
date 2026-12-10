"""Small, testable guard policies. No credentials or platform side effects."""
import ipaddress
import math
import re
import json
from pathlib import Path

USAGE_URL = 'https://api.anthropic.com/api/oauth/usage'
from instances import FORBIDDEN_LOCAL_PORTS, INSTANCES, PRIMARY

PROXY_URL = PRIMARY.proxy_url if PRIMARY else None
EXPECTED_IP = PRIMARY.expected_ip if PRIMARY else None


def allowed_target(host, port):
    # There is no domain allowlist, and ssh/git
    # are routed through the relay instead of being blocked (2026-10-18): any
    # public name or address on any port is tunneled to the fixed exit.
    # Local/private targets are refused: they mean nothing at the remote exit.
    if not isinstance(port, int) or not 1 <= port <= 65535 or not isinstance(host, str):
        return False
    host = host.lower().rstrip('.').strip('[]')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}', host):
            return False
        return host != 'localhost' and not host.endswith(('.localhost', '.local'))
    return address.is_global


def normalize_usage(data):
    result = {}
    for key in ('five_hour', 'seven_day', 'seven_day_opus', 'seven_day_sonnet'):
        value = data.get(key) if isinstance(data, dict) else None
        used = value.get('utilization') if isinstance(value, dict) else None
        if isinstance(used, bool) or not isinstance(used, (int, float)) or not math.isfinite(used) or used < 0:
            result[key] = None
            continue
        reset = value.get('resets_at')
        result[key] = {'used': used, 'remaining': max(0, round(100 - used, 1)),
                       'resets_at': reset if isinstance(reset, str) else None}
    return result


def dismiss_action(text, buttons):
    lower = text.lower()
    sensitive = ('keychain', 'password', 'permission', 'sign in', 'log in', 'login',
                 'certificate', 'security', 'privacy', 'terms', 'consent', 'purchase',
                 'payment', 'authorize', '钥匙串', '密码', '权限', '登录', '授权',
                 '证书', '安全', '隐私', '条款', '付款', '支付', '额度')
    if any(word in lower for word in sensitive):
        return None
    ordinary = ("what's new", 'whats new', 'new features', 'quick tour', 'take a tour',
                'update available', 'new version available', 'try cowork',
                '新功能介绍', '看看新功能', '快速导览', '版本更新', '发现新版本', '体验新功能')
    if not any(word in lower for word in ordinary):
        return None
    for wanted in ('Not now', 'Maybe later', 'Later', 'Dismiss', 'No thanks', 'Skip', 'Close',
                   '稍后', '以后再说', '暂不', '不用了', '跳过', '关闭'):
        for button in buttons:
            if button.casefold() == wanted.casefold():
                return button
    return None


def descendants(root, rows):
    owned = {root} if isinstance(root, int) else set(root)
    changed = True
    while changed:
        changed = False
        for pid, parent, _ in rows:
            if parent in owned and pid not in owned:
                owned.add(pid)
                changed = True
    return owned


# Loopback services that would be a second exit next to the guard relay: the
# upstream itself, MITM proxies, local proxies/tunnels and browser debug or
# automation endpoints (they drive browsers on the real network).
FIXED_EXIT_PORTS = frozenset({7890, 7891, 7897, 7898, 7899, 1080, 8080, 8118, 8888, 9050, 9150, 9222}
                             | {i.proxy_port for i in INSTANCES.values()}
                             | set(FORBIDDEN_LOCAL_PORTS))
EXIT_LISTENER_NAMES = re.compile(
    r'^(mitm|clash|mihomo|verge|sing-?box|v2ray|xray|surge|privoxy|polipo|tor$|ssh$|'
    r'limactl|lima|socat|frpc|frps|ngrok|cloudflar|adspower|google ch|chrome|microsoft|msedge|'
    r'brave|firefox|charles|proxyman|shadowroc|trojan|naive|hysteria|tuic|openvpn|wireguard)', re.I)


def is_exit_listener(command, port):
    return port in FIXED_EXIT_PORTS or bool(EXIT_LISTENER_NAMES.match(command or ''))


def udp_is_local_only(local):
    """Unconnected UDP that cannot reach the internet: bound to loopback (the
    kernel will not route it off-host). A :5353 source port proves nothing about
    where datagrams go, so mDNS is disabled at the source instead (main-entry)."""
    if not local:
        return False
    host = local.rpartition(':')[0].strip('[]')
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def connection_is_unexpected(host, port, protocol='TCP', exit_ports=frozenset(), local=None):
    if protocol != 'TCP':
        # Any UDP is unexpected unless it is unconnected and provably local-only.
        return not (host == '*' and udp_is_local_only(local))
    try:
        address = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        return True
    if not address.is_loopback:
        return True
    return port in FIXED_EXIT_PORTS or port in exit_ports


# Auto-loaded tool configs reachable through the isolated HOME links; a proxy
# setting there would override the relay env for git/npm/curl/pip/docker...
# Checks are conservative: unreadable or unparsable means "not safe".
PROXY_CONFIG_FILES = ['.curlrc', '.npmrc', '.yarnrc', '.yarnrc.yml', '.wgetrc', '.config/pip/pip.conf',
                      '.pip/pip.conf', '.bunfig.toml', '.docker/config.json', '.cargo/config', '.cargo/config.toml',
                      '.gemrc', '.condarc', '.hgrc', '.config/gh/config.yml']
PROXY_TOKEN = re.compile(r'(?<![a-z_-])(?!no[_-]?prox)[a-z_.-]*prox(?:y|ies)|socks[45h]?://|(^|\s)(-x|--preproxy)\b',
                         re.I)


def _proxy_lines(text):
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(('#', ';', '//')) and PROXY_TOKEN.search(line):
            yield line


def ssh_proxycommand_findings(real_ssh):
    """ProxyCommand lines in the real ssh config (following Include chains) that
    would win over Claude Guarded's trailing relay hop, including `ProxyCommand none`
    (first obtained value wins in ssh). Our own claudeguarded-* blocks and the pinned
    upstream itself are fine. Cheap: called on every guard poll."""
    found = []
    configs = [Path(real_ssh) / 'config']
    index = 0
    while index < len(configs) and index < 64:  # follows Include chains, bounded
        config = configs[index]
        index += 1
        try:
            text = config.read_text(errors='replace')
        except OSError:
            continue
        for line in text.splitlines():
            # ssh accepts both "Keyword value" and "Keyword=value".
            match = re.match(r'\s*(\w+)\s*(?:=\s*|\s+)(.*\S)', line)
            words = [match.group(1), match.group(2)] if match and not line.lstrip().startswith('#') else []
            if len(words) == 2 and words[0].lower() == 'include':
                for pattern in words[1].split():
                    pattern = pattern.replace('~', str(Path(real_ssh).parent), 1)
                    base = Path(pattern) if pattern.startswith('/') else Path(real_ssh) / pattern
                    configs += sorted(base.parent.glob(base.name))
            elif (len(words) == 2 and words[0].lower() == 'proxycommand'
                  and not any(f'127.0.0.1:{i.proxy_port}' in words[1] for i in INSTANCES.values())
                  and not config.name.startswith('claudeguarded-')):
                found.append(f'ssh ProxyCommand（{config.name}）')
    return found


def proxy_directive_files(home, real_ssh=None, git='/usr/bin/git'):
    import subprocess
    home = Path(home)
    found = []
    for name in PROXY_CONFIG_FILES:
        path = home / name
        if not path.exists() and not path.is_symlink():
            continue
        try:
            text = path.read_text(errors='replace')
        except OSError:
            found.append(name + '（无法读取）')
            continue
        if any(_proxy_lines(text)):
            found.append(name)
    # git resolves includes itself; core.sshCommand could bypass the ssh config.
    try:
        result = subprocess.run([git, 'config', '--global', '--includes', '--get-regexp', r'(proxy|sshcommand)$'],
                                env={'HOME': str(home), 'PATH': '/usr/bin:/bin'},
                                capture_output=True, text=True, timeout=10)
        if result.returncode == 0 and result.stdout.strip():
            found.append('git 配置（代理或 sshCommand）')
        elif result.returncode not in (0, 1):
            found.append('git 配置（无法解析）')
    except (OSError, subprocess.TimeoutExpired):
        found.append('git 配置（无法解析）')
    if real_ssh:
        found += ssh_proxycommand_findings(real_ssh)
    return found


def claudeguarded_ssh_includes(support):
    """(pre, post) ssh config blocks for the real ~/.ssh/config. ssh finds ~/.ssh
    via the passwd entry, so they must live there; they match only inside
    Claude Guarded (its isolated HOME or CLI config dir) and leave other ssh untouched."""
    supports = [str(s) for s in (support if isinstance(support, (list, tuple)) else [support])]
    pre_lines = [
        '# Claude Guarded (isolated official app) only: never reuse multiplexed connections that',
        '# a normal terminal may have opened directly. Managed by the Claude Guarded installer.',
    ]
    post_lines = [
        '# Claude Guarded only: every first hop goes through the guard relay to the pinned exit; if',
        '# relay.addr is missing the connection fails instead of going direct.',
    ]
    for item in supports:
        match = (f'Match exec "/bin/test \\"$HOME\\" = {item}/home -o '
                 f'\\"$CLAUDE_CONFIG_DIR\\" = {item}/cli"')
        pre_lines += [match, '    ControlMaster no', '    ControlPath none', '    ControlPersist no', 'Match all']
        post_lines += [match, f'    ProxyCommand /usr/bin/nc -X connect -x "$(/bin/cat {item}/relay.addr)" %h %p', 'Match all']
    return '\n'.join(pre_lines) + '\n', '\n'.join(post_lines) + '\n'


def browser_guard_profile(app):
    app = Path(app).resolve()
    frameworks = json.dumps(str(app / 'Contents/Frameworks'))
    disclaimer = json.dumps(str(app / 'Contents/Helpers/disclaimer'))
    return '\n'.join([
        '(version 1)', '(allow default)', '(deny lsopen)',
        '(deny process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript"))',
        # Only remove this additional layer from signed Chromium helpers, so
        # their original native sandbox can initialize normally.
        f'(allow process-exec (with no-sandbox) (subpath {frameworks}) (literal {disclaimer}))',
    ])
