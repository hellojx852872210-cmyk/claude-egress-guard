"""Shared configuration for the CLI guard and the Desktop App guard.

Everything that was machine specific (exit IPs, ports, upstream node, paths,
launchd labels, keychain names, pinned accounts) is read from one JSON file:

    $CLAUDE_EGRESS_GUARD_CONFIG, or ~/.config/claude-egress-guard/config.json

See config.example.json. A missing or invalid file never falls back to a
default exit: callers get a ConfigError and must refuse to go online.

This file is installed byte-identical next to the CLI guard and the App guard.
"""
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re

CONFIG_ENV = 'CLAUDE_EGRESS_GUARD_CONFIG'
MAX_INSTANCES = 2  # the floating panel lays out at most two instance cards
NAME = re.compile(r'[a-z][a-z0-9-]{0,15}')
NODE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,127}')
TIMEZONE = re.compile(r'[A-Za-z_]+/[A-Za-z_]+(?:/[A-Za-z_]+)?')
NODE_TYPES = ('http', 'socks5', 'vless', 'trojan', 'ss')
# RFC 5737 / 3849 documentation ranges are accepted so examples and tests can use them.
DOCUMENTATION_NETS = tuple(ipaddress.ip_network(n) for n in
                           ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32'))


class ConfigError(ValueError):
    pass


def user_home():
    # The passwd entry, not $HOME: the App guard runs the vendor app with an isolated HOME.
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def config_path():
    override = os.environ.get(CONFIG_ENV)
    if override:
        return Path(override).expanduser()
    return user_home() / '.config/claude-egress-guard/config.json'


@dataclass(frozen=True)
class InstanceConfig:
    name: str
    title: str
    support: Path            # App guard data dir (profile, isolated HOME, state.json ...)
    proxy_support: Path      # dedicated mihomo dir (proxy.json, proxy.yaml)
    proxy_url: str
    proxy_port: int
    relay_port: int
    expected_ip: str
    timezone: str
    keychain_service: str
    launchd_label: str
    node_name: str
    node_type: str
    node_server: str
    node_port: int
    node_sni: str
    cli_config: Path
    has_cli_quota: bool
    pinned_account_uuid: str = ''
    pinned_email: str = ''


def _path(value, home):
    text = str(value)
    if text.startswith('~/'):
        return home / text[2:]
    path = Path(text)
    if not path.is_absolute():
        raise ConfigError(f'路径必须是绝对路径或以 ~/ 开头：{text}')
    return path


def _port(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or not 1024 <= value <= 65535:
        raise ConfigError(f'{what} 必须是 1024-65535 的整数')
    return value


def _public_ip(value, what):
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        raise ConfigError(f'{what} 不是 IP 地址') from None
    if not (address.is_global or any(address in net for net in DOCUMENTATION_NETS)):
        raise ConfigError(f'{what} 必须是公网地址')
    return str(address)


def _instance(raw, index, home):
    if not isinstance(raw, dict):
        raise ConfigError('instances 的每一项必须是对象')
    name = raw.get('name')
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ConfigError('实例名只能是小写字母开头的 a-z0-9-，最长 16')
    primary = index == 0
    node = raw.get('node')
    if not isinstance(node, dict):
        raise ConfigError(f'实例 {name} 缺少 node')
    node_type = node.get('type')
    if node_type not in NODE_TYPES:
        raise ConfigError(f'实例 {name} 的 node.type 只支持 {", ".join(NODE_TYPES)}')
    node_name = node.get('name')
    if not isinstance(node_name, str) or not NODE_NAME.fullmatch(node_name):
        raise ConfigError(f'实例 {name} 的 node.name 无效')
    server = node.get('server')
    if not isinstance(server, str) or not server or len(server) > 253:
        raise ConfigError(f'实例 {name} 的 node.server 无效')
    proxy_port = _port(raw.get('proxy_port'), f'{name}.proxy_port')
    relay_port = _port(raw.get('relay_port'), f'{name}.relay_port')
    timezone = raw.get('timezone', 'UTC')
    if timezone != 'UTC' and not (isinstance(timezone, str) and TIMEZONE.fullmatch(timezone)):
        raise ConfigError(f'实例 {name} 的 timezone 应形如 America/Chicago')
    if primary:
        support = '~/.local/share/claude-official-app'
        proxy_support = '~/.local/share/claude-official'
        cli_config = '~/.claude-official'
    else:
        support = f'~/.local/share/claude-official-app-{name}'
        proxy_support = f'~/.local/share/claude-official-{name}'
        cli_config = None
    support = _path(raw.get('support', support), home)
    label = raw.get('launchd_label', f'local.claude-egress-guard.proxy.{name}')
    keychain = raw.get('keychain_service', f'local.claude-egress-guard.{name}.isolated-keychain')
    for value, what in ((label, 'launchd_label'), (keychain, 'keychain_service')):
        if not isinstance(value, str) or not LABEL.fullmatch(value):
            raise ConfigError(f'实例 {name} 的 {what} 无效')
    expected_ip = _public_ip(raw.get('expected_ip'), f'{name}.expected_ip')
    return InstanceConfig(
        name=name,
        title=str(raw.get('title') or f'{name} · {expected_ip}'),
        support=support,
        proxy_support=_path(raw.get('proxy_support', proxy_support), home),
        proxy_url=f'http://127.0.0.1:{proxy_port}',
        proxy_port=proxy_port,
        relay_port=relay_port,
        expected_ip=expected_ip,
        timezone=timezone,
        keychain_service=keychain,
        launchd_label=label,
        node_name=node_name,
        node_type=node_type,
        node_server=server,
        node_port=_small_port(node.get('port'), name),
        node_sni=str(node.get('sni', '')),
        cli_config=(_path(raw.get('cli_config') or cli_config, home)
                    if (raw.get('cli_config') or cli_config) else support / 'cli'),
        has_cli_quota=bool(raw.get('has_cli_quota', primary)),
        pinned_account_uuid=str(raw.get('pinned_account_uuid', '')),
        pinned_email=str(raw.get('pinned_email', '')),
    )


def _small_port(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError(f'实例 {name} 的 node.port 无效')
    return value


@dataclass(frozen=True)
class GuardConfig:
    instances: tuple
    forbidden_local_ports: frozenset
    official_cli: Path
    python: str
    source: Path

    @property
    def primary(self):
        return self.instances[0]


def parse(data, home=None, source=Path('<memory>')):
    home = home or user_home()
    if not isinstance(data, dict):
        raise ConfigError('配置必须是 JSON 对象')
    raw_instances = data.get('instances')
    if not isinstance(raw_instances, list) or not 1 <= len(raw_instances) <= MAX_INSTANCES:
        raise ConfigError(f'instances 需要 1-{MAX_INSTANCES} 个实例')
    instances = tuple(_instance(raw, i, home) for i, raw in enumerate(raw_instances))
    seen = {}
    for inst in instances:
        for key, value in (('name', inst.name), ('expected_ip', inst.expected_ip),
                           ('port', inst.proxy_port), ('port', inst.relay_port),
                           ('support', inst.support), ('proxy_support', inst.proxy_support),
                           ('launchd_label', inst.launchd_label), ('keychain_service', inst.keychain_service)):
            if (key, value) in seen:
                raise ConfigError(f'实例 {inst.name} 与 {seen[(key, value)]} 的 {key} 重复；每个实例必须独占')
            seen[(key, value)] = inst.name
    forbidden = data.get('forbidden_local_ports', [])
    if not isinstance(forbidden, list) or not all(isinstance(p, int) and not isinstance(p, bool)
                                                   and 1 <= p <= 65535 for p in forbidden):
        raise ConfigError('forbidden_local_ports 必须是端口列表')
    owned = {i.proxy_port for i in instances} | {i.relay_port for i in instances}
    if owned & set(forbidden):
        raise ConfigError('forbidden_local_ports 不能包含实例自己的端口')
    python = data.get('python', '/opt/homebrew/bin/python3')
    if not isinstance(python, str) or not python.startswith('/'):
        raise ConfigError('python 必须是绝对路径')
    return GuardConfig(instances=instances, forbidden_local_ports=frozenset(forbidden),
                       official_cli=_path(data.get('official_cli', '~/.local/bin/claude'), home),
                       python=python, source=source)


def load(path=None):
    path = Path(path) if path else config_path()
    if path.is_symlink():
        raise ConfigError(f'配置文件不能是符号链接：{path}')
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        raise ConfigError(f'未找到配置文件 {path}；参考 config.example.json 创建。') from None
    except (OSError, ValueError) as error:
        raise ConfigError(f'无法读取配置文件 {path}：{error}') from None
    return parse(data, source=path)


def resolved(config):
    """Plain JSON view for the Swift panel (it never re-derives defaults itself)."""
    return {'python': config.python,
            'instances': [{'name': i.name, 'title': i.title, 'expected_ip': i.expected_ip,
                           'support': str(i.support), 'has_cli_quota': i.has_cli_quota}
                          for i in config.instances]}


# Allowed mihomo keys per upstream type. The guard refuses anything else so a
# config edit cannot silently add a second hop, a dialer chain or plain-text TLS.
NODE_KEYS = {
    'http': {'name', 'type', 'server', 'port', 'username', 'password', 'tls', 'skip-cert-verify', 'sni'},
    'socks5': {'name', 'type', 'server', 'port', 'username', 'password', 'tls', 'skip-cert-verify', 'udp'},
    'vless': {'name', 'type', 'server', 'port', 'uuid', 'network', 'tls', 'udp', 'flow', 'servername',
              'skip-cert-verify', 'alpn', 'client-fingerprint', 'reality-opts'},
    'trojan': {'name', 'type', 'server', 'port', 'password', 'udp', 'sni', 'skip-cert-verify', 'alpn',
               'network', 'client-fingerprint'},
    'ss': {'name', 'type', 'server', 'port', 'cipher', 'password', 'udp', 'plugin', 'plugin-opts'},
}


def valid_node(node, instance):
    """The instance's single upstream node, exactly as configured."""
    if not isinstance(node, dict):
        return False
    if not (node.get('name') == instance.node_name and node.get('type') == instance.node_type
            and node.get('server') == instance.node_server and node.get('port') == instance.node_port
            and set(node).issubset(NODE_KEYS[instance.node_type])
            and node.get('skip-cert-verify', False) is False
            and 'dialer-proxy' not in node):
        return False
    if instance.node_sni:
        sni = node.get('servername', node.get('sni'))
        if sni != instance.node_sni:
            return False
    if instance.node_type == 'vless':
        return bool(node.get('uuid')) and node.get('udp', False) is False
    if instance.node_type == 'trojan':
        return bool(node.get('password')) and node.get('udp', False) is False
    if instance.node_type == 'ss':
        return bool(node.get('password')) and bool(node.get('cipher')) and node.get('udp', False) is False
    return True


def valid_mihomo_config(raw, instance):
    """Dedicated mihomo: one loopback mixed port, one upstream node, everything else off."""
    if not isinstance(raw, dict):
        return False
    nodes = raw.get('proxies', [])
    valid = (raw.get('mixed-port') == instance.proxy_port
             and raw.get('bind-address') == '127.0.0.1'
             and raw.get('allow-lan') is False
             and raw.get('mode') == 'rule'
             and raw.get('ipv6', False) is False
             and raw.get('rules') == [f'MATCH,{instance.node_name}']
             and isinstance(nodes, list) and len(nodes) == 1
             and not (raw.get('tun') or {}).get('enable')
             and not (raw.get('dns') or {}).get('enable'))
    valid = valid and all(raw.get(k, 0) == 0 for k in ('port', 'socks-port', 'redir-port', 'tproxy-port'))
    valid = valid and all(not raw.get(k) for k in ('external-controller', 'external-controller-unix', 'external-ui'))
    valid = valid and not any(k in raw for k in ('proxy-groups', 'listeners', 'hosts', 'proxy-providers',
                                                  'rule-providers', 'sub-rules'))
    return bool(valid and valid_node(nodes[0], instance))
