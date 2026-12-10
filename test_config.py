"""Shared config parsing and the dedicated-mihomo validator (egress_config.py)."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import egress_config

HERE = Path(__file__).resolve().parent
EXAMPLE = json.loads((HERE / 'examples/config.example.json').read_text())
PROXY = json.loads((HERE / 'examples/proxy.example.yaml').read_text())
HOME = Path('/Users/example')


def parse(data):
    return egress_config.parse(data, home=HOME)


class ConfigTests(unittest.TestCase):
    def test_example_config_parses_with_defaults(self):
        config = parse(EXAMPLE)
        primary, secondary = config.instances
        self.assertEqual(config.primary, primary)
        self.assertEqual(primary.support, HOME / '.local/share/claude-official-app')
        self.assertEqual(primary.proxy_support, HOME / '.local/share/claude-official')
        self.assertEqual(primary.cli_config, HOME / '.claude-official')
        self.assertEqual(primary.proxy_url, 'http://127.0.0.1:17902')
        self.assertTrue(primary.has_cli_quota)
        self.assertEqual(secondary.support, HOME / '.local/share/claude-official-app-secondary')
        self.assertEqual(secondary.cli_config, secondary.support / 'cli')
        self.assertFalse(secondary.has_cli_quota)
        self.assertEqual(config.official_cli, HOME / '.local/bin/claude')
        self.assertEqual(config.forbidden_local_ports, frozenset({7890, 7891, 7897}))

    def test_rejects_unsafe_or_ambiguous_configs(self):
        def broken(change):
            data = copy.deepcopy(EXAMPLE)
            change(data)
            return data
        cases = {
            'no instances': lambda d: d.update(instances=[]),
            'three instances': lambda d: d['instances'].append(copy.deepcopy(d['instances'][1])),
            'private exit ip': lambda d: d['instances'][0].update(expected_ip='192.168.1.2'),
            'loopback exit ip': lambda d: d['instances'][0].update(expected_ip='127.0.0.1'),
            'shared exit ip': lambda d: d['instances'][1].update(expected_ip='203.0.113.20'),
            'shared proxy port': lambda d: d['instances'][1].update(proxy_port=17902),
            'relay equals other proxy': lambda d: d['instances'][1].update(relay_port=17902),
            'privileged proxy port': lambda d: d['instances'][0].update(proxy_port=80),
            'unknown node type': lambda d: d['instances'][0]['node'].update(type='wireguard'),
            'bad name': lambda d: d['instances'][0].update(name='Primary!'),
            'relative path': lambda d: d['instances'][0].update(support='relative/dir'),
            'forbidden own port': lambda d: d.update(forbidden_local_ports=[17902]),
            'relative python': lambda d: d.update(python='python3'),
            'bad timezone': lambda d: d['instances'][0].update(timezone='Chicago; rm -rf'),
        }
        for label, change in cases.items():
            with self.subTest(label):
                with self.assertRaises(egress_config.ConfigError):
                    parse(broken(change))

    def test_missing_file_and_symlink_are_errors_not_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / 'none.json'
            with self.assertRaises(egress_config.ConfigError):
                egress_config.load(missing)
            real = Path(directory) / 'real.json'
            real.write_text(json.dumps(EXAMPLE))
            link = Path(directory) / 'link.json'
            link.symlink_to(real)
            with self.assertRaises(egress_config.ConfigError):
                egress_config.load(link)
            self.assertEqual(egress_config.load(real).primary.name, 'primary')


class MihomoValidatorTests(unittest.TestCase):
    def setUp(self):
        self.instance = parse(EXAMPLE).primary

    def test_example_proxy_is_valid(self):
        self.assertTrue(egress_config.valid_mihomo_config(PROXY, self.instance))

    def test_any_widening_is_rejected(self):
        def broken(change):
            raw = copy.deepcopy(PROXY)
            change(raw)
            return raw
        node = lambda r: r['proxies'][0]  # noqa: E731
        cases = {
            'lan': lambda r: r.update({'allow-lan': True}),
            'bind all': lambda r: r.update({'bind-address': '*'}),
            'other port': lambda r: r.update({'mixed-port': 7890}),
            'tun': lambda r: r.update(tun={'enable': True}),
            'dns': lambda r: r.update(dns={'enable': True}),
            'controller': lambda r: r.update({'external-controller': '127.0.0.1:9090'}),
            'socks port': lambda r: r.update({'socks-port': 7891}),
            'groups': lambda r: r.update({'proxy-groups': []}),
            'providers': lambda r: r.update({'proxy-providers': {}}),
            'direct rule': lambda r: r.update(rules=['MATCH,DIRECT']),
            'extra rule': lambda r: r.update(rules=['DOMAIN,example.com,DIRECT', 'MATCH,PRIMARY-UPSTREAM']),
            'second node': lambda r: r['proxies'].append(dict(node(r), name='X')),
            'other server': lambda r: node(r).update(server='evil.example.net'),
            'other node port': lambda r: node(r).update(port=8443),
            'skip cert verify': lambda r: node(r).update({'skip-cert-verify': True}),
            'dialer chain': lambda r: node(r).update({'dialer-proxy': 'X'}),
            'unknown key': lambda r: node(r).update(interface_name='en0'),
            'wrong type': lambda r: node(r).update(type='socks5'),
        }
        for label, change in cases.items():
            with self.subTest(label):
                self.assertFalse(egress_config.valid_mihomo_config(broken(change), self.instance))

    def test_vless_requires_uuid_sni_and_no_udp(self):
        secondary = parse(EXAMPLE).instances[1]
        raw = {'mixed-port': 17903, 'bind-address': '127.0.0.1', 'allow-lan': False, 'mode': 'rule',
               'ipv6': False, 'rules': ['MATCH,SECONDARY-UPSTREAM'],
               'proxies': [{'name': 'SECONDARY-UPSTREAM', 'type': 'vless', 'server': '203.0.113.39', 'port': 443,
                            'uuid': '00000000-0000-4000-8000-000000000000', 'network': 'tcp', 'tls': True,
                            'udp': False, 'flow': 'xtls-rprx-vision', 'servername': 'exit2.example.net',
                            'skip-cert-verify': False}]}
        self.assertTrue(egress_config.valid_mihomo_config(raw, secondary))
        for change in ({'uuid': ''}, {'servername': 'other.example.net'}, {'udp': True}):
            bad = copy.deepcopy(raw)
            bad['proxies'][0].update(change)
            with self.subTest(change):
                self.assertFalse(egress_config.valid_mihomo_config(bad, secondary))


if __name__ == '__main__':
    unittest.main()
