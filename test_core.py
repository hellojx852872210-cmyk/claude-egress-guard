import unittest
from pathlib import Path

import core


class CoreTests(unittest.TestCase):
    def test_any_public_target_exits_via_the_pinned_exit(self):
        # No domain allowlist; ssh/git are routed
        # through the relay too: any public name or address, any port, exits via the pinned exit.
        for host, port in [('api.anthropic.com', 443), ('bridge.claudeusercontent.com', 443),
                           ('o1158394.ingest.us.sentry.io', 443), ('github.com', 22),
                           ('160.79.104.10', 443), ('1.0.0.1', 22), ('2607:6bc0::10', 443),
                           ('example.com', 8443)]:
            self.assertTrue(core.allowed_target(host, port), (host, port))
        for host, port in [('127.0.0.1', 443), ('[::1]', 443), ('localhost', 22), ('printer.local', 631),
                           ('10.0.0.5', 22), ('192.168.1.1', 80), ('172.16.0.1', 443), ('169.254.1.1', 80),
                           ('100.64.0.1', 22), ('0.0.0.0', 80), ('api.anthropic.com', 0),
                           ('api.anthropic.com', 70000), ('bad_host!.example', 443)]:
            self.assertFalse(core.allowed_target(host, port), (host, port))

    def test_proxy_configs_are_found_through_real_tool_semantics(self):
        import tempfile
        with tempfile.TemporaryDirectory() as base:
            home = Path(base) / 'home'
            ssh = Path(base) / 'real-ssh'
            home.mkdir(); ssh.mkdir()
            self.assertEqual(core.proxy_directive_files(home, real_ssh=ssh), [])
            (home / '.curlrc').write_text('# comment\nproxy http://127.0.0.1:13456\n')
            (home / 'extra.gitconfig').write_text('[http]\n\tproxy = http://127.0.0.1:7897\n')
            (home / '.gitconfig').write_text('[include]\n\tpath = ~/extra.gitconfig\n')
            (ssh / 'config').write_text('Include more.conf none.conf\nHost a\n  ProxyJump b\n')
            (ssh / 'none.conf').write_text('Host e\n  ProxyCommand none\n')
            (ssh / 'more.conf').write_text('Host c\n  ProxyCommand nc %h %p\n'
                                           'Host d\n  ProxyCommand /usr/bin/nc -X connect -x 127.0.0.1:17902 %h %p\n')
            found = core.proxy_directive_files(home, real_ssh=ssh)
            self.assertIn('.curlrc', found)
            self.assertIn('git 配置（代理或 sshCommand）', found)
            self.assertEqual(found.count('ssh ProxyCommand（more.conf）'), 1)
            self.assertIn('ssh ProxyCommand（none.conf）', found)  # `none` would beat the relay hop
            (home / 'extra.gitconfig').write_text('[core]\n\tsshCommand = ssh -F /dev/null\n')
            self.assertIn('git 配置（代理或 sshCommand）', core.proxy_directive_files(home))

    def test_udp_policy(self):
        self.assertTrue(core.connection_is_unexpected('*', 0, 'UDP'))
        self.assertTrue(core.connection_is_unexpected('*', 0, 'UDP', local='*:51234'))
        self.assertTrue(core.connection_is_unexpected('*', 0, 'UDP', local='192.168.1.5:51234'))
        self.assertTrue(core.connection_is_unexpected('8.8.8.8', 53, 'UDP', local='192.168.1.5:5353'))
        self.assertTrue(core.connection_is_unexpected('*', 0, 'UDP', local='*:5353'))  # port alone proves nothing
        self.assertFalse(core.connection_is_unexpected('*', 0, 'UDP', local='127.0.0.1:60000'))
        self.assertFalse(core.connection_is_unexpected('*', 0, 'UDP', local='[::1]:60000'))

    def test_ssh_scan_understands_equals_syntax(self):
        import tempfile
        with tempfile.TemporaryDirectory() as ssh:
            Path(ssh, 'config').write_text('Include=extra.conf\nHost a\n  ProxyCommand=none\n')
            Path(ssh, 'extra.conf').write_text('Host b\n  proxycommand = nc %h %p\n')
            found = core.ssh_proxycommand_findings(ssh)
        self.assertEqual(found, ['ssh ProxyCommand（config）', 'ssh ProxyCommand（extra.conf）'])

    def test_missing_quota_remains_unknown(self):
        result = core.normalize_usage({'five_hour': None, 'seven_day': {'utilization': 22.5, 'resets_at': '2026-10-20T00:00:00Z'}})
        self.assertIsNone(result['five_hour'])
        self.assertIsNotNone(result['seven_day'])
        self.assertEqual(result['seven_day']['remaining'], 77.5)
        self.assertNotIn('extra_usage', result)

    def test_quota_rejects_invalid_values(self):
        for value in [True, -1, '25', float('nan')]:
            self.assertIsNone(core.normalize_usage({'five_hour': {'utilization': value}})['five_hour'])
        over = core.normalize_usage({'five_hour': {'utilization': 110}})['five_hour']
        self.assertIsNotNone(over)
        self.assertEqual(over['remaining'], 0)

    def test_popup_policy_never_handles_sensitive_dialog(self):
        self.assertIsNone(core.dismiss_action('Allow access to your keychain', ['Cancel', 'Always Allow']))
        self.assertIsNone(core.dismiss_action('Sign in to Claude', ['Skip', 'Continue']))
        self.assertIsNone(core.dismiss_action('Review privacy terms', ['Dismiss', 'Accept']))
        self.assertEqual(core.dismiss_action("What's new in Claude", ['Not now', 'Learn more']), 'Not now')
        self.assertIsNone(core.dismiss_action('Unknown request', ['Cancel', 'OK']))

    def test_usage_origin_is_pinned(self):
        self.assertEqual(core.USAGE_URL, 'https://api.anthropic.com/api/oauth/usage')
        self.assertEqual(core.PROXY_URL, 'http://127.0.0.1:17902')

    def test_owned_processes_require_parent_lineage(self):
        rows = [(10, 1, '/managed/Claude'), (11, 10, '/managed/helper'), (12, 11, '/bin/sh'), (20, 1, '/managed/Claude')]
        self.assertEqual(core.descendants(10, rows), {10, 11, 12})


if __name__ == '__main__':
    unittest.main()
