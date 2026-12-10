import importlib
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


class GateTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path('isolation/capability_check.py').is_file(),
                        'Missing read-only capability checker')
        self.module = importlib.import_module('isolation.capability_check')
        self.now = datetime(2026, 10, 17, tzinfo=timezone.utc)

    def profile(self, platform='OSX', expires=None, capabilities=None):
        return {
            'Platform': [platform],
            'ExpirationDate': expires or self.now + timedelta(days=30),
            'Name': 'DO_NOT_LOG_PROFILE_NAME',
            'TeamIdentifier': ['DO_NOT_LOG_TEAM'],
            'ProvisionedDevices': ['DO_NOT_LOG_DEVICE'],
            'DeveloperCertificates': [b'DO_NOT_LOG_CERTIFICATE'],
            'Entitlements': {
                'com.apple.developer.networking.networkextension': capabilities or [
                    'content-filter-provider-systemextension', 'dns-proxy-systemextension'],
            },
        }

    def test_expired_or_non_macos_profile_cannot_satisfy_prerequisite(self):
        for profile in [self.profile(expires=self.now - timedelta(seconds=1)),
                        self.profile(platform='iOS')]:
            self.assertFalse(self.module.summarize_profile(profile, self.now)['eligible_macos_ne'])

    def test_valid_profile_is_only_a_build_prerequisite(self):
        profile = self.module.summarize_profile(self.profile(), self.now)
        self.assertTrue(profile['eligible_macos_ne'])
        report = self.module.assess([profile], ['example.networkextension'], developer_team=True)
        self.assertFalse(report['enforcement_ready'])
        self.assertNotEqual(report['status'], 'PASS')
        self.assertIn('RUNTIME_BOUNDARY_UNVERIFIED', report['blockers'])

    def test_unknown_expiry_does_not_become_valid(self):
        profile = self.profile()
        profile['ExpirationDate'] = 'tomorrow'
        self.assertFalse(self.module.summarize_profile(profile, self.now)['eligible_macos_ne'])

    def test_profile_report_does_not_expose_identity_device_or_certificate(self):
        summary = self.module.summarize_profile(self.profile(), self.now)
        rendered = json.dumps(summary)
        self.assertNotIn('DO_NOT_LOG', rendered)
        self.assertNotIn('TeamIdentifier', rendered)

    def test_no_team_selects_no_custom_provider_and_never_auto_installs(self):
        report = self.module.assess([], [], developer_team=False)
        self.assertEqual(report['custom_provider'], 'unavailable')
        self.assertFalse(report['enforcement_ready'])
        self.assertIn('NO_ACCEPTED_SIGNED_BACKEND', report['blockers'])
        self.assertFalse(report['mutations_performed'])

    def test_platform_and_entitlement_types_are_not_guessed(self):
        profile = self.profile()
        profile['Platform'] = 'OSX'
        self.assertFalse(self.module.summarize_profile(profile, self.now)['eligible_macos_ne'])
        profile = self.profile()
        profile['Entitlements']['com.apple.developer.networking.networkextension'] = 'content-filter-provider-systemextension'
        self.assertFalse(self.module.summarize_profile(profile, self.now)['eligible_macos_ne'])

    def test_extension_headings_are_not_installed_extensions(self):
        self.assertTrue(hasattr(self.module, 'parse_extension_ids'))
        listing = '''2 extension(s)
--- com.apple.system_extension.network_extension (Go to settings)
* * TEAM123456 com.example.actual.extension (1.2/3) Example [activated enabled]
--- com.apple.system_extension.cmio (Go to settings)
'''
        self.assertEqual(self.module.parse_extension_ids(listing), ['com.example.actual.extension'])


if __name__ == '__main__':
    unittest.main()
