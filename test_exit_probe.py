"""Exit lookup of both guards: tolerate a slow but correct exit, never a wrong one.

secondary uses exit_health.py; primary (and the terminal CLI) use the CLI guard, staged in
cli-guard/guard.py. Both must keep the same lookup semantics.
"""
import importlib.util
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import controller
import exit_health

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('staged_cli_guard', HERE / 'cli-guard' / 'guard.py')
cli_guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli_guard)

IPIFY, AMAZON = 'https://api.ipify.org', 'https://checkip.amazonaws.com'


def secondary_health():
    h = exit_health.InstanceNetworkHealth.__new__(exit_health.InstanceNetworkHealth)
    h.instance = SimpleNamespace(expected_ip='203.0.113.39', proxy_port=17903,
                                 proxy_support=Path('/nonexistent/secondary'),
                                 cli_config=Path('/nonexistent/secondary/cli'))
    h.url = 'http://127.0.0.1:17903'
    return h, exit_health, '203.0.113.39'


def primary_health():
    h = cli_guard.NetworkHealth.__new__(cli_guard.NetworkHealth)
    h.launcher = SimpleNamespace(clean_environment=lambda env, url: {'HTTPS_PROXY': url},
                                 sandbox_profile=lambda port: f'(version 1) ; {port}',
                                 EXPECTED_IP='203.0.113.20', PROXY_PORT=17902)
    h.url = 'http://127.0.0.1:17902'
    return h, cli_guard, '203.0.113.20'


class FakeCurl:
    """Scripted curl answers: an IP string, an int exit code (negative: killed by that
    signal), 'timeout', 'garbage' or ('ip-but-failed', code); optionally as
    (answer, seconds) to advance the fake clock by that long (default 0.1 s)."""

    def __init__(self, outcomes, clock):
        self.outcomes = list(outcomes)
        self.clock = clock
        self.calls = []

    def __call__(self, args, **options):
        self.calls.append((args, options))
        outcome = self.outcomes.pop(0)
        seconds = 0.1
        if isinstance(outcome, tuple) and isinstance(outcome[1], (int, float)) and outcome[0] != 'ip-but-failed':
            outcome, seconds = outcome
        self.clock[0] += seconds
        if outcome == 'timeout':
            raise subprocess.TimeoutExpired(args, options.get('timeout'))
        if outcome == 'garbage':
            return SimpleNamespace(returncode=0, stdout='<html>busy</html>\n')
        if isinstance(outcome, tuple):  # non-zero exit even though stdout looks like an IP
            return SimpleNamespace(returncode=outcome[1], stdout=self.expected + '\n')
        if isinstance(outcome, int):
            return SimpleNamespace(returncode=outcome, stdout='')
        return SimpleNamespace(returncode=0, stdout=outcome + '\n')

    def endpoints(self):
        return [args[-1] for args, _ in self.calls]


GUARDS = (('primary/CLI guard.py', primary_health), ('secondary exit_health.py', secondary_health))


class ExitProbeTests(unittest.TestCase):
    def run_probe(self, make, outcomes):
        h, module, expected = make()
        clock = [1000.0]
        curl = FakeCurl(outcomes, clock)
        curl.expected = expected
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        with patch.object(module.subprocess, 'run', curl), \
                patch.object(module.time, 'sleep', sleep), \
                patch.object(module.time, 'monotonic', lambda: clock[0]):
            try:
                return h._probe_ip(), curl, sleeps, module, expected
            except module.GuardFailure as error:
                return error, curl, sleeps, module, expected

    def test_slow_line_gets_longer_timeouts(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                _, module, expected = make()
                result, curl, _, _, _ = self.run_probe(make, [expected])
                self.assertEqual(result, expected)
                args, options = curl.calls[0]
                self.assertEqual(args[args.index('--connect-timeout') + 1], '8')
                self.assertEqual(args[args.index('--max-time') + 1], '10')
                self.assertGreater(options['timeout'], 10)  # curl's own limit fires first
                self.assertEqual(args[:2], ['/usr/bin/sandbox-exec', '-p'])
                port = make()[0].url.rsplit(':', 1)[1]
                self.assertIn(port, args[2])  # sandbox only lets curl reach this instance's proxy
                self.assertEqual(args[args.index('--proto') + 1], '=https')
                self.assertEqual(args[args.index('--proxy') + 1], make()[0].url)
                self.assertEqual(args[args.index('--noproxy') + 1], '')

    def test_both_services_silent_once_then_answer_correctly(self):
        # 07:0x on 2026-11-25: ipify timed out at 3 s while the exit itself was right.
        for name, make in GUARDS:
            with self.subTest(guard=name):
                _, _, expected = make()
                result, curl, sleeps, _, _ = self.run_probe(make, [28, 'timeout', expected])
                self.assertEqual(result, expected)
                self.assertEqual(curl.endpoints(), [IPIFY, AMAZON, IPIFY])
                self.assertEqual(sleeps, [1.0])

    def test_unparsable_answer_is_not_a_confirmation(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                _, _, expected = make()
                result, curl, _, _, _ = self.run_probe(make, ['garbage', expected])
                self.assertEqual(result, expected)
                self.assertEqual(curl.endpoints(), [IPIFY, AMAZON])

    def test_wrong_exit_fails_on_the_first_answer_without_retry(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                result, curl, sleeps, module, expected = self.run_probe(make, ['203.0.113.7', make()[2]])
                self.assertIsInstance(result, module.GuardFailure)
                self.assertEqual(result.code, 'exit_ip_changed')
                self.assertEqual(len(curl.calls), 1)  # the later correct answer is never asked for
                self.assertEqual(sleeps, [])

    def test_wrong_exit_from_the_second_service_still_fails(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                other = '203.0.113.39' if make()[2] == '203.0.113.20' else '203.0.113.20'  # the other account's exit
                result, curl, _, module, expected = self.run_probe(make, [28, other])
                self.assertEqual(result.code, 'exit_ip_changed')
                self.assertEqual(len(curl.calls), 2)

    def test_wrong_exit_in_the_retry_round_still_fails(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                result, curl, _, module, expected = self.run_probe(make, [28, 'timeout', '198.51.100.9'])
                self.assertEqual(result.code, 'exit_ip_changed')
                self.assertEqual(len(curl.calls), 3)

    def test_unverifiable_only_after_two_full_rounds(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                result, curl, sleeps, module, _ = self.run_probe(make, [28, 'timeout', 7, 'garbage'])
                self.assertIsInstance(result, module.GuardFailure)
                self.assertEqual(result.code, 'exit_ip_unverifiable')
                self.assertEqual(curl.endpoints(), [IPIFY, AMAZON, IPIFY, AMAZON])
                self.assertEqual(sleeps, [1.0])

    def test_blackholed_line_gives_up_at_the_budget_not_after_every_round(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                result, curl, sleeps, module, _ = self.run_probe(make, [('timeout', 10), ('timeout', 10)])
                self.assertEqual(result.code, 'exit_ip_unverifiable')
                self.assertEqual(curl.endpoints(), [IPIFY, AMAZON])
                self.assertEqual(sleeps, [])

    def test_retry_round_stops_when_the_budget_runs_out(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                # 0.2 + 10 + 1 s pause = 11.2 s: round two starts, its first lookup ends at 21.2 s.
                result, curl, sleeps, _, _ = self.run_probe(make, [(28, 0.2), ('timeout', 10), ('timeout', 10)])
                self.assertEqual(result.code, 'exit_ip_unverifiable')
                self.assertEqual(curl.endpoints(), [IPIFY, AMAZON, IPIFY])
                self.assertEqual(sleeps, [1.0])

    def test_slow_correct_answer_inside_the_budget_is_accepted(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                expected = make()[2]
                result, curl, _, _, _ = self.run_probe(make, [('timeout', 10), (expected, 6.5)])
                self.assertEqual(result, expected)

    def test_curl_killed_by_a_signal_ends_the_lookup_at_once(self):
        # Ctrl+C reaches curl too; the CLI guard maps proxy_unavailable + a pending signal
        # to guard_signal, and the App treats it as an egress failure (pause / retry).
        for name, make in GUARDS:
            with self.subTest(guard=name):
                result, curl, sleeps, module, _ = self.run_probe(make, [-2, make()[2]])
                self.assertIsInstance(result, module.GuardFailure)
                self.assertEqual(result.code, 'proxy_unavailable')
                self.assertEqual(len(curl.calls), 1)
                self.assertEqual(sleeps, [])
                fake = controller.Controller.__new__(controller.Controller)
                fake.guard = cli_guard  # the controller always loads the CLI guard module
                self.assertTrue(fake.is_egress_failure(result))

    def test_failed_curl_is_not_a_confirmation_even_with_ip_like_output(self):
        for name, make in GUARDS:
            with self.subTest(guard=name):
                result, curl, _, _, _ = self.run_probe(make, [('ip-but-failed', 22), ('ip-but-failed', 56),
                                                              ('ip-but-failed', 22), ('ip-but-failed', 56)])
                self.assertEqual(result.code, 'exit_ip_unverifiable')
                self.assertEqual(len(curl.calls), 4)

    def test_app_and_cli_guards_share_the_lookup_settings(self):
        for name in ('PROBE_ENDPOINTS', 'PROBE_CONNECT_SECONDS', 'PROBE_MAX_SECONDS',
                     'PROBE_ROUNDS', 'PROBE_ROUND_PAUSE_SECONDS', 'PROBE_BUDGET_SECONDS'):
            self.assertEqual(getattr(exit_health, name), getattr(cli_guard, name), name)
        # Worst case: the last lookup may start just before the budget and run to the
        # subprocess cap. It stays well inside the 60 s check period.
        worst = exit_health.PROBE_BUDGET_SECONDS + exit_health.PROBE_MAX_SECONDS + 2
        self.assertLessEqual(worst, 32)

    def test_controller_still_cuts_egress_on_a_wrong_exit(self):
        # Both guards' exit_ip_changed reaches the controller as an egress failure: the relay
        # is paused at once (and a start is refused, then retried).
        calls = []
        fake = controller.Controller.__new__(controller.Controller)
        fake.guard = cli_guard
        fake.relay = SimpleNamespace(pause=lambda: calls.append('pause'))
        fake.events = []
        fake.record = lambda kind, **fields: fake.events.append(kind)
        for module in (cli_guard, exit_health):
            fake.state = {'phase': 'active'}
            calls.clear()
            error = module.GuardFailure('exit_ip_changed', '出口变成 203.0.113.7')
            self.assertTrue(fake.is_egress_failure(error))
            fake.pause_egress(error)
            self.assertEqual((fake.state['phase'], calls), ('paused', ['pause']))


if __name__ == '__main__':
    unittest.main()
