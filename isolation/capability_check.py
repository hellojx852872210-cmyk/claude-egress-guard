"""Read-only Gate 1 inventory. Metadata never proves network enforcement.

No installation, elevation, network changes, account access or app restart.
The optional output is a private report inside this project's evidence folder.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile

PROJECT = Path(__file__).resolve().parent.parent
REPORT_ROOT = PROJECT / 'evidence' / 'egress'
APP = Path.home() / '.local/share/claude-official-app/Claude.app'
NE_KEY = 'com.apple.developer.networking.networkextension'
KNOWN_CAPABILITIES = frozenset({
    'content-filter-provider', 'content-filter-provider-systemextension',
    'dns-proxy', 'dns-proxy-systemextension',
    'packet-tunnel-provider', 'packet-tunnel-provider-systemextension',
    'app-proxy-provider', 'app-proxy-provider-systemextension',
    'transparent-proxy', 'transparent-proxy-systemextension',
})


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def summarize_profile(profile, now):
    """Deliberately omit name, team, devices, certificates and app identifiers."""
    platforms = profile.get('Platform', []) if isinstance(profile, dict) else []
    platforms = platforms if isinstance(platforms, list) else []
    mac = any(p in ('OSX', 'macOS') for p in platforms)
    expiration = profile.get('ExpirationDate') if isinstance(profile, dict) else None
    valid_date = isinstance(expiration, datetime)
    current = valid_date and utc(expiration) > utc(now)
    entitlements = profile.get('Entitlements', {}) if isinstance(profile, dict) else {}
    entitlements = entitlements if isinstance(entitlements, dict) else {}
    raw = entitlements.get(NE_KEY, [])
    capabilities = sorted({v for v in raw if isinstance(v, str) and v in KNOWN_CAPABILITIES}) if isinstance(raw, list) else []
    return {
        'macos': mac,
        'unexpired': bool(current),
        'expiration_known': valid_date,
        'expires_at': utc(expiration).isoformat() if valid_date else None,
        'network_extension_capabilities': capabilities,
        'system_extension_install': entitlements.get('com.apple.developer.system-extension.install') is True,
        'eligible_macos_ne': bool(mac and current and capabilities),
        'target_binding_verified': False,
    }


def assess(profiles, installed_extensions, developer_team=None):
    usable = sum(p.get('eligible_macos_ne') is True for p in profiles)
    # This tool only inventories prerequisites; neither a profile nor an
    # installed extension establishes ownership, routing or fail-closed tests.
    blockers = ['NO_ACCEPTED_SIGNED_BACKEND', 'RUNTIME_BOUNDARY_UNVERIFIED',
                'DELEGATED_DNS_UNVERIFIED', 'COWORK_VM_BOUNDARY_UNVERIFIED',
                'WEBRTC_ICE_UNVERIFIED', 'FAILURE_BEHAVIOR_UNVERIFIED']
    if not usable:
        blockers.insert(0, 'NO_USABLE_MACOS_NE_PROFILE')
    return {
        'status': 'BLOCKED',
        'enforcement_ready': False,
        'custom_provider': 'unavailable' if developer_team is False else 'not_provisioned',
        'profiles': profiles,
        'usable_macos_ne_profiles': usable,
        'observed_extension_ids': installed_extensions,
        'blockers': blockers,
        'mutations_performed': False,
        'meaning': 'Inventory only; not an authorization to start or migrate the account.',
    }


def run_readonly(argv, timeout=8):
    try:
        result = subprocess.run(argv, capture_output=True, timeout=timeout)
        return result.returncode, result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, b''


def profile_inventory(now):
    summaries = []
    failures = 0
    roots = [Path.home() / 'Library/MobileDevice/Provisioning Profiles',
             Path.home() / 'Library/Developer/Xcode/UserData/Provisioning Profiles']
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            continue
        for path in sorted(root.iterdir())[:256]:
            if path.is_symlink() or not path.is_file() or path.suffix not in ('.provisionprofile', '.mobileprovision'):
                continue
            if path.stat().st_size > 4 * 1024 * 1024:
                failures += 1
                continue
            code, raw = run_readonly(['/usr/bin/security', 'cms', '-D', '-i', str(path)])
            try:
                if code != 0:
                    raise ValueError('decode unavailable')
                summaries.append(summarize_profile(plistlib.loads(raw), now))
            except (ValueError, plistlib.InvalidFileException):
                failures += 1
    return summaries, failures


def parse_extension_ids(listing):
    result = []
    for line in listing.splitlines():
        if line.lstrip().startswith('---'):
            continue
        match = re.search(r'\b([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,})\s+\([0-9][^)]*\)', line)
        if match:
            result.append(match.group(1))
    return result


def collect(developer_team=None):
    now = datetime.now(timezone.utc)
    profiles, decode_failures = profile_inventory(now)
    extension_code, extension_raw = run_readonly(['/usr/bin/systemextensionsctl', 'list'])
    extension_ids = parse_extension_ids(extension_raw.decode('utf8', 'replace')) if extension_code == 0 else []
    signing_code, signing_raw = run_readonly(['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning'])
    report = assess(profiles, extension_ids, developer_team)
    report.update({
        'schema': 'claude-official-egress-gate-1/v1',
        'checked_at': now.isoformat(),
        'developer_team_declared': developer_team,
        'profile_decode_failures': decode_failures,
        'extension_inventory_available': extension_code == 0,
        'signing_inventory': {
            'available': signing_code == 0,
            'apple_development_present': b'Apple Development:' in signing_raw if signing_code == 0 else None,
            'developer_id_application_present': b'Developer ID Application:' in signing_raw if signing_code == 0 else None,
        },
        'app_identity': None,
    })
    try:
        info = plistlib.loads((APP / 'Contents/Info.plist').read_bytes())
        asar = APP / 'Contents/Resources/app.asar'
        report['app_identity'] = {'version': info['CFBundleShortVersionString'],
                                  'asar_sha256': hashlib.sha256(asar.read_bytes()).hexdigest()}
    except (OSError, ValueError, KeyError):
        report['blockers'].append('APP_IDENTITY_UNAVAILABLE')
    if decode_failures or extension_code != 0 or signing_code != 0:
        report['blockers'].append('INVENTORY_INCOMPLETE')
    return report


def save_report(path, report):
    """Only write explicitly requested evidence; do not touch installed state."""
    path = Path(path).absolute()
    expected_root = PROJECT / 'evidence' / 'egress'
    if path.parent != expected_root or path.suffix != '.json':
        raise ValueError('Report must be a JSON file in this project evidence/egress directory')
    for folder in [PROJECT / 'evidence', expected_root]:
        if folder.is_symlink():
            raise ValueError('Report directories cannot be symlinks')
        folder.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink():
        raise ValueError('Report target cannot be a symlink')
    if path.exists():
        existing = json.loads(path.read_text())
        if existing.get('schema') != report['schema']:
            raise ValueError('Refusing to overwrite unrelated report')
    descriptor, temporary = tempfile.mkstemp(prefix='.gate-', dir=expected_root)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--developer-team', choices=['yes', 'no', 'unknown'], default='unknown')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    declared = {'yes': True, 'no': False, 'unknown': None}[args.developer_team]
    report = collect(declared)
    if args.output:
        save_report(args.output, report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 2  # A prerequisite inventory can never satisfy the runtime gate.


if __name__ == '__main__':
    raise SystemExit(main())
