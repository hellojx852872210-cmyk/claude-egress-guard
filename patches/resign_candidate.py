"""Use an existing local development signing identity only after approval.

No private key is exported, no account is logged in, and no notarization upload
or timestamp-server request is made by this script. The runtime/library
validation flags remain in place.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PROJECT = Path(__file__).resolve().parent.parent
APP = PROJECT / 'build/Claude Guarded Candidate.app'
MANIFEST = PROJECT / 'build/claudeguarded-candidate-manifest.json'


def checked(argv, timeout=120):
    value = subprocess.run(argv, capture_output=True, timeout=timeout)
    if value.returncode:
        raise RuntimeError(f'{Path(argv[0]).name} failed with exit {value.returncode}')
    return value


def team_id(target):
    result = subprocess.run(['/usr/bin/codesign', '-dv', '--verbose=4', str(target)], capture_output=True, text=True)
    matches = re.findall(r'^TeamIdentifier=(.+)$', result.stderr, re.M)
    return matches[0] if matches and matches[0] != 'not set' else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply-approved-local-signing', action='store_true')
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text())
    if manifest.get('candidate_path') != str(APP) or manifest.get('account_ui_enabled') is not False:
        raise SystemExit('Not this task diagnostic bundle')
    if hashlib.sha256((APP / 'Contents/Resources/app.asar').read_bytes()).hexdigest() != manifest['output_sha256']:
        raise SystemExit('Candidate content changed; not signed')
    inventory = checked(['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning'])
    identities = re.findall(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"Apple Development:[^"]+"\s*$',
                            inventory.stdout.decode('utf8', 'replace'), re.M)
    if len(identities) != 1:
        raise SystemExit('A unique usable development identity is required; nothing selected automatically')
    if not args.apply_approved_local_signing:
        print(json.dumps({'candidate': str(APP), 'usable_local_identity_count': 1,
                          'private_key_exported': False, 'signing_performed': False,
                          'requires_user_approval': True}))
        return
    checked(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(APP)])
    checked(['/usr/bin/codesign', '--force', '--deep', '--sign', identities[0],
             '--timestamp=none', '--preserve-metadata=entitlements,flags', str(APP)])
    checked(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(APP)])
    root_team = team_id(APP)
    framework_team = team_id(APP / 'Contents/Frameworks/Electron Framework.framework')
    if not root_team or root_team != framework_team:
        raise SystemExit('Main/framework signer mismatch; do not launch')
    manifest.update(signature='existing-local-apple-development', signing_team_consistent=True,
                    private_key_exported=False, notarization_uploaded=False,
                    system_boundary_accepted=False)
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'signed_local_candidate': True, 'team_consistent': True,
                      'private_key_exported': False, 'account_ui_enabled': False}))


if __name__ == '__main__':
    main()
