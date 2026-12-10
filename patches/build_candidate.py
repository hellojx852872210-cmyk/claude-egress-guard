"""Build a separate diagnostic-only bundle; never change the installed app."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess

from patches.asar_overlay import Archive, overlay

PROJECT = Path(__file__).resolve().parent.parent
SOURCE = Path(os.environ.get('CLAUDE_SOURCE_APP', str(Path.home() / '.local/share/claude-official-app/Claude.app')))
DESTINATION = PROJECT / 'build/Claude Guarded Candidate.app'
# The patches were developed and verified against Claude Desktop 2.42304.0 (this app.asar).
# Any other build is refused; set CLAUDE_SOURCE_ASAR_SHA256 only after reviewing the
# patches against that build yourself.
SOURCE_VERSION = '2.42304.0'
SOURCE_ASAR_SHA256 = os.environ.get('CLAUDE_SOURCE_ASAR_SHA256',
                                    'e952a1c0f603e6c2f54f2fc9551843f6d7ccf9c73071a814e5ce4a49ee4c2f4d')


def run(argv):
    result = subprocess.run(argv, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f'{Path(argv[0]).name} failed: ' + result.stderr.decode('utf8', 'replace')[:500])
    return result


def main():
    os.umask(0o077)
    if DESTINATION.exists() or DESTINATION.is_symlink():
        raise SystemExit('Candidate already exists; inspect it instead of replacing it')
    source_asar = SOURCE / 'Contents/Resources/app.asar'
    if hashlib.sha256(source_asar.read_bytes()).hexdigest() != SOURCE_ASAR_SHA256:
        raise SystemExit(f'Source app.asar is not the verified Claude {SOURCE_VERSION}; no patch applied')
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(SOURCE)])
    identity = subprocess.run(['/usr/bin/codesign', '-dv', '--verbose=2', str(SOURCE)], capture_output=True)
    if b'TeamIdentifier=Q6L2SF6YDW' not in identity.stderr:
        raise SystemExit('Unexpected source signer')
    original = Archive(source_asar)
    package = json.loads(original.read('package.json'))
    package['main'] = '.vite/build/claudeguarded-main.cjs'
    # The app name is the official "Claude": Electron puts it into the User-Agent,
    # Sentry release/app_name and notifications. "Claude Guarded" leaked the modified
    # client and made claude.ai miss the desktop titlebar inset (2026-10-18).
    package['productName'] = 'Claude'
    changes = {
        'package.json': json.dumps(package, ensure_ascii=False, separators=(',', ':')).encode(),
        '.vite/build/claudeguarded-main.cjs': (PROJECT / 'patches/main-entry.cjs').read_bytes(),
        '.vite/build/claudeguarded-diagnostic.cjs': (PROJECT / 'patches/diagnostic-entry.cjs').read_bytes(),
        '.vite/build/guard-bootstrap.cjs': (PROJECT / 'patches/guard-bootstrap.cjs').read_bytes(),
        '.vite/build/claudeguarded-official.cjs': (PROJECT / 'patches/official-entry.cjs').read_bytes(),
        '.vite/build/claudeguarded-utility-preload.cjs': (PROJECT / 'patches/utility-preload.cjs').read_bytes(),
    }
    run(['/usr/bin/ditto', str(SOURCE), str(DESTINATION)])
    output = DESTINATION / 'Contents/Resources/app.asar'
    temporary = output.with_suffix('.asar.guard-new')
    manifest = overlay(source_asar, temporary, changes)
    os.replace(temporary, output)
    info_path = DESTINATION / 'Contents/Info.plist'
    info = plistlib.loads(info_path.read_bytes())
    # Keep CFBundleName: Electron derives "<CFBundleName> Helper.app" from it and
    # crashes at startup (EXC_BREAKPOINT, 2026-10-17) when the helper is missing.
    info.update(CFBundleIdentifier='local.claude-egress-guard.claudeguarded', CFBundleDisplayName='Claude Guarded')
    info.pop('CFBundleURLTypes', None)
    info['ElectronAsarIntegrity']['Resources/app.asar']['hash'] = manifest['header_sha256']
    info_path.write_bytes(plistlib.dumps(info))
    # Ad-hoc code has no Team ID, so Hardened Runtime library validation kills it
    # (first run: DYLD -9). The accepted model:
    # ad-hoc without runtime flags, original entitlements kept, Chromium sandbox kept.
    run(['/usr/bin/codesign', '--force', '--deep', '--sign', '-',
         '--preserve-metadata=entitlements', str(DESTINATION)])
    entitlements = subprocess.run(['/usr/bin/codesign', '-d', '--entitlements', ':-', str(SOURCE)], capture_output=True)
    raw = entitlements.stdout
    start = raw.find(b'<?xml')
    if start < 0:
        start = raw.find(b'<plist')
    if start < 0:
        raise RuntimeError('Cannot verify original entitlements; candidate not launched')
    ent = plistlib.loads(raw[start:])
    removed = []
    for key in ['com.apple.application-identifier', 'com.apple.developer.team-identifier', 'keychain-access-groups']:
        if key in ent:
            removed.append(key)
            ent.pop(key)
    ent_path = PROJECT / 'build/claudeguarded-diagnostic-entitlements.plist'
    ent_path.write_bytes(plistlib.dumps(ent))
    run(['/usr/bin/codesign', '--force', '--sign', '-',
         '--entitlements', str(ent_path), str(DESTINATION)])
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(DESTINATION)])
    # Builds from a sandboxed agent session inherit com.apple.quarantine; an
    # unnotarized ad-hoc binary with it is SIGKILLed silently when exec'd.
    run(['/usr/bin/find', str(DESTINATION), '-xattrname', 'com.apple.quarantine', '-exec',
         '/usr/bin/xattr', '-s', '-d', 'com.apple.quarantine', '{}', ';'])
    for component in [DESTINATION, DESTINATION / 'Contents/Frameworks/Electron Framework.framework']:
        flags = run(['/usr/bin/codesign', '-dv', str(component)]).stderr
        if b'(adhoc)' not in flags:
            raise RuntimeError(f'{component.name} still carries runtime flags; candidate not launched')
    manifest.update(schema='claudeguarded-diagnostic-candidate/v1', source_version=SOURCE_VERSION,
                    candidate_path=str(DESTINATION), account_ui_enabled=False,
                    signature='local-ad-hoc', hardened_runtime_requested=False,
                    removed_vendor_only_entitlement_keys=removed,
                    chromium_sandbox_disabled=False, system_boundary_accepted=False)
    path = PROJECT / 'build/claudeguarded-candidate-manifest.json'
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(manifest, ensure_ascii=False))


if __name__ == '__main__':
    main()
