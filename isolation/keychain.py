"""Dedicated keychain for an isolated HOME.

macOS resolves the user keychain search list and default keychain from
$HOME/Library/Preferences/com.apple.security.plist, so a replaced HOME has no
default keychain and Chromium blocks on a "keychain cannot be found" dialog.
Every command here runs with HOME set to the isolated directory: the real
login keychain, its search list and its default are never read or changed.
"""
import os
from pathlib import Path
import pwd
import subprocess

NAME = 'claudeguarded.keychain-db'


def _real_home():
    return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()


def _security(home, *args, secret=None):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(home)}
    # /usr/bin/security only accepts the password as an argument (briefly visible
    # to the same user's ps); it is never logged, stored or returned here.
    argv = ['/usr/bin/security', *args]
    try:
        result = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        # These exceptions embed argv (which may hold the password): never re-raise them.
        raise RuntimeError(f'security {args[0]} failed or timed out') from None
    if result.returncode:
        message = result.stderr.strip().replace(secret, '<redacted>') if secret else result.stderr.strip()
        raise RuntimeError(f'security {args[0]} failed: {message[:200]}')
    return result.stdout


def keychain_path(home):
    return Path(home) / 'Library' / 'Keychains' / NAME


def ensure(home, password):
    """Create (if needed), register as default for this HOME only, and unlock."""
    home = Path(home).resolve()
    if home == _real_home():
        raise ValueError('refusing to manage the real user keychain configuration')
    path = keychain_path(home)
    (home / 'Library' / 'Preferences').mkdir(parents=True, exist_ok=True, mode=0o700)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.exists():
        _security(home, 'create-keychain', '-p', password, str(path), secret=password)
        # No auto-lock timeout and no lock on sleep while the app runs.
        _security(home, 'set-keychain-settings', str(path))
    _security(home, 'list-keychains', '-d', 'user', '-s', str(path))
    _security(home, 'default-keychain', '-d', 'user', '-s', str(path))
    _security(home, 'unlock-keychain', '-p', password, str(path), secret=password)
    return path


# Electron names the item after the app name, which must stay the official
# "Claude" (it also goes into the User-Agent and Sentry; 2026-10-18).
SAFE_STORAGE_SERVICE = 'Claude Safe Storage'
SAFE_STORAGE_ACCOUNT = 'Claude Key'
LEGACY_SERVICE, LEGACY_ACCOUNT = 'Claude Guarded Safe Storage', 'Claude Guarded Key'
OPEN_ITEM_MARKER = 'claudeguarded-safe-storage-open-v1'


def ensure_open_safe_storage(home, password):
    """Recreate the dedicated keychain once with Chromium's Safe Storage item
    pre-created and readable by any application .

    An ad-hoc signature changes on every rebuild, so an app-bound item ACL turns
    into an authorization prompt asking for this keychain's (random) password.
    The item is only in this isolated keychain; the real login keychain is untouched.
    Returns True when the keychain was recreated (stored App logins are lost once).
    """
    import base64
    import secrets
    home = Path(home).resolve()
    marker = home / 'Library' / 'Keychains' / OPEN_ITEM_MARKER
    if marker.exists() and keychain_path(home).exists():
        ensure(home, password)
        return False
    remove(home)
    path = ensure(home, password)
    secret = base64.b64encode(secrets.token_bytes(16)).decode()  # Chromium's own format
    _security(home, 'add-generic-password', '-a', SAFE_STORAGE_ACCOUNT, '-s', SAFE_STORAGE_SERVICE,
              '-w', secret, '-A', str(path), secret=secret)
    marker.write_text('Safe Storage item pre-created with any-application access\n')
    marker.chmod(0o600)
    return True


def migrate_safe_storage_name(home):
    """Copy the key from the old "Claude Guarded" item to the official-name item so the
    existing login stays decryptable. Both items allow any app (-A); the old item
    carries the apple-tool: partition, so /usr/bin/security reads it without a prompt."""
    home = Path(home).resolve()
    find = lambda service, account: subprocess.run(
        ['/usr/bin/security', 'find-generic-password', '-s', service, '-a', account, '-w', str(keychain_path(home))],
        env={'PATH': '/usr/bin:/bin', 'HOME': str(home)}, capture_output=True, text=True, timeout=30)
    try:
        if find(SAFE_STORAGE_SERVICE, SAFE_STORAGE_ACCOUNT).returncode == 0:
            return False
        old = find(LEGACY_SERVICE, LEGACY_ACCOUNT)
    except (subprocess.TimeoutExpired, OSError):
        raise RuntimeError('safe storage lookup failed or timed out') from None
    if old.returncode != 0:
        return False
    secret = old.stdout.strip()
    _security(home, 'add-generic-password', '-a', SAFE_STORAGE_ACCOUNT, '-s', SAFE_STORAGE_SERVICE,
              '-w', secret, '-A', str(keychain_path(home)), secret=secret)
    return True


def allow_app_partition(home, password, cdhash):
    """Let exactly this build of the app read the Safe Storage item without a
    prompt. Items created by /usr/bin/security only carry the `apple-tool:`
    partition, and an ad-hoc signed app's partition is its cdhash, which
    changes on every rebuild, so refresh it before each launch. Authenticated
    with the keychain password; no UI is involved."""
    import re
    if not re.fullmatch(r'[0-9a-f]{40}', cdhash or ''):
        raise ValueError('unexpected cdhash')
    _security(Path(home).resolve(), 'set-generic-password-partition-list',
              '-S', f'apple-tool:,apple:,cdhash:{cdhash}', '-s', SAFE_STORAGE_SERVICE, '-a', SAFE_STORAGE_ACCOUNT,
              '-k', password, str(keychain_path(Path(home).resolve())), secret=password)


def partition_list(home):
    out = _security(Path(home).resolve(), 'dump-keychain', '-a', str(keychain_path(Path(home).resolve())))
    lines = out.splitlines()
    for index, line in enumerate(lines):
        if 'partition_id' in line:
            for following in lines[index + 1:index + 4]:
                if 'description:' in following:
                    return [item.strip() for item in following.split('description:', 1)[1].split(',')]
    return []


def default_for(home):
    return _security(Path(home).resolve(), 'default-keychain', '-d', 'user').strip().strip('"')


def remove(home):
    home = Path(home).resolve()
    if home == _real_home():
        raise ValueError('refusing to manage the real user keychain configuration')
    path = keychain_path(home)
    if path.exists():
        _security(home, 'delete-keychain', str(path))


def real_configuration():
    """Read-only snapshot of the real user's keychain search list and default."""
    home = _real_home()
    return {'list': _security(home, 'list-keychains', '-d', 'user').split(),
            'default': _security(home, 'default-keychain', '-d', 'user').strip()}
