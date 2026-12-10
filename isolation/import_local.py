"""Import local Claude data into the isolated Claude Guarded profile.

Like a desktop app that simply runs with the real HOME, Claude Guarded
then shows earlier Code sessions and uses the same CLAUDE.md/skills, but it
reads them from its own copies:

- Code sessions from the desktop app data dir are re-homed under the Claude Guarded
  account/org (account-bound connector lists and CLI pins are dropped);
- their CLI transcripts and ~/.claude CLAUDE.md/skills/commands/output-styles/
  agents are cloned (APFS copy-on-write, so later writes never touch originals);
- settings.json is imported without `env` (it may route to another client's MITM and CA)
  or credential helpers; CLAUDE.md `@~/` imports are rewritten to the real HOME;
- the isolated HOME gets symlinks to the real HOME's entries so `~/...` paths
  resolve like with the real HOME, except the keychain/Library, other Claude client
  config, shell startup files (proxy variables) and ~/.ssh (bypasses the proxy).

Dry-run by default. Never overwrites. Each --apply writes a manifest of created
paths; --rollback MANIFEST removes exactly those paths.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HOME = Path.home()
SUPPORT = HOME / '.local/share/claude-official-app'
PROFILE = SUPPORT / 'profile-guarded'
CLI = SUPPORT / 'cli'
SOURCE_SESSIONS = HOME / 'Library/Application Support/Claude/claude-code-sessions'
SOURCE_CLAUDE = HOME / '.claude'
NATIVE_HOME = SUPPORT / 'home'
CONFIG_ITEMS = ['skills', 'commands', 'output-styles', 'agents']
HOME_LINK_DENY = {'Library', '.local', '.ssh', '.gnupg', '.Trash', '.CFUserTextEncoding', '.DS_Store'}
HOME_LINK_DENY_PREFIXES = ('.claude', '.reclaude', '.zsh', '.zprofile', '.zlogin', '.zlogout',
                           '.bash', '.profile')
DROP_SESSION_KEYS = {'remoteMcpServersConfig', 'cliBinaryPin'}
# env may route to another client's MITM/CA; helpers and hooks/statusLine execute commands.
DROP_SETTINGS_KEYS = {'env', 'apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper',
                      'hooks', 'statusLine'}


def target_session_dir():
    accounts = [p for p in (PROFILE / 'claude-code-sessions').iterdir() if p.is_dir()]
    orgs = [o for a in accounts for o in a.iterdir() if o.is_dir()]
    if len(orgs) != 1:
        raise SystemExit('Claude Guarded must be logged in to exactly one account/org before importing')
    return orgs[0]


def app_running():
    probe = subprocess.run(['/usr/bin/pgrep', '-f', str(SUPPORT / 'Claude Guarded.app/Contents/MacOS/Claude')],
                           capture_output=True)
    return probe.returncode == 0


def plan():
    items = []  # (kind, source, destination)
    target = target_session_dir()
    transcripts = SOURCE_CLAUDE / 'projects'
    for source in sorted(SOURCE_SESSIONS.glob('*/*/local_*.json')):
        destination = target / source.name
        items.append(('session', source, destination))
        cli_id = json.loads(source.read_text()).get('cliSessionId')
        if not cli_id:
            continue
        for transcript in transcripts.glob(f'*/{cli_id}.jsonl'):
            items.append(('transcript', transcript, CLI / 'projects' / transcript.parent.name / transcript.name))
            sidecar = transcript.with_suffix('')
            if sidecar.is_dir():
                items.append(('transcript', sidecar, CLI / 'projects' / sidecar.parent.name / sidecar.name))
    for name in CONFIG_ITEMS:
        if (SOURCE_CLAUDE / name).exists():
            items.append(('config', SOURCE_CLAUDE / name, CLI / name))
    if (SOURCE_CLAUDE / 'CLAUDE.md').exists():
        items.append(('claude_md', SOURCE_CLAUDE / 'CLAUDE.md', CLI / 'CLAUDE.md'))
    for entry in sorted(HOME.iterdir()):
        name = entry.name
        if name in HOME_LINK_DENY or name.startswith(HOME_LINK_DENY_PREFIXES):
            continue
        items.append(('home_link', entry, NATIVE_HOME / name))
    if (SOURCE_CLAUDE / 'settings.json').exists():
        items.append(('settings', SOURCE_CLAUDE / 'settings.json', CLI / 'settings.json'))
    # Never overwrite: anything already present in Claude Guarded is kept as is.
    unique = {}
    for item in items:
        if not item[2].exists() and not item[2].is_symlink():
            unique.setdefault(item[2], item)
    return list(unique.values())


def clone(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # -c: APFS clone (copy-on-write); -R without -L keeps symlinks as symlinks.
    subprocess.run(['/bin/cp', '-c', '-R', str(source), str(destination)], check=True)


def apply(items):
    created = []
    try:
        for kind, source, destination in items:
            if kind == 'session':
                data = {k: v for k, v in json.loads(source.read_text()).items() if k not in DROP_SESSION_KEYS}
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                destination.write_text(json.dumps(data, ensure_ascii=False))
                destination.chmod(0o600)
            elif kind == 'claude_md':
                text = source.read_text().replace('@~/', f'@{HOME}/')
                destination.write_text(text)
                destination.chmod(0o600)
            elif kind == 'home_link':
                os.symlink(source, destination)
            elif kind == 'settings':
                data = {k: v for k, v in json.loads(source.read_text()).items() if k not in DROP_SETTINGS_KEYS}
                destination.write_text(json.dumps(data, ensure_ascii=False, indent=2))
                destination.chmod(0o600)
            else:
                clone(source, destination)
            created.append(str(destination))
    finally:
        manifest = SUPPORT / 'imports' / f'import-{time.strftime("%Y%m%d-%H%M%S")}.json'
        manifest.parent.mkdir(mode=0o700, exist_ok=True)
        manifest.write_text(json.dumps({'created': created}, ensure_ascii=False, indent=2))
        manifest.chmod(0o600)
    return manifest, created


def safe_target(path):
    """An imported path strictly inside SUPPORT, reached without symlinks."""
    path = Path(path)
    root = SUPPORT.resolve()
    if not path.is_absolute() or '..' in path.parts:
        return False
    parent = path.parent.resolve()  # resolves any symlinked directory on the way
    return parent == root or root in parent.parents


def rollback(manifest):
    created = json.loads(Path(manifest).read_text())['created']
    for path in map(Path, created):
        if not safe_target(path) or path.parent.resolve() / path.name != path:
            raise SystemExit(f'refusing to remove outside Claude Guarded data: {path}')
    for path in map(Path, reversed(created)):
        if path.is_symlink():
            path.unlink()  # imported HOME link: remove the link only
        elif path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
    return len(created)


def guard_command(action):
    state = json.loads((SUPPORT / 'state.json').read_text())
    path = SUPPORT / 'commands' / f'{action}-{time.time_ns()}.json'
    path.write_text(json.dumps({'session': state['session'], 'action': action}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--restart-app', action='store_true',
                        help='stop Claude Guarded through the guard, import, then start it again')
    parser.add_argument('--rollback')
    args = parser.parse_args()
    if args.rollback:
        print(f'removed {rollback(args.rollback)} imported paths')
        return
    items = plan()
    counts = {}
    for kind, _, _ in items:
        counts[kind] = counts.get(kind, 0) + 1
    print(json.dumps({'would_import' if not args.apply else 'importing': counts}, ensure_ascii=False))
    if not args.apply:
        return
    if args.restart_app and app_running():
        guard_command('stop')
        for _ in range(30):
            if not app_running():
                break
            time.sleep(1)
    if app_running():
        raise SystemExit('Claude Guarded is running; stop it (or pass --restart-app) before importing')
    manifest, created = apply(items)
    print(f'imported {len(created)} paths; rollback manifest: {manifest}')
    if args.restart_app:
        guard_command('start')


if __name__ == '__main__':
    sys.exit(main())
