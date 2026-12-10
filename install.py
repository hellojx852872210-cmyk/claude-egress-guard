"""Installer for claude-egress-guard.

    python3 install.py check                 validate config + proxy.yaml files, change nothing
    python3 install.py cli  [--mihomo PATH]  terminal guard: files, proxy.json, launchd mihomo, wrappers
    python3 install.py app  [--source-app /Applications/Claude.app]
                                             Desktop App guard (run `cli` first: it owns the primary proxy)

Everything machine specific comes from the shared config (egress_config.py).
The installer never overwrites a directory it did not create, never edits the
official Claude.app, and backs up what it replaces.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
import egress_config  # noqa: E402

HOME = egress_config.user_home()
BIN = HOME / '.local/bin'
LAUNCH_AGENTS = HOME / 'Library/LaunchAgents'
GUARD_APP = HOME / 'Applications/Claude Official Guard.app'
APP_ENTRY = BIN / 'claude-official-app'
APP_MARKER = 'claude-egress-guard-app'
CLI_MARKER = 'claude-egress-guard-cli'
ANTHROPIC_TEAM_ID = 'Q6L2SF6YDW'  # signer of the official Claude.app
APP_FILES = ['core.py', 'relay.py', 'usage.py', 'controller.py', 'browser_hold.py', 'instances.py',
             'egress_config.py', 'exit_health.py', 'instance_browser_guard.py', 'keychain.py']
APP_SOURCES = {'keychain.py': SOURCE / 'isolation/keychain.py'}
CLI_FILES = ['launcher.py', 'guard.py', 'browser_guard.py', 'statusline.py', 'check-network.py', 'egress_config.py']
CLI_SOURCES = {'egress_config.py': SOURCE / 'egress_config.py'}
CANDIDATE = SOURCE / 'build/Claude Guarded Candidate.app'
CANDIDATE_MANIFEST = SOURCE / 'build/claudeguarded-candidate-manifest.json'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def unsigned_digest(path):
    # Signing rewrites the Mach-O, so compare code with signatures stripped.
    with tempfile.TemporaryDirectory() as directory:
        copy = Path(directory) / 'binary'
        shutil.copyfile(path, copy)
        subprocess.run(['/usr/bin/codesign', '--remove-signature', str(copy)], check=True, capture_output=True)
        return digest(copy)


def refuse_symlinks(*paths):
    for path in paths:
        if Path(path).is_symlink():
            raise SystemExit('拒绝覆盖符号链接：' + str(path))


def atomic_copy(source, target, mode):
    temporary = target.with_name(target.name + '.new')
    shutil.copyfile(source, temporary)
    temporary.chmod(mode)
    os.replace(temporary, target)


def write_private(path, text, mode=0o600):
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(text)
    temporary.chmod(mode)
    os.replace(temporary, path)


def load_config():
    try:
        return egress_config.load()
    except egress_config.ConfigError as error:
        raise SystemExit(str(error)) from None


def check_proxy_yaml(instance):
    """proxy.yaml is written by the user (it holds the upstream credentials). It must be
    JSON-compatible YAML (plain JSON works) and pass the same check the guards run."""
    path = instance.proxy_support / 'proxy.yaml'
    if path.is_symlink() or not path.is_file():
        return f'{path} 不存在（参考 examples/proxy.example.yaml）'
    try:
        raw = json.loads(path.read_text())
    except ValueError:
        return f'{path} 必须是 JSON 格式（mihomo 可直接读取 JSON）'
    if not egress_config.valid_mihomo_config(raw, instance):
        return f'{path} 不符合守卫要求：单节点、仅回环 mixed-port={instance.proxy_port}、无 TUN/DNS/控制端口'
    return None


def cmd_check(_args):
    config = load_config()
    problems = [p for p in (check_proxy_yaml(i) for i in config.instances) if p]
    print(json.dumps(egress_config.resolved(config), ensure_ascii=False, indent=2))
    if not config.official_cli.is_file():
        problems.append(f'官方 Claude Code 可执行文件不存在：{config.official_cli}')
    for problem in problems:
        print('[FAIL] ' + problem)
    print('[OK] 配置可用' if not problems else '存在问题，未做任何修改。')
    return 1 if problems else 0


def proxy_plist(instance, mihomo):
    return {'Label': instance.launchd_label, 'KeepAlive': True, 'RunAtLoad': True, 'ThrottleInterval': 10,
            'Umask': 0o077, 'WorkingDirectory': str(instance.proxy_support),
            'ProgramArguments': [str(mihomo), '-d', str(instance.proxy_support / 'proxy-runtime'),
                                 '-f', str(instance.proxy_support / 'proxy.yaml')],
            'StandardOutPath': str(instance.proxy_support / 'proxy.stdout.log'),
            'StandardErrorPath': str(instance.proxy_support / 'proxy.stderr.log')}


def install_proxy(instance, mihomo):
    """proxy.json (what the guards pin) + the dedicated mihomo launchd service."""
    refuse_symlinks(instance.proxy_support)
    instance.proxy_support.mkdir(mode=0o700, parents=True, exist_ok=True)
    (instance.proxy_support / 'proxy-runtime').mkdir(mode=0o700, exist_ok=True)
    problem = check_proxy_yaml(instance)
    if problem:
        raise SystemExit(problem)
    write_private(instance.proxy_support / 'proxy.json', json.dumps(
        {'proxy_url': instance.proxy_url, 'expected_exit_ip': instance.expected_ip,
         'node': instance.node_name, 'label': instance.launchd_label}, indent=2) + '\n')
    plist = LAUNCH_AGENTS / f'{instance.launchd_label}.plist'
    refuse_symlinks(plist)
    LAUNCH_AGENTS.mkdir(parents=True, exist_ok=True)
    data = plistlib.dumps(proxy_plist(instance, mihomo))
    if not plist.exists() or plist.read_bytes() != data:
        domain = f'gui/{os.getuid()}'
        subprocess.run(['/bin/launchctl', 'bootout', f'{domain}/{instance.launchd_label}'], capture_output=True)
        plist.write_bytes(data)
        subprocess.run(['/bin/launchctl', 'bootstrap', domain, str(plist)], check=True)
    print(f'[OK] 专用代理 {instance.launchd_label} → 127.0.0.1:{instance.proxy_port}（预期出口 {instance.expected_ip}）')


def cmd_cli(args):
    config = load_config()
    primary = config.primary
    mihomo = Path(args.mihomo)
    if not mihomo.is_file() or not os.access(mihomo, os.X_OK):
        raise SystemExit(f'未找到 mihomo：{mihomo}（brew install mihomo 或用 --mihomo 指定）')
    support = primary.proxy_support
    refuse_symlinks(support, primary.cli_config, BIN)
    manifest_path = support / 'install-manifest.json'
    if support.exists() and any(support.iterdir()) and not manifest_path.exists():
        if not args.adopt:
            raise SystemExit(f'{support} 已存在且不是本工具创建的；确认无误后加 --adopt 接管。')
    support.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup = support / 'backups' / time.strftime('%Y%m%d-%H%M%S')
    for name in CLI_FILES:
        target = support / name
        if target.exists():
            backup.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(target, backup / name)
        atomic_copy(CLI_SOURCES.get(name, SOURCE / 'cli-guard' / name), target, 0o644)
    install_proxy(primary, mihomo)
    primary.cli_config.mkdir(mode=0o700, parents=True, exist_ok=True)
    settings = primary.cli_config / 'settings.json'
    if not settings.exists():
        write_private(settings, json.dumps({'statusLine': {
            'type': 'command', 'command': f'/usr/bin/python3 {support / "statusline.py"}', 'refreshInterval': 2}},
            indent=2) + '\n')
    BIN.mkdir(parents=True, exist_ok=True)
    py = '/usr/bin/python3'
    wrappers = {
        'claude-official': (
            '#!/bin/sh\n'
            'if [ "$#" -eq 1 ]; then\n'
            '    case "$1" in\n'
            f'        --browser) exec {py} "{support}/browser_guard.py" start ;;\n'
            f'        --browser-status) exec {py} "{support}/browser_guard.py" status ;;\n'
            f'        --browser-stop) exec {py} "{support}/browser_guard.py" stop ;;\n'
            '    esac\n'
            'fi\n'
            f'exec {py} "{support}/launcher.py" "$@"\n'),
        'claude-official-check': f'#!/bin/sh\nexec {py} "{support}/check-network.py" "$@"\n',
    }
    for name, text in wrappers.items():
        refuse_symlinks(BIN / name)
        write_private(BIN / name, text, 0o755)
    write_private(manifest_path, json.dumps({'created_by': CLI_MARKER, 'installed_at': time.time(),
                                             'source_hashes': {n: digest(support / n) for n in CLI_FILES}},
                                            indent=2) + '\n')
    if not config.official_cli.is_file():
        print(f'[WARN] 官方 Claude Code 不在 {config.official_cli}；安装官方 CLI 后再运行 claude-official。')
    print('[OK] 终端守卫已安装：claude-official --doctor / claude-official-check')
    return 0


def install_ssh_includes(config):
    """Guarded-App ssh routing lives in the real ~/.ssh/config (ssh ignores $HOME)."""
    from core import claudeguarded_ssh_includes
    ssh = HOME / '.ssh'
    ssh.mkdir(mode=0o700, exist_ok=True)
    pre_text, post_text = claudeguarded_ssh_includes([i.support for i in config.instances])
    pre, post = ssh / 'claudeguarded-pre.conf', ssh / 'claudeguarded-post.conf'
    for path, text in ((pre, pre_text), (post, post_text)):
        write_private(path, text)
    config_file = ssh / 'config'
    current = config_file.read_text() if config_file.exists() else ''
    wanted = current
    if f'Include {pre}' not in wanted:
        wanted = f'Include {pre}\n' + wanted
    if f'Include {post}' not in wanted:
        wanted = wanted.rstrip('\n') + f'\n\n# Claude Guarded: must stay last (outside any Host block).\nMatch all\nInclude {post}\n'
    if wanted != current:
        if config_file.exists():
            shutil.copy2(config_file, ssh / f'config.bak-pre-claudeguarded-{time.strftime("%Y%m%d%H%M%S")}')
        write_private(config_file, wanted)


def prepare_instance_dirs(instance):
    refuse_symlinks(instance.support)
    instance.support.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(instance.support, 0o700)
    for sub in ('commands', 'cli', 'tmp', 'home', 'profile-guarded', 'browser', 'browser-guard'):
        path = instance.support / sub
        refuse_symlinks(path)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    atomic_copy(SOURCE / 'browser_hold.py', instance.support / 'browser_hold.py', 0o755)


def cmd_app(args):
    config = load_config()
    primary = config.primary
    support = primary.support
    source_app = Path(args.source_app)
    if not (primary.proxy_support / 'launcher.py').is_file():
        raise SystemExit('先运行 `python3 install.py cli`：App 守卫复用终端守卫的出口核验。')
    for inst in config.instances[1:]:
        problem = check_proxy_yaml(inst)
        if problem:
            raise SystemExit(problem)
    refuse_symlinks(support, GUARD_APP, APP_ENTRY)
    existing = support / 'install-manifest.json'
    if support.exists():
        if not existing.exists() or json.loads(existing.read_text()).get('created_by') != APP_MARKER:
            raise SystemExit('支持目录已存在且不属于本工具，未覆盖。')
    elif GUARD_APP.exists() or APP_ENTRY.exists():
        raise SystemExit('入口已存在且不属于本工具，未覆盖。')
    if not (SOURCE / 'build/ClaudeOfficialGuard').is_file():
        raise SystemExit('先运行 ./build.sh 编译浮窗。')
    support.mkdir(mode=0o700, parents=True, exist_ok=True)
    locks = []
    try:
        for inst in config.instances:
            inst.support.mkdir(mode=0o700, parents=True, exist_ok=True)
            lock = (inst.support / 'controller.lock').open('a')
            locks.append(lock)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SystemExit(f'{inst.name} 守卫正在运行，先从浮窗退出再更新。') from None
        if existing.exists():
            for name, expected in json.loads(existing.read_text()).get('source_hashes', {}).items():
                target = support / name
                if target.exists() and digest(target) != expected:
                    raise SystemExit('安装目录内文件被另行修改，未覆盖：' + name)
        managed_app = support / 'Claude.app'
        if not managed_app.exists():
            if subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(source_app)],
                              capture_output=True).returncode:
                raise SystemExit('原包签名核验失败，未安装。')
            metadata = subprocess.run(['/usr/bin/codesign', '-dv', '--verbose=2', str(source_app)],
                                      capture_output=True, text=True)
            if f'TeamIdentifier={ANTHROPIC_TEAM_ID}' not in metadata.stderr:
                raise SystemExit('原包签名主体不符，未安装。')
            subprocess.run(['/usr/bin/ditto', str(source_app), str(managed_app)], check=True)
        backup = support / 'backups' / time.strftime('%Y%m%d-%H%M%S')
        backup.mkdir(mode=0o700, parents=True)
        for name in [*APP_FILES, 'install-manifest.json', 'claudeguarded-candidate-manifest.json']:
            if (support / name).exists():
                shutil.copy2(support / name, backup / name)
        installed = support / 'Claude Guarded.app'
        installed_manifest = support / 'claudeguarded-candidate-manifest.json'
        if CANDIDATE.exists():
            manifest_data = json.loads(CANDIDATE_MANIFEST.read_text())
            current = (installed.exists() and installed_manifest.exists()
                       and installed_manifest.read_bytes() == CANDIDATE_MANIFEST.read_bytes()
                       and digest(installed / 'Contents/Resources/app.asar') == manifest_data['output_sha256'])
            if not current:
                if digest(CANDIDATE / 'Contents/Resources/app.asar') != manifest_data['output_sha256']:
                    raise SystemExit('候选包与清单不一致，未安装。')
                staged = support / 'Claude Guarded.app.new'
                if staged.exists():
                    shutil.rmtree(staged)
                subprocess.run(['/usr/bin/ditto', str(CANDIDATE), str(staged)], check=True)
                subprocess.run(['/usr/bin/find', str(staged), '-xattrname', 'com.apple.quarantine', '-exec',
                                '/usr/bin/xattr', '-s', '-d', 'com.apple.quarantine', '{}', ';'], check=True)
                if subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(staged)],
                                  capture_output=True).returncode:
                    raise SystemExit('候选包签名核验失败，未安装。')
                if installed.exists():
                    os.replace(installed, backup / 'Claude Guarded.app.previous')
                os.replace(staged, installed)
                shutil.copyfile(CANDIDATE_MANIFEST, installed_manifest)
        else:
            print('[WARN] 未找到补丁候选包（patches/build_candidate.py）；守卫将拒绝启动，'
                  '除非创建 use-original-app 显式使用未加固的原包。')
        for name in APP_FILES:
            atomic_copy(APP_SOURCES.get(name, SOURCE / name), support / name,
                        0o755 if name in ('browser_hold.py', 'instance_browser_guard.py') else 0o600)
        write_private(support / 'instances.json',
                      json.dumps(egress_config.resolved(config), ensure_ascii=False, indent=2) + '\n')
        for inst in config.instances:
            prepare_instance_dirs(inst)
        for inst in config.instances[1:]:
            install_proxy(inst, Path(args.mihomo))
        install_ssh_includes(config)
        executable = GUARD_APP / 'Contents/MacOS/ClaudeOfficialGuard'
        # Re-signing the floating window resets its Accessibility grant: only when it changed.
        if not executable.exists() or unsigned_digest(executable) != unsigned_digest(SOURCE / 'build/ClaudeOfficialGuard'):
            if executable.exists():
                shutil.copy2(executable, backup / 'ClaudeOfficialGuard.previous')
            executable.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(SOURCE / 'build/ClaudeOfficialGuard', executable)
            executable.chmod(0o755)
            info = {'CFBundleExecutable': 'ClaudeOfficialGuard',
                    'CFBundleIdentifier': 'local.claude-egress-guard.panel',
                    'CFBundleName': 'Claude Official Guard', 'CFBundleDisplayName': 'Claude 出口守卫',
                    'CFBundlePackageType': 'APPL', 'CFBundleVersion': '1', 'CFBundleShortVersionString': '0.1',
                    'LSUIElement': True, 'NSHighResolutionCapable': True, 'LSMinimumSystemVersion': '14.0'}
            (GUARD_APP / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
            subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', str(GUARD_APP)],
                           check=True, capture_output=True)
        controller = support / 'controller.py'
        names = '|'.join(i.name for i in config.instances)
        BIN.mkdir(parents=True, exist_ok=True)
        write_private(APP_ENTRY, '#!/bin/sh\n# ' + APP_MARKER + '\n'
                      'if [ "$#" -eq 1 ] && [ "$1" = "--status" ]; then\n'
                      f'  exec {config.python} -B "{controller}" --status\n'
                      'fi\n'
                      'if [ "$#" -eq 1 ] && [ "$1" = "--all-status" ]; then\n'
                      f'  exec {config.python} -B "{controller}" --all-status\n'
                      'fi\n'
                      'if [ "$#" -eq 2 ] && [ "$1" = "--status" ]; then\n'
                      f'  exec {config.python} -B "{controller}" --instance "$2" --status\n'
                      'fi\n'
                      f'if [ "$#" -ne 0 ]; then echo "用法：claude-official-app [--status [{names}] | --all-status]" >&2; exit 64; fi\n'
                      f'exec /usr/bin/open -a "{GUARD_APP}"\n', 0o755)
        manifest = {'created_by': APP_MARKER, 'source_hashes': {n: digest(support / n) for n in APP_FILES},
                    'guard_app': str(GUARD_APP), 'entry': str(APP_ENTRY),
                    'instances': [str(i.support) for i in config.instances],
                    'original_app_version': plistlib.loads((managed_app / 'Contents/Info.plist').read_bytes())
                    ['CFBundleShortVersionString'],
                    'candidate_app': str(installed) if installed.exists() else None, 'backup': str(backup)}
        write_private(existing, json.dumps(manifest, indent=2, ensure_ascii=False))
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
    finally:
        for lock in locks:
            lock.close()
    return 0


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='claude-egress-guard installer')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('check')
    cli = sub.add_parser('cli')
    cli.add_argument('--mihomo', default='/opt/homebrew/bin/mihomo')
    cli.add_argument('--adopt', action='store_true', help='take over an existing support dir')
    app = sub.add_parser('app')
    app.add_argument('--source-app', default='/Applications/Claude.app')
    app.add_argument('--mihomo', default='/opt/homebrew/bin/mihomo')
    args = parser.parse_args(argv)
    return {'check': cmd_check, 'cli': cmd_cli, 'app': cmd_app}[args.command](args)


if __name__ == '__main__':
    sys.exit(main())
