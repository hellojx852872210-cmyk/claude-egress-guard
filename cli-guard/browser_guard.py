#!/usr/bin/python3
"""Lifetime supervisor for the one dedicated Chrome profile. No browser content access."""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import launcher
from guard import GuardFailure, NetworkHealth, terminate_owned_group
from statusline import BSDInfo

PROFILE = launcher.CONFIG / 'browser'
STATE_DIR = launcher.SUPPORT / 'browser-guard'
STATE_FILE = STATE_DIR / 'state.json'
POLL_SECONDS = 2.0
IP_SECONDS = 15.0
NATIVE = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
NATIVE.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                               ctypes.c_void_p, ctypes.c_int]
NATIVE.proc_pidinfo.restype = ctypes.c_int
NATIVE.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
NATIVE.proc_pidpath.restype = ctypes.c_int


class StopRequested(Exception):
    pass


def identity(pid):
    if ctypes.sizeof(BSDInfo) != 136:
        raise RuntimeError('Unsupported process metadata layout')
    info = BSDInfo()
    if NATIVE.proc_pidinfo(int(pid), 3, 0, ctypes.byref(info), ctypes.sizeof(info)) != ctypes.sizeof(info):
        return None
    if info.pid != pid:
        return None
    path = ctypes.create_string_buffer(4096)
    NATIVE.proc_pidpath(pid, path, len(path))
    return {'pid': pid, 'ppid': info.ppid, 'pgid': info.pgid, 'status': info.status,
            'birth_us': info.start_sec * 1000000 + info.start_usec,
            'exe': path.value.decode('utf-8', 'replace')}


def command(pid):
    result = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'command='],
                            capture_output=True, text=True, timeout=3)
    return result.stdout.strip() if result.returncode == 0 else ''


def matches_profile(argv, profile):
    values = re.findall(r'(?:^|\s)--user-data-dir(?:=|\s+)(\S+)', argv)
    return values == [str(profile)]


def browser_roots(profile=PROFILE):
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,comm='],
                            capture_output=True, text=True, timeout=3, check=True)
    roots = []
    for row in result.stdout.splitlines():
        fields = row.strip().split(None, 1)
        if len(fields) != 2 or fields[1] != str(launcher.BROWSER_APP):
            continue
        pid = int(fields[0])
        item = identity(pid)
        if item and item['exe'] == str(launcher.BROWSER_APP) and matches_profile(command(pid), profile):
            roots.append(item)
    return roots


def group_members(pgid):
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,pgid=,stat='],
                            capture_output=True, text=True, timeout=3, check=True)
    return [int(p) for p, group, status in (x.split() for x in result.stdout.splitlines())
            if int(group) == pgid and not status.startswith('Z')]


def signal_exact(pid, birth, sig):
    current = identity(pid)
    if not current or current['birth_us'] != birth:
        raise RuntimeError('Process identity no longer matches; refusing signal')
    os.kill(pid, sig)


def close_existing(profile=PROFILE):
    roots = browser_roots(profile)
    if len(roots) > 1:
        raise RuntimeError('Ambiguous dedicated browser ownership')
    if not roots:
        return
    root = roots[0]
    # Migration only: signal the exact dedicated main PID, never an adopted group.
    if not matches_profile(command(root['pid']), profile):
        raise RuntimeError('Dedicated profile changed')
    signal_exact(root['pid'], root['birth_us'], signal.SIGTERM)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        current = identity(root['pid'])
        if not current or current['birth_us'] != root['birth_us'] or current['status'] == 5:
            if root['pgid'] == root['pid'] and group_members(root['pgid']):
                raise RuntimeError('Old dedicated browser still has live helpers; refusing duplicate')
            return
        time.sleep(.1)
    raise RuntimeError('Old dedicated browser did not close; refusing duplicate')


def save(path, data):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix='.state-', delete=False) as file:
        temporary = Path(file.name)
        os.chmod(temporary, 0o600)
        json.dump(data, file, ensure_ascii=False)
    try:
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def close_owned(process, grace=1.0):
    # Do not call Popen.poll/wait before this. The unreaped child pins the group ID.
    item = identity(process.pid)
    if not item or item['ppid'] != os.getpid() or item['pgid'] != process.pid:
        # Darwin libproc does not expose BSDInfo for some unreaped zombies.
        # ps can still confirm that this exact zombie is our child and group leader.
        result = subprocess.run(['/bin/ps', '-p', str(process.pid), '-o', 'ppid=,pgid=,stat='],
                                capture_output=True, text=True, timeout=3, check=True)
        fields = result.stdout.split()
        if (len(fields) != 3 or fields[0] != str(os.getpid())
                or fields[1] != str(process.pid) or not fields[2].startswith('Z')):
            raise RuntimeError('Owned browser identity or process group is unavailable')
    terminate_owned_group(process.pid, grace)
    process.wait()  # waitpid above already reaped it; only finish Popen bookkeeping.
    if group_members(process.pid):
        raise RuntimeError('Owned browser group cleanup incomplete')


def supervise_browser(argv, env, check, state_path, session, profile,
                      poll=POLL_SECONDS, ip_interval=IP_SECONDS, migrate=True):
    self_id = identity(os.getpid())
    state = {'session': session, 'kind': 'browser', 'phase': 'checking',
             'guardian_pid': os.getpid(), 'guardian_birth_us': self_id['birth_us'],
             'profile': str(profile), 'started_at': time.time(),
             'poll_seconds': poll, 'ip_seconds': ip_interval,
             'expected_exit_ip': launcher.EXPECTED_IP}
    browser = None
    stop = [0]
    handlers = {}
    failure = None
    def checked(full):
        facts = check(full)
        if not isinstance(facts, dict) or facts.get('exit_ip') != launcher.EXPECTED_IP:
            raise GuardFailure('exit_ip_changed', 'Browser egress is not the pinned IP')
        return facts
    try:
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            handlers[sig] = signal.signal(sig, lambda value, frame: stop.__setitem__(0, value))
        save(state_path, state)
        if migrate:
            close_existing(profile)
        state.update(checked(True))
        if stop[0]:
            raise StopRequested()
        browser = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True, close_fds=True)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            item = identity(browser.pid)
            if item and item['status'] == 5:
                raise RuntimeError('Browser exited before becoming owned')
            if (item and item['pgid'] == browser.pid and item['exe'] == str(launcher.BROWSER_APP)
                    and matches_profile(command(browser.pid), profile)):
                break
            if stop[0]:
                raise StopRequested()
            time.sleep(.05)
        else:
            raise RuntimeError('Could not verify dedicated browser identity')
        state.update(phase='active', browser_pid=browser.pid,
                     browser_birth_us=item['birth_us'], last_check_at=time.time())
        save(state_path, state)
        next_check, next_ip = time.monotonic() + poll, time.monotonic() + ip_interval
        while not stop[0]:
            item = identity(browser.pid)
            if not item or item['status'] == 5:
                state['reason'] = 'browser_exit'
                break
            if item['birth_us'] != state['browser_birth_us'] or item['pgid'] != browser.pid:
                raise RuntimeError('Dedicated browser identity changed')
            now = time.monotonic()
            if now >= next_check:
                full = now >= next_ip
                state.update(checked(full), last_check_at=time.time())
                save(state_path, state)
                next_check = time.monotonic() + poll
                if full:
                    next_ip = time.monotonic() + ip_interval
            time.sleep(.1)
        if stop[0]:
            state['reason'] = 'guardian_signal'
    except StopRequested:
        state['reason'] = 'guardian_signal'
    except GuardFailure as error:
        failure = error.code
    except BaseException as error:
        failure = 'browser_guard_error'
        state['error_type'] = type(error).__name__
    finally:
        if browser is not None:
            try:
                close_owned(browser)
                state['browser_group_closed'] = True
            except BaseException as error:
                failure = 'browser_cleanup_failed'
                state['cleanup_error_type'] = type(error).__name__
        if failure:
            state['reason'] = failure
        state.update(phase='blocked' if failure else 'finished', ended_at=time.time())
        save(state_path, state)
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
    return 78 if failure else 0


def read_status():
    try:
        if STATE_FILE.is_symlink():
            return {'phase': 'unsafe_state'}
        data = json.loads(STATE_FILE.read_text())
        if data.get('phase') in ('checking', 'active'):
            current = identity(data['guardian_pid'])
            if not current or current['birth_us'] != data['guardian_birth_us'] or current['status'] == 5:
                data['phase'] = 'stale'
            elif data.get('phase') == 'active':
                browser = identity(data['browser_pid'])
                if (not browser or browser['birth_us'] != data['browser_birth_us']
                        or browser['status'] == 5 or browser['ppid'] != data['guardian_pid']):
                    data['phase'] = 'stale'
                elif time.time() - data.get('last_check_at', 0) > 25:
                    data['phase'] = 'unresponsive'
        return data
    except (OSError, ValueError, KeyError, TypeError):
        return {'phase': 'not_started'}


def valid_url(url):
    """Plain http(s) links only; no credentials, control characters or huge input."""
    from urllib.parse import urlsplit
    if not isinstance(url, str) or not 0 < len(url) <= 8192 or any(c in url for c in '\r\n\x00\t '):
        return False
    try:
        parts = urlsplit(url)
        return parts.scheme in ('http', 'https') and bool(parts.hostname) and not (parts.username or parts.password)
    except ValueError:
        return False


def take_pending_url():
    """First page for the next guarded launch (written by `open`), consumed once."""
    pending = STATE_DIR / 'pending-url'
    try:
        fd = os.open(str(pending), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        url = os.read(fd, 9000).decode('utf-8', 'replace')
    finally:
        os.close(fd)
        pending.unlink(missing_ok=True)
    return url if valid_url(url) else None


def open_url(url):
    """Open a link in the dedicated pinned-exit browser (used by the Claude Guarded App guard).
    Active instance: hand the URL over with the same pinned flags (Chrome routes it
    by --user-data-dir to that instance). Otherwise start the guard with the URL as
    its first page, so the usual exit checks run before anything loads."""
    if not valid_url(url):
        raise ValueError('Unsupported URL')
    ensure_directory()
    if read_status().get('phase') == 'active':
        proxy = launcher.PROXY_URL
        argv = [arg for arg in launcher.browser_argv(proxy) if arg != 'about:blank'] + [url]
        subprocess.Popen(argv, env=launcher.clean_environment(os.environ, proxy), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        print('已在固定出口专用浏览器中打开链接。')
        return 0
    fd = os.open(str(STATE_DIR / 'pending-url'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, url.encode('utf-8'))
    finally:
        os.close(fd)
    return start()


def ensure_directory():
    if launcher.SUPPORT.is_symlink() or PROFILE.is_symlink() or STATE_DIR.is_symlink():
        raise RuntimeError('Unsafe browser guard path')
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)


def run(session):
    ensure_directory()
    fd = os.open(str(STATE_DIR / 'guard.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 75
        health = [None]
        def check(full):
            if health[0] is None:
                health[0] = NetworkHealth(launcher)
                health[0].paths += [Path(__file__).resolve(), launcher.USER_ROOT / '.local/bin/claude-official']
                health[0].digests = health[0]._digests()
            return health[0](full)
        proxy = launcher.PROXY_URL
        argv = launcher.browser_argv(proxy)
        first = take_pending_url()
        if first:
            argv = [arg for arg in argv if arg != 'about:blank'] + [first]
        return supervise_browser(argv,
                                 launcher.clean_environment(os.environ, proxy), check,
                                 STATE_FILE, session, PROFILE)
    finally:
        os.close(fd)


def start():
    ensure_directory()
    current = read_status()
    if current.get('phase') == 'active':
        launcher.verify_browser_exit()
        print('专用浏览器持续守卫已在运行；--browser-status 查看状态。')
        return 0
    session = uuid.uuid4().hex
    log = os.open(str(STATE_DIR / 'guardian.log'), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        worker = subprocess.Popen(['/usr/bin/python3', str(Path(__file__).resolve()), 'run', session],
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                  start_new_session=True, close_fds=True)
    finally:
        os.close(log)
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        current = read_status()
        if current.get('session') == session and current.get('phase') == 'active':
            print(f'专用浏览器持续守卫已启动：固定{launcher.EXPECTED_IP}，代理/配置每2秒、出口每15秒核验；异常关闭本次专用实例。')
            return 0
        code = worker.poll()
        if code is not None:
            if code == 75 and read_status().get('phase') == 'active':
                print('专用浏览器持续守卫已在运行。')
                return 0
            if code == 75 and read_status().get('phase') == 'checking':
                time.sleep(.1)
                continue
            raise RuntimeError('Browser guardian startup failed; see --browser-status')
        time.sleep(.1)
    worker.terminate()
    raise RuntimeError('Browser guardian startup timed out; stop requested')


def stop_current():
    current = read_status()
    if current.get('phase') not in ('checking', 'active', 'unresponsive'):
        print('没有正在运行的专用浏览器守卫。')
        return 0
    expected = str(Path(__file__).resolve()) + ' run ' + current['session']
    if expected not in command(current['guardian_pid']) or current.get('profile') != str(PROFILE):
        raise RuntimeError('Guardian command identity does not match; refusing stop')
    signal_exact(current['guardian_pid'], current['guardian_birth_us'], signal.SIGCONT)
    signal_exact(current['guardian_pid'], current['guardian_birth_us'], signal.SIGTERM)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status = read_status()
        if (status.get('session') == current['session'] and status.get('phase') == 'finished'
                and (status.get('browser_group_closed') is True or 'browser_pid' not in status)):
            print('已关闭本次专用浏览器与其守卫。')
            return 0
        # Chrome can disappear before the guardian finishes its bounded group cleanup.
        # A transient stale view is not the final verdict; wait for this session's result.
        if status.get('session') == current['session'] and status.get('phase') == 'blocked':
            raise RuntimeError('Browser shutdown needs inspection; see --browser-status')
        time.sleep(.1)
    raise RuntimeError('Browser shutdown timeout; see --browser-status')


def main():
    args = sys.argv[1:]
    if args == ['start']:
        return start()
    if args == ['status']:
        print(json.dumps(read_status(), ensure_ascii=False, indent=2));return 0
    if args == ['stop']:
        return stop_current()
    if len(args) == 2 and args[0] == 'open':
        return open_url(args[1])
    if len(args) == 2 and args[0] == 'run' and re.fullmatch('[a-f0-9]{32}', args[1]):
        return run(args[1])
    raise ValueError('Unsupported browser guard command')


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('claude-official 浏览器守卫未完成操作（' + type(error).__name__
              + '）。请查看 --browser-status；没有操作其它浏览器。', file=sys.stderr)
        sys.exit(78)
