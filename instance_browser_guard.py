#!/usr/bin/python3
"""Lifetime supervisor for a dedicated instance Chrome profile (e.g. secondary -> its own proxy port
and exit). Never shares profile, proxy, or state with another instance or normal browsers."""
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

from exit_health import GuardFailure, InstanceNetworkHealth, clean_probe_environment, validate_proxy
from instances import get_instance

BROWSER_APP = Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
POLL_SECONDS = 2.0
IP_SECONDS = 15.0


class BSDInfo(ctypes.Structure):
    _fields_ = [
        ('flags', ctypes.c_uint32), ('status', ctypes.c_uint32),
        ('xstatus', ctypes.c_uint32), ('pid', ctypes.c_uint32),
        ('ppid', ctypes.c_uint32), ('uid', ctypes.c_uint32),
        ('gid', ctypes.c_uint32), ('ruid', ctypes.c_uint32),
        ('rgid', ctypes.c_uint32), ('svuid', ctypes.c_uint32),
        ('svgid', ctypes.c_uint32), ('rfu1', ctypes.c_uint32),
        ('comm', ctypes.c_char * 16), ('name', ctypes.c_char * 32),
        ('nfiles', ctypes.c_uint32), ('pgid', ctypes.c_uint32),
        ('pjobc', ctypes.c_uint32), ('e_tdev', ctypes.c_uint32),
        ('e_tpgid', ctypes.c_uint32), ('nice', ctypes.c_int32),
        ('start_sec', ctypes.c_uint64), ('start_usec', ctypes.c_uint64),
    ]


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
    result = subprocess.run(['/bin/ps', '-ww', '-p', str(pid), '-o', 'command='],
                            capture_output=True, text=True, timeout=3)
    return result.stdout.strip() if result.returncode == 0 else ''


def matches_profile(argv, profile):
    values = re.findall(r'(?:^|\s)--user-data-dir(?:=|\s+)(\S+)', argv)
    return values == [str(profile)]


def browser_argv(instance):
    validate_proxy(instance.proxy_url, expected_port=instance.proxy_port)
    profile = instance.support / 'browser'
    return [str(BROWSER_APP),
            '--user-data-dir=' + str(profile), '--proxy-server=' + instance.proxy_url,
            '--disable-quic', '--disable-background-networking',
            '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost',
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--proxy-bypass-list=localhost;127.0.0.1;[::1]',
            '--no-first-run', '--no-default-browser-check', 'about:blank']


def browser_roots(profile):
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,comm='],
                            capture_output=True, text=True, timeout=3, check=True)
    roots = []
    for row in result.stdout.splitlines():
        fields = row.strip().split(None, 1)
        if len(fields) != 2 or fields[1] != str(BROWSER_APP):
            continue
        pid = int(fields[0])
        item = identity(pid)
        if item and item['exe'] == str(BROWSER_APP) and matches_profile(command(pid), profile):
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


def terminate_owned_group(pid, grace):
    def send(sig):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass
    send(signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        try:
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited == pid and not group_members(pid):
                return
        except ChildProcessError:
            if not group_members(pid):
                return
        time.sleep(.05)
    send(signal.SIGKILL)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def close_existing(profile):
    roots = browser_roots(profile)
    if len(roots) > 1:
        raise RuntimeError('Ambiguous dedicated browser ownership')
    if not roots:
        return
    root = roots[0]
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
    item = identity(process.pid)
    if not item or item['ppid'] != os.getpid() or item['pgid'] != process.pid:
        result = subprocess.run(['/bin/ps', '-p', str(process.pid), '-o', 'ppid=,pgid=,stat='],
                                capture_output=True, text=True, timeout=3, check=True)
        fields = result.stdout.split()
        if (len(fields) != 3 or fields[0] != str(os.getpid())
                or fields[1] != str(process.pid) or not fields[2].startswith('Z')):
            raise RuntimeError('Owned browser identity or process group is unavailable')
    terminate_owned_group(process.pid, grace)
    process.wait()
    if group_members(process.pid):
        raise RuntimeError('Owned browser group cleanup incomplete')


def valid_url(url):
    from urllib.parse import urlsplit
    if not isinstance(url, str) or not 0 < len(url) <= 8192 or any(c in url for c in '\r\n\x00\t '):
        return False
    try:
        parts = urlsplit(url)
        return parts.scheme in ('http', 'https') and bool(parts.hostname) and not (parts.username or parts.password)
    except ValueError:
        return False


def paths_for(instance):
    profile = instance.support / 'browser'
    state_dir = instance.support / 'browser-guard'
    state_file = state_dir / 'state.json'
    return profile, state_dir, state_file


def ensure_directory(instance):
    profile, state_dir, _ = paths_for(instance)
    if instance.support.is_symlink() or profile.is_symlink() or state_dir.is_symlink():
        raise RuntimeError('Unsafe browser guard path')
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)


def read_status(instance):
    _, _, state_file = paths_for(instance)
    try:
        if state_file.is_symlink():
            return {'phase': 'unsafe_state'}
        data = json.loads(state_file.read_text())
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


def take_pending_url(state_dir):
    pending = state_dir / 'pending-url'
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


def supervise_browser(instance, argv, env, check, state_path, session, profile,
                      poll=POLL_SECONDS, ip_interval=IP_SECONDS, migrate=True):
    self_id = identity(os.getpid())
    state = {'session': session, 'kind': 'browser', 'instance': instance.name, 'phase': 'checking',
             'guardian_pid': os.getpid(), 'guardian_birth_us': self_id['birth_us'],
             'profile': str(profile), 'started_at': time.time(),
             'poll_seconds': poll, 'ip_seconds': ip_interval,
             'expected_exit_ip': instance.expected_ip}
    browser = None
    stop = [0]
    handlers = {}
    failure = None
    def checked(full):
        facts = check(full)
        if not isinstance(facts, dict) or facts.get('exit_ip') != instance.expected_ip:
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
            if (item and item['pgid'] == browser.pid and item['exe'] == str(BROWSER_APP)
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


def run(instance, session):
    ensure_directory(instance)
    profile, state_dir, state_file = paths_for(instance)
    fd = os.open(str(state_dir / 'guard.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 75
        health = [None]
        def check(full):
            if health[0] is None:
                import exit_health
                health[0] = InstanceNetworkHealth(instance)
                health[0].paths += [Path(__file__).resolve(), Path(exit_health.__file__).resolve()]
                health[0].digests = health[0]._digests()
            return health[0](full)
        argv = browser_argv(instance)
        first = take_pending_url(state_dir)
        if first:
            argv = [arg for arg in argv if arg != 'about:blank'] + [first]
        env = clean_probe_environment(os.environ, instance.proxy_url, instance.cli_config)
        return supervise_browser(instance, argv, env, check, state_file, session, profile)
    finally:
        os.close(fd)


def start(instance):
    ensure_directory(instance)
    _, state_dir, _ = paths_for(instance)
    current = read_status(instance)
    if current.get('phase') == 'active':
        verified = InstanceNetworkHealth(instance)(True)
        if verified.get('exit_ip') != instance.expected_ip:
            raise RuntimeError('Browser exit verification mismatch')
        return 0
    session = uuid.uuid4().hex
    log = os.open(str(state_dir / 'guardian.log'), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        worker = subprocess.Popen(['/usr/bin/python3', str(Path(__file__).resolve()),
                                   '--instance', instance.name, 'run', session],
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                  start_new_session=True, close_fds=True)
    finally:
        os.close(log)
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        current = read_status(instance)
        if current.get('session') == session and current.get('phase') == 'active':
            return 0
        code = worker.poll()
        if code is not None:
            if code == 75 and read_status(instance).get('phase') == 'active':
                return 0
            if code == 75 and read_status(instance).get('phase') == 'checking':
                time.sleep(.1)
                continue
            raise RuntimeError('Browser guardian startup failed')
        time.sleep(.1)
    worker.terminate()
    raise RuntimeError('Browser guardian startup timed out')


def open_url(instance, url):
    if not valid_url(url):
        raise ValueError('Unsupported URL')
    ensure_directory(instance)
    _, state_dir, _ = paths_for(instance)
    if read_status(instance).get('phase') == 'active':
        verified = InstanceNetworkHealth(instance)(True)
        if verified.get('exit_ip') != instance.expected_ip:
            raise RuntimeError('Browser exit verification mismatch')
        argv = [arg for arg in browser_argv(instance) if arg != 'about:blank'] + [url]
        env = clean_probe_environment(os.environ, instance.proxy_url, instance.cli_config)
        subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
        return 0
    fd = os.open(str(state_dir / 'pending-url'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, url.encode('utf-8'))
    finally:
        os.close(fd)
    return start(instance)


def main():
    args = sys.argv[1:]
    instance_name = 'secondary'
    if len(args) >= 2 and args[0] == '--instance':
        instance_name = args[1]
        args = args[2:]
    instance = get_instance(instance_name)
    if args == ['start']:
        return start(instance)
    if args == ['status']:
        print(json.dumps(read_status(instance), ensure_ascii=False, indent=2))
        return 0
    if len(args) == 2 and args[0] == 'open':
        return open_url(instance, args[1])
    if len(args) == 2 and args[0] == 'run' and re.fullmatch('[a-f0-9]{32}', args[1]):
        return run(instance, args[1])
    raise ValueError('Unsupported browser guard command')


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception:
        sys.exit(78)
