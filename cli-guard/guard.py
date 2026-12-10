"""Per-foreground-session watchdog. Kernel sandboxing remains the egress boundary."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import termios
import time
import uuid

POLL_SECONDS = 2.0
IP_SECONDS = 60.0
# Neither lookup service answering is waited out instead of ending the session:
# one quick retry, then the owned group is paused (SIGSTOP) until the exit is confirmed again.
# Most such stops happen in lid-closed DarkWakes where the network is not up yet.
RETRY_SECONDS = 5.0
RESUME_SECONDS = 15.0
UNVERIFIABLE = 'exit_ip_unverifiable'
# Claude may switch the terminal to the kitty or xterm modifyOtherKeys keyboard protocol, where
# Ctrl+C arrives as an escape sequence instead of raising SIGINT; the paused guard reads those itself.
CTRL_C_KEY = re.compile(rb'\x1b\[([\d:]*);(\d+)(?::\d+)?u|\x1b\[27;(\d+);99~')
# Exit lookup: through a residential exit the TLS handshake to a lookup service can take
# 0.8-6.4 s, so a short timeout reads a correct but slow exit as "unverifiable".
# Wait longer, and ask both services once more before giving up. Any answer that is
# not the configured exit still fails at once. The App's exit_health.py uses the same values.
PROBE_ENDPOINTS = ('https://api.ipify.org', 'https://checkip.amazonaws.com')
PROBE_CONNECT_SECONDS = 8
PROBE_MAX_SECONDS = 10
PROBE_ROUNDS = 2
PROBE_ROUND_PAUSE_SECONDS = 1.0
# No new lookup starts once this much of the check has passed: a blackholed line
# costs about 2 x PROBE_MAX_SECONDS, not every round (the App start and the CLI
# loop wait for the check). The second round only runs after quick failures.
PROBE_BUDGET_SECONDS = 20
CONFIG_FILE = Path(__file__).resolve().parent / 'egress_config.py'


class GuardFailure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class NetworkHealth:
    def __init__(self, launcher):
        self.launcher = launcher
        self.proxy_pid = None
        self.exit_ip = None
        self.last_ip_at = None
        self.paths = [Path(launcher.__file__).resolve(), Path(__file__).resolve(), CONFIG_FILE,
                      launcher.PROXY_FILE, launcher.SUPPORT / 'proxy.yaml']
        self.digests = self._digests()
        data = launcher.read_proxy()
        if not self.expected_ip or data.get('expected_exit_ip') != self.expected_ip:
            raise GuardFailure('unexpected_configuration', '固定出口配置不符，已停止。')
        self.url = data.get('proxy_url')
        launcher.validate_proxy(self.url)
        raw = json.loads((launcher.SUPPORT / 'proxy.yaml').read_text())
        import egress_config
        valid = egress_config.valid_mihomo_config(raw, launcher.INSTANCE)
        if not valid:
            raise GuardFailure('unexpected_configuration', '专用代理规则不符合固定出口要求，已停止。')

    @property
    def expected_ip(self):
        return self.launcher.EXPECTED_IP

    @property
    def port(self):
        return self.launcher.PROXY_PORT

    def _digests(self):
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in self.paths}

    def _probe_ip(self):
        env = self.launcher.clean_environment(os.environ, self.url)
        started = time.monotonic()
        for round_index in range(PROBE_ROUNDS):
            if round_index:
                if time.monotonic() - started + PROBE_ROUND_PAUSE_SECONDS >= PROBE_BUDGET_SECONDS:
                    break
                time.sleep(PROBE_ROUND_PAUSE_SECONDS)
            for endpoint in PROBE_ENDPOINTS:
                if time.monotonic() - started >= PROBE_BUDGET_SECONDS:
                    break
                args = ['/usr/bin/sandbox-exec', '-p', self.launcher.sandbox_profile(self.port),
                        '/usr/bin/curl', '-q', '--silent', '--show-error', '--fail',
                        '--connect-timeout', str(PROBE_CONNECT_SECONDS),
                        '--max-time', str(PROBE_MAX_SECONDS), '--proto', '=https',
                        '--proxy', self.url, '--noproxy', '', endpoint]
                try:
                    response = subprocess.run(args, env=env, capture_output=True, text=True,
                                              timeout=PROBE_MAX_SECONDS + 2)
                    if response.returncode < 0:
                        # curl was killed by a signal (Ctrl+C reaches the whole foreground group):
                        # stop here instead of asking the next service. Still a failure.
                        raise GuardFailure('proxy_unavailable', '出口查询被中断，无法确认出口。')
                    if response.returncode:
                        continue
                    ip = str(ipaddress.ip_address(response.stdout.strip()))
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    continue
                if ip != self.expected_ip:
                    raise GuardFailure('exit_ip_changed', f'出口变成 {ip}，与固定出口 {self.expected_ip} 不符。')
                return ip
        raise GuardFailure('exit_ip_unverifiable', '两个查询服务均无法确认出口，已按保护优先停止。')

    def __call__(self, full):
        try:
            if self._digests() != self.digests:
                raise GuardFailure('configuration_changed', '守卫或代理配置在会话中发生变化。')
            pid = self.launcher.verify_proxy_owner()
            if self.proxy_pid is not None and pid != self.proxy_pid:
                raise GuardFailure('proxy_replaced', '专用代理进程已被替换或重启。')
            self.proxy_pid = pid
            if full:
                self.exit_ip = self._probe_ip()
                self.last_ip_at = time.time()
            return {'proxy_pid': pid, 'exit_ip': self.exit_ip, 'last_ip_check_at': self.last_ip_at}
        except GuardFailure:
            raise
        except (OSError, ValueError, KeyError, TypeError):
            raise GuardFailure('proxy_unavailable', '代理归属或配置无法确认。') from None


def write_state(path, state):
    temporary = path.with_suffix('.new')
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(state, stream, ensure_ascii=False)
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def set_foreground(fd, pgid):
    previous = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    try:
        os.tcsetpgrp(fd, pgid)
    finally:
        signal.signal(signal.SIGTTOU, previous)


def process_birth(pid):
    try:
        result = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'lstart='],
                                capture_output=True, text=True, timeout=2,
                                env=dict(os.environ, LC_ALL='C', TZ='UTC'))
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def terminate_owned_group(pid, grace):
    # The caller has not reaped this child: its PID cannot be reused during teardown.
    def send(sig):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            # Darwin returns EPERM when the group contains only zombies.
            scan = subprocess.run(['/bin/ps', '-axo', 'pgid=,stat='],
                                  capture_output=True, text=True, timeout=3)
            if scan.returncode:
                raise
            live = [line for line in scan.stdout.splitlines()
                    if len(line.split()) == 2 and line.split()[0] == str(pid)
                    and not line.split()[1].startswith('Z')]
            if live:
                raise
    send(signal.SIGCONT)
    send(signal.SIGTERM)
    time.sleep(grace)
    send(signal.SIGKILL)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def supervise(argv, env, check, state_dir, poll_interval=POLL_SECONDS,
              ip_interval=IP_SECONDS, stop_grace=1.0,
              retry_interval=RETRY_SECONDS, resume_interval=RESUME_SECONDS):
    if state_dir.is_symlink():
        raise GuardFailure('unsafe_state_directory', '守卫状态目录不能是符号链接。')
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    expected_ip = getattr(check, 'expected_ip', None)
    session = f'{os.getpid()}-{uuid.uuid4().hex[:12]}'
    state_path = state_dir / (session + '.json')
    state = {'session': session, 'guard_pid': os.getpid(), 'phase': 'checking',
             'guard_birth': process_birth(os.getpid()),
             'started_at': time.time(), 'expected_exit_ip': expected_ip,
             'poll_seconds': poll_interval, 'ip_seconds': ip_interval}
    write_state(state_path, state)
    child = None
    reaped = False
    forward_interrupt = False
    tty_fd = None
    old_fg = None
    old_tty = None
    gate_write = None
    stop = [0]
    handlers = {}
    exit_code = 78
    failure = None
    unverified = 0
    egress_paused = False
    paused_tty = None
    holding_tty = False
    typed = b''
    notice_shown = False
    on_terminal = sys.stdin.isatty() and sys.stderr.isatty()

    def handle(signum, frame):
        if signum == signal.SIGINT and child is not None and not reaped and forward_interrupt:
            try:
                os.killpg(child, signal.SIGINT)
            except ProcessLookupError:
                pass
        else:
            stop[0] = signum

    def notice(text):
        # On a terminal the notice stays on Claude's current line and is erased on resume,
        # so Claude's renderer finds the screen as it left it.
        nonlocal notice_shown
        try:
            if on_terminal:
                sys.stderr.write('\r[claude-official 守卫] ' + text + '\033[K')
                notice_shown = True
            else:
                sys.stderr.write('[claude-official 守卫] ' + text + '\n')
            sys.stderr.flush()
        except (OSError, ValueError):
            pass

    def pause_egress(stopped):
        # Freeze the whole owned group so no new request can leave while the exit is unknown.
        nonlocal egress_paused, paused_tty, forward_interrupt, holding_tty, typed
        if not stopped:
            try:
                os.killpg(child, signal.SIGSTOP)
            except (ProcessLookupError, PermissionError):
                return  # Darwin: nothing left alive in the group (the CLI exited during the probe)
            if tty_fd is not None:
                paused_tty = termios.tcgetattr(tty_fd)
                set_foreground(tty_fd, old_fg)
                holding_tty = True
        if tty_fd is not None:
            # Typing is not shown and is read key by key (see read_keys); only Ctrl+C and Ctrl+\ act.
            # Ctrl+Z would also stop the guard's own launchctl/lsof checks mid-run (Ctrl+Y needs IEXTEN).
            quiet = list(old_tty)
            quiet[3] &= ~(termios.ECHO | termios.ICANON | termios.IEXTEN)
            quiet[6] = list(quiet[6])
            quiet[6][termios.VMIN], quiet[6][termios.VTIME] = 1, 0
            quiet[6][termios.VSUSP] = b'\xff'  # _POSIX_VDISABLE on Darwin
            termios.tcsetattr(tty_fd, termios.TCSANOW, quiet)
        typed = b''
        egress_paused = True
        forward_interrupt = False  # Ctrl+C while paused ends the session
        state.update(phase='paused', pause_reason=UNVERIFIABLE, egress_paused_at=time.time(),
                     egress_pause_count=state.get('egress_pause_count', 0) + 1)
        notice('出口暂未确认，已暂停；确认固定出口后自动继续，Ctrl+C结束')

    def resume_egress():
        nonlocal egress_paused, paused_tty, forward_interrupt, notice_shown, holding_tty
        if tty_fd is not None:
            termios.tcflush(tty_fd, termios.TCIFLUSH)  # drop keys typed while paused
            if notice_shown:
                try:
                    sys.stderr.write('\r\033[K')
                    sys.stderr.flush()
                except (OSError, ValueError):
                    pass
                notice_shown = False
            termios.tcsetattr(tty_fd, termios.TCSANOW, paused_tty)
            set_foreground(tty_fd, child)
            holding_tty = False
        try:
            os.killpg(child, signal.SIGCONT)
            if tty_fd is not None:
                os.killpg(child, signal.SIGWINCH)  # resizes during the pause went to the guard
        except (ProcessLookupError, PermissionError):
            pass  # killed from outside while paused; the next waitpid reaps it
        egress_paused = False
        paused_tty = None
        forward_interrupt = True
        state.update(phase='active', pause_reason=None, egress_paused_at=None, last_resumed_at=time.time())
        if not on_terminal:
            notice(f'已重新确认出口 {expected_ip}，会话继续。')

    def read_keys():
        # While paused the guard owns the terminal: a protocol-encoded Ctrl+C ends the session.
        nonlocal typed
        try:
            while select.select([tty_fd], [], [], 0)[0]:
                chunk = os.read(tty_fd, 256)
                if not chunk:
                    break
                typed = (typed + chunk)[-64:]
        except OSError:
            return
        for match in CTRL_C_KEY.finditer(typed):
            keys, mods = (match.group(1) or b'').split(b':'), int(match.group(2) or match.group(3))
            # kitty sends key[:shifted[:base-layout]]; a non-Latin layout names C only as the base key.
            c_key = match.group(3) is not None or keys[0] == b'99' or keys[2:3] == [b'99']
            if c_key and mods >= 1 and (mods - 1) & 4:
                stop[0] = signal.SIGINT

    try:
        # SIGQUIT too: while paused the guard is the foreground job and Ctrl+\ must not kill it uncleaned.
        for sig in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT]:
            handlers[sig] = signal.signal(sig, handle)
        if len(argv) < 4 or argv[0] != '/usr/bin/sandbox-exec' or argv[1] != '-p':
            raise GuardFailure('sandbox_entry_invalid', '必须通过固定的系统沙箱入口启动；已拒绝运行。')
        state.update(check(True))
        if stop[0]:
            exit_code = 128 + stop[0]
            return exit_code
        print(f'[claude-official 守卫] 已核对出口 {expected_ip}；出口暂时查不到会暂停待复核，其它异常结束本次会话。',
              file=sys.stderr, flush=True)
        if sys.stdin.isatty():
            tty_fd = sys.stdin.fileno()
            old_fg = os.tcgetpgrp(tty_fd)
            old_tty = termios.tcgetattr(tty_fd)
            if old_fg != os.getpgrp():
                raise GuardFailure('not_foreground', '请在前台启动 claude-official。')
        gate_read, gate_write = os.pipe()
        child = os.fork()
        if child == 0:
            try:
                os.close(gate_write)
                os.setpgid(0, 0)
                for sig in handlers:
                    signal.signal(sig, signal.SIG_DFL)
                if os.read(gate_read, 1) != b'G':
                    os._exit(78)
                os.close(gate_read)
                os.execve('/usr/bin/sandbox-exec', argv, env)
            except BaseException:
                os.write(2, b'claude-official: guarded child could not start\n')
                os._exit(78)
        os.close(gate_read)
        os.setpgid(child, child)
        state.update(child_pid=child, phase='active', last_check_at=time.time())
        write_state(state_path, state)
        if tty_fd is not None:
            set_foreground(tty_fd, child)
        if stop[0]:
            exit_code = 128 + stop[0]
            return exit_code
        os.write(gate_write, b'G')
        os.close(gate_write)
        gate_write = None
        forward_interrupt = True
        next_check = time.monotonic() + poll_interval
        next_ip = time.monotonic() + ip_interval
        while True:
            if egress_paused and tty_fd is not None:
                read_keys()
            if stop[0]:
                state['reason'] = 'guard_signal'
                exit_code = 128 + stop[0]
                break
            # Prevent a pending SIGINT handler from using the PID after the kernel reaps it.
            old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
            try:
                done, status = os.waitpid(child, os.WNOHANG | os.WUNTRACED)
                if done and not os.WIFSTOPPED(status):
                    reaped = True
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
            if done and egress_paused and os.WIFSTOPPED(status):
                done = 0  # the guard's own SIGSTOP of the group, not a user suspend
            if done:
                if os.WIFSTOPPED(status):
                    if tty_fd is None:
                        raise GuardFailure('noninteractive_suspend', '非交互会话被挂起，已结束本次会话以免失去监控。')
                    # Suspend/resume the entire owned foreground job without leaving it unmonitored.
                    os.killpg(child, signal.SIGSTOP)
                    paused_tty = termios.tcgetattr(tty_fd) if tty_fd is not None else None
                    if tty_fd is not None:
                        set_foreground(tty_fd, old_fg)
                        holding_tty = True
                        termios.tcsetattr(tty_fd, termios.TCSANOW, old_tty)
                    state['phase'] = 'paused'
                    write_state(state_path, state)
                    # The guard holds the terminal until the re-check after fg: Ctrl+C there ends
                    # the session (as while egress is paused), rather than going to the stopped CLI.
                    forward_interrupt = False
                    os.kill(os.getpid(), signal.SIGSTOP)
                    if stop[0]:
                        continue
                    try:
                        state.update(check(True))
                    except GuardFailure as error:
                        if error.code != UNVERIFIABLE:
                            raise
                        # fg before the network is back (e.g. after the lid opens): stay paused.
                        unverified += 1
                        state.update(exit_ip=None, last_check_at=time.time(),
                                     exit_ip_unverified_since=state.get('exit_ip_unverified_since') or time.time())
                        pause_egress(stopped=True)
                        write_state(state_path, state)
                        next_check = time.monotonic() + poll_interval
                        next_ip = time.monotonic() + resume_interval
                        continue
                    unverified = 0
                    state['exit_ip_unverified_since'] = None
                    if tty_fd is not None:
                        termios.tcsetattr(tty_fd, termios.TCSANOW, paused_tty)
                        set_foreground(tty_fd, child)
                        holding_tty = False
                    os.killpg(child, signal.SIGCONT)
                    forward_interrupt = True
                    state.update(phase='active', last_check_at=time.time())
                    write_state(state_path, state)
                    next_check = time.monotonic() + poll_interval
                    next_ip = time.monotonic() + ip_interval
                    continue
                code = os.waitstatus_to_exitcode(status)
                exit_code = code if code >= 0 else 128 - code
                break
            now = time.monotonic()
            if now >= next_check:
                full = now >= next_ip
                verified = True
                try:
                    state.update(check(full))
                except GuardFailure as error:
                    # Only "neither service answered" is waited out; a wrong IP, a replaced
                    # proxy or changed configuration still ends the session at once.
                    if not full or error.code != UNVERIFIABLE:
                        raise
                    verified = False
                state['last_check_at'] = time.time()
                if full and verified:
                    unverified = 0
                    state['exit_ip_unverified_since'] = None
                    if egress_paused:
                        resume_egress()
                elif full:
                    unverified += 1
                    state['exit_ip_unverified_since'] = state.get('exit_ip_unverified_since') or time.time()
                    if unverified >= 2 and not egress_paused:
                        pause_egress(stopped=False)
                if unverified:
                    state['exit_ip'] = None  # statusline / --guard-status: exit not confirmed
                write_state(state_path, state)
                next_check = time.monotonic() + poll_interval
                if full:
                    next_ip = time.monotonic() + (ip_interval if verified else
                                                  resume_interval if egress_paused else retry_interval)
            time.sleep(.05)
    except GuardFailure as error:
        if stop[0] and error.code == 'proxy_unavailable':
            # Ctrl+C at the guard's foreground also hits the launchctl/lsof it was running.
            state['reason'] = 'guard_signal'
            exit_code = 128 + stop[0]
        else:
            state['reason'] = error.code
            failure = str(error)
            exit_code = 78
    except BaseException as error:
        state['reason'] = 'guard_internal_error'
        state['error_type'] = type(error).__name__
        state['error_errno'] = getattr(error, 'errno', None)
        traceback_node = error.__traceback__
        while traceback_node and traceback_node.tb_next:
            traceback_node = traceback_node.tb_next
        if traceback_node:
            state['error_line'] = traceback_node.tb_lineno
            state['error_function'] = traceback_node.tb_frame.f_code.co_name
        failure = '守卫发生异常，已停止本次会话；没有切换出口。'
        exit_code = 78
    finally:
        forward_interrupt = False
        if gate_write is not None:
            os.close(gate_write)
        if child and not reaped:
            if holding_tty:
                # Claude restores its terminal modes (keyboard protocol, cursor) on SIGTERM, which it
                # can only do as the foreground job.
                try:
                    termios.tcflush(tty_fd, termios.TCIFLUSH)
                    termios.tcsetattr(tty_fd, termios.TCSANOW, paused_tty)
                    set_foreground(tty_fd, child)
                except Exception:
                    pass  # e.g. the window was closed (termios.error is not an OSError): still terminate below
            try:
                terminate_owned_group(child, stop_grace)
                reaped = True
            except (OSError, subprocess.TimeoutExpired):
                state['reason'] = 'cleanup_failed'
                failure = f'未能确认进程组 {child} 已全部停止，需要手动检查。'
                exit_code = 78
        if tty_fd is not None and old_fg is not None:
            try:
                set_foreground(tty_fd, old_fg)
                termios.tcsetattr(tty_fd, termios.TCSANOW, old_tty)
            except (OSError, termios.error):
                pass
        if notice_shown:
            try:
                sys.stderr.write('\n')  # keep the pause notice; later output starts on a new line
                sys.stderr.flush()
            except (OSError, ValueError):
                pass
        state.update(phase='blocked' if failure else 'finished',
                     ended_at=time.time(), exit_code=exit_code)
        try:
            write_state(state_path, state)
        except OSError:
            pass
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
    try:
        if failure:
            print('[claude-official 守卫] ' + failure + ' 请检查后重新启动或 --resume。', file=sys.stderr, flush=True)
        elif egress_paused and stop[0]:
            print('[claude-official 守卫] 已结束暂停中的会话；可用 claude-official --resume 接上。',
                  file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass  # the terminal is gone; cleanup is already done
    return exit_code


def read_states(state_dir):
    if not state_dir.exists():
        return []
    result = []
    for path in sorted(state_dir.glob('*.json'), key=lambda p: p.stat().st_mtime, reverse=True)[:20]:
        if path.is_symlink():
            continue
        try:
            state = json.loads(path.read_text())
            if state.get('phase') in ['active', 'checking', 'paused']:
                try:
                    os.kill(int(state['guard_pid']), 0)
                    birth = process_birth(int(state['guard_pid']))
                    state['guard_process_exists'] = bool(birth and birth == state.get('guard_birth'))
                    if not state['guard_process_exists']:
                        state['phase'] = 'stale'
                except (ProcessLookupError, ValueError):
                    state['guard_process_exists'] = False
                    state['phase'] = 'stale'
            result.append(state)
        except (OSError, ValueError, KeyError):
            continue
    return result
