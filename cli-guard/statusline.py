#!/usr/bin/python3
"""Read-only native Claude status line; never logs or forwards session input."""
import json
import ctypes
import math
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import egress_config
    _PRIMARY = egress_config.load().primary
    STATE_DIR = _PRIMARY.proxy_support / 'guard-state'
    EXPECTED_IP = _PRIMARY.expected_ip
    PROXY_PORT = _PRIMARY.proxy_port
except Exception:  # the status line must never break the session; it shows "unknown" instead
    STATE_DIR = Path('/nonexistent')
    EXPECTED_IP = None
    PROXY_PORT = '?'


class BSDInfo(ctypes.Structure):
    # Darwin SDK sys/proc_info.h: struct proc_bsdinfo / MAXCOMLEN=16.
    _fields_ = ([(name, ctypes.c_uint32) for name in
                 ['flags', 'status', 'xstatus', 'pid', 'ppid', 'uid', 'gid',
                  'ruid', 'rgid', 'svuid', 'svgid', 'reserved']]
                + [('comm', ctypes.c_char * 16), ('name', ctypes.c_char * 32)]
                + [(name, ctypes.c_uint32) for name in
                   ['nfiles', 'pgid', 'pjobc', 'tdev', 'tpgid']]
                + [('nice', ctypes.c_int32), ('start_sec', ctypes.c_uint64),
                   ('start_usec', ctypes.c_uint64)])


def process_tree(pid):
    # /bin/ps is setuid and cannot be exec'd inside Seatbelt. Use the read-only
    # system API directly, querying only this process and its own ancestor chain.
    library = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    query = library.proc_pidinfo
    query.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    query.restype = ctypes.c_int
    tree = {}
    while pid > 0 and pid not in tree and len(tree) < 32:
        info = BSDInfo()
        if query(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info)) != ctypes.sizeof(info):
            break
        if info.pid != pid:
            break
        tree[pid] = (info.ppid, time.asctime(time.gmtime(info.start_sec)))
        pid = info.ppid
    return tree


def render(states, tree, pid, now):
    ancestors = set()
    while pid in tree and pid not in ancestors and len(ancestors) < 32:
        ancestors.add(pid)
        pid = tree[pid][0]
    for state in states:
        guardian, child = state.get('guard_pid'), state.get('child_pid')
        if guardian not in ancestors or child not in ancestors:
            continue
        if tree[child][0] != guardian:
            continue
        if tree[guardian][1].split() != str(state.get('guard_birth', '')).split():
            continue
        if state.get('phase') != 'active':
            return '\033[33m守卫未在运行\033[0m | 请检查 --guard-status'
        if EXPECTED_IP is None or state.get('exit_ip') != EXPECTED_IP:
            return '\033[31m出口未确认\033[0m | 请检查 --guard-status'
        try:
            check_age = now - float(state['last_check_at'])
            ip_age = now - float(state['last_ip_check_at'])
            fresh = (math.isfinite(check_age) and math.isfinite(ip_age)
                     and 0 <= check_age <= 15 and 0 <= ip_age <= 90)
        except (ValueError, TypeError, KeyError):
            fresh = False
        if not fresh:
            return '\033[33m守卫核验已过期\033[0m | 请检查 --guard-status'
        return ('\033[32m守卫正常\033[0m | ' + EXPECTED_IP
                + f' | IP核验 {int(ip_age)}s前 | 代理{PROXY_PORT}')
    return '\033[33m守卫未确认\033[0m | 请用 claude-official 启动'


def main():
    # Claude supplies session JSON on stdin. Consume it without parsing or retaining it.
    sys.stdin.read(1024 * 1024)
    states = []
    try:
        paths = sorted(STATE_DIR.glob('*.json'), key=lambda p: p.stat().st_mtime, reverse=True)
        for path in paths[:100]:
            if path.is_symlink():
                continue
            try:
                item = json.loads(path.read_text())
                if isinstance(item, dict):
                    states.append(item)
            except (OSError, ValueError):
                continue
        tree = process_tree(os.getpid())
        print(render(states, tree, os.getpid(), time.time()))
    except (OSError, ValueError, TypeError, OverflowError):
        print('\033[33m守卫状态读取失败\033[0m | 请检查 --guard-status')


if __name__ == '__main__':
    main()
