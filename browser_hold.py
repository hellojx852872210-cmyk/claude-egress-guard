#!/usr/bin/python3
"""BROWSER for the Claude Guarded App and its tools while external links are locked:
hand http(s) links to the guard, which opens them in the dedicated pinned-exit browser.
Never opens the user's normal browser."""
import json
import os
from pathlib import Path
import sys
import uuid
from urllib.parse import urlsplit

root = Path(__file__).resolve().parent
url = sys.argv[-1] if len(sys.argv) > 1 else ''
try:
    parts = urlsplit(url)
    openable = parts.scheme in ('http', 'https') and bool(parts.hostname) and len(url) <= 8192
except ValueError:
    parts, openable = None, False
try:
    state = json.loads((root / 'state.json').read_text())
    command = {'session': state['session'], 'action': 'open_url' if openable else 'browser_blocked',
               'host': (parts.hostname if parts else None) or '<unknown>'}
    if openable:
        command['url'] = url
    name = uuid.uuid4().hex
    temporary = root / 'commands' / (name + '.tmp')  # not scanned by the guard
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(command, stream)
    os.replace(temporary, root / 'commands' / (name + '.json'))  # atomic publish
except (OSError, ValueError, KeyError):
    openable = False
if openable:
    print('已转到固定出口专用浏览器打开。', file=sys.stderr)
    raise SystemExit(0)
print('Claude Guarded 守卫已拦截该外部打开请求（仅支持 http/https 链接转到固定出口专用浏览器）。', file=sys.stderr)
raise SystemExit(1)
