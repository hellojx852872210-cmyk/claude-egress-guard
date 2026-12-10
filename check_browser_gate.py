"""Test native URL opening on a disposable receiver, never a user's browser."""
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import time
import uuid
from core import browser_guard_profile

root = Path(tempfile.mkdtemp(prefix='claude-browser-gate-', dir='/private/tmp'))
app = root / 'Receiver.app'
binary = app / 'Contents/MacOS/Receiver'
binary.parent.mkdir(parents=True)
scheme = 'guardprobe' + uuid.uuid4().hex
plist = {'CFBundleExecutable': 'Receiver', 'CFBundleIdentifier': 'local.guard.probe.' + uuid.uuid4().hex,
         'CFBundleName': 'Guard Probe Receiver', 'CFBundlePackageType': 'APPL',
         'LSUIElement': True, 'CFBundleURLTypes': [{'CFBundleURLSchemes': [scheme]}]}
(app / 'Contents/Info.plist').write_bytes(plistlib.dumps(plist))
subprocess.run(['swiftc', '-target', 'arm64-apple-macos14.0', '-O', '-framework', 'AppKit', 'gate_receiver.swift', '-o', str(binary)], check=True)
sender = root / 'sender'
subprocess.run(['swiftc', '-target', 'arm64-apple-macos14.0', '-O', '-framework', 'AppKit', 'gate_sender.swift', '-o', str(sender)], check=True)
subprocess.run(['codesign', '--force', '--sign', '-', str(app)], check=True, capture_output=True)
register = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister'
subprocess.run([register, '-f', str(app)], check=True)
url = scheme + '://probe'
profile = browser_guard_profile('/private/tmp/guard-test-nonexistent-Claude.app')
try:
    control = subprocess.run([str(sender), url, str(app)], capture_output=True, text=True, timeout=10)
    marker = root / 'received.txt'
    deadline = time.monotonic() + 10
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    before = marker.read_text() if marker.exists() else ''
    blocked = subprocess.run(['/usr/bin/sandbox-exec', '-p', profile, str(sender), url, str(app)],
                             capture_output=True, text=True, timeout=10)
    time.sleep(1)
    after = marker.read_text() if marker.exists() else ''
    result = {'control_exit': control.returncode, 'control_result': control.stdout.strip(),
              'control_delivered': bool(before), 'guarded_exit': blocked.returncode,
              'guarded_result': blocked.stdout.strip(), 'no_guarded_delivery': before == after,
              'fixture': str(root), 'user_browsers_opened': False}
    result['control_error'] = control.stderr.strip()[:300]
    result['guarded_error'] = blocked.stderr.strip()[:300]
    Path('build/browser-gate-check.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    assert control.stdout.strip() == 'OPENED' and before
    assert blocked.stdout.strip() == 'BLOCKED' and before == after
finally:
    subprocess.run([register, '-u', str(app)], check=False)
