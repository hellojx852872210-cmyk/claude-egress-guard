"""Read the user's existing official CLI usage. Never refresh or persist tokens."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import ssl
import subprocess
import time
import unicodedata
import urllib.error
import urllib.request

from core import PROXY_URL, USAGE_URL, normalize_usage
from instances import PRIMARY

CONFIG = PRIMARY.cli_config if PRIMARY else Path('/nonexistent')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def credential():
    if CONFIG.is_symlink():
        raise ValueError('credential_directory_invalid')
    suffix = hashlib.sha256(unicodedata.normalize('NFC', str(CONFIG)).encode()).hexdigest()[:8]
    service = 'Claude Code-credentials-' + suffix
    user = pwd.getpwuid(os.getuid()).pw_name
    result = subprocess.run(['/usr/bin/security', 'find-generic-password', '-a', user,
                             '-w', '-s', service], capture_output=True, timeout=5)
    if result.returncode:
        raise ValueError('credential_unavailable')
    try:
        saved = json.loads(result.stdout).get('claudeAiOauth', {})
    except (ValueError, AttributeError):
        raise ValueError('credential_invalid') from None
    token = saved.get('accessToken', '')
    if not re.fullmatch(r'sk-ant-oat\d{2}-[A-Za-z0-9_.-]{16,8192}', token):
        raise ValueError('official_credential_required')
    expires = saved.get('expiresAt')
    if isinstance(expires, (int, float)) and expires < time.time() * 1000 + 10000:
        raise ValueError('credential_expired')
    return token


def fetch():
    started = time.time()
    result = {'source': 'official_cli', 'checked_at': started, 'ok': False}
    try:
        token = credential()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({'https': PROXY_URL}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
        request = urllib.request.Request(USAGE_URL, method='GET', headers={
            'Authorization': 'Bearer ' + token,
            'anthropic-beta': 'oauth-2025-04-20',
            'anthropic-version': '2023-06-01',
            'Accept': 'application/json',
            'User-Agent': 'claude-official-app-guard/0.1',
        })
        with opener.open(request, timeout=8) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError('response_too_large')
        data = json.loads(raw)
        result.update(ok=True, usage=normalize_usage(data))
    except urllib.error.HTTPError as error:
        result['error'] = 'http_' + str(error.code)
        retry = error.headers.get('Retry-After', '')
        if retry.isdigit():
            result['retry_after'] = min(3600, max(60, int(retry)))
    except (urllib.error.URLError, TimeoutError, subprocess.TimeoutExpired, ssl.SSLError):
        result['error'] = 'query_unavailable'
    except (ValueError, OSError) as error:
        allowed = {'credential_directory_invalid', 'credential_unavailable', 'credential_invalid',
                   'official_credential_required', 'credential_expired', 'response_too_large'}
        result['error'] = str(error) if str(error) in allowed else 'query_unavailable'
    return result


if __name__ == '__main__':
    print(json.dumps(fetch(), ensure_ascii=False))
