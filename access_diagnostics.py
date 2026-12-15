"""Bounded access-denial diagnostics: never store raw bodies or request credentials.
This classifies explicit response signals, not the upstream's private risk score.
"""
import json
import re
from urllib.parse import urlsplit

HOSTS = {'chatgpt.com', 'www.chatgpt.com'}


def enabled(url):
    return urlsplit(url).hostname in HOSTS


def profile(headers):
    h = {k.lower(): v for k, v in headers.items()}
    ua = h.get('user-agent', '')
    family = 'other'
    for marker, name in [('Edg/', 'edge'), ('Firefox/', 'firefox'), ('Chrome/', 'chromium'), ('Version/', 'safari')]:
        if marker in ua:
            family = name
            break
    return {'browser_family': family, 'mobile': bool(re.search(r'Mobile|Android|iPhone|iPad', ua)),
            'language_ja': h.get('accept-language', '').lower().startswith('ja'),
            'cookie_present': bool(h.get('cookie')), 'origin_present': 'origin' in h,
            'referer_present': 'referer' in h, 'client_hints_present': any(k.startswith('sec-ch-') for k in h)}


def classify(status, headers, data, request_headers=None):
    if status not in (401, 403, 429, 451, 503):
        return None
    h = {k.lower(): v for k, v in headers}
    text = data[:131072].decode('utf-8', 'replace').lower()
    reason = 'unspecified-denial'
    message = '配信元が拒否しました。403だけではIP拒否・Cookie・通信条件のどれかは特定できません。'
    if status == 429:
        reason, message = 'rate-limited', '配信元の利用回数制限です。連続再試行せず時間を置いてください。'
    elif status == 451:
        reason, message = 'legal-restriction', '配信元がHTTP 451を返しました。法的制限を示す応答です。'
    elif status == 401:
        reason, message = 'authentication-required', '配信元が認証を要求しました。このプロキシで実アカウントのログインは推奨しません。'
    # Codes must be explicit structured error codes, not arbitrary HTML matches.
    code = None
    try:
        obj = json.loads(data[:131072])
        if isinstance(obj, dict):
            err = obj.get('error')
            candidate = err.get('code') if isinstance(err, dict) else obj.get('code')
            if candidate in ('unsupported_country_region_territory', 'unsupported_country', 'region_blocked', 'country_not_supported'):
                code = candidate
    except (ValueError, TypeError, RecursionError):
        pass
    if code:
        reason, message = 'unsupported-region', '配信元のJSONに地域制限のエラーコードがあります。IPの国判定が関係している可能性があります。'
    elif h.get('cf-mitigated', '').lower() == 'challenge':
        reason, message = 'verification-required', '配信元のcf-mitigated: challengeを確認しました。本人/ブラウザ確認が必要です。自動回避しません。'
    elif 'cf-chl-' in text or '/cdn-cgi/challenge-platform/' in text:
        reason, message = 'verification-page', '応答本文に確認画面のマーカーがあります。HTTP 403だけの場合より確認要求の可能性が高い状態です。'
    elif 'unable to load site' in text:
        reason, message = 'site-unavailable-page', '配信元の「Unable to load site」画面です。本文にも具体的な拒否理由は示されていません。'
    elif status == 503:
        reason, message = 'upstream-unavailable', '配信元が503を返しました。一時的な利用不能または保守等の可能性があります。'
    result = {'reason': reason, 'message': message, 'challenge_header': h.get('cf-mitigated', '').lower() == 'challenge'}
    if code:
        result['error_code'] = code
    # Only a constrained diagnostic trace ID, never arbitrary response headers.
    ray = h.get('cf-ray', '')
    if re.fullmatch(r'[0-9a-fA-F]{8,32}(?:-[A-Z]{3})?', ray):
        result['edge_trace'] = ray
    retry = h.get('retry-after', '')
    if re.fullmatch(r'\d{1,7}', retry):
        result['retry_after_seconds'] = min(int(retry), 86400)
    if request_headers is not None:
        result['request_profile'] = profile(request_headers)
    return result
