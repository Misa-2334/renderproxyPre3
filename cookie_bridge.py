"""ChatGPT-only JS-readable cookie compatibility. Never exposes HttpOnly cookies.
No authentication bypass: upstream cookies and client writes retain normal scope rules.
"""
import base64
from email.message import Message
from email.utils import parsedate_to_datetime
import time
import http.cookiejar
import json
import re
import urllib.parse as U
import urllib.request

HOSTS={'chatgpt.com','www.chatgpt.com'}

def enabled(url):
    p=U.urlsplit(url)
    return p.scheme=='https' and p.hostname in HOSTS

def http_only(cookie):
    return any(k.lower()=='httponly' for k in cookie._rest)

def readable(jar,url):
    if not enabled(url):return ''
    # Reuse CookieJar's domain/path/secure/expiry selection after excluding HttpOnly.
    visible=http.cookiejar.CookieJar(policy=jar._policy)
    for cookie in jar:
        if not http_only(cookie):visible.set_cookie(cookie)
    req=urllib.request.Request(url)
    visible.add_cookie_header(req)
    return req.get_header('Cookie','')

def document_url(target,header):
    p=U.urlsplit(target)
    if enabled(target) and header:
        try:
            q=U.urlsplit(header)
            if q.scheme==p.scheme and q.netloc==p.netloc and not q.username and not q.password and not re.search(r'[\x00-\x20\x7f]',header):
                return U.urlunsplit((q.scheme,q.netloc,q.path or '/','',''))
        except ValueError:pass
    return U.urlunsplit((p.scheme,p.netloc,p.path or '/','',''))

def apply(jar,url,encoded):
    if not enabled(url) or not encoded or len(encoded)>8192:return
    try:
        changes=json.loads(base64.b64decode(encoded,validate=True).decode('utf-8'))
    except (ValueError,UnicodeError):return
    if not isinstance(changes,list) or len(changes)>8:return
    if any(not isinstance(v,str) or len(v)>4096 for v in changes):return
    if sum(len(v) for v in changes)>4096:return
    req=urllib.request.Request(url)
    for raw in changes:
        if not raw or re.search(r'[\x00-\x1f\x7f]',raw):continue
        if any(part.strip().lower()=='httponly' for part in raw.split(';')[1:]):continue
        delete=False
        parts=raw.split(';');attributes=[];max_age=None;expires=None
        for part in parts[1:]:
            key,sep,value=part.strip().partition('=')
            if key.lower()=='max-age':
                try:max_age=int(value)
                except ValueError:pass
            elif key.lower()=='expires':
                try:expires=parsedate_to_datetime(value).timestamp()
                except (ValueError,TypeError,OverflowError):pass
            else:attributes.append(part)
        if max_age is not None:delete=max_age<=0
        elif expires is not None:delete=expires<=time.time()
        # Parse scope in an empty jar: CookieJar.make_cookies can otherwise delete
        # existing cookies during parsing, before HttpOnly/domain checks run.
        adjusted=parts[0]+';'+(';'.join(attributes))
        msg=Message();msg['Set-Cookie']=adjusted
        parser=http.cookiejar.CookieJar(policy=jar._policy)
        class Response:
            def info(self):return msg
        try:candidates=parser.make_cookies(Response(),req)
        except Exception:continue  # Never include malformed cookie content in diagnostics.
        for cookie in candidates:
            if http_only(cookie) or cookie.name.startswith('__up_'):continue
            if cookie.domain.lstrip('.').lower() not in HOSTS:continue
            if cookie.name.startswith('__Secure-') and not cookie.secure:continue
            if cookie.name.startswith('__Host-') and (not cookie.secure or cookie.domain_specified or cookie.path!='/'):continue
            # A script must not replace, delete, or shadow an existing HttpOnly name.
            if any(c.name==cookie.name and http_only(c) for c in jar):continue
            if delete:cookie.expires=int(time.time())-1
            elif max_age is not None:cookie.expires=int(time.time())+max_age
            elif expires is not None:cookie.expires=int(expires)
            try:jar.set_cookie_if_ok(cookie,req)
            except Exception:continue
        jar.clear_expired_cookies()

def encode(value):
    return base64.b64encode(value.encode('utf-8')).decode('ascii')
