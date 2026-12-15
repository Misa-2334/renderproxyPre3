"""Sanitized HTTP comparison for ChatGPT entry GET/HEAD only, not chat APIs.
Not a wire capture: automatic http.client headers are marked as inferred.
"""
import platform
import re
import ssl
import sys
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit

REQUEST_VALUES = {'host','user-agent','accept','accept-language','accept-encoding','content-type','content-length','origin','referer','cache-control','pragma','upgrade-insecure-requests','priority','dnt','sec-gpc','sec-fetch-site','sec-fetch-mode','sec-fetch-dest','sec-fetch-user','sec-ch-ua','sec-ch-ua-mobile','sec-ch-ua-platform','sec-ch-ua-full-version-list','sec-ch-ua-arch','sec-ch-ua-bitness','sec-ch-ua-platform-version','sec-ch-ua-model','connection'}
RESPONSE_VALUES = {'server','date','content-type','content-length','content-encoding','cache-control','vary','cf-ray','cf-cache-status','cf-mitigated','retry-after','location','connection','x-content-type-options','x-frame-options','referrer-policy'}


def enabled(method, url):
    p=urlsplit(url)
    return method in ('GET','HEAD') and p.scheme=='https' and p.hostname in ('chatgpt.com','www.chatgpt.com') and p.path in ('','/') and not p.query


def safe_url(value):
    try:
        p=urlsplit(value)
        if p.scheme not in ('http','https') or not p.hostname:return '[redacted]'
        path=re.sub(r'/(cA|bg)/[A-Za-z0-9_-]{20,80}(?=/|$)',r'/\1/[session]',re.sub(r'/s/[A-Za-z0-9_-]{20,80}(?=/|$)', '/s/[session]',p.path))
        path=re.sub(r'/dQ/[A-Za-z0-9_=-]+', '/dQ/[encoded-url]',re.sub(r'/[A-Za-z0-9_-]+/bg/', '/[encoded-url]/bg/',path))
        return urlunsplit((p.scheme,p.hostname+(':'+str(p.port) if p.port else ''),path,'',''))
    except ValueError:return '[redacted]'


def safe_value(value):
    value=re.sub(r'[\x00-\x1f\x7f]', ' ', str(value))
    return value[:768]+(' [truncated]' if len(value)>768 else '')


def headers(items, response=False):
    allowed=RESPONSE_VALUES if response else REQUEST_VALUES
    result=[]
    for k,v in list(items)[:100]:
        name=str(k).lower()
        value='[redacted]'
        if name in allowed:
            value=safe_url(v) if name in ('origin','referer','location') and v!='null' else safe_value(v)
        result.append({'name':safe_value(name),'value':value})
    return result


def request(method,target,incoming,outgoing,body):
    automatic=[]
    present={k.lower() for k in outgoing}
    if 'host' not in present:automatic.append({'name':'host','value':urlsplit(target).netloc})
    if 'content-length' not in present and (body is not None or method in ('POST','PUT','PATCH')):
        automatic.append({'name':'content-length','value':str(len(body or b''))})
    return {'method':method,'target':safe_url(target),'incoming_headers':headers(incoming),
            'outgoing_headers':headers(outgoing.items()),'automatic_headers_inferred':automatic,
            'request_body':{'bytes':len(body or b''),'content':'[not recorded]'},
            'environment':{'python':sys.version.split()[0],'openssl':ssl.OPENSSL_VERSION,'os':platform.system()},
            'note':'Sanitized application-level headers. Not raw TLS/HTTP bytes. Automatic headers are inferred; header values may be redacted/truncated.'}


class VisibleText(HTMLParser):
    def __init__(self):
        super().__init__();self.hidden=0;self.parts=[]
    def handle_starttag(self,tag,attrs):
        if tag in ('script','style','noscript','template'):self.hidden+=1
    def handle_endtag(self,tag):
        if tag in ('script','style','noscript','template') and self.hidden:self.hidden-=1
    def handle_data(self,text):
        if not self.hidden:self.parts.append(text)


def preview(data,ct,status):
    # Successful pages often contain personalization. Only preview entry errors.
    if status<400 or 'html' not in ct.lower():
        return {'content':'[not recorded: only entry error HTML visible text is previewed]'}
    parser=VisibleText()
    try:parser.feed(data[:65536].decode('utf-8','replace'))
    except Exception:return {'content':'[preview unavailable]'}
    text=' '.join(' '.join(parser.parts).split())
    text=re.sub(r'https?://[^\s<>]+','[URL omitted]',text)
    text=re.sub(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}','[email omitted]',text)
    text=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP omitted]',text)
    text=re.sub(r'(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:]{0,39}(?![\w:])','[IPv6 omitted]',text)
    text=re.sub(r'[A-Za-z0-9_+/=-]{24,}','[long value omitted]',text)
    return {'content':text[:2000],'input_sample_bytes':min(len(data),65536),'truncated':len(data)>65536 or len(text)>2000,
            'note':'Visible HTML text only; scripts, attributes, URLs and common identifiers omitted. Review before sharing.'}


def response(r,data,ct,connection):
    transport={'http_version':{10:'HTTP/1.0',11:'HTTP/1.1'}.get(getattr(r,'version',None),'unknown')}
    sock=getattr(connection,'sock',None)
    try:
        if sock and hasattr(sock,'version'):
            transport.update(tls_version=sock.version(),cipher=sock.cipher(),alpn=sock.selected_alpn_protocol())
    except OSError:pass
    return {'status':r.status,'response_headers':headers(r.getheaders(),True),
            'decoded_body_bytes':len(data),'body_preview':preview(data,ct,r.status),'transport':transport}
