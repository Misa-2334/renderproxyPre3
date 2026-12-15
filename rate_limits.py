"""In-memory, thread-safe rolling 60s limits. One process only; not a billing meter."""
from collections import deque
import ipaddress
import threading
import time

WINDOW=60.0
PAGE_LIMIT=5
BYTE_LIMIT=50_000_000

class RateLimited(Exception):
    def __init__(self,reason,retry):
        self.reason=reason
        self.retry=max(1,int(retry)+1)
        super().__init__(reason)


def client_ip(peer,forwarded='',trust=False):
    def normalize(value):
        ip=ipaddress.ip_address(value.strip())
        return str(ip.ipv4_mapped if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped else ip)
    if trust:
        # Requires an ingress that appends the actual client before any private hops.
        # Never trust the client-supplied leftmost address by default.
        for value in reversed(forwarded.split(',')):
            try:
                candidate=normalize(value)
                if ipaddress.ip_address(candidate).is_global:return candidate
            except ValueError:pass
    try:return normalize(peer)
    except ValueError:return 'unknown'


def limits_enabled(environ):
    """Public deployments stay limited; only explicitly launched previews opt out."""
    truthy=('1','true','yes','on')
    if str(environ.get('RENDER','')).lower() in truthy:
        return True
    return str(environ.get('SITEPORT_DISABLE_LIMITS','')).lower() not in truthy


class Limiter:
    def __init__(self,clock=time.monotonic,page_limit=PAGE_LIMIT,byte_limit=BYTE_LIMIT,enabled=True):
        self.clock=clock;self.page_limit=page_limit;self.byte_limit=byte_limit;self.enabled=bool(enabled)
        self.lock=threading.RLock();self.clients={}
    def _state(self,key):
        now=self.clock()
        if key not in self.clients:
            if len(self.clients)>=4096:
                for old,state in list(self.clients.items()):
                    if now-state['last']>120:del self.clients[old]
            if len(self.clients)>=4096:key='__overflow__'
            if key not in self.clients:self.clients[key]={'pages':deque(),'bytes':deque(),'total':0,'blocked':0,'last':now}
        state=self.clients[key];state['last']=now
        while state['pages'] and state['pages'][0]<=now-WINDOW:state['pages'].popleft()
        while state['bytes'] and state['bytes'][0][0]<=now-WINDOW:
            _,n=state['bytes'].popleft();state['total']-=n
        return now,state
    def check(self,key):
        with self.lock:
            now,state=self._state(key)
            if self.enabled and state['blocked']>now:raise RateLimited('bandwidth',state['blocked']-now)
    def check_page(self,key):
        with self.lock:
            now,state=self._state(key);self.check(key)
            if self.enabled and len(state['pages'])>=self.page_limit:raise RateLimited('navigation',state['pages'][0]+WINDOW-now)
    def page(self,key):
        with self.lock:
            now,state=self._state(key);self.check(key)
            if self.enabled and len(state['pages'])>=self.page_limit:raise RateLimited('navigation',state['pages'][0]+WINDOW-now)
            state['pages'].append(now)
    def reserve(self,key,n):
        n=max(0,int(n))
        with self.lock:
            now,state=self._state(key);self.check(key)
            if self.enabled and state['total']+n>self.byte_limit:
                # A response is atomic: refuse rather than truncate a JS/model body.
                # Wait until enough old reservations expire, or 60s if one item is too big.
                remaining=state['total'];until=now+WINDOW
                for stamp,size in state['bytes']:
                    remaining-=size
                    if remaining+n<=self.byte_limit:until=stamp+WINDOW;break
                state['blocked']=until
                raise RateLimited('bandwidth',until-now)
            if n:
                # Coalesce reservations within 100ms to bound bookkeeping under WS traffic.
                stamp=(int(now*10)+1)/10
                if state['bytes'] and state['bytes'][-1][0]==stamp:
                    old,size=state['bytes'].pop();state['bytes'].append((old,size+n))
                else:state['bytes'].append((stamp,n))
                state['total']+=n
            if self.enabled and state['total']>=self.byte_limit:
                state['blocked']=state['bytes'][0][0]+WINDOW
    def snapshot(self,key):
        with self.lock:
            now,state=self._state(key)
            return {'enabled':self.enabled,'window_seconds':60,'page_limit':self.page_limit,'pages':len(state['pages']),
                    'byte_limit':self.byte_limit,'bytes':state['total'],
                    'retry_after':max(0,int(state['blocked']-now)+1) if self.enabled and state['blocked']>now else 0}
