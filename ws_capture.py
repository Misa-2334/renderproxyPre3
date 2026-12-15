"""Passive RFC6455 message observer. Never supplies or modifies relay bytes.
Payloads live only in a bounded, short-lived RAM queue, not server event logs.
"""
import base64
from collections import deque
import secrets
import threading
import time
import zlib

MAX_MESSAGE = 1024 * 1024
SESSION_CAP = 2 * 1024 * 1024
GLOBAL_CAP = 8 * 1024 * 1024
TTL = 60
MAX_CONNECTIONS = 16
MAX_RECORDS = 4000
MAX_SESSIONS = 128

class CaptureStore:
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions = {}
        self.total = 0
        self.active = 0
        self.records = 0

    def _prune(self):
        now = time.monotonic()
        for sid, s in list(self.sessions.items()):
            while s['queue'] and now - s['queue'][0][0] > TTL:
                _, m, b = s['queue'].popleft(); self.total -= len(b); self.records -= 1; s['bytes'] -= len(b); s['dropped'] += 1
            if now - s['last'] > TTL:
                self.total -= s['bytes']; self.records -= len(s['queue']); del self.sessions[sid]

    def configure(self, sid, site, enabled):
        with self.lock:
            self._prune()
            old = self.sessions.pop(sid, None)
            if old: self.total -= old['bytes']; self.records -= len(old['queue'])
            if enabled:
                if len(self.sessions)>=MAX_SESSIONS:
                    oldest=min(self.sessions,key=lambda k:self.sessions[k]['last'])
                    old=self.sessions.pop(oldest); self.total-=old['bytes']; self.records-=len(old['queue'])
                self.sessions[sid] = dict(site=site, epoch=secrets.token_urlsafe(12), last=time.monotonic(), queue=deque(), bytes=0, dropped=0, errors=0)
            return self.status(sid)

    def status(self, sid):
        with self.lock:
            self._prune(); s = self.sessions.get(sid)
            return dict(enabled=bool(s), site=s['site'] if s else '', queued_bytes=s['bytes'] if s else 0,
                        dropped=s['dropped'] if s else 0, errors=s['errors'] if s else 0,
                        session_cap=SESSION_CAP, global_cap=GLOBAL_CAP, ttl_seconds=TTL,
                        max_message_bytes=MAX_MESSAGE, max_connections=MAX_CONNECTIONS)

    def lease(self, sid, site):
        with self.lock:
            self._prune(); s = self.sessions.get(sid)
            if not s or s['site'] != site: return None
            if self.active >= MAX_CONNECTIONS: s['dropped'] += 1; return None
            self.active += 1
            return s['epoch']

    def valid(self, sid, epoch):
        with self.lock:
            self._prune(); s = self.sessions.get(sid)
            return bool(s and s['epoch'] == epoch)

    def release(self):
        with self.lock: self.active -= 1

    def error(self, sid, epoch):
        with self.lock:
            s = self.sessions.get(sid)
            if s and s['epoch'] == epoch: s['errors'] += 1

    def put(self, sid, epoch, meta, body):
        with self.lock:
            self._prune(); s = self.sessions.get(sid)
            if not s or s['epoch'] != epoch: return
            if len(body) > MAX_MESSAGE: s['dropped'] += 1; return
            while s['queue'] and (s['bytes'] + len(body) > SESSION_CAP or len(s['queue']) >= 1000):
                _, _, old = s['queue'].popleft(); self.total -= len(old); self.records -= 1; s['bytes'] -= len(old); s['dropped'] += 1
            if self.total + len(body) > GLOBAL_CAP or self.records >= MAX_RECORDS: s['dropped'] += 1; return
            s['queue'].append((time.monotonic(), meta, body)); self.records += 1; self.total += len(body); s['bytes'] += len(body)

    def drain(self, sid):
        # Destructive transfer; a lost reply is not replayed. Browser gets an
        # explicit best-effort diagnostic, not a guaranteed packet archive.
        with self.lock:
            self._prune(); s = self.sessions.get(sid)
            if not s: return dict(items=[], status=self.status(sid))
            s['last'] = time.monotonic(); items=[]; n=0
            while s['queue'] and len(items) < 32:
                _, m, b = s['queue'][0]
                if items and n + len(b) > MAX_MESSAGE: break
                s['queue'].popleft(); self.total -= len(b); self.records -= 1; s['bytes'] -= len(b); n += len(b)
                items.append(dict(m, data=base64.b64encode(b).decode('ascii')))
            return dict(items=items, status=self.status(sid))

STORE = CaptureStore()
def _sweep():
    while True:
        time.sleep(5)
        with STORE.lock: STORE._prune()
threading.Thread(target=_sweep,name='WS capture expiry',daemon=True).start()

def compression_options(extension, direction):
    """Validate negotiated extensions; unsupported means observer disabled only."""
    if not extension.strip(): return None
    entries = extension.split(',')
    if len(entries) != 1: raise ValueError('unsupported extensions')
    parts = [x.strip().lower() for x in entries[0].split(';')]
    if parts[0] != 'permessage-deflate': raise ValueError('unsupported extension')
    params = {}
    for p in parts[1:]:
        k, eq, v = p.partition('=')
        if k in params or k not in ('client_no_context_takeover','server_no_context_takeover','client_max_window_bits','server_max_window_bits'): raise ValueError('invalid deflate parameters')
        if k.endswith('window_bits'):
            if not eq or not v.isdigit() or not 8 <= int(v) <= 15: raise ValueError('invalid window bits')
            params[k] = int(v)
        else:
            if eq: raise ValueError('invalid takeover flag')
            params[k] = True
    prefix = 'client_' if direction == 'send' else 'server_'
    return (params.get(prefix+'max_window_bits', 15), params.get(prefix+'no_context_takeover', False))

class MessageParser:
    """Incremental frame/message reader. On parse/size error, stops observing.
    Transport keeps working. One direction stops on oversize because a skipped
    compressed message could invalidate the subsequent compression dictionary.
    """
    def __init__(self, masked, compression, emit):
        self.masked=masked; self.compression=compression; self.emit=emit
        self.buffer=bytearray(); self.parts=bytearray(); self.op=None; self.compressed=False; self.decoder=None; self.failed=False

    def feed(self, data):
        if self.failed: return
        try:
            self.buffer.extend(data)
            while len(self.buffer) >= 2:
                a,b=self.buffer[:2]; fin=bool(a&128); op=a&15; masked=bool(b&128); n=b&127
                if a&48 or masked != self.masked or op not in (0,1,2,8,9,10): raise ValueError('frame flags')
                h=2
                if n in (126,127):
                    w=2 if n==126 else 8
                    if len(self.buffer)<h+w:return
                    n=int.from_bytes(self.buffer[h:h+w],'big'); h+=w
                    if n>>63: raise ValueError('frame length')
                if n>MAX_MESSAGE: raise ValueError('frame exceeds observation cap')
                if op>=8 and (not fin or n>125 or a&64): raise ValueError('control frame')
                if masked: h+=4
                if len(self.buffer)<h+n:return
                body=bytes(self.buffer[h:h+n]); mask=self.buffer[h-4:h] if masked else None
                del self.buffer[:h+n]
                if masked: body=bytes(v^mask[i%4] for i,v in enumerate(body))
                if op>=8: continue
                if op:
                    if self.op is not None: raise ValueError('fragment order')
                    self.op=op; self.compressed=bool(a&64)
                    if self.compressed and self.compression is None: raise ValueError('unnegotiated compression')
                elif self.op is None or a&64: raise ValueError('continuation')
                if len(self.parts)+len(body)>MAX_MESSAGE: raise ValueError('message exceeds observation cap')
                self.parts.extend(body)
                if not fin: continue
                body=bytes(self.parts); self.parts.clear()
                if self.compressed:
                    bits, reset=self.compression
                    if self.decoder is None: self.decoder=zlib.decompressobj(-bits)
                    body=self.decoder.decompress(body+b'\x00\x00\xff\xff',MAX_MESSAGE+1)
                    if len(body)>MAX_MESSAGE or self.decoder.unconsumed_tail or self.decoder.unused_data: raise ValueError('decoded message exceeds cap or invalid stream')
                    if reset:self.decoder=None
                if self.op==1:body.decode('utf-8')
                self.emit(body,self.op==1)
                self.op=None; self.compressed=False
        except Exception:
            self.failed=True; self.buffer.clear(); self.parts.clear(); self.decoder=None
            raise

class RelayObserver:
    def __init__(self, store, sid, site, url, extensions):
        self.store=store; self.sid=sid; self.epoch=store.lease(sid,site); self.parsers={}; self.closed=False
        if not self.epoch:return
        socket_id=secrets.token_hex(8)
        url_truncated=len(url)>8192; url=url[:8192]
        try:
            for direction in ('send','receive'):
                def emit(body,text,direction=direction):
                    store.put(sid,self.epoch,dict(url=url,kind='ws',method='WS',direction=direction,time=int(time.time()*1000),socket=socket_id,text=text,type='text/plain; charset=utf-8' if text else 'application/octet-stream',source='proxy-relay-websocket-message',url_truncated=url_truncated),body)
                self.parsers[direction]=MessageParser(direction=='send',compression_options(extensions,direction),emit)
        except Exception:
            store.error(sid,self.epoch); self.close()

    def feed(self, direction, data):
        if self.closed or not self.epoch:return
        if not self.store.valid(self.sid,self.epoch):self.close();return
        p=self.parsers.get(direction)
        if p and not p.failed:
            try:p.feed(data)
            except Exception:self.store.error(self.sid,self.epoch)

    def close(self):
        # One pump may still be finishing. Release the slot only once.
        with self.store.lock:
            if self.closed:return
            self.closed=True; self.parsers.clear()
            if self.epoch:self.store.release()
