"""Bounded upstream leases and deterministic encoding cache. Leases are session-scoped."""
from collections import OrderedDict
import threading
import time

class Pool:
    def __init__(self,max_idle=64,per_key=6,idle_seconds=20,clock=time.monotonic):
        self.max_idle=max_idle;self.per_key=per_key;self.idle_seconds=idle_seconds;self.clock=clock
        self.lock=threading.Lock();self.idle=OrderedDict();self.count=0
    def _expire(self):
        now=self.clock()
        for key,items in list(self.idle.items()):
            kept=[]
            for stamp,conn in items:
                if now-stamp<self.idle_seconds:kept.append((stamp,conn))
                else:conn.close();self.count-=1
            if kept:self.idle[key]=kept
            else:self.idle.pop(key,None)
    def acquire(self,key,factory):
        with self.lock:
            self._expire();items=self.idle.get(key)
            while items:
                _,conn=items.pop();self.count-=1
                if not items:self.idle.pop(key,None)
                if getattr(conn,'sock',None) is not None:return conn,True
                conn.close()
        return factory(),False
    def release(self,key,conn,reusable):
        if not reusable or getattr(conn,'sock',None) is None:
            conn.close();return
        with self.lock:
            self._expire();items=self.idle.setdefault(key,[])
            if len(items)>=self.per_key:conn.close();return
            items.append((self.clock(),conn));self.count+=1;self.idle.move_to_end(key)
            while self.count>self.max_idle:
                old,items=self.idle.popitem(last=False)
                for _,c in items:c.close();self.count-=1
    def clear(self):
        with self.lock:
            for items in self.idle.values():
                for _,c in items:c.close()
            self.idle.clear();self.count=0


class ByteCache:
    """Bounded derived-byte LRU; identical concurrent work has one producer.

    Factories execute outside the lock. No source bodies/URLs are retained.
    This is an encoding cache, not permission to cache an HTTP response.
    """
    def __init__(self,max_bytes=16*1024*1024,max_items=128):
        from concurrent.futures import Future
        self.future_type=Future;self.max_bytes=max_bytes;self.max_items=max_items
        self.lock=threading.Lock();self.items=OrderedDict();self.pending={};self.bytes=0
    def get(self,key,factory):
        with self.lock:
            if key in self.items:
                self.items.move_to_end(key);return self.items[key]
            future=self.pending.get(key);owner=future is None
            if owner:future=self.pending[key]=self.future_type()
        if not owner:return future.result()
        try:
            value=factory()
            with self.lock:
                if len(value)<=self.max_bytes and self.max_items>0:
                    self.items[key]=value;self.bytes+=len(value)
                    while self.bytes>self.max_bytes or len(self.items)>self.max_items:
                        _,old=self.items.popitem(last=False);self.bytes-=len(old)
            future.set_result(value)
            return value
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self.lock:self.pending.pop(key,None)
