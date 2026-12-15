// URL-safe Base64 wire transport. Full destination URL is one padded token.
var SPB64=(()=>{
 const wireOrigin=new URL(globalThis.location.href);
 const enc=s=>{let b='';for(const x of new TextEncoder().encode(s))b+=String.fromCharCode(x);return btoa(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
 const full=s=>{const t=enc(s);return t+'='.repeat((4-t.length%4)%4);};
 const dec=s=>new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)));
 const unpack=value=>{try{
  const raw=String(value),u=new URL(raw,globalThis.location.href),m=u.pathname.match(/^\/([A-Za-z0-9_-]+)\/cA\/([A-Za-z0-9_-]{20,80})(\/.*)?$/);if(!m)return raw;
  const o=new URL(dec(m[1]));if(!['http:','https:'].includes(o.protocol)||o.pathname!=='/'||o.search||o.hash||o.username||o.password)return raw;
  let path,query;
  if((m[3]||'').startsWith('/mD/')){
   const parts=m[3].slice(4).split('/'),directory=new URL(dec(parts.shift()));
   if(directory.origin!==o.origin||directory.search||directory.hash||directory.username||directory.password||!directory.pathname.endsWith('/'))return raw;
   let t;if(parts.length===1&&parts[0]==='')t=directory;
   else if(parts.length===2&&parts[0]==='dQ')t=new URL(dec(parts[1]));else return raw;
   if(t.origin!==directory.origin||!t.pathname.startsWith(directory.pathname)||t.username||t.password)return raw;
   path=t.pathname;query=t.search.slice(1);if(u.search)query+=(query?'&':'')+u.search.slice(1);
  }else if((m[3]||'').startsWith('/dQ/')){
   const parts=m[3].slice(4).split('/');let t=new URL(dec(parts.shift()));if(t.origin!==o.origin||t.username||t.password)return raw;
   if(parts.some(Boolean))t=new URL(parts.join('/'),t);if(t.origin!==o.origin)return raw;
   path=t.pathname;query=t.search.slice(1);if(u.search)query+=(query?'&':'')+u.search.slice(1);
  }else{
   path=(m[3]||'/').split('/').map(x=>{if(!x)return '';try{return dec(x);}catch{return x;}}).join('/');
   const q=new URLSearchParams(u.search);query=q.has('cQ')?dec(q.get('cQ')):'';q.delete('cQ');if(q.size)query+=(query?'&':'')+q.toString();
  }
  u.protocol=['ws:','wss:'].includes(u.protocol)?(wireOrigin.protocol==='https:'?'wss:':'ws:'):wireOrigin.protocol;u.host=wireOrigin.host;
  u.pathname='/s/'+m[2]+'/p/'+o.protocol.slice(0,-1)+'/'+o.host+path;u.search=query?'?'+query:'';return u.href;
 }catch{return String(value);}};
 const directoryContains=(target,directory)=>{try{
  const t=new URL(target),d=new URL(directory);if(t.origin!==d.origin||d.search||d.hash||!d.pathname.endsWith('/')||t.username||t.password)return false;
  const paths=[t.pathname,d.pathname].map(raw=>{let v=raw;for(let i=0;i<5;i++){const n=decodeURIComponent(v);if(n===v)return v;v=n;}throw Error('nested encoding');});
  if(paths.some(v=>v.includes('\\')||v.includes('//')||v.split('/').some(x=>x==='.'||x==='..')))return false;
  return paths[0].startsWith(paths[1]);
 }catch{return false;}};
 const pack=value=>{try{
  const raw=String(value),u=new URL(raw,globalThis.location.href),m=u.pathname.match(/^\/s\/([A-Za-z0-9_-]{20,80})\/p\/(https?)\/([^/]+)(\/.*)?$/);if(!m)return raw;
  const o=m[2]+'://'+m[3],path=m[4]||'/',target=o+path+u.search;
  u.protocol=['ws:','wss:'].includes(u.protocol)?(wireOrigin.protocol==='https:'?'wss:':'ws:'):wireOrigin.protocol;u.host=wireOrigin.host;
  const directory=new URL('./',target).href;
  u.pathname='/'+enc(o)+'/cA/'+m[1]+'/'+(directoryContains(target,directory)?'mD/'+enc(directory)+'/dQ/'+full(target):'dQ/'+full(target)+(path.endsWith('/')?'/':''));u.search='';return raw.startsWith('/')?u.pathname+u.hash:u.href;
 }catch{return String(value);}};
 const moduleURL=(value,directoryOnly=false)=>{try{
  const raw=String(value),u=new URL(unpack(raw),globalThis.location.href),m=u.pathname.match(/^\/s\/([A-Za-z0-9_-]{20,80})\/p\/(https?)\/([^/]+)(\/.*)?$/);if(!m)return raw;
  const t=new URL(m[2]+'://'+m[3]+(m[4]||'/')+u.search),directory=new URL('./',t);
  if(!directoryContains(t.href,directory.href))return pack(u.href);
  const prefix='/'+enc(t.origin)+'/cA/'+m[1]+'/mD/'+enc(directory.href)+'/';
  return u.origin+prefix+(directoryOnly?'':'dQ/'+full(t.href))+u.hash;
 }catch{return String(value);}};
 return {enc,full,dec,pack,unpack,moduleURL,url:value=>new URL(unpack(value),globalThis.location.href)};
})();
'use strict';
// MineFun public, content-hashed assets only. Not an offline page or API cache.
// v5 invalidates transformed module bodies produced before canonical import routing.
const NAME='siteport-minefun-assets-v5',MAX_BYTES=128*1024*1024,MAX_ITEM=8*1024*1024,MAX_ITEMS=4096;
let writes=Promise.resolve(),metadataPromise=null;
let cacheHits=0;
function asset(request){
 // Worker entry scripts need a context-specific bridge, never a stale page-script cache hit.
 if(['worker','sharedworker'].includes(request.destination))return null;
 const u=SPB64.url(request.url);
 if(u.origin!==self.location.origin||request.method!=='GET'||request.headers.has('Range')||request.headers.has('Authorization')||request.headers.has('X-Up-Authorization'))return null;
 const m=u.pathname.match(/^\/s\/([A-Za-z0-9_-]{20,80})\/p\/https\/(minefun\.io|cdn\.minefun\.io)(\/[^?#]+)$/);
 if(!m||u.search)return null;
 const hashed=m[2]==='minefun.io'&&m[3].startsWith('/assets/')&&/-[A-Za-z0-9_-]{8}\.(?:js|css|wasm|glb|gltf|ktx2|png|jpe?g|webp|avif|gif|svg|woff2?|ttf|ico)$/i.test(m[3]);
 const library=m[2]==='minefun.io'&&/^\/libs\/(?:basis|draco)\/[A-Za-z0-9_.-]+\.(?:js|wasm)$/.test(m[3]);
 const cdn=m[2]==='cdn.minefun.io'&&/^\/(?:store|common)\/[A-Za-z0-9_./-]+\.(?:glb|png|webp|jpe?g|ktx2)$/.test(m[3]);
 if(!hashed&&!library&&!cdn)return null;
 return {sid:m[1],hashed,key:new Request(self.location.origin+'/__siteport_asset_v1/'+m[2]+m[3])};
}
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 for(const name of await caches.keys())if(name.startsWith('siteport-minefun-assets-')&&name!==NAME)await caches.delete(name);
 await self.clients.claim();
})()));
function fresh(response){
 const ttl=Number(response.headers.get('X-SitePort-Cache-TTL'));
 const saved=Number(response.headers.get('X-SitePort-Cache-Saved'));
 return ttl>0&&saved>0&&Date.now()-saved<ttl*1000;
}
async function restored(response,sid){
 const h=new Headers(response.headers),ct=h.get('Content-Type')||'';
 h.delete('Content-Encoding');h.delete('Content-Length');h.delete('ETag');h.delete('Content-MD5');
 for(const key of [...h.keys()])if(key.startsWith('x-siteport-cache-'))h.delete(key);
 h.set('X-SitePort-Local-Cache','HIT');
 const old=response.headers.get('X-SitePort-Cache-Session');
 if(old&&old!==sid&&/(?:javascript|ecmascript|text\/css)/i.test(ct)){
  // Proxy transformations contain session routes. Rebind only this exact old route prefix.
  let text=await response.text();
  if(old&&old!==sid)text=text.split('/s/'+old+'/').join('/s/'+sid+'/').split('/cA/'+old+'/').join('/cA/'+sid+'/');
  return new Response(text,{status:200,headers:h});
 }
 return new Response(response.body,{status:200,headers:h});
}
async function metadata(cache){
 if(!metadataPromise)metadataPromise=(async()=>{
  const index=new Map(),keys=await cache.keys();
  // One bounded parallel index build, not a full-body/header scan for every asset.
  for(let i=0;i<keys.length;i+=24){
   const batch=await Promise.all(keys.slice(i,i+24).map(async key=>{
    const r=await cache.match(key);return r?{key,size:Number(r.headers.get('X-SitePort-Cache-Bytes'))||0}:null;
   }));
   for(const item of batch)if(item)index.set(item.key.url,item.size);
  }
  return {index,bytes:[...index.values()].reduce((a,b)=>a+b,0)};
 })();
 return metadataPromise;
}
async function trim(cache,info,size){
 const state=await metadata(cache),key=info.key.url;
 state.bytes-=state.index.get(key)||0;state.index.delete(key);
 state.index.set(key,size);state.bytes+=size;
 while(state.bytes>MAX_BYTES||state.index.size>MAX_ITEMS){
  const [old,n]=state.index.entries().next().value;
  await cache.delete(old);state.index.delete(old);state.bytes-=n;
 }
}

async function store(info,response){
 const cc=response.headers.get('Cache-Control')||'',vary=response.headers.get('Vary')||'';
 if(response.status!==200||!/(?:^|[,\s])private(?:[,\s]|$)/i.test(cc)||/no-store|no-cache/i.test(cc)||vary.trim()==='*')return;
 const age=cc.match(/max-age\s*=\s*(\d+)/i);if(!age)return;
 if(vary.split(',').some(v=>!['','accept-encoding'].includes(v.trim().toLowerCase())))return;
 const bytes=await response.arrayBuffer();if(bytes.byteLength>MAX_ITEM)return;
 const h=new Headers(response.headers);
 h.delete('Content-Encoding');h.delete('Content-Length');
 h.set('X-SitePort-Cache-Session',info.sid);h.set('X-SitePort-Cache-Bytes',String(bytes.byteLength));h.set('X-SitePort-Cache-Saved',String(Date.now()));
 // A hash identifies the asset version. Cache for 30 days; new hashes use new keys.
 h.set('X-SitePort-Cache-TTL',String(info.hashed&&/immutable/i.test(cc)?30*24*3600:Math.min(Number(age[1]),86400)));
 const cache=await caches.open(NAME);
 await metadata(cache);
 await cache.put(info.key,new Response(bytes,{status:200,headers:h}));await trim(cache,info,bytes.byteLength);
}
async function cachedFetch(request,event){
 const info=asset(request);
 // Explicitly carry the client's referrer when rebuilding a SW request.
 // Otherwise Chromium may substitute this worker's script URL on fetch().
 // The inherited referrerPolicy still controls omission/origin-only delivery.
 if(new URL(request.url).origin===self.location.origin){const h=new Headers(request.headers);h.set('X-SitePort-Fetch-Dest',request.destination||'empty');request=new Request(request,{headers:h,referrer:request.referrer,...(request.mode==='no-cors'?{mode:'same-origin'}:{})});}
 if(!info)return fetch(request);
 return (async()=>{
  let cache,hit;
  try{cache=await caches.open(NAME);hit=await cache.match(info.key);if(hit&&fresh(hit)){cacheHits++;return restored(hit,info.sid);};}catch{}
  let requestCopy=request;
  if(hit?.headers.get('ETag')&&hit.headers.get('X-SitePort-Cache-Session')===info.sid){
   const headers=new Headers(request.headers);headers.set('If-None-Match',hit.headers.get('ETag'));
   requestCopy=new Request(request,{headers,cache:'no-store',referrer:request.referrer});
  }
  const response=await fetch(requestCopy);
  if(response.status===304&&hit){cacheHits++;return restored(hit,info.sid);}
  const copy=response.clone();writes=writes.catch(()=>{}).then(()=>store(info,copy)).catch(()=>{});
  event.waitUntil(writes);
  return response;
 })();
}

self.SitePortAssetCache={
 async read(url,sid){
  const info=asset(new Request(url));if(!info||info.sid!==sid)return null;
  await writes.catch(()=>{});const hit=await(await caches.open(NAME)).match(info.key);
  return hit?restored(hit,sid):null;
 },
 async *entries(target,sid){
  const host=new URL(target).hostname;
  if(!['minefun.io','cdn.minefun.io'].includes(host))return;
  await writes.catch(()=>{});const cache=await caches.open(NAME);
  for(const key of await cache.keys()){
   const path=new URL(key.url).pathname,match=path.match(/^\/__siteport_asset_v1\/(minefun\.io|cdn\.minefun\.io)(\/.*)$/);
   if(!match)continue;
   const logical='https://'+match[1]+match[2],url=self.location.origin+'/s/'+sid+'/p/https/'+match[1]+match[2];
   if(!asset(new Request(url)))continue;
   const hit=await cache.match(key);if(hit)yield{url,logical,response:await restored(hit,sid)};
  }
 }
};

importScripts('/__up/code-capture-sw.js','/__up/traffic-store-sw.js');
self.addEventListener('fetch',event=>{
 let ticket=null,save=Promise.resolve(),bodySave=Promise.resolve(),requestSave=Promise.resolve();
 const task=(async()=>{
  await self.SitePortCodeCapture.ready;
  ticket=self.SitePortCodeCapture.start(event);requestSave=self.SitePortTraffic.request(event);
  try{const response=await cachedFetch(event.request,event);bodySave=self.SitePortTraffic.response(event.request,event,response);if(ticket)save=self.SitePortCodeCapture.save(ticket,response.clone());return response;}
  catch(e){save=self.SitePortCodeCapture.rejected(ticket);throw e;}
 })();
 event.respondWith(task);
 event.waitUntil(task.then(()=>Promise.allSettled([save,bodySave,requestSave]),()=>Promise.allSettled([save,bodySave,requestSave])));
});
self.addEventListener('message',event=>{
 if(event.data?.type==='siteport-cache-info')event.waitUntil((async()=>{
  await writes.catch(()=>{});
  const state=await metadata(await caches.open(NAME));
  event.ports[0]?.postMessage({items:state.index.size,bytes:state.bytes,hits:cacheHits});
 })());
 if(event.data?.type==='siteport-cache-clear')event.waitUntil((async()=>{
  await writes.catch(()=>{});await caches.delete(NAME);metadataPromise=null;cacheHits=0;event.ports[0]?.postMessage({ok:true});
 })());
});
