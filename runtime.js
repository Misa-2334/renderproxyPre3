// URL-safe Base64 wire transport. Full destination URL is one padded token.
var SPB64=(()=>{
 const URL=globalThis.URL; // transport decoding must never invoke the page-facing URL adapter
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
// Keep native Response/body/stream semantics while exposing the logical final
// URL (including redirects). A Proxy would fail native Response branding.
function siteportResponse(response,decode){
 try{
  if(!response.url)return response;
  const logical=decode(response.url);
  if(!logical||logical===response.url)return response;
  const clone=response.clone.bind(response);
  Object.defineProperty(response,'url',{configurable:true,get:()=>logical});
  Object.defineProperty(response,'clone',{configurable:true,value:()=>siteportResponse(clone(),decode)});
 }catch{}
 return response;
}
function siteportXHRURL(proto,decode){
 const d=Object.getOwnPropertyDescriptor(proto,'responseURL');
 if(d?.get&&d.configurable)Object.defineProperty(proto,'responseURL',{...d,get(){const raw=d.get.call(this);return raw?(decode(raw)||raw):raw;}});
}

// WS message recording is performed passively by the relay, never by API hooks.
if(typeof window==='undefined'&&typeof WorkerGlobalScope!=='undefined'&&typeof ServiceWorkerGlobalScope==='undefined'){
// Dedicated/shared workers have independent fetch/XHR globals. The browser's
// native relative resolver cannot treat a full-URL Base64 token as a directory.
// Derive the logical script base, but leave the native worker identity intact.
(()=>{
 'use strict';
 const g=globalThis,NativeURL=URL,realURL=new NativeURL(g.location.href),decoded=new NativeURL(SPB64.unpack(realURL.href));
 const m=decoded.pathname.match(/^(\/s\/[A-Za-z0-9_-]{20,80})\/p\/(https?)\/([^/]+)(\/.*)?$/);
 if(!m)return;
 const scope=m[1],origin=realURL.origin,base=m[2]+'://'+m[3]+(m[4]||'/')+decoded.search;
 const unpack=value=>{const u=new NativeURL(SPB64.unpack(String(value)),realURL);const p=u.pathname.match(/^\/s\/[A-Za-z0-9_-]{20,80}\/p\/(https?)\/([^/]+)(\/.*)?$/);return u.origin===origin&&p?p[1]+'://'+p[2]+(p[3]||'/')+u.search+u.hash:null;};
 const route=value=>{
  const raw=String(value),logical=unpack(raw);let u=new NativeURL(logical||raw,base);
  if(!['http:','https:'].includes(u.protocol))return raw;
  if(u.origin===origin){
   if(u.pathname.startsWith(scope+'/__up/'))return u.href;
   u=new NativeURL(u.pathname+u.search+u.hash,base);
  }
  return SPB64.pack(origin+scope+'/p/'+u.protocol.slice(0,-1)+'/'+u.host+u.pathname+u.search+u.hash);
 };
 Object.defineProperty(g,'__SITEPORT_IMPORT_URL__',{configurable:true,value:(value,base)=>{
  const raw=String(value);if(!/^(?:[a-z][a-z0-9+.-]*:|\/|\.\.?\/)/i.test(raw))return raw;
  return route(new NativeURL(raw,base).href);
 }});
 // Selected module adapters must see the same logical source identity in
 // Window and Worker. Keep native WorkerLocation and protocol checks intact.
 const logicalWorkerLocation=new NativeURL(base);logicalWorkerLocation.searchParams.delete('__sp_worker_module');
 Object.defineProperty(g,'__SITEPORT_PAGE_LOCATION__',{configurable:true,value:logicalWorkerLocation});
 if(g.Request){const NativeRequest=g.Request;g.Request=new Proxy(NativeRequest,{construct(T,args,newTarget){if(typeof args[0]==='string'||args[0] instanceof NativeURL)args[0]=route(args[0]);return Reflect.construct(T,args,newTarget);}});}
 if(g.fetch){const native=g.fetch.bind(g),RequestType=g.Request;
  g.fetch=(input,init)=>{const raw=typeof input==='string'||input instanceof NativeURL?String(input):input.url;
   const headers=new Headers(init?.headers||(input instanceof RequestType?input.headers:undefined));
   const mapped=route(raw),transport=new NativeURL(mapped,realURL);
   if(transport.origin===origin&&unpack(mapped)){
    if(headers.has('Authorization')){headers.set('X-Up-Authorization',headers.get('Authorization'));headers.delete('Authorization');}
    headers.set('X-Up-Origin',new NativeURL(base).origin);
   }
   const source=input instanceof RequestType?(input.url===mapped?input:new RequestType(mapped,input)):mapped;
   return native(source,{...init,headers}).then(r=>siteportResponse(r,unpack));
  };
 }
 if(g.XMLHttpRequest){siteportXHRURL(XMLHttpRequest.prototype,unpack);const open=XMLHttpRequest.prototype.open,send=XMLHttpRequest.prototype.send,set=XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.open=function(method,url,...rest){this.__upWorkerURL=route(url);return open.call(this,method,this.__upWorkerURL,...rest);};
  XMLHttpRequest.prototype.setRequestHeader=function(k,v){return set.call(this,String(k).toLowerCase()==='authorization'&&unpack(this.__upWorkerURL)?'X-Up-Authorization':k,v);};
  XMLHttpRequest.prototype.send=function(body){if(unpack(this.__upWorkerURL))set.call(this,'X-Up-Origin',new NativeURL(base).origin);return send.call(this,body);};
 }
 if(g.importScripts){const native=g.importScripts.bind(g);g.importScripts=(...urls)=>native(...urls.map(route));}
 for(const name of ['Worker','SharedWorker']){if(!g[name])continue;const Native=g[name];g[name]=new Proxy(Native,{construct(T,args){args[0]=route(args[0]);if(args[1]?.type==='module'){const u=new URL(args[0],globalThis.location.href);if(['http:','https:'].includes(u.protocol)){u.searchParams.set('__sp_worker_module','1');args[0]=u.href;}}return Reflect.construct(T,args);}});}
 let resolvingWorkerURL=false;
 g.URL=new Proxy(NativeURL,{construct(T,args,newTarget){
  if(!resolvingWorkerURL&&args.length>1){resolvingWorkerURL=true;try{const logical=unpack(args[1]);if(logical&&!/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(String(args[0])))args=[SPB64.moduleURL(route(new NativeURL(String(args[0]),logical).href),new NativeURL(String(args[0]),logical).pathname.endsWith('/'))];}finally{resolvingWorkerURL=false;}}
  return Reflect.construct(T,args,newTarget);
 }});
})();
}else if(typeof window==='undefined'&&typeof ServiceWorkerGlobalScope!=='undefined'){
// A path-scoped nested worker. This is compatibility isolation, not an origin security boundary.
(()=>{
 'use strict';
 const g=globalThis,NativeURL=URL,realLocation=new NativeURL(SPB64.unpack(g.location.href)),realOrigin=realLocation.origin;
 const match=realLocation.pathname.match(/^(\/s\/[A-Za-z0-9_-]{20,80})\/p\/(https?)\/([^/]+)\/__cpa\.sw\.js$/);
 if(!match)throw Error('Unsupported nested worker path');
 const session=match[1],prefix=session+'/p/'+match[2]+'/'+match[3],virtualOrigin=match[2]+'://'+match[3];
 const unroute=value=>{try{const u=new NativeURL(SPB64.unpack(value),realLocation),m=u.origin===realOrigin&&u.pathname.match(/^\/s\/[A-Za-z0-9_-]{20,80}\/p\/(https?)\/([^/]+)(\/.*)?$/);return m?m[1]+'://'+m[2]+(m[3]||'/')+u.search+u.hash:u.href;}catch{return value;}};
 const virtualLocation=new NativeURL(unroute(realLocation.href));
 const route=value=>{const u=new NativeURL(SPB64.unpack(String(value)),virtualLocation);if(!['http:','https:'].includes(u.protocol))throw Error('Unsupported nested worker URL');if(u.origin===realOrigin&&(u.pathname.startsWith(session+'/p/')||u.pathname.startsWith(session+'/__up/')))return SPB64.pack(u.href);return SPB64.pack(realOrigin+session+'/p/'+u.protocol.slice(0,-1)+'/'+u.host+u.pathname+u.search+u.hash);};
 const nativeFetch=g.fetch.bind(g),nativeListen=g.addEventListener.bind(g);
 const requestURL=Object.getOwnPropertyDescriptor(Request.prototype,'url').get;
 const responseURL=Object.getOwnPropertyDescriptor(Response.prototype,'url').get;
 const clientURL=Object.getOwnPropertyDescriptor(Client.prototype,'url').get;
 const proxyRequest=r=>new Proxy(r,{get(t,k){if(k==='url')return unroute(requestURL.call(t));if(k==='referrer')return t.referrer?unroute(t.referrer):t.referrer;if(k==='clone')return ()=>proxyRequest(t.clone());const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;}});
 const virtualResponse=r=>{const raw=responseURL.call(r),clone=r.clone.bind(r);try{Object.defineProperty(r,'url',{configurable:true,get:()=>unroute(raw)});Object.defineProperty(r,'clone',{configurable:true,value:()=>virtualResponse(clone())});}catch{}return r;};
 Object.defineProperty(g,'location',{configurable:true,writable:true,value:virtualLocation});
 Object.defineProperty(g,'origin',{configurable:true,writable:true,value:virtualOrigin});
 // Do not expose unrelated management/other-site clients to the upstream worker.
 const nativeClients=g.clients,getClient=nativeClients.get.bind(nativeClients),matchAll=nativeClients.matchAll.bind(nativeClients);
 const belongs=c=>{try{const u=new NativeURL(SPB64.unpack(clientURL.call(c)));return u.origin===realOrigin&&u.pathname.startsWith(prefix+'/');}catch{return false;}};
 const wrapClient=c=>!c?c:new Proxy(c,{get(t,k){if(k==='url')return unroute(clientURL.call(t));if(k==='navigate')return u=>t.navigate(route(u)).then(wrapClient);const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;}});
 const clientsFacade={get:async id=>{const c=await getClient(id);return belongs(c)?wrapClient(c):undefined;},matchAll:async o=>(await matchAll(o)).filter(belongs).map(wrapClient),claim:nativeClients.claim.bind(nativeClients),openWindow:async u=>wrapClient(await nativeClients.openWindow(route(u)))};
 Object.defineProperty(g,'clients',{configurable:true,value:new Proxy(nativeClients,{get(t,k){if(k in clientsFacade)return clientsFacade[k];const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;}})});
 // Keep caches local to this session + upstream origin; never enumerate/delete SitePort's asset cache.
 const storage=g.caches,cachePrefix='siteport-nested:'+encodeURIComponent(prefix)+':';
 const storageFacade={open:n=>storage.open(cachePrefix+n),has:n=>storage.has(cachePrefix+n),delete:n=>storage.delete(cachePrefix+n),keys:async()=>(await storage.keys()).filter(n=>n.startsWith(cachePrefix)).map(n=>n.slice(cachePrefix.length)),match:async(r,o={})=>{if(o.cacheName!==undefined)return storage.match(r,{...o,cacheName:cachePrefix+o.cacheName});for(const n of await storageFacade.keys()){const c=await storageFacade.open(n),v=await c.match(r,o);if(v)return v;}}};
 Object.defineProperty(g,'caches',{configurable:true,value:storageFacade});
 try{Object.defineProperty(g.registration,'scope',{configurable:true,value:virtualOrigin+'/'});}catch{}
 g.fetch=async(input,init)=>{
  const url=route(typeof input==='string'||input instanceof NativeURL?input:input.url);
  const config=input instanceof Request?{method:input.method,headers:input.headers,body:['GET','HEAD'].includes(input.method)?undefined:await input.clone().arrayBuffer(),redirect:input.redirect,credentials:input.credentials}:{};
  return virtualResponse(await nativeFetch(url,{...config,...init}));
 };
 g.addEventListener=(type,handler,...rest)=>nativeListen(type,function(event){
  if(type!=='fetch')return typeof handler==='function'?handler.call(this,event):handler.handleEvent(event);
  const transportURL=new NativeURL(SPB64.unpack(requestURL.call(event.request)));
  // A controlled Croxy page can create about:blank frames or blob workers.
  // Their external resource requests must also reach Croxy's fetch handler;
  // only unrelated local management/other-site paths are left untouched.
  if(transportURL.origin===realOrigin&&!transportURL.pathname.startsWith(prefix+'/'))return;
  if(!['http:','https:'].includes(transportURL.protocol))return;
  const request=proxyRequest(event.request),wrapped=new Proxy(event,{get(t,k){if(k==='request')return request;const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;}});
  return typeof handler==='function'?handler.call(this,wrapped):handler.handleEvent(wrapped);
 },...rest);
})();

}else{
(()=>{
'use strict';
const URL=window.URL; // internal routing always uses native URL semantics
const SPB64=window.SPB64; // later diagnostic scripts must not replace this closure's wire codec
const cfg=window.__UP_CONFIG__||{},initial=cfg.url;if(!initial)return;
// Report actual browser clipboard denial without modifying text, permissions,
// return values or GitHub's handler. Never claim a successful fallback copy.
if(new URL(initial).hostname==='github.com'&&navigator.clipboard){for(const name of ['write','writeText']){const native=navigator.clipboard[name];if(typeof native!=='function')continue;try{navigator.clipboard[name]=function(...args){return Reflect.apply(native,this,args).catch(error=>{if(error?.name==='NotAllowedError')try{parent.postMessage({kind:'siteport-clipboard-denied'},location.origin);}catch{}throw error;});};}catch{}}}

// A trusted first interaction closes the initial-response cohort. This only
// informs our browser-local collector; it neither cancels nor rewrites input.
const codeSignal=kind=>{try{navigator.serviceWorker?.controller?.postMessage({type:'siteport-code:'+kind});}catch{}};
for(const kind of ['pointerdown','keydown'])document.addEventListener(kind,e=>{if(e.isTrusted)codeSignal('interaction');},{capture:true,once:true});
window.addEventListener('load',()=>codeSignal('frame-loaded'),{once:true});
// Only active captures need Resource Timing notifications. Batch them and
// de-duplicate URLs; the network capture itself still records every response.
try{const worker=navigator.serviceWorker?.controller;if(worker){
 const channel=new MessageChannel();let handshake=setTimeout(()=>channel.port1.close(),5000);
 channel.port1.onmessage=e=>{clearTimeout(handshake);channel.port1.close();if(!e.data?.active)return;
  const pending=new Map(),reported=new Set();let timer;
  const flush=()=>{timer=null;if(pending.size){worker.postMessage({type:'siteport-code:resources',urls:[...pending.values()]});pending.clear();}};
  const observer=new PerformanceObserver(list=>{for(const entry of list.getEntries()){if(entry.entryType!=='resource'||reported.has(entry.name))continue;reported.add(entry.name);pending.set(entry.name,{url:entry.name,type:entry.initiatorType});}if(pending.size&&!timer)timer=setTimeout(flush,200);});
  const close=()=>{observer.disconnect();clearTimeout(timer);pending.clear();};
  observer.observe({type:'resource',buffered:true});navigator.serviceWorker.addEventListener('message',event=>{if(event.data?.type==='siteport-code:closed')close();});setTimeout(close,30*60*1000);
 };worker.postMessage({type:'siteport-code:observe'},[channel.port2]);
}}catch{}


const origin=location.origin,scope=cfg.session?'/s/'+cfg.session:'';
const strip=p=>p.replace(/^\/s\/[A-Za-z0-9_-]{20,80}(?=\/)/,'');
const unroute=value=>{try{const u=new URL(SPB64.unpack(String(value)),location.href),p=strip(u.pathname);if(u.origin===origin){const m=p.match(/^\/p\/(https?)\/([^/]+)(\/.*)?$/);if(m)return m[1]+'://'+m[2]+(m[3]||'/')+u.search+u.hash;}}catch{}return null;};
let page=unroute(location.href)||initial;
function route(value,ws=false){
 try{
  let raw=String(value);if(raw.startsWith('#'))return raw;
  if(SPB64.unpack(raw)!==raw)return SPB64.pack(SPB64.unpack(raw));
  // Internal control traffic is not destination content. Classify it before
  // resolving relative URLs against Croxy's virtual destination origin.
  if(scope&&raw.startsWith(scope+'/__up/'))return origin+raw;
  try{const n=new URL(raw,location.href);if(n.origin===origin&&new RegExp('^/[A-Za-z0-9_-]+/bg/'+cfg.session+'$').test(n.pathname))return n.href;}catch{}
  try{const control=new URL(raw,location.href);if(control.origin===origin&&control.pathname.startsWith(scope+'/__up/'))return control.href;}catch{}
  // Once inside a Croxy destination, preserve the second proxy hop. Do not
  // turn its ordinary destination links/APIs into direct SitePort requests.
  if(cfg.croxyBridge&&!ws){try{
   const gateway=new URL(page),token=gateway.searchParams.get('__cpo');
   if(token&&token!=='1'){
    const targetOrigin=new URL(atob(token)).origin;
    if(['http:','https:'].includes(new URL(targetOrigin).protocol)){
     const decoded=unroute(raw),base=new URL(gateway.href);base.searchParams.delete('__cpo');base.protocol=new URL(targetOrigin).protocol;base.host=new URL(targetOrigin).host;
     let candidate=new URL(decoded||raw,base);
     // Native Request('/api') resolves against the browser's real origin before
     // Croxy can virtualize it. Repair that one internal-origin token.
     if(candidate.origin===gateway.origin&&candidate.searchParams.has('__cpo')){
      try{if(new URL(atob(candidate.searchParams.get('__cpo'))).origin===origin){candidate.searchParams.delete('__cpo');candidate=new URL(candidate.pathname+candidate.search+candidate.hash,targetOrigin);}}catch{}
     }
     const localControl=candidate.origin===origin&&(candidate.pathname.startsWith(scope+'/__up/')||candidate.pathname.startsWith('/__up/'));
     const gatewayControl=candidate.origin===gateway.origin&&/^\/__(?:cpa[.]|cpi[.]|cp2[.])/.test(candidate.pathname);
     if(!localControl&&!gatewayControl&&['http:','https:'].includes(candidate.protocol)){
      if(candidate.origin===origin&&!decoded)candidate=new URL(candidate.pathname+candidate.search+candidate.hash,targetOrigin);
      if(!(candidate.origin===gateway.origin&&candidate.searchParams.has('__cpo'))){
       if(candidate.origin===gateway.origin)candidate=new URL(candidate.pathname+candidate.search+candidate.hash,targetOrigin);
       const upstream=new URL(candidate.pathname+candidate.search+candidate.hash,gateway.origin);upstream.searchParams.set('__cpo',btoa(candidate.origin).replace(/=+$/,''));candidate=upstream;
      }
      raw=candidate.href;
     }
    }
   }
  }catch{}}

  const protocol=ws?(location.protocol==='https:'?'wss:':'ws:'):location.protocol;
  if(scope&&raw.startsWith(scope+'/'))return SPB64.pack(protocol+'//'+location.host+raw);
  if(raw.startsWith('/__up/')||raw.startsWith('/p/'))return SPB64.pack(protocol+'//'+location.host+scope+raw);
  let u=new URL(raw,page);
  if(!['http:','https:','ws:','wss:'].includes(u.protocol))return raw;
  if(u.host===location.host){
   if(scope&&u.pathname.startsWith(scope+'/'))return SPB64.pack(protocol+'//'+location.host+u.pathname+u.search+u.hash);
   if(u.pathname.startsWith('/__up/')||u.pathname.startsWith('/p/'))return SPB64.pack(protocol+'//'+location.host+scope+u.pathname+u.search+u.hash);
   const b=new URL(page);u=new URL(u.pathname+u.search+u.hash,b.origin);
  }
  if(!cfg.croxyBridge&&['google.com','www.google.com','google.co.jp','www.google.co.jp'].includes(u.hostname)&&u.pathname==='/url'){
   const target=u.searchParams.get('url')||u.searchParams.get('q');
   if(target){try{const dest=new URL(target);if(['http:','https:'].includes(dest.protocol)&&!dest.username&&!dest.password)u=dest;}catch{}}
  }
  const scheme=['https:','wss:'].includes(u.protocol)?'https':'http';
  return SPB64.pack(protocol+'//'+location.host+scope+'/p/'+scheme+'/'+u.host+(u.pathname||'/')+u.search+u.hash);
 }catch{return String(value);}
}
// Explicit module adapters use this only at the native import boundary.
Object.defineProperty(window,'__SITEPORT_ROUTE_IMPORT__',{configurable:true,value:route});
// Computed import specifiers are communication destinations, not arbitrary
// application strings. Keep bare names for the browser's import map resolver.
Object.defineProperty(window,'__SITEPORT_IMPORT_URL__',{configurable:true,value:(value,base)=>{
 const raw=String(value);if(!/^(?:[a-z][a-z0-9+.-]*:|\/|\.\.?\/)/i.test(raw))return raw;
 return route(new URL(raw,base).href);
}});

// Native module code may resolve computed imports with new URL(name,
// import.meta.url). The final Base64 token is a file component, not an
// upstream directory: native resolution alone would discard that token.
// Repair only relative references with a recognized transport base. Keep
// absolute URLs, ordinary bases and Croxy's own virtualization untouched.
if(!cfg.croxyBridge){
 const NativeURL=window.URL;let resolvingModuleURL=false;
 window.URL=new Proxy(NativeURL,{construct(Target,args,newTarget){
  if(cfg.urlIdentity&&!resolvingModuleURL&&args.length){
   resolvingModuleURL=true;
   try{
    const decode=value=>{const raw=String(value);return /\/(?:[A-Za-z0-9_-]+\/cA\/|s\/[^/]+\/p\/)/.test(raw)?unroute(raw):null;};
    const target=decode(args[0]),base=args.length>1&&args[1]!==undefined?decode(args[1]):null;
    if(target||base)return Reflect.construct(Target,[target||args[0],...(args.length>1?[base||args[1]]:[])],newTarget);
   }finally{resolvingModuleURL=false;}
  }
  if(!resolvingModuleURL&&args.length>1&&args[1]!==undefined){
   const base=String(args[1]);
   if(base.includes('/cA/')||/\/s\/[^/]+\/p\//.test(base)){
    resolvingModuleURL=true;
    try{
     const logicalBase=unroute(base),raw=String(args[0]);
     if(logicalBase&&!/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(raw)&&!/^\/(?:[A-Za-z0-9_-]+\/cA\/|s\/[^/]+\/p\/)/.test(raw)){
      const resolved=new NativeURL(raw,logicalBase);
      if(['http:','https:'].includes(resolved.protocol))return Reflect.construct(Target,[SPB64.moduleURL(route(resolved.href),resolved.pathname.endsWith('/')&&!resolved.search&&!resolved.hash)],newTarget);
     }
    }finally{resolvingModuleURL=false;}
   }
  }
  return Reflect.construct(Target,args,newTarget);
 }});
}
// Document identity is an application-facing value, not a transport address.
// Apply this for every ordinary upstream, including Unity's wasm->JS bridge;
// a per-game bundle rewrite cannot reach those native Document.URL reads.
// Croxy owns its destination virtualization and must remain minimally relayed.
if(!cfg.croxyBridge){
 for(const key of ['URL','documentURI']){
  const d=Object.getOwnPropertyDescriptor(Document.prototype,key);
  if(d?.get&&d.configurable)Object.defineProperty(Document.prototype,key,{...d,get(){
   const raw=d.get.call(this);return unroute(raw)||(this===document?page:raw);
  }});
 }
}
// Logical location/window for selected Poki client bundles. The actual
// browser Location and all browser-facing URLs remain encoded and same-origin.
const logicalLocation=new Proxy({}, {get(t,k){
 const u=new URL(page);if(k==='assign')return v=>location.assign(route(v));if(k==='replace')return v=>location.replace(route(v));if(k==='reload')return ()=>location.reload();if(k===Symbol.toPrimitive||k==='toString'||k==='valueOf')return ()=>page;return u[k];
},set(t,k,v){if(k==='href'){location.assign(route(v));return true;}const u=new URL(page);u[k]=v;location.assign(route(u.href));return true;},
// Libraries copy Location properties with `key in location` or Object.keys.
// Reads alone are insufficient: an empty facade silently loses its origin.
has(t,k){return k in location;},ownKeys(){return Reflect.ownKeys(location);},
getOwnPropertyDescriptor(t,k){const d=Reflect.getOwnPropertyDescriptor(location,k);return d?{configurable:true,enumerable:d.enumerable,writable:true,value:logicalLocation[k]}:undefined;}});
Object.defineProperty(window,'__SITEPORT_PAGE_LOCATION__',{configurable:true,value:logicalLocation});
const boundPageMethods=new WeakMap();
function pageMethod(value,receiver,key){
 // Error/reporting SDKs wrap native methods in ordinary functions with a
 // .prototype. That does not make addEventListener a constructor: retain its
 // real Window/Document receiver through those wrappers too.
 if(typeof value!=='function')return value;
 // SDKs may rename/wrap Date (and other constructor globals). The property
 // name, unlike function.name, remains stable; binding drops Date.now/UTC.
 if(receiver===window&&typeof key==='string'&&/^[A-Z]/.test(key))return value;
 // Property-assigned anonymous classes can have an empty name. Binding them
 // removes .prototype and breaks `class Child extends self.Base`. Class
 // prototype descriptors are non-writable (also through transparent proxies).
 // Keep class/constructor identity; ordinary SDK-wrapped DOM methods still
 // need the real receiver and must continue to use native bind below.
 const prototype=Object.getOwnPropertyDescriptor(value,'prototype');
 if(prototype&&(!prototype.writable||/^[A-Z]/.test(value.name)))return value;
 let m=boundPageMethods.get(receiver);if(!m){m=new WeakMap();boundPageMethods.set(receiver,m);}
 // A native bound function also preserves postMessage's incumbent caller
 // realm. A JavaScript apply trap here would change the apparent sender.
 if(!m.has(value))m.set(value,value.bind(receiver));return m.get(value);
}
function pageAncestor(top=false){let w=window;try{while(w.parent!==w&&w.parent.__SITEPORT_PAGE_WINDOW__){w=w.parent;if(!top)break;}}catch{}return w.__SITEPORT_PAGE_WINDOW__||logicalWindow;}
let logicalWindow;
const logicalDocument=new Proxy({}, {get(t,k){
 if(k==='location')return logicalLocation;if(k==='defaultView')return logicalWindow;
 if(k==='URL'||k==='documentURI'||k==='baseURI')return page;
 if(k==='domain')return new URL(page).hostname;
 if(k==='referrer'){const raw=document.referrer,decoded=unroute(raw);if(decoded)return decoded;try{const p=window.parent;if(p!==window&&p.__SITEPORT_PAGE_LOCATION__)return p.__SITEPORT_PAGE_LOCATION__.href;}catch{}return raw;}
 return pageMethod(Reflect.get(document,k,document),document);
},set(t,k,v){if(k==='location'){location.assign(route(v));return true;}return Reflect.set(document,k,v,document);},has(t,k){return k in document;},ownKeys(){return Reflect.ownKeys(document);},getOwnPropertyDescriptor(t,k){const d=Reflect.getOwnPropertyDescriptor(document,k);return d?{configurable:true,enumerable:d.enumerable,writable:true,value:logicalDocument[k]}:undefined;},getPrototypeOf(){return Reflect.getPrototypeOf(document);}});
// Dynamic Function('return this') is another common global lookup. Preserve
// its code and call semantics, but return the same virtual global facade.
const wrapPageFunction=fn=>new Proxy(fn,{apply(target,receiver,args){const result=Reflect.apply(target,receiver,args);return result===window?logicalWindow:result===document?logicalDocument:result;}});
const pageFunction=new Proxy(Function,{apply(target,receiver,args){return wrapPageFunction(Reflect.apply(target,receiver,args));},construct(target,args){return wrapPageFunction(Reflect.construct(target,args));}});
logicalWindow=new Proxy({}, {get(t,k){
 // defineProperty may create a frozen global (Monaco's vscodeWindowId).
 // Such properties must exist on this Proxy's actual target, and every
 // reflection/read trap must honor them to satisfy native Proxy invariants.
 const own=Reflect.getOwnPropertyDescriptor(t,k);
 if(own&&!own.configurable&&('value' in own?!own.writable:own.get===undefined))return 'value' in own?own.value:undefined;
 if(['window','self','globalThis'].includes(k))return logicalWindow;
 if(k==='location')return logicalLocation;if(k==='document')return logicalDocument;if(k==='Function')return pageFunction;
 if(k==='parent')return pageAncestor();if(k==='top')return pageAncestor(true);
 if(k==='origin')return new URL(page).origin;
 return pageMethod(Reflect.get(window,k,window),window,k);
},set(t,k,v){if(k==='location'){location.assign(route(v));return true;}if(Reflect.getOwnPropertyDescriptor(t,k)&&!Reflect.set(t,k,v,t))return false;return Reflect.set(window,k,v,window);},has(t,k){return k in t||k in window;},ownKeys(t){return [...new Set([...Reflect.ownKeys(window),...Reflect.ownKeys(t)])];},getOwnPropertyDescriptor(t,k){const own=Reflect.getOwnPropertyDescriptor(t,k);if(own){const current=Reflect.getOwnPropertyDescriptor(window,k);if(current)Reflect.defineProperty(t,k,current);return Reflect.getOwnPropertyDescriptor(t,k);}const d=Reflect.getOwnPropertyDescriptor(window,k);return d?{configurable:true,enumerable:d.enumerable,writable:true,value:logicalWindow[k]}:undefined;},defineProperty(t,k,d){
 // Mirror real globals for unaliased scripts, then retain the completed
 // descriptor on the target: a successful non-configurable definition may
 // never be reported only on some other object.
 if(!Reflect.defineProperty(window,k,d))return false;
 const complete=Reflect.getOwnPropertyDescriptor(window,k);
 return complete.configurable||Reflect.defineProperty(t,k,complete);
},deleteProperty(t,k){if(!Reflect.deleteProperty(window,k))return false;return Reflect.deleteProperty(t,k);},getPrototypeOf(){return Reflect.getPrototypeOf(window);}});
Object.defineProperty(window,'__SITEPORT_PAGE_WINDOW__',{configurable:true,value:logicalWindow});
// URL-only adapters sometimes obtain their Window through document.defaultView.
// Keep a native Document and all ordinary globals; only this explicit read
// boundary gets a location facade. No page-wide Window/Function replacement.
const urlWindow=new Proxy({}, {get(t,k){
 if(k==='location')return logicalLocation;
 return pageMethod(Reflect.get(window,k,window),window,k);
},set(t,k,v){if(k==='location'){location.assign(route(v));return true;}return Reflect.set(window,k,v,window);}});
Object.defineProperty(window,'__SITEPORT_URL_WINDOW__',{configurable:true,value:urlWindow});

// Resolve Request's relative URL at construction, before the native browser
// can resolve it against an opaque encoded script/page path. Keep native
// Request objects, clone/body semantics and subclass newTarget unchanged.
// Croxy owns its Request virtualization; do not introduce a second layer.
if(!cfg.croxyBridge&&window.Request){
 const NativeRequest=window.Request;
 window.Request=new Proxy(NativeRequest,{construct(Target,args,newTarget){
  if(typeof args[0]==='string'||args[0] instanceof URL)args[0]=route(args[0]);
  return Reflect.construct(Target,args,newTarget);
 }});
}
const nativeFetch=window.fetch.bind(window);
// Keep SitePort's own log/control channel outside both sets of site hooks.
// This is not a security boundary; it only avoids recursive proxying/logging.
try{Object.defineProperty(window,'__SITEPORT_NATIVE_TRANSPORT__',{value:{session:cfg.session,origin,fetch:nativeFetch,beacon:navigator.sendBeacon?.bind(navigator)},configurable:false});}catch{}
window.fetch=function(input,init){
 const raw=typeof input==='string'||input instanceof URL?String(input):input.url;
 const u=route(raw);const h=new Headers(init?.headers||(input instanceof Request?input.headers:undefined));
 if(new URL(u,location.href).origin===origin&&cfg.session)h.set('X-Up-Session',cfg.session);
 if(new URL(u,location.href).origin===origin&&!u.includes('/__up/')){
  if(h.has('Authorization')){h.set('X-Up-Authorization',h.get('Authorization'));h.delete('Authorization');}
  h.set('X-Up-Origin',new URL(page).origin);
 }
 const source=input instanceof Request?(u!==input.url?new Request(u,input):input):u;
 return nativeFetch(source,{...init,headers:h}).then(r=>siteportResponse(r,unroute));
};
siteportXHRURL(XMLHttpRequest.prototype,unroute);
const open=XMLHttpRequest.prototype.open,set=XMLHttpRequest.prototype.setRequestHeader,send=XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.open=function(m,u,...rest){this.__upURL=route(u);return open.call(this,m,this.__upURL,...rest);};
XMLHttpRequest.prototype.setRequestHeader=function(k,v){return set.call(this,k.toLowerCase()==='authorization'?'X-Up-Authorization':k,v);};
XMLHttpRequest.prototype.send=function(...args){if(this.__upURL&&!this.__upURL.includes('/__up/'))set.call(this,'X-Up-Origin',new URL(page).origin);return send.apply(this,args);};
const notify=(kind,url,more={})=>window.dispatchEvent(new CustomEvent('minefun-diagnostic',{detail:{kind,url,...more}}));
if(window.WebSocket){const Native=window.WebSocket;window.WebSocket=new Proxy(Native,{construct(Target,args){
 args[0]=route(args[0],true);
 // Native WebSocket exposes neither custom request headers nor a Referer.
 // Carry the original source origin as transport metadata, not as part of
 // the upstream URL/query or Sec-WebSocket-Protocol. Croxy owns its own layer.
 if(!cfg.croxyBridge){const u=new URL(args[0],location.href);if(u.host===location.host&&/\/[A-Za-z0-9_-]+\/cA\/[A-Za-z0-9_-]{20,80}\/(?:mD\/[A-Za-z0-9_-]+\/)?dQ\//.test(u.pathname)){
  u.searchParams.set('__sp_ws_source',SPB64.enc(new URL(page).origin));args[0]=u.href;
 }}
 const sock=Reflect.construct(Target,args),u=args[0];notify('ws-connect',u);sock.addEventListener('open',()=>notify('ws-open',u));sock.addEventListener('error',()=>notify('ws-error',u));sock.addEventListener('close',e=>notify('ws-close',u,{status:e.code,message:e.reason.slice(0,250)}));return sock;
}});}
if(window.EventSource){const Native=window.EventSource;window.EventSource=new Proxy(Native,{construct(T,args){args[0]=route(args[0]);return Reflect.construct(T,args);}});}
for(const name of ['Worker','SharedWorker']){if(!window[name])continue;const Native=window[name];window[name]=new Proxy(Native,{construct(T,args){args[0]=route(args[0]);if(args[1]?.type==='module'){const u=new URL(args[0],globalThis.location.href);if(['http:','https:'].includes(u.protocol)){u.searchParams.set('__sp_worker_module','1');args[0]=u.href;}}return Reflect.construct(T,args);}});}
const beacon=navigator.sendBeacon?.bind(navigator);if(beacon)navigator.sendBeacon=(u,b)=>beacon(route(u),b);
const winOpen=window.open.bind(window);window.open=(u,...rest)=>winOpen(u?route(u):u,...rest);
const urlAttrs=new Set(['src','href','action','poster','formaction','background']);
const attr=Element.prototype.setAttribute,removeAttr=Element.prototype.removeAttribute;
// Expose the gateway URL, not SitePort's transport path, to Croxy's own DOM
// virtualization. Otherwise it tries to proxy the local management origin.
if(cfg.croxyTransport==='minimal-v1'){
 const getAttribute=Element.prototype.getAttribute;
 Element.prototype.getAttribute=function(k){const v=getAttribute.call(this,k);if(v!==null&&String(k).toLowerCase()==='nonce'&&typeof this.nonce==='string')return this.nonce;return v!==null&&!v.startsWith('#')&&urlAttrs.has(String(k).toLowerCase())?(unroute(v)||v):v;};
}
// Dynamic CSS and responsive image properties bypass setAttribute/src hooks.
// Route only CSS URL tokens. Quoted content and comments are application data.
const cssTransport=value=>{
 if(typeof value!=='string'||!/(?:url\(|@import\b)/i.test(value))return value;
 const text=value,n=text.length,edits=[];let i=0;
 const comment=j=>{const end=text.indexOf('*/',j+2);return end<0?n:end+2;};
 const space=start=>{let j=start;while(j<n){if(/\s/.test(text[j]))j++;else if(text.startsWith('/*',j))j=comment(j);else break;}return j;};
 const quoted=start=>{const q=text[start];let j=start+1;while(j<n){if(text[j]==='\\')j+=2;else if(text[j]===q)return j+1;else if(/[\n\r\f]/.test(text[j]))return null;else j++;}return null;};
 const decode=raw=>raw.replace(/\\([0-9a-f]{1,6})(?:\r\n|[ \t\r\n\f])?|\\(\r\n|[\n\r\f])|\\([^\n\r\f])/gi,(all,hex,newline,char)=>{if(hex){const p=parseInt(hex,16);return p>0&&p<=0x10ffff&&!(p>=0xd800&&p<=0xdfff)?String.fromCodePoint(p):'\ufffd';}return newline!==undefined?'':char;});
 const change=(a,b,raw)=>{const decoded=decode(raw);if(!decoded)return;const mapped=route(decoded);if(mapped!==decoded)edits.push([a,b,(text[a]==='\"'||text[a]==="'"||/[\s'"()\\]/.test(mapped))?JSON.stringify(mapped):mapped]);};
 while(i<n){
  if(text.startsWith('/*',i)){i=comment(i);continue;}
  if(text[i]==='"'||text[i]==="'"){i=quoted(i)??n;continue;}
  if(text.slice(i,i+7).toLowerCase()==='@import'&&(i+7===n||!/[\w-]/.test(text[i+7]))){
   const a=space(i+7);if(a<n&&(text[a]==='"'||text[a]==="'")){const end=quoted(a);if(end!==null){change(a,end,text.slice(a+1,end-1));i=end;continue;}}
  }
  if(text.slice(i,i+4).toLowerCase()==='url('&&(i===0||!/[\w\\-]/.test(text[i-1]))){
   const a=space(i+4);
   if(a<n&&(text[a]==='"'||text[a]==="'")){
    const end=quoted(a),close=end===null?n:space(end);
    if(close<n&&text[close]===')'){change(a,end,text.slice(a+1,end-1));i=close+1;continue;}
   }else{
    let end=a;while(end<n&&text[end]!==')'){end+=text[end]==='\\'?2:1;}
    if(end<n){let b=end;while(b>a&&/\s/.test(text[b-1]))b--;const raw=text.slice(a,b);
     if(!/(?<!\\)[\s'"(]/.test(raw))change(a,b,raw);i=end+1;continue;}
   }
  }
  i++;
 }
 let output=text;for(let j=edits.length-1;j>=0;j--){const [a,b,mapped]=edits[j];output=output.slice(0,a)+mapped+output.slice(b);}return output;
};
// FontFace loads source URLs without Element/CSSStyleDeclaration setters.
if(window.FontFace){const NativeFontFace=window.FontFace;window.FontFace=new Proxy(NativeFontFace,{construct(target,args,newTarget){const [family,source,...rest]=args;return Reflect.construct(target,[family,typeof source==='string'?cssTransport(source):source,...rest],newTarget);}});}
const srcsetTransport=value=>{
 const raw=String(value);const out=[];let i=0;
 while(i<raw.length){while(i<raw.length&&(/[\s,]/.test(raw[i])))i++;let start=i;while(i<raw.length&&!/\s/.test(raw[i]))i++;let u=raw.slice(start,i),d='';if(!u)break;if(u.endsWith(','))u=u.replace(/,+$/,'');else{while(i<raw.length&&/\s/.test(raw[i]))i++;start=i;while(i<raw.length&&raw[i]!==',')i++;d=raw.slice(start,i).trim();i++;}out.push(route(u)+(d?' '+d:''));}
 return out.join(', ');
};
for(const C of [HTMLImageElement,HTMLSourceElement]){
 const d=Object.getOwnPropertyDescriptor(C.prototype,'srcset');if(d?.set&&d.configurable)Object.defineProperty(C.prototype,'srcset',{...d,set(v){return d.set.call(this,srcsetTransport(v));}});
}
for(const key of Object.getOwnPropertyNames(CSSStyleDeclaration.prototype)){
 const d=Object.getOwnPropertyDescriptor(CSSStyleDeclaration.prototype,key);if(d?.set&&d.configurable)Object.defineProperty(CSSStyleDeclaration.prototype,key,{...d,set(v){return d.set.call(this,cssTransport(v));}});
}
const cssSet=CSSStyleDeclaration.prototype.setProperty;
CSSStyleDeclaration.prototype.setProperty=function(k,v,...rest){return cssSet.call(this,k,cssTransport(v),...rest);};
for(const key of ['insertRule','replace','replaceSync']){
 const fn=CSSStyleSheet.prototype[key];if(fn)CSSStyleSheet.prototype[key]=function(v,...rest){return fn.call(this,cssTransport(v),...rest);};
}
// Blink exposes most named CSS properties directly on style instances.
// Preserve native receiver branding while routing their assigned URL values.
const styleFacades=new WeakMap();
for(const name of ['HTMLElement','SVGElement','CSSStyleRule','CSSKeyframeRule','CSSPageRule']){
 const C=window[name],d=C&&Object.getOwnPropertyDescriptor(C.prototype,'style');if(!d?.get||!d.configurable)continue;
 Object.defineProperty(C.prototype,'style',{...d,get(){const native=d.get.call(this);let facade=styleFacades.get(native);if(!facade){facade=new Proxy(native,{get(t,k){const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;},set(t,k,v){return Reflect.set(t,k,cssTransport(v),t);}});styleFacades.set(native,facade);}return facade;},...(d.set?{set(v){return d.set.call(this,cssTransport(v));}}:{})});
}
// CSS loaders append text nodes or set style.textContent, bypassing HTML
// setters. Rewrite before insertion so the browser never resolves asset paths
// against the opaque encoded document URL.
const textContentDescriptor=Object.getOwnPropertyDescriptor(Node.prototype,'textContent');
if(textContentDescriptor?.set&&textContentDescriptor.configurable)Object.defineProperty(Node.prototype,'textContent',{...textContentDescriptor,set(v){return textContentDescriptor.set.call(this,this.localName==='style'?cssTransport(v):v);}});
for(const key of ['appendChild','insertBefore','replaceChild']){
 const native=Node.prototype[key];Node.prototype[key]=function(node,...rest){
  if(this.localName==='style'&&node?.nodeType===3)node.data=cssTransport(node.data);
  if(node?.localName==='style')textContentDescriptor.set.call(node,cssTransport(textContentDescriptor.get.call(node)));
  return native.call(this,node,...rest);
 };
}
// Parse markup in an inert template before insertion, so images created by
// SDK innerHTML/insertAdjacentHTML do not start an unproxied request first.
const inner=Object.getOwnPropertyDescriptor(Element.prototype,'innerHTML');
function htmlTransport(value){
 if(typeof value!=='string'||!/(?:src|href|srcset|style|poster|action|background)\s*=|<style\b/i.test(value))return value;
 const template=document.createElement('template');inner.set.call(template,value);
 for(const node of template.content.querySelectorAll('*')){
  for(const a of [...node.attributes]){const key=a.name.toLowerCase();if(urlAttrs.has(key))attr.call(node,a.name,route(a.value));else if(['srcset','imagesrcset'].includes(key))attr.call(node,a.name,srcsetTransport(a.value));else if(key==='style')attr.call(node,a.name,cssTransport(a.value));}
  if(node.localName==='style')node.textContent=cssTransport(node.textContent);
 }
 return inner.get.call(template);
}
for(const [proto,key] of [[Element.prototype,'innerHTML'],[Element.prototype,'outerHTML'],[ShadowRoot.prototype,'innerHTML']]){
 const d=Object.getOwnPropertyDescriptor(proto,key);if(d?.set&&d.configurable)Object.defineProperty(proto,key,{...d,set(v){return d.set.call(this,this.localName==='style'?cssTransport(v):this.namespaceURI&&this.namespaceURI!=='http://www.w3.org/1999/xhtml'?v:htmlTransport(v));}});
}
const adjacent=Element.prototype.insertAdjacentHTML;
Element.prototype.insertAdjacentHTML=function(where,value){return adjacent.call(this,where,this.namespaceURI==='http://www.w3.org/1999/xhtml'?htmlTransport(value):value);};
// Third-party SDKs sometimes obtain pristine fetch/document.write methods
// from a same-origin about:blank iframe. Keep that channel on this transport.
const inheritedWindows=new WeakSet();
function inheritTransport(w){try{
 if(!w||w===window||inheritedWindows.has(w)||!['about:blank','about:srcdoc'].includes(w.location.href)||w.__UP_CONFIG__)return;
 inheritedWindows.add(w);const fetch=w.fetch.bind(w),Request=w.Request,Headers=w.Headers;
 // A borrowed about:blank History method can be bound to the parent History
 // (YouTube and other SDKs do this). Route that call through the parent's
 // boundary instead of letting its path update trigger a document reload.
 for(const name of ['pushState','replaceState']){
  const d=Object.getOwnPropertyDescriptor(w.History.prototype,name),native=d?.value;if(!native)continue;
  Object.defineProperty(w.History.prototype,name,{...d,value:function(state,title,url){
   if(this===history)return Reflect.apply(History.prototype[name],this,arguments);
   if(this!==w.history)return Reflect.apply(native,this,arguments);
   return Reflect.apply(native,this,[state,title,url==null?url:route(url)]);
  }});
 }

 w.fetch=function(input,init){const raw=typeof input==='string'||input instanceof URL?String(input):input.url,mapped=route(raw),headers=new Headers(init?.headers||(input instanceof Request?input.headers:undefined));
  if(unroute(mapped)){
   if(headers.has('Authorization')){headers.set('X-Up-Authorization',headers.get('Authorization'));headers.delete('Authorization');}
   headers.set('X-Up-Origin',new URL(page).origin);
  }
  const source=input instanceof Request?new Request(mapped,input):mapped;return fetch(source,{...init,headers}).then(r=>siteportResponse(r,unroute));
 };
 if(w.XMLHttpRequest){
  const proto=w.XMLHttpRequest.prototype,open=proto.open,set=proto.setRequestHeader,send=proto.send;
  siteportXHRURL(proto,unroute);
  proto.open=function(method,url,...rest){this.__upInheritedURL=route(url);return open.call(this,method,this.__upInheritedURL,...rest);};
  proto.setRequestHeader=function(k,v){return set.call(this,String(k).toLowerCase()==='authorization'&&unroute(this.__upInheritedURL)?'X-Up-Authorization':k,v);};
  proto.send=function(body){if(unroute(this.__upInheritedURL))set.call(this,'X-Up-Origin',new URL(page).origin);return send.call(this,body);};
 }
 for(const key of ['write','writeln']){const native=w.document[key].bind(w.document);w.document[key]=(...parts)=>native(htmlTransport(parts.join('')));}
}catch{}}
for(const key of ['contentWindow','contentDocument']){
 const d=Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype,key);if(d?.get&&d.configurable)Object.defineProperty(HTMLIFrameElement.prototype,key,{...d,get(){const value=d.get.call(this);inheritTransport(key==='contentWindow'?value:value?.defaultView);return value;}});
}
for(const key of ['write','writeln']){
 const native=Document.prototype[key];Document.prototype[key]=function(...parts){return native.call(this,htmlTransport(parts.join('')));};
}
const frameAllow="fullscreen *; autoplay *; gamepad *; clipboard-write 'self'";
function relaxFrame(frame){
 if(cfg.croxyTransport==='minimal-v1')return; // Croxy owns its nested-frame policy.
 for(const key of ['sandbox','csp','credentialless'])if(frame.hasAttribute(key))removeAttr.call(frame,key);
 if(frame.getAttribute('allow')!==frameAllow)attr.call(frame,'allow',frameAllow);
 if(!frame.hasAttribute('allowfullscreen'))attr.call(frame,'allowfullscreen','');
}
Element.prototype.setAttribute=function(k,v){
 const key=String(k).toLowerCase();
 if(this.localName==='iframe'){
  if(cfg.croxyTransport!=='minimal-v1'){
   if(['sandbox','csp','credentialless'].includes(key)){removeAttr.call(this,key);return;}
   if(key==='allow')v=frameAllow;
  }
 }
 return attr.call(this,k,key==='style'?cssTransport(v):['srcset','imagesrcset'].includes(key)?srcsetTransport(v):urlAttrs.has(key)?route(v):v);
};
const frameObserver=new MutationObserver(records=>{
 for(const r of records){
  if(r.type==='attributes'&&r.target.localName==='iframe')relaxFrame(r.target);
  for(const node of r.addedNodes||[]){if(node.nodeType!==1)continue;if(node.localName==='iframe')relaxFrame(node);node.querySelectorAll?.('iframe').forEach(relaxFrame);}
 }
});
frameObserver.observe(document,{subtree:true,childList:true,attributes:true,attributeFilter:['sandbox','csp','credentialless','allow','allowfullscreen']});
document.querySelectorAll('iframe').forEach(relaxFrame);
// SDKs discover their loader through currentScript/document.scripts on any
// host. Return the original script URL, while the native setter/network keeps
// the encoded transport. Do not alter SDK validation results or tokens.
for(const [name,prop] of [['HTMLImageElement','src'],['HTMLScriptElement','src'],['HTMLLinkElement','href'],['HTMLIFrameElement','src'],['HTMLMediaElement','src'],['HTMLSourceElement','src'],['HTMLVideoElement','poster'],['HTMLAnchorElement','href'],['HTMLFormElement','action']]){
 const C=window[name],d=C&&Object.getOwnPropertyDescriptor(C.prototype,prop);if(!d?.set||!d.configurable)continue;
 Object.defineProperty(C.prototype,prop,{...d,...((cfg.croxyTransport==='minimal-v1'||name==='HTMLScriptElement')&&d.get?{get(){const v=d.get.call(this);return unroute(v)||v;}}:{}),set(v){return d.set.call(this,route(v));}});
}
document.addEventListener('click',e=>{const a=e.target?.closest?.('a[href]');if(!a)return;const h=a.getAttribute('href');if(h&&h[0]!=='#')attr.call(a,'href',route(h));if(a.target==='_top'||a.target==='_parent')a.target='_self';},true);
// Basic Google search uses a normal full-page GET. Avoid dependence on the
// original site's location-sensitive search SDK; never solve/skip challenge pages.
function plainGoogleSearch(field){
 if(cfg.croxyBridge)return false; // Leave Google semantics to Croxy.
 const base=new URL(page);
 if(!['google.com','www.google.com','google.co.jp','www.google.co.jp'].includes(base.hostname)||!['/','/search','/webhp'].includes(base.pathname))return false;
 const form=field?.tagName==='FORM'?field:field?.form;
 const input=form?.querySelector('[name="q"]')||(field?.name==='q'?field:null);
 const query=input?.value?.trim();if(!query)return false;
 const next=new URL('/search',base.origin);next.searchParams.set('q',query);
 for(const name of ['hl','udm','tbm','start','num']){
  const value=form?.querySelector('[name="'+name+'"]')?.value||base.searchParams.get(name);
  if(value)next.searchParams.set(name,value);
 }
 location.assign(route(next.href));return true;
}
document.addEventListener('keydown',e=>{
 if(e.key==='Enter'&&!e.isComposing&&e.target?.matches?.('input[name="q"],textarea[name="q"]')&&plainGoogleSearch(e.target)){
  e.preventDefault();e.stopImmediatePropagation();
 }
},true);
document.addEventListener('submit',e=>{if(plainGoogleSearch(e.target)){e.preventDefault();e.stopImmediatePropagation();}},true);
// Pre1's form boundary: cover the actual native navigation, not an app's
// payload. Submitter overrides belong to the button, not the form action.
function prepareFormNavigation(form,submitter){
 if(!(form instanceof HTMLFormElement))return null;
 const overridden=submitter?.hasAttribute?.('formaction'),node=overridden?submitter:form,key=overridden?'formaction':'action';
 const method=String(submitter?.hasAttribute?.('formmethod')?submitter.formMethod:form.method).toLowerCase();
 if(method==='dialog')return null;
 const raw=node.getAttribute(key)||page;
 let destination=unroute(route(raw))||raw;
 try{const u=new URL(destination,page);if(!['http:','https:'].includes(u.protocol))return null;
  // Native GET replaces the action query. It must not survive hidden inside
  // our full-URL token; POST retains it and native body serialization.
  if(method==='get')u.search='';destination=u.href;
 }catch{return null;}
 attr.call(node,key,route(destination));
 return {node,key,target:submitter?.hasAttribute?.('formtarget')?submitter.formTarget:form.target};
}
document.addEventListener('submit',e=>{if(cfg.croxyBridge){const f=e.target;if(f?.action)attr.call(f,'action',route(f.getAttribute('action')||page));}else prepareFormNavigation(e.target,e.submitter);},true);
if(!cfg.croxyBridge){
 const nativeFormSubmit=HTMLFormElement.prototype.submit;
 HTMLFormElement.prototype.submit=function(){prepareFormNavigation(this,null);return nativeFormSubmit.call(this);};
 // requestSubmit intentionally stays native: validation, submitter checks,
 // submit event and preventDefault must run before native serialization.
}
// Patch the native entry point, not only one History instance. Frameworks
// commonly cache/call History.prototype methods; those must stay same-document.
for(const name of ['pushState','replaceState']){
 const d=Object.getOwnPropertyDescriptor(History.prototype,name),original=d?.value;if(!original)continue;
 Object.defineProperty(History.prototype,name,{...d,value:function(state,title,url){
  if(this!==history)return Reflect.apply(original,this,arguments);
  const mapped=url==null?url:route(url);const result=Reflect.apply(original,this,[state,title,mapped]);
  page=unroute(location.href)||page;announce();return result;
 }});
}
window.addEventListener('popstate',()=>{page=unroute(location.href)||page;announce();});
function announce(){try{parent.postMessage({type:'siteport:page',url:page,title:document.title},origin);}catch{}}
// Basic localStorage/sessionStorage key namespacing is NOT a security boundary.
for(const name of ['localStorage','sessionStorage'])try{
 const storage=window[name],prefix='siteport:'+new URL(initial).origin+':';
 const keys=()=>Object.keys(storage).filter(k=>k.startsWith(prefix));
 const methods={getItem:k=>storage.getItem(prefix+k),setItem:(k,v)=>storage.setItem(prefix+k,String(v)),removeItem:k=>storage.removeItem(prefix+k),clear:()=>keys().forEach(k=>storage.removeItem(k)),key:i=>keys()[i]?.slice(prefix.length)??null};
 const facade=new Proxy({}, {get:(t,k)=>k==='length'?keys().length:k in methods?methods[k]:typeof k==='string'?methods.getItem(k):undefined,set:(t,k,v)=>{methods.setItem(k,v);return true;},deleteProperty:(t,k)=>{methods.removeItem(k);return true;},ownKeys:()=>keys().map(k=>k.slice(prefix.length)),getOwnPropertyDescriptor:()=>({configurable:true,enumerable:true})});
 Object.defineProperty(window,name,{configurable:true,get:()=>facade});
}catch{}
try{if(navigator.serviceWorker){
 const container=navigator.serviceWorker,nativeRegister=container.register.bind(container),getRegistration=container.getRegistration.bind(container),getRegistrations=container.getRegistrations.bind(container),registrationScope=Object.getOwnPropertyDescriptor(ServiceWorkerRegistration.prototype,'scope').get;
 container.register=()=>Promise.reject(new Error('Service worker registration is disabled in this experimental shared-origin proxy'));
 if(cfg.croxyBridge){
  let finishReady;const pendingReady=new Promise(resolve=>finishReady=resolve);
  const mappedRoot=new URL('../',SPB64.pack(origin+scope+'/p/'+new URL(page).protocol.slice(0,-1)+'/'+new URL(page).host+'/')).href;
  const waitActive=registration=>new Promise(resolve=>{if(registration.active)return resolve(registration);const worker=registration.installing||registration.waiting;if(worker)worker.addEventListener('statechange',()=>{if(worker.state==='activated')resolve(registration);});});
  Object.defineProperty(container,'ready',{configurable:true,get:()=>getRegistration(mappedRoot).then(r=>r&&registrationScope.call(r)===mappedRoot?waitActive(r):pendingReady)});
  container.getRegistration=async u=>{const r=await getRegistration(u?route(u):mappedRoot);return r&&registrationScope.call(r)===mappedRoot?r:undefined;};
  container.getRegistrations=async()=>(await getRegistrations()).filter(r=>registrationScope.call(r)===mappedRoot);
  container.register=async(u,o)=>{
   const target=new URL(unroute(u)||u,page);
   if(target.protocol!=='https:'||target.pathname!=='/__cpa.sw.js'||target.origin!==new URL(page).origin)throw Error('Only the current Croxy launch worker is allowed');
   const mapped=route(target.href),registration=await nativeRegister(mapped,{type:'classic',updateViaCache:'none',scope:new URL('.',mapped).href});
   waitActive(registration).then(finishReady);return registration;
  };
  // Croxy stores the prototype's native methods under these names later.
  // Keep those escape hatches mapped as well, rather than doing native
  // getRegistration('https://upstream/') on SitePort's shared origin.
  Object.defineProperty(container,'__cpOriginalGetRegistration',{configurable:true,value:container.getRegistration});
  Object.defineProperty(container,'__cpOriginalRegister',{configurable:true,value:container.register});
 }
}}catch{}
// Catch real browser navigations that bypass fetch/DOM URL setters (e.g.
// location.href assigned by a search SDK). Do not turn a POST into a GET.
// This supplements URL hooks; it does not modify the application's data.
if(window.navigation)window.navigation.addEventListener('navigate',e=>{
 if(!e.cancelable||e.destination.sameDocument||e.formData||e.downloadRequest)return;const u=SPB64.url(e.destination.url);if(!['http:','https:'].includes(u.protocol))return;
 if(u.origin===origin&&(u.pathname.startsWith(scope+'/p/')||u.pathname.startsWith(scope+'/__up/')||new RegExp('^/[A-Za-z0-9_-]+/bg/'+cfg.session+'$').test(u.pathname)))return;
 const mapped=route(u.href);if(mapped!==u.href){const replace=e.navigationType==='replace';e.preventDefault();if(replace)location.replace(mapped);else location.assign(mapped);}
});
// Count explicit navigations of the displayed page, not nested advertising frames.
let primaryFrame=false;try{primaryFrame=parent!==window&&parent.document.getElementById('page')?.contentWindow===window;}catch{}
const userNavigation=value=>{const target=unroute(route(value))||new URL(value,page).href,bytes=new TextEncoder().encode(target);return origin+'/'+btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')+'/bg/'+cfg.session;};
if(primaryFrame){
 document.addEventListener('click',e=>{const a=e.target?.closest?.('a[href]');if(!e.isTrusted||e.defaultPrevented||!a||a.hasAttribute('download'))return;const h=a.getAttribute('href');if(!h||h.startsWith('#')||!['','_self','_top','_parent'].includes(a.target))return;try{const u=new URL(h,location.href);if(!['http:','https:'].includes(u.protocol)||(u.pathname.startsWith(scope+'/__up/navigate/')||u.pathname.endsWith('/bg/'+cfg.session)))return;attr.call(a,'href',userNavigation(u.href));}catch{}},false);
 document.addEventListener('submit',e=>{if(!e.isTrusted||e.defaultPrevented)return;const f=e.target;
 const selected=cfg.croxyBridge?{node:f,key:'action',target:f?.target}:prepareFormNavigation(f,e.submitter);
 if(!selected||!['','_self','_top','_parent'].includes(selected.target))return;
 try{const action=selected.node.getAttribute(selected.key),u=new URL(action,location.href);if(!u.pathname.startsWith(scope+'/__up/navigate/')&&!u.pathname.endsWith('/bg/'+cfg.session))attr.call(selected.node,selected.key,userNavigation(action));}catch{}
},false);
}

if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',announce,{once:true});else announce();
})();

// Croxy encoded bootstrap compatibility; enabled only for the selected gateway.
(()=>{
 const cfg=window.__UP_CONFIG__;if(!cfg?.croxyBridge)return;
 const realWindow=window,realOrigin=location.origin,scope='/s/'+cfg.session;
 const unroute=value=>{try{const u=new URL(SPB64.unpack(value),location.href),m=u.origin===realOrigin&&u.pathname.match(/^\/s\/[^/]+\/p\/(https?)\/([^/]+)(\/.*)?$/);return m?m[1]+'://'+m[2]+(m[3]||'/')+u.search+u.hash:null;}catch{return null;}};
 const current=()=>new URL(unroute(realWindow.location.href)||cfg.url);
 const route=value=>{const u=new URL(SPB64.unpack(String(value)),current());if(u.origin===realOrigin&&u.pathname.startsWith(scope+'/'))return SPB64.pack(u.href);return SPB64.pack(realOrigin+scope+'/p/'+u.protocol.slice(0,-1)+'/'+u.host+u.pathname+u.search+u.hash);};
 const virtualLocation=new Proxy({},{get(t,k){if(k==='assign')return u=>realWindow.location.assign(route(u));if(k==='replace')return u=>realWindow.location.replace(route(u));if(k==='reload')return ()=>realWindow.location.reload();if(k===Symbol.toPrimitive||k==='toString'||k==='valueOf')return ()=>current().href;return current()[k];},set(t,k,v){const u=current();u[k]=v;realWindow.location.assign(route(u));return true;}});
 const virtualDocument=document;
 let virtualWindow;
 virtualWindow=new Proxy({}, {get(t,k){if(['window','self','globalThis'].includes(k))return virtualWindow;if(k==='location')return virtualLocation;if(k==='document')return virtualDocument;if(k==='origin')return current().origin;const v=Reflect.get(realWindow,k,realWindow);return ['addEventListener','removeEventListener','dispatchEvent','setTimeout','setInterval','clearTimeout','clearInterval','atob','btoa','getComputedStyle'].includes(k)&&typeof v==='function'?v.bind(realWindow):v;},set(t,k,v){if(k==='location'){realWindow.location.assign(route(v));return true;}realWindow[k]=v;return true;},has(t,k){return k in realWindow;},getOwnPropertyDescriptor(t,k){const d=Object.getOwnPropertyDescriptor(realWindow,k);return d?{...d,configurable:true}:undefined;},defineProperty(t,k,d){return Reflect.defineProperty(realWindow,k,d);}});
 const NativeFunction=realWindow.Function;
 realWindow.Function=new Proxy(NativeFunction,{construct(T,args){
  const body=args[args.length-1];if(typeof body!=='string'||!body.includes('__Cpn'))return Reflect.construct(T,args);
  const fn=Reflect.construct(T,[...args.slice(0,-1),'window','self','globalThis','location','document',body]);
  return function(...a){return fn.call(virtualWindow,...a,virtualWindow,virtualWindow,virtualWindow,virtualLocation,virtualDocument);};
 },apply(T,thisArg,args){return Reflect.construct(realWindow.Function,args);}});
})();

}
