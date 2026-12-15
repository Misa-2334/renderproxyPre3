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
(()=>{
'use strict';
const config=window.__UP_CONFIG__||{},scope=config.session?'/s/'+config.session:'';
const transport=window.__SITEPORT_NATIVE_TRANSPORT__;
const ownTransport=transport?.session===config.session?transport:null;
const endpoint=(ownTransport?.origin||location.origin)+scope+'/__up/events', rows=[], pending=[];let sequence=0,sending=false;
const sid=Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,8);
const nativeFetch=window.fetch.bind(window),controlFetch=ownTransport?.fetch||nativeFetch;

// Compress only SitePort's own event uploads. Website requests are untouched.
// Plain JSON remains the fallback for older browsers/intermediaries.
async function sendLogBody(fetcher,url,body,signal){
 const plain={method:'POST',headers:{'Content-Type':'application/json'},body,signal};
 let zipped=null;
 if(new TextEncoder().encode(body).length>=1024&&typeof CompressionStream!=='undefined')try{
  const bytes=await new Response(new Blob([body]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer();
  if(bytes.byteLength<new TextEncoder().encode(body).length)zipped=bytes;
 }catch{}
 if(!zipped)return fetcher(url,plain);
 const response=await fetcher(url,{...plain,body:zipped,headers:{...plain.headers,'Content-Encoding':'gzip'}});
 // Retry only the private event receiver on an explicit format rejection.
 // Never retry arbitrary target POSTs or retry after ambiguous network errors.
 if(response.status===400||response.status===415){response.body?.cancel().catch(()=>{});return fetcher(url,plain);}
 return response;
}

const controlBeacon=ownTransport?.beacon||navigator.sendBeacon?.bind(navigator);
let management=null;try{if(window.top!==window&&window.top.__SITEPORT_SESSION__===config.session)management=window.top;}catch{}
function relay(batch,signal){return new Promise((resolve,reject)=>{
 const channel=new MessageChannel();let done=false;
 const finish=(fn,value)=>{if(done)return;done=true;signal?.removeEventListener('abort',abort);channel.port1.close();fn(value);};
 const abort=()=>finish(reject,Error('Log relay timed out'));
 if(signal?.aborted)return abort();signal?.addEventListener('abort',abort,{once:true});
 channel.port1.onmessage=e=>finish(resolve,{ok:e.data?.status>=200&&e.data?.status<300,status:e.data?.status});
 management.postMessage({type:'siteport:events',session:config.session,batch},ownTransport?.origin||location.origin,[channel.port2]);
});}
function redact(s){return String(s).replace(/\/dQ\/[A-Za-z0-9_=-]+/g,'/dQ/[encoded-url]').replace(/\/[A-Za-z0-9_-]+\/bg\//g,'/[encoded-url]/bg/').replace(/\/s\/[A-Za-z0-9_-]{20,80}\//g,'/s/[session]/').replace(/\/(cA|bg)\/[A-Za-z0-9_-]{20,80}(?=\/|$|[?#])/g,'/$1/[session]');}
function clean(u){try{let x=SPB64.url(new URL(String(u),location.href).href),p=x.pathname.replace(/^\/s\/[A-Za-z0-9_-]{20,80}(?=\/)/,'');const m=p.match(/^\/p\/(https?)\/([^/]+)(\/.*)?$/);if(x.host===location.host&&m)return m[1]+'://'+m[2]+(m[3]||'/');return redact(x.protocol==='blob:'?String(u):x.origin+x.pathname);}catch{return redact(String(u)).slice(0,500);}}
function add(kind,url,info={}){const e={time:new Date().toISOString(),session:sid,client_event_id:sid+':'+(++sequence),kind,url:clean(url),...info};if(e.message)e.message=redact(e.message);if(e.stack)e.stack=redact(e.stack);rows.push(e);if(rows.length>2000)rows.shift();pending.push(e);if(pending.length>1500)pending.shift();try{if(parent!==window)parent.postMessage({type:'siteport:log',event:e},location.origin);}catch{}render();}
async function flush(){if(sending||!pending.length)return;sending=true;const batch=pending.splice(0,50);const abort=new AbortController(),timeout=setTimeout(()=>abort.abort(),6000);try{const r=await (management?relay(batch,abort.signal):sendLogBody(controlFetch,endpoint,JSON.stringify(batch),abort.signal));if(!r.ok)throw Error('Log receiver HTTP '+r.status);}catch{pending.unshift(...batch);if(pending.length>1500)pending.length=1500;}finally{clearTimeout(timeout);sending=false;}}
setInterval(flush,2000);
window.addEventListener('pagehide',()=>{if(!pending.length)return;const batch=pending.splice(0,100);if(management)management.postMessage({type:'siteport:events',session:config.session,batch},ownTransport?.origin||location.origin);else if(controlBeacon)controlBeacon(endpoint,new Blob([JSON.stringify(batch)],{type:'application/json'}));});
window.fetch=async function(input,opts){const u=typeof input==='string'?input:input.url;const start=performance.now();try{const r=await nativeFetch(input,opts);add('fetch',u,{status:r.status,ms:Math.round(performance.now()-start)});return r;}catch(e){add('fetch-error',u,{message:String(e).slice(0,800)});throw e;}};
const open=XMLHttpRequest.prototype.open,send=XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.open=function(method,url,...args){this.__diagURL=url;this.__diagMethod=method;return open.call(this,method,url,...args);};
XMLHttpRequest.prototype.send=function(...args){const start=performance.now();this.addEventListener('loadend',()=>add('xhr',this.__diagURL,{method:this.__diagMethod,status:this.status,ms:Math.round(performance.now()-start)}),{once:true});return send.apply(this,args);};
try{new PerformanceObserver(list=>{for(const e of list.getEntries()){if(e.name.includes('/__up/'))continue;add('resource',e.name,{type:e.initiatorType,status:e.responseStatus||'unknown',ms:Math.round(e.duration),bytes:e.transferSize});}}).observe({type:'resource',buffered:true});}catch(e){add('diagnostic-warning',location.href,{message:String(e)});}
window.addEventListener('error',e=>{if(e.target&&e.target!==window){add('resource-error',e.target.src||e.target.href||location.href,{tag:e.target.tagName});return;}add('js-error',e.filename||location.href,{message:String(e.message).slice(0,1200),line:e.lineno,column:e.colno,stack:String(e.error?.stack||'').slice(0,2000)});},true);
window.addEventListener('minefun-diagnostic',e=>{const d=e.detail||{};add(d.kind||'ws-event',d.url||location.href,{status:d.status,message:d.message});});
window.addEventListener('unhandledrejection',e=>add('promise-error',location.href,{message:String(e.reason?.stack||e.reason).slice(0,2000)}));
const ce=console.error;console.error=function(...args){add('console-error',location.href,{message:args.map(a=>{try{return typeof a==='string'?a:(a instanceof Error||a?.isAxiosError)?String(a.message||a):'[object omitted]';}catch{return String(a);}}).join(' ').slice(0,2000)});return ce.apply(console,args);};
let panel,text,count;let expanded=false;
function render(){if(!text)return;count.textContent=`読み込みログ ${rows.length}件`;if(expanded)text.textContent=rows.slice(-150).map(e=>`${e.time.slice(11,23)} ${e.kind} ${e.status??''} ${e.ms!==undefined?e.ms+'ms ':''}${e.url}${e.message?'\n  '+e.message:''}`).join('\n');}
function mount(){
if(window.parent!==window)return;
const root=document.createElement('div');document.documentElement.append(root);const shadow=root.attachShadow({mode:'open'});
shadow.innerHTML=`<style>:host{all:initial}section{position:fixed;bottom:8px;left:8px;z-index:2147483647;background:#101826ee;color:#e6edf3;font:12px/1.5 monospace;border:1px solid #607d9b;border-radius:8px;max-width:calc(100vw - 16px);box-shadow:0 2px 12px #0008}header{display:flex;align-items:center;gap:8px;padding:8px;flex-wrap:wrap}button{background:#294560;color:white;border:1px solid #607d9b;border-radius:4px;padding:4px 8px;cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere;overflow:auto;width:650px;max-width:calc(100vw - 40px);max-height:38vh;margin:0;padding:10px;border-top:1px solid #607d9b}small{display:block;padding:0 8px 6px;color:#adc1d5}</style><section><header><b></b><button id="toggle">展開</button><button id="saveTxt">TXT保存</button><button id="save">JSON保存</button><button id="copy">コピー</button></header><small>URLのクエリ・通信本文・Cookieは記録しません</small><pre hidden></pre></section>`;
count=shadow.querySelector('b');text=shadow.querySelector('pre');panel=shadow.querySelector('section');
shadow.querySelector('#toggle').onclick=e=>{expanded=!expanded;text.hidden=!expanded;e.target.textContent=expanded?'折りたたむ':'展開';render();};
const output=()=>JSON.stringify({session:sid,note:'resource status unknown/0 does not necessarily indicate failure; query strings omitted',events:rows},null,2);
shadow.querySelector('#saveTxt').onclick=()=>{
 const lines=['SitePort ブラウザ側ログ','保存日時: '+new Date().toISOString(),
 '※ 単独表示の保存はブラウザ側イベントのみです。サーバー側の403診断・通信量は管理画面の「TXT保存」を使用してください。',
 '※ URLクエリ・Cookie・本文は通常収集しません。エラー文は共有前に確認してください。','',...rows.map(e=>JSON.stringify(e))];
 const u=URL.createObjectURL(new Blob(['\uFEFF',lines.join('\r\n')],{type:'text/plain;charset=utf-8'})),a=document.createElement('a');
 a.href=u;a.download='siteport-browser-log-'+Date.now()+'.txt';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),10000);
};
shadow.querySelector('#save').onclick=()=>{const u=URL.createObjectURL(new Blob([output()],{type:'application/json'}));const a=document.createElement('a');a.href=u;a.download='siteport-log-'+sid+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),10000);};
shadow.querySelector('#copy').onclick=async e=>{try{await navigator.clipboard.writeText(output());e.target.textContent='コピー済み';}catch{expanded=true;text.hidden=false;text.textContent=output();e.target.textContent='ログ保存を使用';}};render();}
add('page',location.href,{message:'diagnostics enabled; query strings omitted'});
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',mount,{once:true});else mount();
})();
