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
const cfg=window.__UP_CONFIG__;
if(!cfg?.cookieBridge)return;
const original=new URL(cfg.url);if(!['chatgpt.com','www.chatgpt.com'].includes(original.hostname))return;
const scope='/s/'+cfg.session,proxyOrigin=location.origin;
let revision=0,pending=[],values=new Map();
const parse=text=>{const out=new Map();for(const part of String(text||'').split(';')){const i=part.indexOf('=');if(i>0){const name=part.slice(0,i).trim();if(!name.startsWith('$'))out.set(name,part.slice(i+1).trim());}}return out;};
const encode=value=>btoa(String.fromCharCode(...new TextEncoder().encode(value)));
const decode=value=>new TextDecoder().decode(Uint8Array.from(atob(value),x=>x.charCodeAt(0)));
values=parse(cfg.browserCookies);
function documentURL(){
 const u=SPB64.url(location.href),prefix=scope+'/p/https/'+original.host;
 return original.origin+(u.pathname.startsWith(prefix+'/')?u.pathname.slice(prefix.length):original.pathname);
}
function visibleWrite(raw){
 const parts=raw.split(';'),i=parts[0].indexOf('=');if(i<1)return;
 const name=parts[0].slice(0,i).trim(),value=parts[0].slice(i+1).trim();
 if(!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)||name.startsWith('__up_'))return;
 let path=null,domain=null,maxAge=null,expires=null;
 for(const part of parts.slice(1)){
  const at=part.indexOf('='),key=(at<0?part:part.slice(0,at)).trim().toLowerCase(),v=at<0?'':part.slice(at+1).trim();
  if(key==='httponly')return;
  if(key==='domain')domain=v.replace(/^\./,'').toLowerCase();
  if(key==='path')path=v;
  if(key==='max-age'&&/^-?\d+$/.test(v))maxAge=Number(v);
  if(key==='expires'){const n=Date.parse(v);if(Number.isFinite(n))expires=n;}
 }
 if(domain&&(!['chatgpt.com','www.chatgpt.com'].includes(domain)||!(original.hostname===domain||original.hostname.endsWith('.'+domain))))return;
 if(path&&!(new URL(documentURL()).pathname===path||new URL(documentURL()).pathname.startsWith(path.endsWith('/')?path:path+'/')))return;
 if(maxAge!==null?maxAge<=0:expires!==null&&expires<=Date.now())values.delete(name);else values.set(name,value);
}
try{Object.defineProperty(document,'cookie',{
 configurable:true,
 get(){return [...values].map(([k,v])=>k+'='+v).join('; ');},
 set(value){const raw=String(value);if(raw.length>4096||/[\x00-\x1f\x7f]/.test(raw))return;
  const next=[...pending,{revision:revision+1,raw}];
  if(next.length>8||next.reduce((n,x)=>n+x.raw.length,0)>4096)return;
  revision++;pending=next;visibleWrite(raw);
 }
});}catch{return;}
function target(input){
 try{const u=SPB64.url(new URL(typeof input==='string'||input instanceof URL?String(input):input.url,location.href).href);
 return u.origin===proxyOrigin&&u.pathname.startsWith(scope+'/p/https/'+original.host+'/');}catch{return false;}
}
function headers(input,init){
 const h=new Headers(init?.headers||(input instanceof Request?input.headers:undefined));
 h.set('X-Up-Cookie-Bridge','1');h.set('X-Up-Document',documentURL());
 if(pending.length)h.set('X-Up-Browser-Cookies',encode(JSON.stringify(pending.map(p=>p.raw))));
 return h;
}
function receive(encoded,sentRevision){
 if(encoded===null)return;
 try{values=parse(decode(encoded));pending=pending.filter(p=>p.revision>sentRevision);for(const p of pending)visibleWrite(p.raw);}catch{}
}
const fetch=window.fetch.bind(window);
window.fetch=function(input,init){
 if(!target(input))return fetch(input,init);
 const sentRevision=revision,h=headers(input,init);
 return fetch(input,{...init,headers:h}).then(response=>{receive(response.headers.get('X-SitePort-Browser-Cookies'),sentRevision);return response;});
};
const open=XMLHttpRequest.prototype.open,send=XMLHttpRequest.prototype.send,set=XMLHttpRequest.prototype.setRequestHeader;
XMLHttpRequest.prototype.open=function(method,url,...rest){this.__spCookieTarget=target(String(url));return open.call(this,method,url,...rest);};
XMLHttpRequest.prototype.send=function(...args){
 if(this.__spCookieTarget){
  const sentRevision=revision,h=headers('');h.forEach((v,k)=>set.call(this,k,v));
  const update=()=>{if(this.readyState>=2){try{receive(this.getResponseHeader('X-SitePort-Browser-Cookies'),sentRevision);}catch{}this.removeEventListener('readystatechange',update);}};
  this.addEventListener('readystatechange',update);
 }
 return send.apply(this,args);
};
})();
