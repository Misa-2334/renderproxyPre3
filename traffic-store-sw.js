/* Browser-local traffic bodies. No upload endpoint, no arbitrary URL fetches. */
(()=>{'use strict';
const DB='siteport-traffic-bodies-v1',CAP=100000000,COUNT=10000,TTL=30*60*1000;
let bodySequence=0;
let database,enabled=true,generation=0,bytes=0,reserved=0,dropped=0,errors=0,evicted=0,serial=Promise.resolve(),notifyTimer;
const index=new Map(),readers=new Set(),watchers=new Map(),queries=new Map();
function db(){return database||(database=new Promise((resolve,reject)=>{const q=indexedDB.open(DB,1);q.onupgradeneeded=()=>{q.result.createObjectStore('meta',{keyPath:'id'});q.result.createObjectStore('bodies');q.result.createObjectStore('settings');};q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);}));}
async function write(fn){const d=await db();return new Promise((resolve,reject)=>{const t=d.transaction(['meta','bodies','settings'],'readwrite');fn(t);t.oncomplete=resolve;t.onerror=()=>reject(t.error);t.onabort=()=>reject(t.error);});}
async function body(id){const d=await db();return new Promise((resolve,reject)=>{const q=d.transaction('bodies').objectStore('bodies').get(id);q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);});}
function enqueue(fn){const p=serial.then(fn);serial=p.catch(()=>{});return p;}
function changed(){if(notifyTimer)return;notifyTimer=setTimeout(()=>{notifyTimer=null;for(const [id,sid] of watchers)self.clients.get(id).then(c=>c?c.postMessage({type:'siteport-traffic:changed',sid}):watchers.delete(id)).catch(()=>{});},750);}
const ready=(async()=>{
 const d=await db();const [rows,setting,storedSequence]=await Promise.all([new Promise((r,j)=>{const q=d.transaction('meta').objectStore('meta').getAll();q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error);}),new Promise(r=>{const q=d.transaction('settings').objectStore('settings').get('enabled');q.onsuccess=()=>r(q.result);q.onerror=()=>r(undefined);}),new Promise(r=>{const q=d.transaction('settings').objectStore('settings').get('body_sequence');q.onsuccess=()=>r(q.result);q.onerror=()=>r(0);})]);
 enabled=setting!==false;const expired=[],migrated=[];
 bodySequence=Math.max(Number.isSafeInteger(storedSequence)&&storedSequence>0?storedSequence:0,...rows.map(m=>Number.isSafeInteger(m.sequence)&&m.sequence>0?m.sequence:0));
 for(const m of rows.sort((a,b)=>a.time-b.time))if(Date.now()-m.time>TTL)expired.push(m.id);else{if(!Number.isSafeInteger(m.sequence)||m.sequence<1){m.sequence=++bodySequence;migrated.push(m);}index.set(m.id,m);bytes+=m.bytes;}
 while(bytes>CAP||index.size>COUNT){const [id,m]=index.entries().next().value;index.delete(id);bytes-=m.bytes;expired.push(id);}
 if(expired.length||migrated.length)await write(t=>{for(const m of migrated)t.objectStore('meta').put(m);for(const id of expired){t.objectStore('meta').delete(id);t.objectStore('bodies').delete(id);}t.objectStore('settings').put(bodySequence,'body_sequence');});
})().catch(()=>{errors++;});
function info(raw){try{const u=new URL(SPB64.unpack(raw),self.location.origin);if(u.origin!==self.location.origin&&u.host!==self.location.host)return null;const m=u.pathname.match(/^\/s\/([A-Za-z0-9_-]{20,80})\/p\/(https?|wss?)\/([^/]+)(\/.*)?$/);return m?{sid:m[1],url:m[2]+'://'+m[3]+(m[4]||'/')+u.search}:null;}catch{return null;}}
async function meta(request,event){let p=info(request.url);
 if(!p)try{const c=await self.clients.get(event.clientId),ctx=c&&info(c.url),u=new URL(request.url);if(ctx&&u.origin!==self.location.origin&&['http:','https:'].includes(u.protocol))p={sid:ctx.sid,url:u.href};}catch{}
 if(!p)return null;return{...p,method:request.method,kind:'http',time:Date.now(),destination:request.destination||'',source:'service-worker-response'};
}
async function prune(){return enqueue(async()=>{const old=[...index.values()].filter(m=>Date.now()-m.time>TTL);if(!old.length)return;
 await write(t=>{for(const m of old){t.objectStore('meta').delete(m.id);t.objectStore('bodies').delete(m.id);}});
 for(const m of old){index.delete(m.id);bytes-=m.bytes;evicted++;}
});}
function stats(sid){return{enabled,cap:CAP,bytes,reserved,records:index.size,session_records:[...index.values()].filter(m=>m.sid===sid).length,dropped,errors,evicted,ttl_ms:TTL};}
async function commit(m,blob,epoch){await ready;return enqueue(async()=>{
 if(epoch!==generation||!enabled)return;
 const remove=[];let remaining=bytes;
 for(const [id,old] of index){if(Date.now()-old.time>TTL||remaining+blob.size>CAP||index.size-remove.length>=COUNT){remove.push(id);remaining-=old.bytes;}}
 const nextSequence=bodySequence+1,record={...m,id:crypto.randomUUID(),sequence:nextSequence,bytes:blob.size};
 await write(t=>{for(const id of remove){t.objectStore('meta').delete(id);t.objectStore('bodies').delete(id);}t.objectStore('meta').put(record);t.objectStore('bodies').put(blob,record.id);t.objectStore('settings').put(nextSequence,'body_sequence');});
 bodySequence=nextSequence;
 for(const id of remove){const old=index.get(id);if(old){bytes-=old.bytes;index.delete(id);evicted++;}}
 index.set(record.id,record);bytes+=blob.size;changed();
 });}
async function capture(m,stream){const epoch=generation;let n=0,parts=[],reader;
 try{await ready;if(!enabled){stream?.cancel().catch(()=>{});return;}reader=stream?.getReader();if(reader)readers.add(reader);
  if(reader)while(true){const part=await reader.read();if(part.done)break;if(epoch!==generation||!enabled)break;
   const count=Math.min(part.value.byteLength,Math.max(0,CAP-reserved));
   if(count){parts.push(count===part.value.byteLength?part.value:part.value.slice(0,count));reserved+=count;n+=count;}
   if(count<part.value.byteLength||reserved>=CAP){m.truncated=true;dropped++;reader.cancel().catch(()=>{});break;}
  }
  if(epoch!==generation||!enabled)return;
  await commit(m,new Blob(parts,{type:m.type||''}),epoch);
 }catch{errors++;if(n&&epoch===generation&&enabled)try{await commit({...m,truncated:true,capture_error:'response-stream-interrupted'},new Blob(parts,{type:m.type||''}),epoch);}catch{}changed();}finally{reserved-=n;if(reader)readers.delete(reader);parts=[];}
}
function eligible(request){try{return !!info(request.url)||new URL(request.url).origin!==self.location.origin;}catch{return false;}}
function response(request,event,r){if(!eligible(request))return Promise.resolve();let copy;try{copy=r.clone();}catch{return Promise.resolve();}
 return(async()=>{const m=await meta(request,event);if(!m){copy.body?.cancel().catch(()=>{});return;}
 if(r.type==='opaque'||r.type==='opaqueredirect'){dropped++;changed();copy.body?.cancel().catch(()=>{});return;}
 return capture({...m,direction:'receive',status:r.status,type:r.headers.get('Content-Type')||'',source:r.headers.get('X-SitePort-Local-Cache')?'siteport-asset-cache':'service-worker-response'},copy.body);})().catch(()=>{errors++;changed();});
}
function request(event){if(['GET','HEAD'].includes(event.request.method)||!eligible(event.request))return Promise.resolve();let copy;try{copy=event.request.clone();}catch{return Promise.resolve();}
 return(async()=>{const m=await meta(event.request,event);if(!m){copy.body?.cancel().catch(()=>{});return;}return capture({...m,direction:'send',type:event.request.headers.get('Content-Type')||'',source:'request-body'},copy.body);})().catch(()=>{errors++;changed();});
}
function textType(m){if(m.kind==='ws')return m.text===true;return /^(?:text\/|application\/(?:[\w.-]*\+)?(?:json|xml)|application\/(?:x-)?(?:javascript|ecmascript))/i.test(m.type)||/\.(?:js|mjs|cjs|css|json|txt|html?|xml|svg|csv|md)(?:\?|$)/i.test(m.url);}
function normalized(raw){try{let u=new URL(SPB64.unpack(raw),self.location.origin),p=info(u.href);if(p)u=new URL(p.url);return u.protocol.replace(/^ws/,'http')+'//'+u.host+u.pathname;}catch{return String(raw).split('?')[0];}}
async function snippet(blob,q,stop,type=''){let decoder;try{decoder=new TextDecoder((type.match(/charset\s*=\s*["']?([^;\s"']+)/i)||[])[1]||'utf-8');}catch{decoder=new TextDecoder();}let carry='',at=0;
 for(let offset=0;offset<blob.size;offset+=262144){if(stop())return null;const a=await blob.slice(offset,offset+262144).arrayBuffer(),chunk=decoder.decode(a,{stream:offset+262144<blob.size}),text=carry+chunk,pos=text.toLowerCase().indexOf(q);
  if(pos>=0)return text.slice(Math.max(0,pos-80),pos+q.length+160);carry=text.slice(-Math.max(q.length-1,1));at++;if(at%16===0)await new Promise(r=>setTimeout(r,0));}
 return null;}
async function binarySnippet(blob,query,stop){
 const fold=b=>b>=65&&b<=90?b+32:b,needle=Uint8Array.from(new TextEncoder().encode(query),fold),lps=new Uint32Array(needle.length);if(!needle.length)return '';
 for(let i=1,j=0;i<needle.length;i++){while(j&&needle[i]!==needle[j])j=lps[j-1];if(needle[i]===needle[j])j++;lps[i]=j;}
 let matched=0;
 for(let offset=0;offset<blob.size;offset+=262144){if(stop())return null;const a=new Uint8Array(await blob.slice(offset,offset+262144).arrayBuffer());
  for(let i=0;i<a.length;i++){const v=fold(a[i]);while(matched&&v!==needle[matched])matched=lps[matched-1];if(v===needle[matched])matched++;if(matched===needle.length){const at=offset+i-needle.length+1;return{snippet:'バイナリ内のUTF-8バイト一致（ASCII大小無視）: offset '+at,offset:at};}}
  if(offset%4194304===0)await new Promise(r=>setTimeout(r,0));
 }return null;
}
async function list(data,client){await serial;const id=crypto.randomUUID();queries.set(client,id);const stop=()=>queries.get(client)!==id;
 const rawQuery=String(data.query||'').slice(0,1000),numberQuery=/^#([1-9][0-9]*)$/.exec(rawQuery.trim()),q=numberQuery?'':rawQuery.toLowerCase(),rows=[],candidates=[...index.values()].filter(m=>m.sid===data.sid&&(!numberQuery||m.sequence===Number(numberQuery[1]))&&Date.now()-m.time<=TTL&&(!data.kind||m.kind===data.kind)&&(!data.url||normalized(m.url)===normalized(data.url))).reverse();
 for(const m of candidates){if(stop())return{cancelled:true,rows:[]};let hit='';
  if(q&&!JSON.stringify(m).toLowerCase().includes(q)){const b=await body(m.id);if(!b)continue;hit=textType(m)?await snippet(b,q,stop,m.type):await binarySnippet(b,String(data.query||'').slice(0,1000),stop);if(hit===null)continue;}
  rows.push({...m,snippet:typeof hit==='string'?hit:hit.snippet,...(typeof hit==='object'?{match_offset:hit.offset}:{})});if(rows.length>=200)break;
 }return{rows,limited:rows.length===200,stats:stats(data.sid)};
}
function management(client){try{const u=new URL(client.url);return u.origin===self.location.origin&&!info(u.href)&&!u.pathname.startsWith('/s/')&&(u.pathname==='/'||/^\/[A-Za-z0-9_=&-]+$/.test(u.pathname));}catch{return false;}}
self.addEventListener('message',event=>{
 const data=event.data;if(!data?.type?.startsWith('siteport-traffic:'))return;
 event.waitUntil((async()=>{await ready;const reply=x=>event.ports[0]?.postMessage(x);try{
  const client=event.source;if(!client?.id)throw Error('通信元を確認できません。');
  if(!management(client)||!/^[A-Za-z0-9_-]{20,80}$/.test(data.sid||''))throw Error('管理画面から操作してください。');
  watchers.set(client.id,data.sid);await prune();
  if(data.type==='siteport-traffic:relay-import'){
   const epoch=generation;
   for(const item of (Array.isArray(data.items)?data.items:[]).slice(0,32)){
    if(!enabled||epoch!==generation)break;
    if(!(item.blob instanceof Blob)||item.blob.size>1048576||!['send','receive'].includes(item.direction))continue;
    let u;try{u=new URL(item.url);if(!['ws:','wss:'].includes(u.protocol))continue;}catch{continue;}
    await commit({sid:data.sid,url:u.href,kind:'ws',method:'WS',direction:item.direction,time:Number.isFinite(item.time)?item.time:Date.now(),socket:String(item.socket||'').slice(0,100),type:item.text?'text/plain; charset=utf-8':'application/octet-stream',text:item.text===true,source:'proxy-relay-websocket-message',url_truncated:item.url_truncated===true},item.blob,epoch);
   }reply(stats(data.sid));return;
  }
  if(data.type==='siteport-traffic:stats'){reply(stats(data.sid));return;}
  if(data.type==='siteport-traffic:enabled'){enabled=!!data.enabled;generation++;for(const r of readers)r.cancel().catch(()=>{});await write(t=>t.objectStore('settings').put(enabled,'enabled'));changed();reply(stats(data.sid));return;}
  if(data.type==='siteport-traffic:clear'){generation++;for(const r of readers)r.cancel().catch(()=>{});await enqueue(async()=>{await write(t=>{t.objectStore('meta').clear();t.objectStore('bodies').clear();});index.clear();bytes=0;});changed();reply(stats(data.sid));return;}
  if(data.type==='siteport-traffic:list'){reply(await list(data,client.id));return;}
  if(data.type==='siteport-traffic:get'){await serial;const m=index.get(data.id);if(!m||m.sid!==data.sid||Date.now()-m.time>TTL)throw Error('本文がありません。未記録・削除・期限切れ・上限での破棄の可能性があります。');const b=await body(m.id);if(!b)throw Error('本文を読み出せません。');reply({meta:m,blob:b});return;}
  throw Error('未対応の操作です。');
 }catch(e){reply({error:e.message||'本文の記録／検索に失敗しました。'});}})());
});
self.SitePortTraffic={ready,response,request};
})();
