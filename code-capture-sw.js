/* Initial-load response archive. Browser-local, not a server crawler or offline mirror. */
(()=>{'use strict';
const VERSION=3,DB='siteport-initial-code-v1',MAX_BYTES=256*1024*1024,MAX_FILES=5000,TTL=30*60*1000,MAX_WAIT=180000;
const groups=new Map(),tickets=new Map(),jobs=new Map(),freezes=new Map();let database;
function db(){if(!database)database=new Promise((resolve,reject)=>{const q=indexedDB.open(DB,1);q.onupgradeneeded=()=>{q.result.createObjectStore('groups',{keyPath:'token'});q.result.createObjectStore('files',{keyPath:'key'}).createIndex('group','group');};q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);});return database;}
async function put(store,value){const d=await db();return new Promise((resolve,reject)=>{const t=d.transaction(store,'readwrite');t.objectStore(store).put(value);t.oncomplete=resolve;t.onerror=()=>reject(t.error);t.onabort=()=>reject(t.error);});}
async function get(store,key){const d=await db();return new Promise((resolve,reject)=>{const q=d.transaction(store).objectStore(store).get(key);q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);});}
async function all(store){const d=await db();return new Promise((resolve,reject)=>{const q=d.transaction(store).objectStore(store).getAll();q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);});}
async function erase(token){const old=groups.get(token);if(old){old.phase='cancelled';for(const t of tickets.values())if(t.group===old)t.reader?.cancel().catch(()=>{});}groups.delete(token);const d=await db();return new Promise((resolve,reject)=>{const t=d.transaction(['groups','files'],'readwrite');t.objectStore('groups').delete(token);const q=t.objectStore('files').index('group').openCursor(IDBKeyRange.only(token));q.onsuccess=()=>{const c=q.result;if(c){c.delete();c.continue();}};t.oncomplete=resolve;t.onerror=()=>reject(t.error);});}
function persist(g){g.checkpoints=(g.checkpoints||0)+1;return put('groups',{...g,clients:[...g.clients],urls:[...g.urls],seen:[...(g.seen||[])]});}
function checkpoint(g){if(g.phase==='cancelled'||groups.get(g.token)!==g)return;if(Date.now()-(g.checkpointAt||0)<1500)return;g.checkpointAt=Date.now();return persist(g).catch(()=>warn(g,'checkpoint-unavailable'));}
function warn(g,reason,url=''){g.issues||=[];if(g.issues.length<1000&&!g.issues.some(e=>e.reason===reason&&e.url===url))g.issues.push({reason,url});}
function closeObservers(g){for(const id of g.clients)self.clients.get(id).then(c=>c?.postMessage({type:'siteport-code:closed'})).catch(()=>{});}
async function freeze(g,reason='manual-current-snapshot'){
 if(g.phase==='ready')return;
 if(freezes.has(g.token))return freezes.get(g.token);
 const task=(async()=>{
  g.phase='freezing';g.reason=reason;g.finished=Date.now();closeObservers(g);
  for(const t of tickets.values())if(t.group===g){warn(g,'unfinished-at-snapshot',t.logical);t.cut='snapshot-before-response-finished';t.reader?.cancel().catch(()=>{});}
  const running=[...(jobs.get(g.token)||[])];if(running.length)await Promise.race([Promise.allSettled(running),new Promise(r=>setTimeout(r,2000))]);
  g.phase='ready';g.finished=Date.now();await persist(g).catch(()=>warn(g,'checkpoint-unavailable'));
 })();freezes.set(g.token,task);try{await task;}finally{freezes.delete(g.token);}
}

const ready=(async()=>{try{for(const row of await all('groups')){
 if(Date.now()-row.started>TTL){await erase(row.token);continue;}
 const g={...row,clients:new Set(row.clients),urls:new Set(row.urls),seen:new Set(row.seen||[])};groups.set(g.token,g);
 if(['collecting','draining','freezing','failed'].includes(g.phase)){
  // Recover every committed file, even if its batched group checkpoint was
  // not written before the browser suspended the worker.
  const d=await db();const recovered=await new Promise((resolve,reject)=>{const q=d.transaction('files').objectStore('files').index('group').getAll(IDBKeyRange.only(g.token));q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);});
  const known=new Map((g.files||[]).map(f=>[f.key,f]));for(const item of recovered)if(item.meta)known.set(item.key,item.meta);
  g.files=[...known.values()];g.bytes=g.files.reduce((n,f)=>n+f.bytes,0);g.pending=0;g.bufferedBytes=0;g.phase=g.mode==='current-page'?'collecting':'ready';g.finished=Date.now();g.reason='worker-recovery-partial';warn(g,'worker-restarted; saved-files-recovered');await persist(g);
 }
}}catch{}})();
function transport(raw){try{const u=new URL(SPB64.unpack(raw),self.location.origin),m=u.origin===self.location.origin&&u.pathname.match(/^\/s\/([A-Za-z0-9_-]{20,80})\/p\/(https?)\/([^/]+)(\/.*)?$/);if(m)return{sid:m[1],logical:m[2]+'://'+m[3]+(m[4]||'/')+u.search};const q=new URL(raw),b=q.origin===self.location.origin&&q.pathname.match(/^\/([A-Za-z0-9_-]+)\/bg\/([A-Za-z0-9_-]{20,80})$/);if(b)return{sid:b[2],logical:SPB64.dec(b[1])};}catch{}return null;}
function canonical(raw){try{const u=new URL(raw);u.hash='';return u.href;}catch{return raw;}}
function publicState(g){return{version:VERSION,mode:g.mode||'initial',idle:!!(g.loaded&&Date.now()-g.loaded>=3000),token:g.token,phase:g.phase,files:g.files.length,bytes:g.bytes,pending:g.pending,loaded:!!g.loaded,error:'',issues:(g.issues||[]).length,reason:g.reason||'',checkpoints:g.checkpoints||0,limits:{bytes:MAX_BYTES,files:MAX_FILES,wait_ms:MAX_WAIT}};}
function fail(g,message){warn(g,message);}
function start(event){
 let collecting=false;for(const g of groups.values())if(g.phase==='collecting'){collecting=true;break;}if(!collecting)return null;
 const request=event.request;let info=transport(request.url);const dest=request.destination,raw=new URL(request.url),refInfo=transport(request.referrer);
 if(!info&&refInfo&&raw.origin===self.location.origin&&!/^\/(?:s\/[^/]+\/__up\/|__up\/|siteport-cache-sw\.js)/.test(raw.pathname))info={sid:refInfo.sid,logical:new URL(raw.pathname+raw.search,refInfo.logical).href};
 // Never archive management, request headers/bodies, or export messages.
 const internal=/\/s\/[^/]+\/__up\/[^/?]+\.js$/.test(raw.pathname);
 if(!info&&!internal&&raw.origin===self.location.origin&&/^\/(?:s\/[^/]+\/__up\/|__up\/|siteport-cache-sw\.js)/.test(raw.pathname))return null;
 for(const g of groups.values()){
  if(!['collecting','draining'].includes(g.phase))continue;
  if(Date.now()-g.started>(g.mode==='current-page'?TTL:MAX_WAIT)){warn(g,'capture-time-limit');continue;}
  if(g.phase==='draining')continue;
  let belongs=g.clients.has(event.clientId)||(event.resultingClientId&&g.clients.has(event.resultingClientId));
  if(!info&&!internal){const base=g.bases?.[event.clientId]||g.refBases?.[canonical(request.referrer)];if(base){info={sid:g.sid,logical:raw.origin===self.location.origin?new URL(raw.pathname+raw.search,base).href:raw.href};}}
  if(!info&&!internal)continue;
  const navigation=request.mode==='navigate';
  if(!g.claimed&&navigation&&info?.sid===g.sid&&canonical(info.logical)===canonical(g.target)){
   // A source-client navigation (iframe) or the first navigation without a
   // client ID may claim this root. A different management tab may not.
   if(event.clientId&&event.clientId!==g.owner)continue;
   belongs=true;g.claimed=true;g.rootClient=event.resultingClientId||'';
  }else if(!belongs&&g.claimed&&g.urls.has(canonical(request.referrer))&&(!info||info.sid===g.sid)){belongs=true;}
  if(!belongs)continue;
  if(event.resultingClientId){g.clients.add(event.resultingClientId);if(info)(g.bases||={})[event.resultingClientId]=info.logical;}
  if(navigation||['worker','sharedworker'].includes(dest)){g.urls.add(canonical(request.url));if(info)(g.refBases||={})[canonical(request.url)]=info.logical;}
  const logical=info?.logical||'siteport-internal:'+raw.pathname.split('/').pop();
  // Only repeated, already-completed JSON GET updates after window.load.
  // Initial requests, unique URLs, assets and POSTs still drain completely.
  const background=!!(g.mode!=='current-page'&&g.loaded&&request.method==='GET'&&!dest&&!request.headers.has('Range')&&g.jsonCompleted?.[logical]);
  g.seen.add(request.url);g.pending++;if(!background)g.changed=Date.now();const ticket={group:g,index:++g.sequence,requestURL:request.url,logical,method:request.method,destination:dest,range:request.headers.get('Range')||'',navigation,background};tickets.set(g.token+':'+ticket.index,ticket);return ticket;
 }
 return null;
}
function save(ticket,response){
 if(!ticket)return Promise.resolve();let set=jobs.get(ticket.group.token);if(!set){set=new Set();jobs.set(ticket.group.token,set);}
 const promise=saveResponse(ticket,response);set.add(promise);promise.finally(()=>{set.delete(promise);if(!set.size)jobs.delete(ticket.group.token);}).catch(()=>{});return promise;
}
async function saveResponse(ticket,response){
 const g=ticket.group,chunks=[];ticket.chunks=chunks;let reserved=0,complete=false,captureError='';
 const type=response.headers.get('Content-Type')||'';
 ticket.responseMeta={url:ticket.logical,response_url:transport(response.url)?.logical||ticket.logical,method:ticket.method,destination:ticket.destination,status:response.status,type,range:ticket.range,content_range:response.headers.get('Content-Range')||'',source:ticket.source||'browser-response'};
 try{
  if(['ready','cancelled'].includes(g.phase)){response.body?.cancel().catch(()=>{});return;}
  if(ticket.navigation&&response.url)g.urls.add(canonical(response.url));
  if(ticket.background||/^(?:text\/event-stream|application\/(?:x-)?ndjson|application\/vnd\.openai\.conversation-source\+ndjson)(?:;|$)/i.test(type)){
   const reason=ticket.background?'repeated-json-live-update-after-load':'live-stream-not-a-finite-file';
   if(!g.excluded.some(e=>e.url===ticket.logical&&e.reason===reason))g.excluded.push({url:ticket.logical,reason});response.body?.cancel().catch(()=>{});return;
  }
  if(response.type==='opaqueredirect'){g.excluded.push({url:ticket.logical,reason:'redirect-with-no-readable-body'});return;}
  if(response.type==='opaque'){warn(g,'unreadable-opaque-response',ticket.logical);return;}
  if(g.files.length>=MAX_FILES){warn(g,'file-count-limit',ticket.logical);response.body?.cancel().catch(()=>{});return;}
  const reader=response.body?.getReader();ticket.reader=reader;
  try{
   if(reader)while(true){const part=await reader.read();if(part.done){complete=!ticket.cut;break;}
    if(g.phase==='cancelled'){reader.cancel().catch(()=>{});return;}
    if(ticket.cut||g.phase==='ready'){captureError=ticket.cut||'snapshot-closed';reader.cancel().catch(()=>{});break;}
    const available=MAX_BYTES-g.bytes-(g.bufferedBytes||0),count=Math.min(part.value.byteLength,Math.max(0,available));
    if(count){const chunk=count===part.value.byteLength?part.value:part.value.slice(0,count);g.bufferedBytes=(g.bufferedBytes||0)+count;reserved+=count;chunks.push(chunk);}
    if(count<part.value.byteLength){captureError='capture-byte-limit';warn(g,captureError,ticket.logical);reader.cancel().catch(()=>{});break;}
   }else complete=true;
  }catch{captureError='response-stream-interrupted';warn(g,captureError,ticket.logical);}
  if(ticket.cut){complete=false;captureError=ticket.cut;}
  if(g.phase==='cancelled'||g.phase==='ready')return;
  if(!complete&&!reserved){warn(g,captureError||'empty-unfinished-response',ticket.logical);return;}
  const blob=new Blob(chunks,{type}),key=g.token+':'+ticket.index;
  const file={source:ticket.source||'browser-response',index:ticket.index,url:ticket.logical,response_url:transport(response.url)?.logical||ticket.logical,method:ticket.method,destination:ticket.destination,status:response.status,type,range:ticket.range,content_range:response.headers.get('Content-Range')||'',bytes:blob.size,key,complete,capture_error:complete?'':captureError||'unfinished'};
  // Reserve the completed body before awaiting storage so parallel responses
  // cannot race through the byte cap. Add file metadata only after commit.
  g.bufferedBytes=(g.bufferedBytes||0)-reserved;reserved=0;g.bytes+=blob.size;
  try{await put('files',{key,group:g.token,blob,meta:file});}catch{g.bytes-=blob.size;warn(g,'file-storage-failed',ticket.logical);return;}
  if(g.phase==='cancelled'||g.phase==='ready')return;
  g.files.push(file);
  if(complete&&ticket.method==='GET'&&!ticket.destination&&response.status===200&&/^application\/(?:[\w.+-]*\+)?json(?:;|$)/i.test(type))(g.jsonCompleted||={})[ticket.logical]=true;
  if(!complete)warn(g,file.capture_error,ticket.logical);
 }catch{warn(g,'response-capture-failed',ticket.logical);}
 finally{g.bufferedBytes=(g.bufferedBytes||0)-reserved;g.pending=Math.max(0,g.pending-1);tickets.delete(g.token+':'+ticket.index);if(!ticket.background)g.changed=Date.now();await checkpoint(g);}
}
async function rejected(ticket){if(ticket){const g=ticket.group;g.pending=Math.max(0,g.pending-1);tickets.delete(g.token+':'+ticket.index);if(!ticket.background)warn(g,'network-request-failed',ticket.logical);await checkpoint(g);}}
async function settle(g){
 if(!['collecting','draining'].includes(g.phase))return;
 if(g.mode==='current-page'){if(Date.now()-g.started>TTL){warn(g,'capture-time-limit');await freeze(g,'time-limit-partial');}return;}
 if(Date.now()-g.started>MAX_WAIT){warn(g,'capture-time-limit');await freeze(g,'time-limit-partial');return;}
 if(g.claimed&&g.loaded&&g.pending===0&&Date.now()-g.changed>=1500&&Date.now()-g.loaded>=3000)await freeze(g,g.reason||'root-load-and-network-idle');
}
// Export from already available bodies only: never crawl or re-download a site.
async function recoverCached(g,urls=[]){
 const have=new Set(g.files.filter(f=>f.complete).map(f=>canonical(f.url)));
 const busy=new Set([...tickets.values()].filter(t=>t.group===g).map(t=>canonical(t.logical)));
 const recover=async(info,response,source)=>{
  if(!response||response.status===504||have.has(canonical(info.logical))||busy.has(canonical(info.logical))){response?.body?.cancel().catch(()=>{});return;}
  if(g.files.length>=MAX_FILES||g.bytes>=MAX_BYTES){warn(g,'cache-recovery-limit',info.logical);return;}
  const ticket={group:g,index:++g.sequence,requestURL:info.url,logical:info.logical,method:'GET',destination:'',range:'',navigation:false,source};
  g.pending++;tickets.set(g.token+':'+ticket.index,ticket);
  await save(ticket,response);have.add(canonical(info.logical));
 };
 for(const item of urls.slice(0,MAX_FILES)){
  if(typeof item.url!=='string')continue;const info=transport(item.url);
  if(!info||info.sid!==g.sid||have.has(canonical(info.logical))||busy.has(canonical(info.logical)))continue;
  try{
   let response=await self.SitePortAssetCache?.read(item.url,g.sid);
   if(!response)response=await fetch(new Request(item.url,{mode:'same-origin',cache:'only-if-cached',credentials:'same-origin'}));
   if(response.status===504)warn(g,'browser-memory-cache-body-unavailable',info.logical);
   else await recover({...info,url:item.url},response,'browser-cache-recovery');
  }catch{warn(g,'browser-memory-cache-body-unavailable',info.logical);}
 }
 // MineFun's explicit public asset cache can outlive an initial-load window.
 // Include its stored assets for a MineFun target, never other origin caches.
 try{if(self.SitePortAssetCache?.entries)for await(const item of self.SitePortAssetCache.entries(g.target,g.sid)){
  if(g.files.length>=MAX_FILES||g.bytes>=MAX_BYTES){warn(g,'cache-recovery-limit');break;}
  await recover(item,item.response,'siteport-asset-cache');
 }}catch{warn(g,'asset-cache-recovery-unavailable');}
 await persist(g).catch(()=>warn(g,'checkpoint-unavailable'));
}
function currentSnapshot(g){
 const snapshot={...g,phase:'ready',reason:g.reason==='worker-recovery-partial'?'worker-recovery-partial':'manual-current-snapshot',finished:Date.now(),files:[...g.files],issues:[...(g.issues||[])]};
 const known=new Set(snapshot.files.map(f=>f.key));
 for(const t of tickets.values())if(t.group===g&&!known.has(g.token+':'+t.index)){
  snapshot.issues.push({reason:'unfinished-at-snapshot',url:t.logical});
  const blob=new Blob(t.chunks||[],{type:t.responseMeta?.type||''});
  if(blob.size&&t.responseMeta)snapshot.files.push({...t.responseMeta,index:t.index,bytes:blob.size,complete:false,capture_error:'snapshot-before-response-finished',snapshotBlob:blob});
 }
 return snapshot;
}
// ZIP32, UTF-8 filenames, STORE or native deflate-raw. No third-party library.
const crcTable=Uint32Array.from({length:256},(_,n)=>{for(let k=0;k<8;k++)n=n&1?0xedb88320^(n>>>1):n>>>1;return n>>>0;});
function crc(bytes){let n=0xffffffff;for(const b of bytes)n=crcTable[(n^b)&255]^(n>>>8);return(n^0xffffffff)>>>0;}
function header(n){const a=new Uint8Array(n);return{a,v:new DataView(a.buffer)};}
function safePart(raw){let name;try{name=decodeURIComponent(raw);}catch{name=raw;}return(name.replace(/[\\/\u0000-\u001f\u007f<>:"|?*]/g,'_').replace(/^\.+$/,'_').slice(0,70)||'_');}
function pathFor(f){try{const u=new URL(f.url);return'resources/'+String(f.index).padStart(5,'0')+'/'+safePart(u.host)+'/'+u.pathname.split('/').filter(Boolean).slice(-64).map(safePart).join('/')+(u.pathname.endsWith('/')?'index.html':'');}catch{return'_siteport/'+String(f.index).padStart(5,'0')+'-'+safePart(f.url.split(':').pop());}}
async function zip(g){
 if(g.phase!=='ready')throw Error('初回読み込みの完了前には保存できません。');
 const entries=[];const manifest={version:VERSION,target:g.target,started_at:new Date(g.started).toISOString(),finished_at:new Date(g.finished).toISOString(),boundary:g.reason,scope:g.mode==='current-page'?'Available browser-delivered responses through this snapshot, plus stored MineFun public assets. Decoded bodies; cache-only assets may predate this visit. Not an offline-replay package.':'Responses actually read during initial load; decoded browser-delivered bytes, not an offline-replay package. No later navigation or interaction requests.',live_streams_excluded:g.excluded,issues:[...(g.issues||[])],partial:!!g.issues?.length,files:[]};
 for(const f of [...g.files].sort((a,b)=>a.index-b.index)){const item=f.snapshotBlob?{blob:f.snapshotBlob}:await get('files',f.key);if(!item?.blob){manifest.partial=true;manifest.issues.push({reason:'saved-body-missing',url:f.url});continue;}const path=pathFor(f);entries.push({name:path,blob:item.blob,type:f.type});const{key,snapshotBlob,...meta}=f;manifest.files.push({...meta,path});}
 entries.push({name:'manifest.json',blob:new Blob([JSON.stringify(manifest,null,2)],{type:'application/json'}),type:'application/json'});
 entries.push({name:'README.txt',blob:new Blob(['SitePort best-effort response archive\nMissing/failed/unfinished responses and truncated files are listed in manifest.json. A partial archive is still downloadable.\nContains decoded response bytes available in this browser, including images/scripts/styles/API responses. See manifest scope and source: cache-only assets can predate this visit.\nNot a complete website or an offline replay. Initial mode stops at its first-load boundary; current-page mode includes later finite responses through the snapshot. WebSocket messages and open live event streams are not files in this archive.\nURLs and page content may be private. Do not share without reviewing manifest.json and the files.\n']),type:'text/plain'});
 const chunks=[],directory=[];let offset=0;
 for(const entry of entries){
  const name=new TextEncoder().encode(entry.name),bytes=new Uint8Array(await entry.blob.arrayBuffer()),checksum=crc(bytes);let payload=entry.blob,method=0;
  if(bytes.length>1024&&/(?:text\/|javascript|json|xml|svg)/i.test(entry.type)&&typeof CompressionStream!=='undefined')try{const compressed=await new Response(entry.blob.stream().pipeThrough(new CompressionStream('deflate-raw'))).blob();if(compressed.size<payload.size){payload=compressed;method=8;}}catch{}
  const local=header(30);local.v.setUint32(0,0x04034b50,true);local.v.setUint16(4,20,true);local.v.setUint16(6,0x800,true);local.v.setUint16(8,method,true);local.v.setUint16(12,33,true);local.v.setUint32(14,checksum,true);local.v.setUint32(18,payload.size,true);local.v.setUint32(22,bytes.length,true);local.v.setUint16(26,name.length,true);
  chunks.push(local.a,name,payload);
  const central=header(46);central.v.setUint32(0,0x02014b50,true);central.v.setUint16(4,20,true);central.v.setUint16(6,20,true);central.v.setUint16(8,0x800,true);central.v.setUint16(10,method,true);central.v.setUint16(14,33,true);central.v.setUint32(16,checksum,true);central.v.setUint32(20,payload.size,true);central.v.setUint32(24,bytes.length,true);central.v.setUint16(28,name.length,true);central.v.setUint32(42,offset,true);directory.push(central.a,name);offset+=local.a.length+name.length+payload.size;
 }
 const directorySize=directory.reduce((n,a)=>n+a.length,0),end=header(22);end.v.setUint32(0,0x06054b50,true);end.v.setUint16(8,entries.length,true);end.v.setUint16(10,entries.length,true);end.v.setUint32(12,directorySize,true);end.v.setUint32(16,offset,true);
 return{blob:new Blob([...chunks,...directory,end.a],{type:'application/zip'}),summary:{files:manifest.files.length,bytes:manifest.files.reduce((n,f)=>n+f.bytes,0),partial:manifest.partial}};
}
self.addEventListener('message',event=>{
 const data=event.data;if(!data?.type?.startsWith('siteport-code:'))return;
 event.waitUntil((async()=>{
  await ready;
  if(data.type==='siteport-code:observe'){event.ports[0]?.postMessage({active:[...groups.values()].some(g=>['collecting','draining'].includes(g.phase)&&g.clients.has(event.source?.id))});return;}
  if(data.type==='siteport-code:resources'){
   for(const g of groups.values())if(g.phase==='collecting'&&g.clients.has(event.source?.id)){
    for(const item of (Array.isArray(data.urls)?data.urls:[]).slice(0,MAX_FILES)){
     if(typeof item.url!=='string')continue;const info=transport(item.url);if(!info||info.sid!==g.sid||g.seen?.has(item.url))continue;
     // Chrome may satisfy images from its renderer memory cache without a
     // fetch event. Read that exact already-cached response without any network
     // fallback. Never re-download and call it the original response.
     g.seen.add(item.url);g.pending++;g.changed=Date.now();
     const ticket={group:g,index:++g.sequence,requestURL:item.url,logical:info.logical,method:'GET',destination:item.type||'',range:'',navigation:false};
     try{const response=await fetch(new Request(item.url,{mode:'same-origin',cache:'only-if-cached',credentials:'same-origin'}));if(response.status===504){g.pending--;warn(g,'browser-memory-cache-body-unavailable',info.logical);}else await save(ticket,response);}catch{await rejected(ticket);}
    }
    await checkpoint(g);
   }return;
  }
  if(data.type==='siteport-code:frame-loaded'){for(const g of groups.values())if(g.rootClient===event.source?.id&&['collecting','draining'].includes(g.phase)){g.loaded=g.loaded||Date.now();g.changed=Date.now();await persist(g);}return;}
  if(data.type==='siteport-code:interaction'){
   for(const g of groups.values())if(g.mode!=='current-page'&&g.phase==='collecting'&&g.clients.has(event.source?.id)){g.phase='draining';g.reason='first-user-interaction';g.changed=Date.now();await persist(g);}return;
  }
  const reply=x=>event.ports[0]?.postMessage(x);
  try{
   const owner=event.source?.id;if(!owner)throw Error('収集元の画面を確認できません。');
   if(data.type==='siteport-code:begin'){
    const u=new URL(data.target);if(!['http:','https:'].includes(u.protocol)||u.username||u.password||!/^[A-Za-z0-9_-]{20,80}$/.test(data.sid||''))throw Error('収集先URLが不正です。');
    for(const g of [...groups.values()]){
     if(Date.now()-g.started>TTL||g.owner===owner||!(await self.clients.get(g.owner)))await erase(g.token);
     else if(g.sid===data.sid&&['collecting','draining'].includes(g.phase))throw Error('別タブで初回ファイルを収集中です。完了後に再試行してください。');
    }
    const g={mode:data.mode==='current-page'?'current-page':'initial',token:crypto.randomUUID(),owner,sid:data.sid,target:u.href,phase:'collecting',started:Date.now(),changed:Date.now(),loaded:0,claimed:false,pending:0,sequence:0,bytes:0,files:[],excluded:[],issues:[],clients:new Set(),urls:new Set(),seen:new Set()};groups.set(g.token,g);await persist(g);reply(publicState(g));return;
   }
   const g=groups.get(data.token);if(!g||g.owner!==owner)throw Error('初回ファイルの保存期限が切れたか、別のタブです。再読み込みしてください。');
   if(Date.now()-g.started>TTL){await erase(g.token);throw Error('一時保存の30分の期限が切れました。');}
   if(data.type==='siteport-code:loaded'){g.loaded=g.loaded||Date.now();g.changed=Date.now();}
   if(data.type==='siteport-code:cancel'){await erase(g.token);reply({ok:true});return;}
   await settle(g);
   if(data.type==='siteport-code:zip'&&g.mode==='current-page'&&g.phase==='collecting'){
    await recoverCached(g,Array.isArray(data.urls)?data.urls:[]);
    const archive=await zip(currentSnapshot(g));reply({ok:true,...archive,name:'site-code-'+new URL(g.target).hostname+'.zip',continuing:true});return;
   }
   if(data.type==='siteport-code:zip'){await freeze(g,'manual-current-snapshot');const archive=await zip(g);reply({ok:true,...archive,name:'site-code-'+new URL(g.target).hostname+'.zip'});return;}
   reply(publicState(g));
  }catch(e){reply({error:e.message||'ZIP保存に失敗しました。',version:VERSION});}
 })());
});
self.SitePortCodeCapture={ready,start,save,rejected};
})();
