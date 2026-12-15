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
const $=id=>document.getElementById(id),sid=window.__SITEPORT_SESSION__,scope='/s/'+sid;
const managementFetch=window.fetch.bind(window);
const trafficInspector=new window.SitePortTrafficInspector({sid,toast:t=>toast(t),getTarget:()=>{try{return current;}catch{return '';}}});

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

let current='',polling=false,cursor=0,epoch='',stats=null,serverStats=null,meterInfo=null,siteStats=null,sessionMeterGroups={},toastTimer,localSequence=0;
let cacheReady=Promise.resolve(),cacheBusy=false;
if(window.top!==window){$('previewNotice').hidden=false;$('openManagement').href=location.href;}
window.addEventListener('message',e=>{if(e.source!==$('page').contentWindow||e.data?.kind!=='siteport-clipboard-denied')return;$('previewNotice').hidden=false;$('openManagement').href=location.href;$('clipboardNotice').textContent=' クリップボードへの書き込みをブラウザが拒否しました。外側プレビューの権限を確認するか、別タブで再試行してください。';});
const codeExport=new window.SitePortInitialCodeExport({frame:$('page'),button:$('codeDownload'),status:$('codeState'),sid,auto:window.__SITEPORT_CODE_AUTO__});
let pollTimer=null;
function logsVisible(){return !document.hidden&&!document.documentElement.classList.contains('direct-view')&&!document.body.classList.contains('game-full')&&!$('logs').hidden;}
function pollDelay(){if(document.hidden)return 60000;if(document.documentElement.classList.contains('direct-view')||document.body.classList.contains('game-full'))return 20000;return logsVisible()?2000:8000;}
function queuePoll(delay=pollDelay()){clearTimeout(pollTimer);pollTimer=setTimeout(()=>poll(),delay);}

function cacheMessage(type){return new Promise((resolve,reject)=>{const worker=navigator.serviceWorker?.controller;if(!worker)return reject(Error('未接続'));const channel=new MessageChannel(),timer=setTimeout(()=>reject(Error('応答なし')),8000);channel.port1.onmessage=e=>{clearTimeout(timer);resolve(e.data);};worker.postMessage({type},[channel.port2]);});}
async function cacheInfo(){if(cacheBusy||!navigator.serviceWorker?.controller)return;cacheBusy=true;try{const d=await cacheMessage('siteport-cache-info');$('cacheStatus').textContent='PC保存：'+d.items+' 素材 / '+size(d.bytes)+'（上限128 MB）';}catch{}finally{cacheBusy=false;}}
if(window.isSecureContext&&'serviceWorker' in navigator){
 cacheReady=(async()=>{try{
  const registration=await navigator.serviceWorker.register('/siteport-cache-sw.js',{scope:'/',updateViaCache:'none'});
  const installing=registration.installing||registration.waiting;if(installing)await Promise.race([new Promise(resolve=>{const changed=()=>{if(['activated','redundant'].includes(installing.state)){installing.removeEventListener('statechange',changed);resolve();}};installing.addEventListener('statechange',changed);changed();}),new Promise(resolve=>setTimeout(resolve,8000))]);
  await Promise.race([navigator.serviceWorker.ready,new Promise((_,reject)=>setTimeout(()=>reject(Error('起動待ち')),6000))]);
  if(!navigator.serviceWorker.controller)await new Promise(resolve=>{const done=()=>{clearTimeout(timer);navigator.serviceWorker.removeEventListener('controllerchange',done);resolve();};const timer=setTimeout(done,3000);navigator.serviceWorker.addEventListener('controllerchange',done);});
  if(!navigator.serviceWorker.controller)throw Error('再読み込み後に有効');
  await cacheInfo();
 }catch(e){$('cacheStatus').textContent='PC保存：利用不可（通常キャッシュで動作）';}})();
}else $('cacheStatus').textContent='PC保存：HTTPS・通常ブラウザで有効';
$('cacheClear').onclick=async()=>{try{await cacheMessage('siteport-cache-clear');await cacheInfo();toast('PCに保存したMineFun素材を削除しました。次回は再取得します');}catch{toast('PCキャッシュに接続できません。HTTPSの通常ブラウザで開いてください');}};
setInterval(()=>{if(logsVisible())cacheInfo();},10000);
let economy=true;
$('economy').onclick=async()=>{const b=$('economy');b.disabled=true;try{const r=await fetch(scope+'/__up/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({economy:!economy})});if(!r.ok)throw Error('HTTP '+r.status);economy=(await r.json()).economy;b.textContent='節約 '+(economy?'ON':'OFF');toast('MineFunの動画・大きなBGM省略を'+(economy?'有効':'無効')+'にしました。ページを再読込してください');}catch(e){toast('設定できませんでした：'+e.message);}finally{b.disabled=false;}};
const records=new Map(),suppressed=new Set();
// Display-only classifications. Never change capture or transport based on UI.
const logCategories=[['fetch','Fetch'],['xhr','XHR'],['ws','WS / WSS'],['resource','リソース'],['http','HTTP中継 / SSE'],['navigation','ページ / 遷移'],['error','その他のエラー・警告'],['other','その他']];
const logCategoryKey='siteport:log-visible-types:v1';
let visibleLogTypes=new Set(logCategories.map(([key])=>key)),focusedLogNumber=null;
try{const saved=JSON.parse(localStorage.getItem(logCategoryKey)||'null');if(Array.isArray(saved))visibleLogTypes=new Set(saved.filter(key=>logCategories.some(([k])=>k===key)));}catch{}
function logCategory(e){
 const kind=String(e.kind||'').toLowerCase(),type=String(e.type||'').toLowerCase();
 if(kind==='fetch'||kind.startsWith('fetch-'))return 'fetch';
 if(kind==='xhr'||kind.startsWith('xhr-')||kind==='xmlhttprequest')return 'xhr';
 if(kind==='ws'||kind.startsWith('ws-')||kind==='websocket'||kind.startsWith('websocket-'))return 'ws';
 if(kind==='resource'||kind.startsWith('resource-')){if(type==='fetch')return 'fetch';if(type==='xmlhttprequest')return 'xhr';return 'resource';}
 if(kind==='page'||/^(?:navigation|navigate|history|location)(?:-|$)/.test(kind))return 'navigation';
 if(/(?:error|warning|denial|challenge|rate-limit)/.test(kind))return 'error';
 if(/^(?:proxy-http|proxy-request|http-trace-|sse-|binary-stream|cache-hit|economy-skip)/.test(kind))return 'http';
 return 'other';
}
function saveLogTypes(){try{localStorage.setItem(logCategoryKey,JSON.stringify([...visibleLogTypes]));}catch{}}
function syncLogTypeControls(){for(const input of document.querySelectorAll('#logTypeChecks input'))input.checked=visibleLogTypes.has(input.value);$('logFocusBar').hidden=focusedLogNumber===null;$('logFocusLabel').textContent=focusedLogNumber===null?'':'通信ログ #'+focusedLogNumber+' だけ表示中';}
for(const [key,title] of logCategories){const label=document.createElement('label'),input=document.createElement('input'),count=document.createElement('span');input.type='checkbox';input.value=key;input.dataset.logType=key;input.setAttribute('aria-label',title+'を表示');count.dataset.logTypeCount=key;count.textContent='0件';label.append(input,document.createTextNode(title+' '),count);$('logTypeChecks').append(label);input.onchange=()=>{if(input.checked)visibleLogTypes.add(key);else visibleLogTypes.delete(key);focusedLogNumber=null;saveLogTypes();syncLogTypeControls();render();};}
function setLogTypes(types){visibleLogTypes=new Set(types);focusedLogNumber=null;saveLogTypes();syncLogTypeControls();render();}
$('logTypesAll').onclick=()=>setLogTypes(logCategories.map(([key])=>key));
$('logTypesNone').onclick=()=>setLogTypes([]);
$('logFiltersReset').onclick=()=>{$('filter').value='';setLogTypes(logCategories.map(([key])=>key));};
$('logFocusClear').onclick=()=>{focusedLogNumber=null;syncLogTypeControls();render();};
syncLogTypeControls();

const size=n=>{n=Number(n)||0;if(n<1000)return n.toLocaleString()+' B';const u=['KB','MB','GB','TB'];let i=-1;do{n/=1000;i++;}while(n>=1000&&i<u.length-1);return n.toLocaleString(undefined,{maximumFractionDigits:2})+' '+u[i];};
function toast(t){$('toast').textContent=t;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').textContent='',5500);}
function health(t,bad=false){$('loghealth').textContent=t;$('loghealth').className=bad?'bad':'';}
function add(entry){if(!entry||typeof entry!=='object')return;const key=entry.client_event_id||('server:'+epoch+':'+entry.id);if(suppressed.has(key))return;const old=records.get(key);records.set(key,{...entry,_order:old?old._order:++localSequence});while(records.size>2500)records.delete(records.keys().next().value);}
let gameFull=false,nativeFull=false;
async function leaveFullscreen(){
 gameFull=false;document.body.classList.remove('game-full');
 if(nativeFull&&document.fullscreenElement){try{await document.exitFullscreen();}catch{}}
 nativeFull=false;
}
$('fullscreen').onclick=async()=>{
 if($('page').hidden)return;
 gameFull=true;nativeFull=false;document.body.classList.add('game-full');
 try{if(!document.documentElement.requestFullscreen)throw Error('unsupported');await document.documentElement.requestFullscreen();nativeFull=gameFull&&!!document.fullscreenElement;}
 catch{if(gameFull)toast('ブラウザ全画面は利用できないため、ウィンドウ内で最大化しました。終了ボタンかEscで戻れます');}
};
$('exitFullscreen').onclick=leaveFullscreen;
document.addEventListener('fullscreenchange',()=>{if(gameFull&&nativeFull&&!document.fullscreenElement){gameFull=false;nativeFull=false;document.body.classList.remove('game-full');}});
const fullEscape=e=>{if(e.key==='Escape'&&gameFull)leaveFullscreen();};
document.addEventListener('keydown',fullEscape);
$('page').addEventListener('load',()=>{try{$('page').contentDocument?.addEventListener('keydown',fullEscape);}catch{}});
function navigationURL(value){const bytes=new TextEncoder().encode(value);return '/'+btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')+'/bg/'+sid;}
async function open(value){let u;try{value=value.trim();if(!/^https?:\/\//i.test(value))value='https://'+value;u=new URL(value);if(!['http:','https:'].includes(u.protocol)||u.username||u.password)throw 0;}catch{toast('HTTP/HTTPSのURLを入力してください');return;}
 const standalone=$('displayMode').value==='standalone'||($('displayMode').value==='auto'&&u.hostname==='excalidraw.com');
 // Reserve the tab during the click, before asynchronous metering can lose user activation.
 const tab=standalone?window.open('about:blank','_blank'):null;
 if(standalone&&!tab){toast('ポップアップがブロックされました。「単独タブ」を許可するか画面内表示を選んでください');return;}
 if(tab)try{tab.opener=null;}catch{}
 await cacheReady;
 const sequence=await prepareLoadMeter(u.href);if(sequence===null||sequence!==loadSequence){tab?.close();return;}
 if(!await codeExport.begin(u.href)){tab?.close();return;}
 if(standalone){
  tab.location.replace(navigationURL(u.href));current=u.href;$('url').value=current;$('standalone').disabled=false;
  $('page').src='about:blank';$('page').hidden=true;$('home').hidden=false;
  $('status').textContent='単独タブでプロキシ経由表示 · '+u.hostname;return;
 }
 current=u.href;applyBrowserLedger(readBrowserLedger());renderSiteMeter();$('fullscreen').disabled=false;$('standalone').disabled=false;$('url').value=current;$('home').hidden=true;$('page').hidden=false;$('status').textContent='読み込み中 · '+current;
 if(innerWidth>760)$('logs').hidden=false;
 $('page').src=navigationURL(u.href);$('page').removeAttribute('srcdoc');delete $('page').dataset.reloadRestore;
}
$('standalone').onclick=()=>{
 if(!current)return;
 try{const u=new URL(current);window.open(SPB64.pack(scope+'/p/'+u.protocol.slice(0,-1)+'/'+u.host+u.pathname+u.search+u.hash),'_blank','noopener,noreferrer');}
 catch{toast('単独表示のURLを作れませんでした');}
};
$('linkbtn').onclick=()=>{
 const value=current||$('url').value.trim()||'https://minefun.io/';
 try{const u=new URL(/^https?:\/\//i.test(value)?value:'https://'+value);if(!['http:','https:'].includes(u.protocol)||u.username||u.password)throw Error();
 const bytes=new TextEncoder().encode(u.href);let binary='';for(const b of bytes)binary+=String.fromCharCode(b);
 const token=btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
 $('linkValue').value=location.origin+'/'+token;$('linkDialog').showModal();$('linkValue').focus();$('linkValue').select();
 }catch{toast('有効なHTTP/HTTPS URLを入力してください');}
};
$('linkClose').onclick=()=>$('linkDialog').close();
$('address').onsubmit=e=>{e.preventDefault();open($('url').value);};document.querySelectorAll('[data-url]').forEach(b=>b.onclick=()=>open(b.dataset.url));
$('homebtn').onclick=()=>{codeExport.cancel();leaveFullscreen();$('fullscreen').disabled=true;$('standalone').disabled=true;$('page').src='about:blank';$('page').hidden=true;$('home').hidden=false;current='';loadSequence++;loadVisit=null;siteStats=null;renderSiteMeter();$('status').textContent='準備完了 · URLを入力してください';};
$('reload').onclick=async()=>{if(!current)return;const target=current,sequence=await prepareLoadMeter(target);if(sequence===null||sequence!==loadSequence)return;
 await codeExport.begin(target);
 try{const r=await fetch(scope+'/__up/page-open',{method:'POST',cache:'no-store'});if(!r.ok){const text=await r.text();if(!$('page').hasAttribute('srcdoc'))try{$('page').dataset.reloadRestore=$('page').contentWindow.location.href;}catch{}$('page').srcdoc='<meta charset="utf-8"><pre>'+text.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))+'</pre>';poll();return;}
 if($('page').hasAttribute('srcdoc')){if($('page').dataset.reloadRestore)$('page').src=$('page').dataset.reloadRestore;$('page').removeAttribute('srcdoc');delete $('page').dataset.reloadRestore;}else $('page').contentWindow.location.reload();}catch{toast('再読み込みを開始できませんでした。もう一度お試しください');}};
$('page').addEventListener('load',()=>{codeExport.loaded();if(current)$('status').textContent='ページ応答あり · '+current;poll();});
$('logbtn').onclick=()=>{$('logs').hidden=!$('logs').hidden;render();poll();};$('closelog').onclick=()=>$('logs').hidden=true;$('filter').oninput=render;$('refreshlog').onclick=()=>poll();
window.addEventListener('message',e=>{
 if(e.origin!==location.origin)return;
 if(e.data?.type==='siteport:events'){
  if(e.data.session!==sid||!Array.isArray(e.data.batch)||e.data.batch.length>100)return;
  // Accept only this displayed frame or its descendants, never another tab.
  const queue=[$('page').contentWindow];let belongs=false;
  for(let i=0;i<queue.length&&i<64;i++){const w=queue[i];if(w===e.source){belongs=true;break;}try{for(let j=0;j<w.frames.length&&queue.length<64;j++)queue.push(w.frames[j]);}catch{}}
  if(!belongs)return;
  const body=JSON.stringify(e.data.batch);if(new TextEncoder().encode(body).length>262144)return;
  sendLogBody(managementFetch,scope+'/__up/events',body,AbortSignal.timeout(6000))
   .then(r=>{e.ports[0]?.postMessage({status:r.status});}).catch(()=>{try{e.ports[0]?.postMessage({status:503});}catch{}});
  return;
 }
 if(e.source!==$('page').contentWindow)return;
 if(e.data?.type==='siteport:log'){add(e.data.event);scheduleRender();return;}
 if(e.data?.type!=='siteport:page')return;
 if(loadVisit?.status==='preparing')return;
 try{const u=new URL(e.data.url);if(!['http:','https:'].includes(u.protocol))return;current=u.href;applyBrowserLedger(readBrowserLedger());renderSiteMeter();$('url').value=current;$('status').textContent=(e.data.title||'ページ応答あり')+' · '+u.hostname;}catch{}
});
let scheduled=false;
function scheduleRender(){if(!logsVisible()||scheduled)return;scheduled=true;setTimeout(()=>{scheduled=false;render();},300);}
function render(){$('count').textContent=records.size;if(!logsVisible())return;const all=[...records.values()].sort((a,b)=>a._order-b._order),q=$('filter').value.toLowerCase();
 const counts=Object.fromEntries(logCategories.map(([key])=>[key,0]));for(const e of all)counts[logCategory(e)]++;
 for(const label of document.querySelectorAll('[data-log-type-count]'))label.textContent=counts[label.dataset.logTypeCount]+'件';
 const matched=all.filter(e=>visibleLogTypes.has(logCategory(e))&&(focusedLogNumber===null||e._order===focusedLogNumber)&&('通信ログ #'+e._order+' '+JSON.stringify(e)).toLowerCase().includes(q)),list=matched.slice(-250).reverse(),frag=document.createDocumentFragment();
 $('logFilterSummary').textContent='表示 '+list.length+'件 / 条件一致 '+matched.length+'件 / 保持 '+all.length+'件'+(matched.length>250?'（最新250件を表示）':'');
 if(!list.length){const d=document.createElement('div');d.className='empty';d.textContent=!visibleLogTypes.size?'表示する分類が選択されていません。チェックを入れるか「全分類ON」を押してください。':focusedLogNumber!==null?'選択したログは現在の保持対象にありません。1件表示を解除してください。':q||all.length?'条件に一致するログがありません。':'ログ接続状況は上の表示で確認できます。サイトを開くと記録が始まります。';frag.append(d);}
 for(const e of list){const d=document.createElement('div');d.className='entry';d.dataset.logNumber=String(e._order);d.dataset.logCategory=logCategory(e);d.tabIndex=0;d.setAttribute('role','button');d.title='記録した通信本文を見る';const view=()=>trafficInspector.openForLog(e);d.addEventListener('click',ev=>{if(!ev.target.closest('details,button,input,a'))view();});d.addEventListener('keydown',ev=>{if(!ev.target.closest('details,button,input,a')&&(ev.key==='Enter'||ev.key===' ')){ev.preventDefault();view();}});const meta=document.createElement('div');meta.className='meta';const code=document.createElement('span');code.className=Number(e.status)>=400||String(e.kind).includes('error')?'code bad':'code';code.textContent=e.status??'—';const info=document.createElement('span');info.textContent='通信ログ #'+e._order+' · '+(e.kind||'event')+(e.ms!==undefined?' · '+e.ms+' ms':'')+(e.bytes!==undefined?' · '+size(e.bytes):'');meta.append(code,info);const u=document.createElement('div');u.className='url';u.textContent=e.url||'';d.append(meta,u);if(e.message){const m=document.createElement('div');m.className='error';m.textContent=String(e.message).slice(0,700);d.append(m);}if(String(e.kind).startsWith('http-trace-')){const details=document.createElement('details'),summary=document.createElement('summary'),pre=document.createElement('pre');summary.textContent='通信の詳細（伏せ字あり）';pre.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere';const {_order,...detail}=e;pre.textContent=JSON.stringify(detail,null,2);details.append(summary,pre);d.append(details);}const tools=document.createElement('div');tools.className='log-row-tools';
 const onlyType=document.createElement('button');onlyType.type='button';onlyType.textContent='この種類だけ';onlyType.setAttribute('aria-label','通信ログ #'+e._order+' と同じ分類だけ表示');onlyType.onclick=ev=>{ev.stopPropagation();$('filter').value='';setLogTypes([logCategory(e)]);};
 const onlyLog=document.createElement('button');onlyLog.type='button';onlyLog.textContent='このログだけ表示';onlyLog.setAttribute('aria-label','通信ログ #'+e._order+' だけ表示');onlyLog.onclick=ev=>{ev.stopPropagation();focusedLogNumber=e._order;visibleLogTypes.add(logCategory(e));$('filter').value='';syncLogTypeControls();render();};
 tools.append(onlyType,onlyLog);d.append(tools);frag.append(d);}
 $('entries').replaceChildren(frag);
}
function currentOrigin(){try{return current?new URL(current).origin:'';}catch{return '';}}
// Browser-local ledger. Never use these editable counters for enforcement.
const browserMeterKey='siteport:browser-meter:v1';
const meterFields={http:['client_rx','client_tx','upstream_rx','upstream_tx','requests','suppressed'],ws:['client_rx','client_tx','upstream_rx','upstream_tx','connections']};
let browserLedgerMemory=null,meterStorageMode='localStorage',currentWsActive=0;
function blankMeter(started=new Date().toISOString()){
 const value={started_at:started,http:{},ws:{active:0}};
 for(const [protocol,fields] of Object.entries(meterFields))for(const field of fields)value[protocol][field]=0;
 return value;
}
function mergeMeterSnapshot(saved,incoming){
 if(!incoming)return;
 for(const [protocol,fields] of Object.entries(meterFields))for(const field of fields){
  const value=incoming[protocol]?.[field];
  if(Number.isSafeInteger(value)&&value>=0)saved[protocol][field]=Math.max(saved[protocol][field]||0,value);
 }
}
function localMeterSnapshot(ledger,origin=null){
 const result=blankMeter(ledger.started_at);
 for(const source of Object.values(ledger.sources)){
  const value=origin?source.sites?.[origin]:source.stats;if(!value)continue;
  for(const [protocol,fields] of Object.entries(meterFields))for(const field of fields)result[protocol][field]+=Number(value[protocol]?.[field])||0;
 }
 const h=result.http,w=result.ws;
 if(!origin)w.active=currentWsActive;
 result.total={upload:h.client_rx+w.client_rx,download:h.client_tx+w.client_tx,
  client_total:h.client_rx+w.client_rx+h.client_tx+w.client_tx,http_total:h.client_rx+h.client_tx,ws_total:w.client_rx+w.client_tx,
  outbound_reference:h.upstream_tx+w.upstream_tx+h.client_tx+w.client_tx,
  all_four_legs:h.client_rx+h.client_tx+h.upstream_rx+h.upstream_tx+w.client_rx+w.client_tx+w.upstream_rx+w.upstream_tx};
 return result;
}
function storageWarning(){
 const warning=$('meterWarning');warning.hidden=false;
 warning.textContent='ブラウザ保存が使えないため、このタブのメモリで集計中です。閉じると消えます。';
}
function readBrowserLedger(){
 if(meterStorageMode==='localStorage'){
  try{
   const raw=localStorage.getItem(browserMeterKey);
   if(raw){const value=JSON.parse(raw);if(value.version!==1||!value.sources||typeof value.sources!=='object'||Array.isArray(value.sources))throw Error('Invalid meter data');browserLedgerMemory=value;}
   else if(!browserLedgerMemory)browserLedgerMemory={version:1,started_at:new Date().toISOString(),sources:{}};
  }catch{meterStorageMode='memory';storageWarning();}
 }
 return browserLedgerMemory||(browserLedgerMemory={version:1,started_at:new Date().toISOString(),sources:{}});
}
async function browserSourceKey(server){
 const raw=String(server)+':'+sid;
 if(globalThis.crypto?.subtle){const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw)));return Array.from(bytes.slice(0,16),b=>b.toString(16).padStart(2,'0')).join('');}
 // Opaque grouping only; this fallback is not a security boundary.
 let a=2166136261,b=2246822519;for(const c of raw){a=Math.imul(a^c.charCodeAt(0),16777619);b=Math.imul(b^c.charCodeAt(0),3266489917);}
 return (a>>>0).toString(16).padStart(8,'0')+(b>>>0).toString(16).padStart(8,'0');
}
function applyBrowserLedger(ledger){
 stats=localMeterSnapshot(ledger);
}
async function updateBrowserLedger(data){
 const source=await browserSourceKey(data.server_id),work=()=>{
  const ledger=readBrowserLedger(),row=ledger.sources[source]||(ledger.sources[source]={stats:blankMeter(),sites:{}});
  mergeMeterSnapshot(row.stats,data.stats);
  currentWsActive=Number(data.stats.ws?.active)||0;
  browserLedgerMemory=ledger;
  if(meterStorageMode==='localStorage')try{localStorage.setItem(browserMeterKey,JSON.stringify(ledger));}catch{meterStorageMode='memory';storageWarning();}
  applyBrowserLedger(ledger);
 };
 if(navigator.locks?.request&&meterStorageMode==='localStorage')await navigator.locks.request('siteport-browser-meter-v1',work);else work();
}
function meterPersistenceInfo(){return {mode:meterStorageMode,scope:'browser-local',sources:Object.keys(browserLedgerMemory?.sources||{}).length};}
window.addEventListener('storage',event=>{if(event.key===browserMeterKey&&event.newValue){applyBrowserLedger(readBrowserLedger());meters();}});
applyBrowserLedger(readBrowserLedger());
meters();

// One display/load interval, independent of the persistent browser ledger.
let loadSequence=0,loadVisit=null;
async function prepareLoadMeter(value){
 const sequence=++loadSequence,started=new Date().toISOString();
 current=value;loadVisit={sequence,started_at:started,status:'preparing'};
 siteStats={origin:currentOrigin(),scope:'current-display-session-delta',status:'preparing',stats:null};renderSiteMeter();
 const abort=new AbortController(),timer=setTimeout(()=>abort.abort(),6500);
 try{
  const response=await fetch(scope+'/__up/state?since='+cursor,{cache:'no-store',signal:abort.signal});
  if(!response.ok)throw Error('baseline HTTP '+response.status);
  const data=await response.json();if(!data.stats?.http||!data.stats?.ws||!data.server_id)throw Error('baseline format');
  if(sequence!==loadSequence)return null;
  const baseline=blankMeter(started);mergeMeterSnapshot(baseline,data.stats);
  const observed=blankMeter(started);mergeMeterSnapshot(observed,baseline);
  loadVisit={sequence,started_at:started,status:'ready',server:data.server_id,baseline,observed};
  await updateBrowserLedger(data);
  if(sequence!==loadSequence)return null;
  updateLoadMeter(data);renderSiteMeter();return sequence;
 }catch(error){
  if(sequence!==loadSequence)return null;
  loadVisit.status='error';siteStats={origin:currentOrigin(),scope:'current-display-session-delta',status:'error',error:'計測の開始値を取得できませんでした',stats:null};renderSiteMeter();return sequence;
 }finally{clearTimeout(timer);}
}
function updateLoadMeter(data){
 if(!loadVisit||loadVisit.status!=='ready')return;
 if(data.server_id!==loadVisit.server){
  loadVisit.status='error';siteStats={origin:currentOrigin(),scope:'current-display-session-delta',status:'error',error:'計測元サーバーが変わりました',stats:null};return;
 }
 mergeMeterSnapshot(loadVisit.observed,data.stats);
 const delta=blankMeter(loadVisit.started_at);
 for(const [protocol,fields] of Object.entries(meterFields))for(const field of fields)delta[protocol][field]=Math.max(0,loadVisit.observed[protocol][field]-loadVisit.baseline[protocol][field]);
 const snapshot=localMeterSnapshot({started_at:loadVisit.started_at,sources:{load:{stats:delta}}});snapshot.ws.active=Number(data.stats.ws?.active)||0;
 siteStats={origin:currentOrigin(),scope:'current-display-session-delta',status:'ready',started_at:loadVisit.started_at,stats:snapshot,
  note:'HTTP/WSS during this display interval, including cross-origin resources. Same-session activity in other tabs can also be included.'};
}

function renderSiteMeter(){
 const origin=currentOrigin(),data=siteStats?.origin===origin?siteStats:null;
 $('meterSite').textContent=!origin?'—':data?.stats?size(data.stats.total.client_total):data?.status==='error'?'計測不可':'計測準備中…';
 $('siteDetail').textContent=origin?(origin+' · '+(data?.error||'今回の表示中のHTTP＋WSS')):'サイト未選択';
}
const meterDebug={version:1,note:'Up to 300 poll samples and 100 anomaly records; no raw IP/credentials. Page reload clears this history.',samples:[],anomalies:[]};
let meterSampleSequence=0;
function recordMeterSample(sample){
 const previous=meterDebug.samples.findLast(row=>row.result==='ok');sample.sequence=++meterSampleSequence;sample.observed_at=new Date().toISOString();
 const anomalies=[];
 if(sample.result==='ok'&&previous?.result==='ok'){
  if(sample.server!==previous.server)anomalies.push('server-changed');
  else if(sample.group!==previous.group)anomalies.push('meter-group-changed');
  else{
   if(sample.client_bytes<previous.client_bytes)anomalies.push('client-total-decreased');
   if(sample.session_bytes<previous.session_bytes)anomalies.push('session-total-decreased');
   if(sample.server_bytes<previous.server_bytes)anomalies.push('server-total-decreased');
   if(sample.site_origin&&sample.site_origin===previous.site_origin&&sample.site_bytes!==null&&previous.site_bytes!==null&&sample.site_bytes<previous.site_bytes)anomalies.push('site-total-decreased');
  }
 }
 if(sample.result!=='ok')anomalies.push('poll-error');
 if(anomalies.length){
  const item={sequence:sample.sequence,observed_at:sample.observed_at,types:anomalies,previous:previous||null,current:{...sample}};
  meterDebug.anomalies.push(item);if(meterDebug.anomalies.length>100)meterDebug.anomalies.shift();
  // Raw server/IP anomalies remain in exports; they do not replace the browser ledger.
 }
 meterDebug.samples.push(sample);if(meterDebug.samples.length>300)meterDebug.samples.shift();
 $('meterDebugStatus').textContent='取得履歴 '+meterDebug.samples.length+'件 / 異常記録 '+meterDebug.anomalies.length+'件\n最新の検出：'+(meterDebug.anomalies.at(-1)?.types.join(', ')||'なし')+'\n最新：'+JSON.stringify(sample,null,2);
}
function meters(){renderSiteMeter();if(!stats)return;const h=stats.http,w=stats.ws,t=stats.total;
 $('meterTotal').textContent=size(t.client_total);$('meterHttp').textContent=size(t.http_total);$('meterWs').textContent=size(t.ws_total);$('meterEgress').textContent=size(t.outbound_reference);
 $('meterDirection').textContent='↑ '+size(t.upload)+' / ↓ '+size(t.download);
 $('httpDetail').textContent=h.requests+' 件 / 省略 '+(h.suppressed||0)+' 件';$('wsDetail').textContent='接続中（今セッション） '+w.active+' / 累計 '+w.connections;
 $('egressDetail').textContent='サーバー→配信元 ＋ 利用者';
 $('measureDetails').textContent='HTTP：利用者→プロキシ '+size(h.client_rx)+' / プロキシ→利用者 '+size(h.client_tx)+' / 配信元→プロキシ '+size(h.upstream_rx)+' / プロキシ→配信元 '+size(h.upstream_tx)+'\nWebSocket：利用者→プロキシ '+size(w.client_rx)+' / プロキシ→利用者 '+size(w.client_tx)+' / 配信元→プロキシ '+size(w.upstream_rx)+' / プロキシ→配信元 '+size(w.upstream_tx)+'\nサーバー全体・外向き参考値：'+size(serverStats?.total?.outbound_reference)+'\nブラウザ記録開始（UTC）：'+stats.started_at+'\n保存先：'+meterStorageMode+'\n生サーバー集計ID（表示累計とは別）：'+(meterInfo?.group||'旧版/未取得')+' / サーバー：'+(meterInfo?.server||'旧版/未取得');
}
async function poll({full=false}={}){if(polling)return;clearTimeout(pollTimer);polling=true;const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),6500);let more=false;
 const requestedSite=currentOrigin(),pollStart=performance.now(),includeEvents=full||logsVisible();let responseStatus=null,responseServer=null;
 try{
  const r=await fetch(scope+'/__up/state?since='+cursor+(includeEvents?'':'&events=0')+(requestedSite?'&site64='+SPB64.enc(requestedSite):''),{cache:'no-store',signal:controller.signal});
  responseStatus=r.status;responseServer=r.headers.get('X-SitePort-Server-ID');
  if(!r.ok)throw Error(r.status===410?'セッション切れ：プロキシのホームを再読み込みしてください':'ログAPI HTTP '+r.status);
  const data=await r.json();if(data.limits){const l=data.limits;$('limitStatus').textContent=l.enabled===false?'制限なし（プレビュー） · 通信量は計測中':'直近60秒：'+l.pages+'/'+l.page_limit+'回・'+size(l.bytes)+' / '+size(l.byte_limit)+(l.retry_after?'（停止中・あと約'+l.retry_after+'秒）':'');}if(!Array.isArray(data.events)||!data.stats)throw Error('ログAPIの応答形式が違います。Pythonバックエンドを確認してください');
  const restarted=!!epoch&&epoch!==data.server_id;if(restarted){cursor=0;records.clear();suppressed.clear();focusedLogNumber=null;syncLogTypeControls();}epoch=data.server_id;
  for(const e of data.events)add(e);if(!restarted&&data.events_included!==false)cursor=data.cursor??cursor;meterInfo=data.meter_info||null;serverStats=data.server_stats;sessionMeterGroups=data.session_meter_groups||{};
  await updateBrowserLedger(data);
  updateLoadMeter(data);
  recordMeterSample({result:'ok',http_status:r.status,request_ms:Math.round(performance.now()-pollStart),server:data.server_id,group:meterInfo?.group||null,
   meter_version:meterInfo?.version||'legacy',peer:meterInfo?.peer||null,forwarded_chain:meterInfo?.forwarded_chain||[],trust_proxy_headers:meterInfo?.trust_proxy_headers??null,
   server_uptime_s:meterInfo?.server_uptime_s??null,client_bytes:(data.client_stats||data.stats).total.client_total,display_bytes:stats.total.client_total,session_bytes:data.stats.total.client_total,server_bytes:serverStats?.total?.client_total??null,
   rolling_bytes:data.limits?.bytes??null,rolling_pages:data.limits?.pages??null,site_origin:data.site_meter?.origin||null,site_bytes:data.site_meter?.stats?.total?.client_total??null,
   session_meter_groups:sessionMeterGroups});
  if(!$('economy').disabled){economy=data.settings?.economy??true;$('economy').textContent='節約 '+(economy?'ON':'OFF');}more=logsVisible()&&(restarted||data.events.length>=300||requestedSite!==currentOrigin());
  $('pollStatus').textContent='表示更新：'+(pollDelay()/1000)+'秒間隔 · '+(includeEvents?'ログ＋計器':'計器のみ（ログはサーバーで継続記録）');renderUpstreamLatency();
  health('記録中 · '+new Date().toLocaleTimeString());meters();render();
 }catch(e){recordMeterSample({result:'error',http_status:responseStatus,server:responseServer,request_ms:Math.round(performance.now()-pollStart),error:e.name==='AbortError'?'timeout':String(e.message).slice(0,200)});health('取得失敗 · '+(e.name==='AbortError'?'応答タイムアウト':e.message),true);}
 finally{clearTimeout(timeout);polling=false;queuePoll(more&&logsVisible()?50:pollDelay());}
}
const latencyReport={browser_siteport:null,upstream:null,note:'HTTP RTT to SitePort and observed upstream-header waits are separate observations, not additive and not ICMP ping.'};
const median=values=>{const a=[...values].sort((a,b)=>a-b),m=Math.floor(a.length/2);return a.length?(a.length%2?a[m]:(a[m-1]+a[m])/2):null;};
function renderUpstreamLatency(){
 const origin=currentOrigin(),samples=[...records.values()].filter(e=>{if(e.kind!=='proxy-http'||!Number.isFinite(e.timings_ms?.upstream_headers)||e.status<200||e.status>=400)return false;try{return new URL(e.url).origin===origin;}catch{return false;}}).sort((a,b)=>a._order-b._order).slice(-20);
 if(!samples.length){latencyReport.upstream=null;$('upstreamLatencyStatus').textContent='配信元応答待ち：対象サイトの参考ログなし';return;}
 const value=median(samples.map(e=>e.timings_ms.upstream_headers)),reused=samples.filter(e=>e.upstream_reused).length;
 latencyReport.upstream={origin,header_wait_median_ms:value,samples:samples.length,connections_reused:reused,last_observed:samples.at(-1).time};
 $('upstreamLatencyStatus').textContent='配信元の応答ヘッダー待ち：中央値 '+value.toFixed(1)+' ms\n直近 '+samples.length+'件 / 接続再利用 '+reused+'件\n最終記録：'+samples.at(-1).time+'\n接続確立や配信元の処理を含む参考値。回線だけの遅延ではありません。';
}
$('measureLatency').onclick=async()=>{
 const button=$('measureLatency');if(button.disabled)return;button.disabled=true;const samples=[];latencyReport.browser_siteport=null;
 try{
  for(let i=0;i<5;i++){
   $('latencyStatus').textContent='SitePortまで測定中 '+(i+1)+'/5（初回は集計から除外）';
   const begin=performance.now(),r=await managementFetch(scope+'/__up/ping?probe='+Date.now()+'-'+i,{cache:'no-store',signal:AbortSignal.timeout(3500)});
   await r.arrayBuffer();const elapsed=performance.now()-begin;
   if(r.status!==204||r.headers.get('X-SitePort-Probe')!=='pong-v1')throw Error('計測用APIを確認できません（HTTP '+r.status+'）');
   const timing=r.headers.get('Server-Timing')?.match(/siteport;dur=([\d.]+)/);
   samples.push({rtt_ms:elapsed,server_processing_ms:timing?Number(timing[1]):null});
  }
  const measured=samples.slice(1),value=median(measured.map(e=>e.rtt_ms)),processing=measured.every(e=>e.server_processing_ms!==null)?median(measured.map(e=>e.server_processing_ms)):null;
  latencyReport.browser_siteport={observed_at:new Date().toISOString(),rtt_median_ms:value,rtt_min_ms:Math.min(...measured.map(e=>e.rtt_ms)),server_processing_median_ms:processing,discarded_warmup:1,samples};
  $('latencyStatus').textContent='ブラウザ⇄SitePort HTTP往復：中央値 '+value.toFixed(1)+' ms\n最小 '+Math.min(...measured.map(e=>e.rtt_ms)).toFixed(1)+' ms / 初回を除く4回\n同じ要求のSitePort処理：'+(processing===null?'不明':processing.toFixed(1)+' ms')+'\nプレビュー基盤の待ち時間も含みます。';
  await poll({full:true});renderUpstreamLatency();
 }catch(e){$('latencyStatus').textContent='測定できませんでした：'+(e.name==='TimeoutError'?'応答タイムアウト':e.message);}
 finally{button.disabled=false;}
};
let exportRefresh={status:'not-requested'};
async function refreshLogsForExport(){
 try{const r=await managementFetch(scope+'/__up/logs',{cache:'no-store',signal:AbortSignal.timeout(6500)});if(!r.ok)throw Error('HTTP '+r.status);const entries=await r.json();if(!Array.isArray(entries))throw Error('応答形式');for(const e of entries)add(e);exportRefresh={status:'ok',at:new Date().toISOString(),server_events:entries.length};render();renderUpstreamLatency();}
 catch(e){exportRefresh={status:'error',message:String(e.message)};toast('最新ログを取得できなかったため、保持済みログを保存します');}
}
const output=()=>JSON.stringify({body_recording_note:'Raw HTTP bodies and WebSocket messages are stored separately in this browser (up to 100,000,000 body bytes / 10,000 records / 30 minutes). They are not included in this metadata log export. Capture/archive/asset caches are separate. Raw bodies may contain credentials and private messages.',note:'HTTP body and WebSocket frame bytes only. TLS/TCP/IP, HTTP/upgrade headers, app/log API traffic, and direct browser traffic are excluded. Displayed cumulative values are stored in this browser; raw server meters reset on restart. Missing/unobserved session traffic cannot be recovered. Not provider billing measurements.',stats_scope:'browser-localStorage',latency:latencyReport,export_refresh:exportRefresh,meter_persistence:meterPersistenceInfo(),meter_info:meterInfo,stats,server_stats:serverStats,site_meter:siteStats,meter_debug:meterDebug,session_meter_groups:sessionMeterGroups,events:[...records.values()].map(({_order,...e})=>({...e,log_number:_order}))},null,2);
function textOutput(){
 const lines=['SitePort 読み込みログ・通信量','保存日時: '+new Date().toISOString(),'プロキシ: '+location.origin,'集計情報: '+JSON.stringify(meterInfo),'ブラウザ保存: '+JSON.stringify(meterPersistenceInfo()),
 '※ Cookie値・認証情報・会話本文は記録しません。ChatGPT入口のヘッダー詳細と入口エラーHTMLの伏せ字抜粋を含みます。共有前に確認してください。',
 '※ 累計表示はこのブラウザのlocalStorageに保存（利用不可時はタブ内メモリ）。制限・生のサーバー集計とは別です。TLS/TCP/IP等は除外。',
 '※ 表示中のフィルターに関係なく、現在保持しているログを保存します（最大2500件）。',
 'ログ取得状態: '+JSON.stringify(exportRefresh),'遅延の切り分け: '+JSON.stringify(latencyReport),'ログ接続状況: '+$('loghealth').textContent,'','=== 通信量（このブラウザの保存累計） ===',stats?JSON.stringify(stats,null,2):'未取得',
 '','=== サーバー全体の通信量（参考） ===',serverStats?JSON.stringify(serverStats,null,2):'未取得',
 '','=== 今回の読み込み通信量（現在の表示開始からのHTTP/WSS） ===',siteStats?JSON.stringify(siteStats,null,2):'未取得/未選択',
 '','=== 計器デバッグ：異常記録 ===',...meterDebug.anomalies.map(row=>JSON.stringify(row)),
 '','=== 計器デバッグ：取得履歴（最大300件） ===',...meterDebug.samples.map(row=>JSON.stringify(row)),
 '','=== このセッションの通信加算先 ===',JSON.stringify(sessionMeterGroups,null,2),'','=== イベント ==='];
 for(const {_order,...e} of [...records.values()].sort((a,b)=>a._order-b._order)){
  lines.push('通信ログ #'+_order+' ['+(e.time||'時刻不明')+'] '+(e.kind||'event')+'  status='+(e.status??'—')+(e.ms!==undefined?'  '+e.ms+' ms':''),e.url||'');
  for(const [k,v] of Object.entries(e))if(!['time','kind','status','ms','url'].includes(k))lines.push('  '+k+': '+(typeof v==='object'?JSON.stringify(v):String(v)));
  lines.push('');
 }
 return lines.join('\r\n');
}
$('downloadTxt').onclick=async()=>{await refreshLogsForExport();
 const u=URL.createObjectURL(new Blob(['\uFEFF',textOutput()],{type:'text/plain;charset=utf-8'})),a=document.createElement('a');
 a.href=u;a.download='siteport-log-traffic-'+Date.now()+'.txt';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),10000);
};
$('download').onclick=async()=>{await refreshLogsForExport();const u=URL.createObjectURL(new Blob([output()],{type:'application/json'})),a=document.createElement('a');a.href=u;a.download='siteport-log-traffic-'+Date.now()+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),10000);};
$('copy').onclick=async()=>{await refreshLogsForExport();try{await navigator.clipboard.writeText(output());toast('ログと通信量をコピーしました');}catch{const t=document.createElement('textarea');t.value=output();t.style.cssText='position:fixed;left:10px;bottom:10px;width:90vw;height:25vh;z-index:999';document.body.append(t);t.select();try{if(document.execCommand('copy')){toast('コピーしました');t.remove();return;}}catch{}toast('コピーが制限されています。「JSON保存」を使うか、選択中のテキストをコピーしてください');t.addEventListener('blur',()=>t.remove(),{once:true});}};
$('clear').onclick=()=>{for(const k of records.keys())suppressed.add(k);while(suppressed.size>5000)suppressed.delete(suppressed.values().next().value);records.clear();focusedLogNumber=null;syncLogTypeControls();render();toast('ログ表示のみクリアしました。通信量はリセットしていません');};
health('ログサーバーに接続中…');if(innerWidth>760)$('logs').hidden=false;
let lastLogsVisible=logsVisible();
new MutationObserver(()=>{const visible=logsVisible();if(visible&&!lastLogsVisible){render();poll();}else queuePoll();lastLogsVisible=visible;}).observe(document.body,{attributes:true,attributeFilter:['class']});
new MutationObserver(()=>{const visible=logsVisible();if(visible&&!lastLogsVisible){render();poll();}else queuePoll();lastLogsVisible=visible;}).observe($('logs'),{attributes:true,attributeFilter:['hidden']});
document.addEventListener('visibilitychange',()=>{lastLogsVisible=logsVisible();if(document.hidden)queuePoll();else poll();});
poll();
if(window.__SITEPORT_INITIAL_URL__)open(window.__SITEPORT_INITIAL_URL__);
})();
