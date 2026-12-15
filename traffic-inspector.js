/* Content search/viewer for browser-local traffic. Never executes captured code. */
(()=>{'use strict';
const TEXT=/^(?:text\/|application\/(?:[\w.-]*\+)?(?:json|xml)|application\/(?:x-)?(?:javascript|ecmascript))/i;
const textType=m=>m.kind==='ws'?m.text:TEXT.test(m.type)||/\.(?:js|mjs|cjs|css|json|txt|html?|xml|svg|csv|md)(?:\?|$)/i.test(m.url);
const size=n=>Number(n||0).toLocaleString()+' B';
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
class Inspector{
 constructor({sid,toast,getTarget=()=>''}){
  this.sid=sid;this.toast=toast;this.getTarget=getTarget;this.sequence=0;this.viewSequence=0;this.urls=[];
  const css=el('style');css.textContent=`#trafficPanel{border:1px solid #38506b;padding:9px;border-radius:8px;margin-top:10px}#trafficPanel summary{cursor:pointer;color:#83e8d2;font-size:12px}#trafficPanel small{display:block;line-height:1.7}#trafficPanel input[type=search]{width:100%;margin:9px 0;padding:8px;background:#0b1524;color:#eef;border:1px solid #53687e;border-radius:5px}#trafficPanel button,#trafficPanel select{font-size:11px;padding:6px;margin:2px}#trafficResults{max-height:260px;overflow:auto}.traffic-row{display:block;width:100%;text-align:left;white-space:normal;overflow-wrap:anywhere;background:#132435!important;border:1px solid #2b4859!important}.traffic-row small{color:#a6b9c9}.traffic-row pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#ffdfa0;font-size:11px}#payloadDialog{position:fixed;inset:3vh 3vw;width:min(1100px,94vw);max-width:94vw;height:88vh;max-height:92vh;margin:auto;background:#0e1928;color:#e7f2fc;border:1px solid #65baac;border-radius:12px;padding:18px;z-index:3000}#payloadDialog::backdrop{background:#000b}#payloadHeader{display:flex;gap:8px;align-items:center}#payloadHeader strong{flex:1}#payloadInfo{font:12px/1.65 system-ui;overflow-wrap:anywhere;margin:12px 0;color:#b6ccd9}#payloadBody{height:calc(100% - 125px);overflow:auto;border-top:1px solid #35506a;padding-top:10px}#payloadBody pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.65 ui-monospace,monospace}#payloadBody img{display:block;max-width:100%;max-height:100%;object-fit:contain;background:repeating-conic-gradient(#fff 0% 25%,#ccc 0% 50%) 50%/20px 20px}#bodyRecordBadge{font-size:10px;padding:3px 7px;color:#ffdf9a}.traffic-privacy{color:#ffd39b;font-size:10px;line-height:1.7;margin:7px 0}.entry[role=button]{cursor:pointer}.entry[role=button]:hover,.entry[role=button]:focus{outline:1px solid #4b9e91;background:#152e38}`;
  document.head.append(css);
  this.panel=el('details');this.panel.id='trafficPanel';
  this.panel.innerHTML='<summary>通信本文の検索・表示（ブラウザ内）</summary><p class="traffic-privacy">本文・WSSにはトークンや個人情報が含まれる場合があります。共有前に確認してください。本文はサーバーログへ送信しません。同じプロキシorigin内のサイトから完全には隔離されません。</p><label><input type="checkbox" id="bodyRecordEnabled" checked> 本文検索用の記録（このブラウザ全体・ZIP収集とは別）</label><label style="display:block;margin-top:9px"><input id="wsBodyRecordEnabled" type="checkbox"> 中継側でこのサイトのWSS本文を記録（初期OFF）</label><small id="wsBodyRecordNote">WSSの接続・通信量は追加計測OFFでも維持します。</small><small id="bodyRecordStats">記録状態を確認中…</small><button id="bodyRecordClear">保存済み本文を全削除</button><input id="bodySearch" type="search" placeholder="本文を横断検索／#123で本文ログ番号を指定" aria-label="記録本文を横断検索"><select id="bodySearchKind" aria-label="本文検索の対象"><option value="">すべて</option><option value="http">HTTP / HTTPS</option><option value="ws">WebSocket / WSS</option></select><button id="bodySearchRun">全文検索</button><small id="bodySearchStatus" role="status">本文ログ番号はこのブラウザの保存順（通常の通信ログとは別番号）。#123で番号検索。検索対象は記録できた本文とURLです。画像は名前・URLのみ。バイナリは意味解析しません。</small><div id="trafficResults"></div>';
  const head=document.querySelector('#logs .loghead');head.insertBefore(this.panel,head.querySelector('.measurement'));
  this.$=id=>document.getElementById(id);
  this.badge=el('button','本文記録：確認中');this.badge.id='bodyRecordBadge';document.querySelector('.statusline').append(this.badge);
  this.badge.onclick=()=>{this.$('logs').hidden=false;this.panel.open=true;this.refresh();requestAnimationFrame(()=>this.panel.scrollIntoView({block:'nearest'}));};
  this.dialog=el('dialog');this.dialog.id='payloadDialog';this.dialog.innerHTML='<div id="payloadHeader"><strong>通信内容</strong><button id="payloadDownload" disabled>元データを保存</button><button id="payloadClose">閉じる</button></div><div id="payloadInfo"></div><div id="payloadBody"></div>';document.body.append(this.dialog);
  this.$('payloadClose').onclick=()=>this.dialog.close();this.dialog.addEventListener('close',()=>{this.viewSequence++;this.revoke();this.$('payloadBody').replaceChildren();this.$('payloadInfo').textContent='';this.$('payloadDownload').onclick=null;this.$('payloadDownload').disabled=true;});
  this.$('bodySearchRun').onclick=()=>this.search();this.$('bodySearch').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();this.search();}});
  this.$('bodySearchKind').onchange=()=>this.search();
  this.$('bodyRecordEnabled').onchange=async()=>{this.relayEpoch++;try{this.status(await this.rpc('enabled',{enabled:this.$('bodyRecordEnabled').checked}));}catch(e){this.message(e.message);}};
  this.$('wsBodyRecordEnabled').onchange=async()=>{
   const site=this.wsSite(),on=this.$('wsBodyRecordEnabled').checked;this.relayEpoch++;
   if(!site){this.syncWsSetting();return;}
   if(on&&!confirm('WSS中継側で本文を読み取り、サーバーRAMに一時保持してこのブラウザへ渡します。秘密値を含む可能性があります。共有ログ・ディスクには保存しません。ゲーム側のWebSocket APIは追加変更しませんが、安全・互換性を保証する機能ではありません。新しい接続から有効です。ONにしますか？')){this.syncWsSetting();return;}
   try{const result=await this.relayRequest({enabled:on,site});this.relayState=result.status;this.syncWsSetting();this.message('WSS中継側記録 '+(on?'ON：対象ページを開き直すと新しい接続から記録します。':'OFF：サーバーの待機本文も削除しました。'));}catch(e){this.message(e.message);this.syncWsSetting();}
  };
  this.$('bodyRecordClear').onclick=async()=>{if(!confirm('このブラウザに記録したHTTP・WSS本文を全削除します。ZIP用の収集素材と素材キャッシュは別で、ここでは削除しません。よろしいですか？'))return;try{this.relayEpoch++;this.relayState=(await this.relayRequest({enabled:false,site:''})).status;this.status(await this.rpc('clear'));this.$('trafficResults').replaceChildren();this.$('payloadBody').replaceChildren();this.dialog.close();this.message('記録本文を削除しました。記録ONなら以後の通信は再び記録します。');}catch(e){this.message(e.message);}};
  this.panel.addEventListener('toggle',()=>{if(this.panel.open)this.refresh();});
  if(navigator.serviceWorker){navigator.serviceWorker.addEventListener('controllerchange',()=>this.refresh());navigator.serviceWorker.addEventListener('message',e=>{if(e.data?.type==='siteport-traffic:changed'&&e.data.sid===this.sid){clearTimeout(this.refreshTimer);this.refreshTimer=setTimeout(()=>{if(!document.hidden&&this.panel.open&&!this.$('logs').hidden)this.refresh();},300);}});}
  try{localStorage.removeItem('siteport-ws-body-recording-sites');}catch{}
  this.relayState={enabled:false};this.relayBusy=false;this.relayEpoch=0;this.bodyEnabled=true;this.pullRelay();this.relayTimer=setInterval(()=>{if(this.relayState?.enabled)this.pullRelay();},1500);
  window.addEventListener('pagehide',()=>{clearInterval(this.relayTimer);});
  this.refresh();
 }
 async rpc(type,extra={}){const worker=navigator.serviceWorker?.controller;if(!worker)throw Error('本文記録にはHTTPS／localhostとService Workerが必要です。接続後に再試行してください。');return new Promise((resolve,reject)=>{const c=new MessageChannel(),timer=setTimeout(()=>{c.port1.close();reject(Error('本文ワーカーの応答を待てませんでした。'));},60000);c.port1.onmessage=e=>{clearTimeout(timer);c.port1.close();e.data?.error?reject(Error(e.data.error)):resolve(e.data);};worker.postMessage({type:'siteport-traffic:'+type,sid:this.sid,...extra},[c.port2]);});}
 async relayRequest(settings){
  const r=await fetch('/s/'+this.sid+'/__up/ws-capture',{method:settings?'POST':'GET',cache:'no-store',headers:{'X-SitePort-Capture':window.__SITEPORT_WS_TOKEN__||'',...(settings?{'Content-Type':'application/json'}:{})},...(settings?{body:JSON.stringify(settings)}:{})});
  if(!r.ok)throw Error('WSS中継側記録に接続できません ('+r.status+')');return r.json();
 }
 async pullRelay(){if(this.relayBusy)return;this.relayBusy=true;const epoch=this.relayEpoch;
  try{
   if(this.relayState?.enabled){const st=await this.rpc('stats');if(epoch!==this.relayEpoch)return;this.status(st);if(!st.enabled)return;}
   const result=await this.relayRequest();if(epoch!==this.relayEpoch)return;
   this.relayState=result.status;
   if(!this.bodyEnabled&&result.status.enabled){this.relayState=(await this.relayRequest({enabled:false,site:''})).status;}
   else if(result.items?.length){
    const items=result.items.map(item=>{const raw=atob(item.data),a=new Uint8Array(raw.length);for(let i=0;i<raw.length;i++)a[i]=raw.charCodeAt(i);const {data,...meta}=item;return {...meta,blob:new Blob([a])};});
    if(epoch===this.relayEpoch){const st=await this.rpc('relay-import',{items});if(epoch===this.relayEpoch)this.status(st);}
   }
   this.syncWsSetting();
  }catch(e){this.$('wsBodyRecordNote').textContent=e.message;}finally{this.relayBusy=false;}
 }
 wsSite(){try{const u=new URL(this.getTarget());return ['http:','https:'].includes(u.protocol)?u.origin:'';}catch{return '';}}
 syncWsSetting(){const site=this.wsSite(),s=this.relayState||{};this.$('wsBodyRecordEnabled').disabled=!site||!this.bodyEnabled;this.$('wsBodyRecordEnabled').checked=!!site&&s.enabled&&s.site===site;this.$('wsBodyRecordNote').textContent=(s.enabled?'記録対象 '+s.site+'。':'初期OFF。')+'APIの追加書き換えなし。新しい接続から記録。サーバー一時保存は2 MiB/セッション・全体8 MiB・60秒（定期消去は最大約5秒遅延）、1メッセージ1 MiBまで。取得中は許可を延長。'+(s.errors?' 解読不可／上限等 '+s.errors+'件。':'')+(s.dropped?' 破棄 '+s.dropped+'件。':'');}
 status(s){this.bodyEnabled=s.enabled;if(!s.enabled&&this.relayState?.enabled){this.relayEpoch++;this.relayState={enabled:false};this.relayRequest({enabled:false,site:''}).catch(e=>this.message(e.message));}this.syncWsSetting();this.$('bodyRecordEnabled').checked=s.enabled;this.badge.textContent='本文記録 '+(s.enabled?'ON':'OFF')+' · '+(s.bytes/1000000).toFixed(1)+'/100 MB';this.$('bodyRecordStats').textContent='全体 '+size(s.bytes)+' / '+size(s.cap)+'、このセッション '+s.session_records+'件。古い本文から破棄／最大10,000件・30分。破棄 '+s.evicted+'、上限・読取不可 '+s.dropped+'、記録エラー '+s.errors+'。ZIP・素材キャッシュは別容量。';}
 message(t){this.$('bodySearchStatus').textContent=t;}
 async refresh(){try{this.status(await this.rpc('stats'));if(this.panel.open&&!this.$('bodySearch').value&&!this.busy)await this.search();}catch(e){this.badge.textContent='本文記録：未接続';this.message(e.message);}}
 async search(options={}){const seq=++this.sequence;this.busy=true;this.message('保存済み本文を検索中…（配信元にはアクセスしません）');
  try{const result=await this.rpc('list',{query:this.$('bodySearch').value,kind:this.$('bodySearchKind').value,...options});if(seq!==this.sequence||result.cancelled)return;this.status(result.stats);this.rows(result.rows,this.$('trafficResults'));this.message(result.rows.length+'件'+(result.limited?'（先頭200件。さらに一致する可能性があります）':'')+'。記録されたテキスト全文とURLを検索。バイナリはUTF-8バイト一致（ASCII大小無視）。圧縮／暗号化の意味解析はしません。');}catch(e){if(seq===this.sequence)this.message(e.message);}finally{if(seq===this.sequence)this.busy=false;}
 }
 rows(rows,target){target.replaceChildren();if(!rows.length){target.append(el('p','該当する記録本文がありません。未記録・未完了・削除・上限による破棄の可能性があります。自動再取得はしません。'));return;}
  for(const m of rows){const b=el('button',undefined,'traffic-row');b.dataset.id=m.id;b.dataset.sequence=String(m.sequence||'');b.append(el('strong','本文ログ #'+(m.sequence||'—')+' · '+(m.kind==='ws'?'WSS / WS':'HTTP')+' '+(m.direction==='send'?'↑ 送信':'↓ 受信')+' · '+size(m.bytes)+(m.truncated?' · 一部のみ':'')));b.append(el('small',new Date(m.time).toLocaleTimeString()+' · '+m.method+' · '+(m.status||'')+' · '+m.type+(m.socket?' · 接続 '+m.socket:'')));b.append(el('small',m.url));if(m.snippet)b.append(el('pre',m.snippet));b.onclick=()=>this.open(m.id,m.match_offset||0);target.append(b);}
 }
 show(){if(!this.dialog.open)this.dialog.showModal();this.$('payloadBody').replaceChildren(el('p','記録本文を読み出しています…'));this.$('payloadInfo').textContent='';this.$('payloadDownload').disabled=true;}
 async openForLog(e){this.show();const seq=++this.viewSequence;
  if(!e.url){this.$('payloadBody').replaceChildren(el('p','このログには対応する通信URLがありません。'));return;}
  try{const r=await this.rpc('list',{url:e.url,kind:String(e.kind).startsWith('ws')?'ws':''});if(seq!==this.viewSequence)return;
   if(r.rows.length===1){await this.open(r.rows[0].id);if(seq===this.viewSequence-1&&Number.isSafeInteger(e._order))this.$('payloadInfo').textContent='選択した通信ログ #'+e._order+'（URL対応の本文候補）\n'+this.$('payloadInfo').textContent;return;}
   this.$('payloadInfo').textContent=(Number.isSafeInteger(e._order)?'選択した通信ログ #'+e._order+'（URL対応の本文候補）\n':'')+e.url+(r.rows.length>1?' — 同じURLの記録候補です。時刻・方向を見て選択してください。':'');this.rows(r.rows,this.$('payloadBody'));
  }catch(err){if(seq===this.viewSequence)this.$('payloadBody').replaceChildren(el('p',err.message));}
 }
 revoke(){for(const u of this.urls)URL.revokeObjectURL(u);this.urls=[];}
 async open(id,offset=0){this.show();const seq=++this.viewSequence;this.revoke();try{
  const {meta:m,blob}=await this.rpc('get',{id});if(seq!==this.viewSequence)return;
  this.$('payloadInfo').textContent='本文ログ #'+(m.sequence||'—')+'（ブラウザ内の保存順）\n'+m.url+(m.url_truncated?' [記録URLは一部省略]':'')+'\n'+(m.direction==='send'?'送信（API受理。相手への到達保証ではありません）':'受信')+' · '+new Date(m.time).toLocaleString()+' · '+size(blob.size)+' · '+m.type+' · '+m.source+(m.socket?' · 接続 '+m.socket:'')+(m.truncated?'\n記録上限／切断により一部のみ。':'');
  const dl=this.$('payloadDownload');dl.disabled=false;dl.onclick=()=>{const u=URL.createObjectURL(blob),a=el('a');this.urls.push(u);a.href=u;const name=new URL(m.url).pathname.split('/').pop()||'payload';a.download=(m.kind==='ws'?'ws-'+m.direction+'-':'')+name.replace(/[^\w.\-\u3040-\u9fff]/g,'_');document.body.append(a);a.click();a.remove();};
  const target=this.$('payloadBody');target.replaceChildren();
  if(m.kind==='http'&&/^(?:image\/(?:png|jpeg|gif|webp|avif|bmp|x-icon|vnd.microsoft.icon))(?:;|$)/i.test(m.type)&&!m.truncated){const img=el('img');img.alt='記録した画像';const u=URL.createObjectURL(blob);this.urls.push(u);img.src=u;img.onerror=()=>{if(seq===this.viewSequence)target.replaceChildren(el('p','画像を復号できませんでした。形式・破損・記録の不足を確認してください。'));};target.append(img);return;}
  if(m.kind==='http'&&(/model\/|gltf|octet-stream/i.test(m.type)&&/\.(?:glb|gltf|wasm|ktx2)(?:\?|$)/i.test(m.url)||/\.glb(?:\?|$)/i.test(m.url))){target.append(el('p','この形式はプレビュー非対応です。3D表示やコード実行は行いません。元データの保存は可能です。'));return;}
  if(textType(m)){if(/^image\/svg\+xml/i.test(m.type))target.append(el('p','SVGは安全のためソースとして表示します。'));const limit=1048576;let decoder;try{decoder=new TextDecoder((m.type.match(/charset\s*=\s*["']?([^;\s"']+)/i)||[])[1]||'utf-8');}catch{decoder=new TextDecoder();}const text=decoder.decode(await blob.slice(0,limit).arrayBuffer());if(seq!==this.viewSequence)return;if(blob.size>limit)target.append(el('p','表示は先頭1 MiBまで。検索は記録された本文全体が対象です。全文は元データを保存してください。'));target.append(el('pre',text));return;}
  if(m.kind==='ws'){const start=Math.max(0,offset-32),a=new Uint8Array(await blob.slice(start,start+65536).arrayBuffer());if(seq!==this.viewSequence)return;const lines=[];for(let i=0;i<a.length;i+=16)lines.push((start+i).toString(16).padStart(8,'0')+'  '+[...a.slice(i,i+16)].map(v=>v.toString(16).padStart(2,'0')).join(' ').padEnd(47)+'  '+[...a.slice(i,i+16)].map(v=>v>=32&&v<127?String.fromCharCode(v):'.').join(''));target.append(el('p','バイナリメッセージ：16進＋ASCII表示（先頭または検索一致付近の64 KiB）。独自形式・圧縮・暗号化の意味解析は行いません。'),el('pre',lines.join('\n')));return;}
  target.append(el('p','この形式はプレビュー非対応です。画像やJSと推測して実行・表示することはありません。元データは保存できます。'));
 }catch(e){if(seq===this.viewSequence)this.$('payloadBody').replaceChildren(el('p',e.message));}}
}
window.SitePortTrafficInspector=Inspector;
})();
