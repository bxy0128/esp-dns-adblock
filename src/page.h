#pragma once
// Dashboard HTML for the ESP DNS AdBlock web UI, kept in its own header so the
// Arduino IDE preprocessor doesn't choke on the inlined markup (issue #6).
// Bilingual (中/EN) with the preference kept in localStorage; card-based
// responsive layout (two columns on wide screens).

const char PAGE[] PROGMEM = R"HTML(<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>ESP DNS AdBlock</title><style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2128;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--green:#3fb950;--red:#f85149;--orange:#f0883e}
*{box-sizing:border-box}
body{font:14px system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:var(--bg);color:var(--text)}
header{position:sticky;top:0;z-index:20;background:rgba(22,27,34,.92);backdrop-filter:blur(8px);padding:12px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:12px}
h1{margin:0;font-size:17px;font-weight:700;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
h1 span{color:var(--muted);font-weight:400;font-size:13px}
.wrap{padding:18px;max-width:1080px;margin:auto}
.statusbar{display:flex;align-items:center;gap:12px;margin-bottom:16px;padding:12px 16px;background:var(--panel);border:1px solid var(--border);border-radius:10px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:8px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:13px 15px;transition:border-color .15s}
.card:hover{border-color:#8b949e}
.card .v{font-size:21px;font-weight:700;line-height:1.25;word-break:break-word}
.card .l{color:var(--muted);font-size:12px;margin-top:3px}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:15px 17px}
.panel h2{margin:0 0 13px;font-size:12px;font-weight:700;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}
.stack{display:flex;flex-direction:column;gap:16px}
.cols{display:grid;grid-template-columns:1fr;gap:16px}
@media(min-width:900px){.cols{grid-template-columns:1fr 1fr}}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:9px 10px;text-align:left;border-bottom:1px solid #21262d;white-space:nowrap}
th{color:var(--muted);font-weight:600;font-size:12px}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--panel2)}
.r{color:var(--red)}.g{color:var(--green)}.o{color:var(--orange)}
.tag{background:#30363d;border-radius:4px;padding:1px 7px;font-size:11px}
.formrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.formrow input{flex:1;min-width:140px}
input,select{background:var(--bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:7px 10px;font-size:13px}
input:focus,select:focus{outline:none;border-color:#1f6feb}
button{background:#21262d;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:7px 13px;cursor:pointer;font-size:13px;white-space:nowrap;transition:background .15s,border-color .15s}
button:hover{background:#30363d;border-color:#8b949e}
button.primary{background:#238636;border-color:#238636;color:#fff}
button.primary:hover{background:#2ea043;border-color:#2ea043}
button.ghost{background:transparent}
button.ghost:hover{background:#30363d}
button.danger{color:var(--red)}
.hint{color:var(--muted);font-size:12px;margin-top:10px;line-height:1.5}
#lasthit{color:var(--muted);font-size:12px;margin:6px 0 16px 2px;min-height:16px}
#credwarn{display:none;background:#3b1d1d;border:1px solid var(--red);color:#ffb3ae;border-radius:10px;padding:11px 15px;margin-bottom:16px;font-size:13px;line-height:1.5}
code{background:#21262d;border-radius:4px;padding:1px 5px;font-size:12px}
</style></head><body>
<header><h1>🛡️ ESP DNS AdBlock <span id=host></span></h1>
<button id=langbtn class=ghost onclick=toggleLang() title=Language></button></header>
<div class=wrap>
<div id=credwarn></div>
<div class=statusbar id=blockbar>
<span id=blockdot style="font-size:20px">🛡️</span>
<b id=blockstate style="flex:1" data-on=1></b>
<select id=pausedur>
<option value=30 data-i18n=opt30s></option>
<option value=300 selected data-i18n=opt5m></option>
<option value=1800 data-i18n=opt30m></option>
<option value=0 data-i18n=optManual></option>
</select>
<button id=pausebtn onclick=togglePause()></button></div>
<div class=cards id=sys></div>
<div id=lasthit></div>
<div class=stack>
<div class=panel><h2 data-i18n=clients></h2><div class=tablewrap>
<table id=ct><thead><tr><th data-i18n=client></th><th>MAC</th><th data-i18n=blocked></th><th data-i18n=allowed></th><th></th></tr></thead><tbody></tbody></table>
</div></div>
<div class=panel><h2 data-i18n=qlogTitle></h2><div class=tablewrap>
<table id=qt><thead><tr><th data-i18n=qtime></th><th data-i18n=qdomain></th><th data-i18n=client></th><th data-i18n=qresult></th><th>ms</th></tr></thead><tbody></tbody></table>
</div></div>
<div class=panel><h2 data-i18n=customTitle></h2>
<div class=formrow style=margin-bottom:10px><input id=dom data-i18n-ph=domPh><button class=primary onclick=addDom() data-i18n=blockDomain></button></div>
<div class=tablewrap><table id=cl><tbody></tbody></table></div></div>
<div class=panel><h2 data-i18n=secTitle></h2>
<div class=formrow><b id=secstate style=flex:1></b><span id=seclat class=hint style="margin:0;white-space:nowrap"></span>
<button id=secbtn class=primary onclick=toggleSecure()></button></div>
<div class=formrow style="margin-top:10px">
<input id=dohh data-i18n-ph=dohHostPh>
<input id=dohp data-i18n-ph=dohPathPh style="flex:0 0 170px;min-width:120px">
<button class=primary onclick=saveDoh() data-i18n=save></button></div>
<span id=dohmsg class="hint r" style="display:inline-block"></span>
<div class=hint style="margin-bottom:2px"><span data-i18n=dnsPlainTitle></span></div>
<div class=formrow>
<input id=dns1 data-i18n-ph=dns1Ph>
<input id=dns2 data-i18n-ph=dns2Ph style="flex:0 0 170px;min-width:120px">
<button class=primary onclick=saveDns() data-i18n=save></button></div>
<span id=dnsmsg class="hint r" style="display:inline-block"></span>
<div class=hint data-i18n=secDesc></div></div>
<div class=cols>
<div class=panel><h2 data-i18n=blUpload></h2>
<form id=upf><div class=formrow><input type=file id=blf accept=.bin><button data-i18n=uploadBl></button></div>
<span id=upmsg class=hint style=display:inline-block;margin-top:8px></span></form>
<div class=hint><span data-i18n=upHint1></span> <code>blocklist.bin</code> <span data-i18n=upHint2></span></div></div>
<div class=panel><h2 data-i18n=blRemote></h2>
<div class=formrow><input id=uurl data-i18n-ph=urlPh><span data-i18n=every></span><input id=uiv size=2 value=24 style=flex:0 0 55px;min-width:0><span data-i18n=hours></span>
<button onclick=saveUpd() data-i18n=save></button><button class=primary onclick=fetchNow() data-i18n=fetchNow></button></div>
<div class=hint><span data-i18n=remoteHint></span> <span id=ustat>&mdash;</span></div></div>
</div>
<div class=cols>
<div class=panel><h2 data-i18n=fwTitle></h2>
<form id=fwf><div class=formrow><input type=file id=fwb accept=.bin><button data-i18n=flashFw></button></div>
<span id=fwmsg class=hint style=display:inline-block;margin-top:8px></span></form>
<div class=hint><span data-i18n=fwHint1></span> <code>firmware.bin</code></div></div>
<div class=panel><h2 data-i18n=wifiTitle></h2>
<button class=danger onclick="if(confirm(t('forgetConfirm')))forgetWifi()" data-i18n=forgetWifi></button>
<div class=hint data-i18n=wifiHint></div></div>
</div>
</div>
</div><script>
// ---- i18n ----
const I18N={
en:{opt30s:"30s",opt5m:"5 min",opt30m:"30 min",optManual:"until I re-enable",
credWarn:"⚠️ <b>Default credentials in use.</b> WEB_PASS/OTA_PASS in <code>secrets.h</code> are still the placeholder values — anyone can read them in the public repo. Set real values and reflash.",
blocking:"Blocking active",paused:"Paused",pausedResume:"Paused — resumes in {s}s",pause:"Pause",resume:"Resume",
blocked:"Blocked",allowed:"Allowed",cacheHits:"Cache hits",blocklist:"Blocklist",domains:"domains",clients:"Clients",
qlogTitle:"Recent queries",qtime:"Time",qdomain:"Domain",qresult:"Result",resBlocked:"blocked",resAllowed:"allowed",resCached:"cached",resError:"failed",
client:"Client",wifi:"WiFi",gateway:"Gateway",upstream:"Upstream",temp:"Temp",freeRam:"Free RAM",uptime:"Uptime",
lastHit:"🎯 Last cache hit: {d} · {t}",banned:"BANNED",ban:"Ban",unban:"Unban",
customTitle:"Custom blocked domains",domPh:"ads.example.com",blockDomain:"Block domain",remove:"remove",none:"none yet",
blUpload:"Blocklist — upload",uploadBl:"Upload blocklist",upHint1:"Build",upHint2:"with <code>tools/build_blocklist.py</code>, then upload here — no USB.",
blRemote:"Blocklist — remote auto-update",urlPh:"https://host/blocklist.bin",every:"every",hours:"h",save:"Save",fetchNow:"Fetch now",
remoteHint:"Device pulls a prebuilt blocklist on a schedule. Last:",
fwTitle:"Firmware — OTA update",flashFw:"Flash firmware",fwHint1:"Upload the compiled",
wifiTitle:"WiFi",forgetWifi:"Forget WiFi",wifiHint:"Clears saved WiFi and reboots into the setup portal.",forgetConfirm:"Forget saved WiFi and reboot into the setup portal?",
never:"never",fetching:"fetching...",flashing:"flashing {mb} MB...",uploading:"uploading {mb} MB...",
rebooting:"✓ rebooting, reconnect in ~15s",updated:"✓ updated",uploadFailed:"✗ upload failed",
stNoUrl:"no url set",stBegin:"begin failed",stFs:"fs open failed",stOk:"ok:",stBad:"bad data",agoS:"s ago",agoM:"m",
hitRate:"Hit rate",upLatency:"Upstream latency",secTitle:"DNS security — anti-hijack / anti-leak",
secOn:"🔒 Secure DoH mode ON",secOff:"🔓 Plaintext forwarding",dohTag:"DoH",waitingClock:"⏳ Waiting for time sync (NTP)...",secEnable:"Enable DoH",secDisable:"Disable DoH",
secLat:"DoH latency: {ms} ms",secFails:"fails: {n}",dnsPlainTitle:"Plaintext upstream DNS (used when DoH is OFF):",dns1Ph:"primary DNS, e.g. 223.5.5.5",dns2Ph:"backup DNS (optional)",dnsBadDns:"Invalid DNS: enter a valid IPv4 address, or leave blank for auto",dohHostPh:"DoH host, e.g. dns.alidns.com",dohPathPh:"path, e.g. /dns-query",dohBadHost:"Invalid host: use a bare domain name only (no https://, no path/port)",dohBadPath:"Invalid path: must start with / (e.g. /dns-query)",netErr:"Network error — device unreachable",secDesc:"When ON, queries are sent over HTTPS to a trusted resolver (dns.alidns.com): the DHCP/router DNS is bypassed (anti-leak) and UDP-53 pollution cannot inject forged answers (anti-hijack). The server certificate is validated. Blocked domains are still answered locally; replies are still cached. The DoH host/path are editable; verification uses the built-in root-CA bundle.",ms:"ms"},
zh:{opt30s:"30 秒",opt5m:"5 分钟",opt30m:"30 分钟",optManual:"直到手动开启",
credWarn:"⚠️ <b>正在使用默认密码。</b><code>secrets.h</code> 中的 WEB_PASS/OTA_PASS 仍是占位值，任何人都能在公开仓库读到。请设置真实密码并重新烧录。",
blocking:"拦截已开启",paused:"已暂停",pausedResume:"已暂停 — {s} 秒后恢复",pause:"暂停",resume:"恢复",
blocked:"已拦截",allowed:"已放行",cacheHits:"缓存命中",blocklist:"黑名单",domains:"条规则",clients:"客户端",
qlogTitle:"最近查询",qtime:"时间",qdomain:"域名",qresult:"结果",resBlocked:"已拦截",resAllowed:"已放行",resCached:"缓存",resError:"失败",
client:"客户端",wifi:"无线信号",gateway:"网关",upstream:"上游 DNS",temp:"温度",freeRam:"可用内存",uptime:"运行时间",
lastHit:"🎯 最近命中：{d} · {t}",banned:"已封禁",ban:"封禁",unban:"解封",
customTitle:"自定义拦截域名",domPh:"ads.example.com",blockDomain:"拦截域名",remove:"移除",none:"暂无",
blUpload:"黑名单 — 本地上传",uploadBl:"上传黑名单",upHint1:"先用",upHint2:"生成 <code>blocklist.bin</code>，然后在此上传，无需 USB。",
blRemote:"黑名单 — 远程自动更新",urlPh:"https://主机/blocklist.bin",every:"每",hours:"小时",save:"保存",fetchNow:"立即获取",
remoteHint:"设备按计划拉取预构建的黑名单。最近状态：",
fwTitle:"固件 — OTA 升级",flashFw:"烧录固件",fwHint1:"上传编译好的",
wifiTitle:"WiFi 设置",forgetWifi:"清除 WiFi",wifiHint:"清除已保存的 WiFi 并重启进入配置页面。",forgetConfirm:"确定清除已保存的 WiFi 并重启进入配置页面？",
never:"从未",fetching:"获取中...",flashing:"正在烧录 {mb} MB...",uploading:"正在上传 {mb} MB...",
rebooting:"✓ 重启中，约 15 秒后重连",updated:"✓ 已更新",uploadFailed:"✗ 上传失败",
stNoUrl:"未设置网址",stBegin:"连接失败",stFs:"文件系统打开失败",stOk:"成功：",stBad:"数据损坏",agoS:"秒前",agoM:"分",
hitRate:"命中率",upLatency:"上游延迟",secTitle:"DNS 安全 — 防劫持 / 防泄漏",
secOn:"🔒 安全 DoH 模式已开启",secOff:"🔓 明文转发模式",dohTag:"加密",waitingClock:"⏳ 正在等待时间同步（NTP）...",secEnable:"开启 DoH",secDisable:"关闭 DoH",
secLat:"DoH 延迟：{ms} 毫秒",secFails:"失败：{n}",dnsPlainTitle:"明文上游 DNS（关闭 DoH 时使用）：",dns1Ph:"首选 DNS，如 223.5.5.5",dns2Ph:"备用 DNS（可选）",dnsBadDns:"DNS 无效：请填写合法 IPv4，或留空使用自动",dohHostPh:"DoH 服务器域名，如 dns.alidns.com",dohPathPh:"路径，如 /dns-query",dohBadHost:"主机名无效：只能填纯域名（不要带 https://、路径或端口）",dohBadPath:"路径无效：必须以 / 开头（如 /dns-query）",netErr:"网络错误 — 设备无法访问",secDesc:"开启后，查询通过 HTTPS 发送给可信解析服务：绕过 DHCP/路由器下发的 DNS（防泄漏），且 UDP 53 端口污染无法注入伪造应答（防劫持）。服务器证书经过严格校验。被拦截域名仍在本地应答，应答仍会写入缓存。DoH 域名/路径可在下方自定义，证书校验使用内置根证书库。",ms:"毫秒"}
};
let lang=localStorage.getItem("lang")||((navigator.language||"en").indexOf("zh")===0?"zh":"en");
function t(k,p){let s=(I18N[lang]&&I18N[lang][k])||I18N.en[k]||k;if(p)for(const x in p)s=s.replace("{"+x+"}",p[x]);return s}
function ago(s){if(lang==="zh")return s<60?s+t("agoS"):Math.floor(s/60)+t("agoM")+(s%60)+t("agoS");return s<60?s+"s ago":Math.floor(s/60)+"m "+(s%60)+"s ago"}
// Uptime seconds -> h:mm:ss (query log timestamps are relative to boot).
function hms(v){v=Math.floor(v||0);let h=Math.floor(v/3600),m=Math.floor(v%3600/60),x=v%60;return (h?h+":":"")+String(m).padStart(2,"0")+":"+String(x).padStart(2,"0")}
function toggleLang(){lang=lang==="zh"?"en":"zh";localStorage.setItem("lang",lang);applyI18n();load()}
function applyI18n(){
document.querySelectorAll("[data-i18n]").forEach(el=>el.textContent=t(el.dataset.i18n));
document.querySelectorAll("[data-i18n-ph]").forEach(el=>el.placeholder=t(el.dataset.i18nPh));
credwarn.innerHTML=t("credWarn");
langbtn.textContent=lang==="zh"?"EN":"中";
document.documentElement.lang=lang==="zh"?"zh-CN":"en"}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function fmt(n){return Number(n||0).toLocaleString()}
// Latency of the path currently in use: DoH EWMA in secure mode, otherwise the
// EWMA of the upstream that last answered (matched by its address).
function latencyValue(s){
if(s.secure)return s.dohlat?s.dohlat+'ms':'-';
let i=(s.up||[]).indexOf(s.upused);
if(i<0)for(let k=0;k<(s.uplat||[]).length;k++)if(s.uplat[k]){i=k;break}
return (i>=0&&s.uplat[i])?s.uplat[i]+'ms':'-'}
function toggleSecure(){fetch('/secure?on='+(secstate.dataset.on==='1'?'0':'1'),{headers:CSRF_HDRS}).then(load)}
function saveDoh(){dohmsg.textContent='';fetch('/dohcfg?h='+encodeURIComponent(dohh.value.trim())+'&p='+encodeURIComponent(dohp.value.trim()),{headers:CSRF_HDRS}).then(r=>r.text().then(x=>({ok:r.ok,x}))).then(o=>{if(o.ok&&o.x==='ok'){load()}else if(!o.ok){dohmsg.textContent=t(o.x==='badpath'?'dohBadPath':'dohBadHost')}else{dohmsg.textContent=o.x}}).catch(()=>{dohmsg.textContent=t('netErr')})}
function saveDns(){dnsmsg.textContent='';fetch('/dnscfg?d1='+encodeURIComponent(dns1.value.trim())+'&d2='+encodeURIComponent(dns2.value.trim()),{headers:CSRF_HDRS}).then(r=>r.text().then(x=>({ok:r.ok,x}))).then(o=>{if(o.ok&&o.x==='ok'){load()}else if(!o.ok){dnsmsg.textContent=t('dnsBadDns')}else{dnsmsg.textContent=o.x}}).catch(()=>{dnsmsg.textContent=t('netErr')})}
// Translate the English status strings the firmware reports.
function remoteStatus(raw){
if(!raw||raw==="never")return t("never");
if(raw.indexOf("ok:")===0)return t("stOk")+" "+raw.substring(3).trim();
if(raw===("no url set")||raw==="begin failed"||raw==="fs open failed")return t(raw==="no url set"?"stNoUrl":raw==="begin failed"?"stBegin":"stFs");
const m=raw.match(/bad data \((.*)\)/);if(m)return t("stBad")+" ("+m[1]+")";
return raw}
// A plain <img>/<form> CSRF can't set a custom header, only same-origin fetch()
// can — so requiring this on every mutating request blocks drive-by CSRF.
const CSRF_HDRS={'X-Requested-With':'c3-adblock'}
function togglePause(){fetch(blockstate.dataset.on=='1'?'/pause?s='+pausedur.value:'/resume',{headers:CSRF_HDRS}).then(load);}
async function load(){let s=await(await fetch('/stats.json')).json();
let q=await(await fetch('/qlog.json')).json();
host.textContent='@ '+s.ip;
credwarn.style.display=s.defcreds?'block':'none';
let on=s.blocking!==false;blockstate.dataset.on=on?'1':'0';
blockdot.textContent=on?'🛡️':'⏸️';blockbar.style.borderColor=on?'var(--border)':'var(--orange)';
blockstate.textContent=on?t("blocking"):(s.resumeIn>0?t("pausedResume",{s:s.resumeIn}):t("paused"));
pausebtn.textContent=on?t("pause"):t("resume");pausedur.style.display=on?'':'none';
sys.innerHTML=[['blocked',fmt(s.blocked),'r'],['allowed',fmt(s.allowed),'g'],['cacheHits',fmt(s.cached),'g'],
['hitRate',s.hitrate+'%','g'],
['blocklist',fmt(s.domains)+' '+t("domains"),''],['clients',s.clients.length,''],['wifi',s.rssi+' dBm',''],
['gateway',s.gw||'-',''],['upstream',s.secure?((s.dohhost||'dns.alidns.com')+' · '+t("dohTag")):(s.upused||'-'),s.secure?'g':''],
['upLatency',latencyValue(s)+'','o'],['temp',s.temp+' °C',''],
['freeRam',Math.round(s.heap/1024)+' KB',''],['uptime',s.uptime,'']]
.map(c=>`<div class=card><div class="v ${c[2]}">${c[1]}</div><div class=l>${t(c[0])}</div></div>`).join('');
lasthit.textContent=s.cached?t("lastHit",{d:esc(s.lasthitdom||""),t:ago(s.lasthit)}):'';
secstate.dataset.on=s.secure?'1':'0';
if(!s.secure){secstate.textContent=t("secOff");secstate.className='';}
else if(!s.clocksynced){secstate.textContent=t("waitingClock");secstate.className='o';}
else{secstate.textContent=t("secOn");secstate.className='g';}
secbtn.textContent=s.secure?t("secDisable"):t("secEnable");
secbtn.className=s.secure?"danger":"primary";
seclat.textContent=(s.secure&&(s.dohlat||s.dohfails))?((s.dohlat?t("secLat",{ms:s.dohlat}):'')+(s.dohfails?' · '+t("secFails",{n:s.dohfails}):'')):'';
ct.tBodies[0].innerHTML=s.clients.sort((a,b)=>(b.blocked+b.allowed)-(a.blocked+a.allowed)).map(c=>
`<tr><td>${c.ip}${c.banned?' <span class="tag r">'+t("banned")+'</span>':''}</td><td>${c.mac}</td>
<td class=r>${fmt(c.blocked)}</td><td class=g>${fmt(c.allowed)}</td>
<td><button class="danger ban" data-ip="${c.ip}">${c.banned?t("unban"):t("ban")}</button></td></tr>`).join('');
cl.tBodies[0].innerHTML=s.custom.map(d=>`<tr><td>${esc(d)}</td><td style="text-align:right"><button class="rmbtn" data-d="${esc(d)}">${t("remove")}</button></td></tr>`).join('')||`<tr><td style=color:var(--muted)>${t("none")}</td></tr>`;
qt.tBodies[0].innerHTML=q.entries.map(e=>{let st=e.st===1?['resBlocked','r']:e.st===2?['resCached','o']:e.st===3?['resError','r']:['resAllowed','g'];
return `<tr><td style=color:var(--muted)>${hms(e.t)}</td><td title="${esc(e.dom)}" style="max-width:260px;overflow:hidden;text-overflow:ellipsis">${esc(e.dom)}</td><td>${esc(e.ip)}</td><td class=${st[1]}>${t(st[0])}</td><td class=o>${e.ms}</td></tr>`}).join('')||`<tr><td colspan=5 style=color:var(--muted)>${t("none")}</td></tr>`;
if(document.activeElement!=uurl)uurl.value=s.upurl||'';
if(document.activeElement!=dohh)dohh.value=s.dohhost||'';
if(document.activeElement!=dohp)dohp.value=s.dohpath||'';
if(document.activeElement!=dns1)dns1.value=s.dns1||'';
if(document.activeElement!=dns2)dns2.value=s.dns2||'';
if(document.activeElement!=uiv)uiv.value=s.upiv||24;
ustat.textContent=remoteStatus(s.upstat);}
function addDom(){let d=dom.value.trim();if(d){fetch('/addblock?d='+encodeURIComponent(d),{headers:CSRF_HDRS}).then(()=>{dom.value='';load()})}}
ct.addEventListener('click',e=>{if(e.target.classList.contains('ban'))fetch('/ban?ip='+e.target.dataset.ip,{headers:CSRF_HDRS}).then(load)});
cl.addEventListener('click',e=>{if(e.target.classList.contains('rmbtn'))fetch('/unblock?d='+encodeURIComponent(e.target.dataset.d),{headers:CSRF_HDRS}).then(load)});
function saveUpd(){fetch('/setupdate?u='+encodeURIComponent(uurl.value.trim())+'&h='+(parseInt(uiv.value)||24),{headers:CSRF_HDRS}).then(load)}
function fetchNow(){ustat.textContent=t("fetching");fetch('/fetchnow',{headers:CSRF_HDRS}).then(r=>r.text()).then(()=>load())}
function forgetWifi(){fetch('/forgetwifi',{headers:CSRF_HDRS}).then(()=>{})}
fwf.onsubmit=async e=>{e.preventDefault();let f=fwb.files[0];if(!f)return;fwmsg.textContent=t("flashing",{mb:(f.size/1048576).toFixed(2)});
let fd=new FormData();fd.append('f',f);
try{let r=await fetch('/update',{method:'POST',headers:CSRF_HDRS,body:fd});fwmsg.textContent=r.ok?t("rebooting"):'✗ '+await r.text();}
catch(_){fwmsg.textContent=t("rebooting");}};
upf.onsubmit=async e=>{e.preventDefault();let f=blf.files[0];if(!f)return;
upmsg.textContent=t("uploading",{mb:(f.size/1048576).toFixed(2)});
let fd=new FormData();fd.append('f',f);
try{let r=await fetch('/upload',{method:'POST',headers:CSRF_HDRS,body:fd});upmsg.textContent=r.ok?t("updated"):'✗ '+await r.text();}
catch(_){upmsg.textContent=t("uploadFailed");}
blf.value='';setTimeout(load,600);};
applyI18n();load();setInterval(load,3000);
</script></body></html>)HTML";
