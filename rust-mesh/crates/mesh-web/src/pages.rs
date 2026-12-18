//! Pages HTML (inline, sans framework, clair/sombre). Tout contenu dynamique est inséré côté client
//! via `textContent` (jamais `innerHTML`, hors SVG du QR produit par le serveur).

const CSS: &str = r#"
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#1c2128;--mut:#667085;--card:#fff;--bd:#d9dde3;--ac:#2563eb;--ok:#16a34a;--warn:#d97706;--bad:#dc2626}
@media(prefers-color-scheme:dark){:root{--bg:#0f1318;--fg:#e6e9ee;--mut:#98a2b3;--card:#171c23;--bd:#2a313b;--ac:#6ea0ff;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:960px;margin:0 auto;padding:16px}h1{font-size:1.4rem;margin:.2em 0}h2{font-size:1.05rem;margin:0 0 .6em}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:14px;margin:12px 0;overflow-x:auto}
.mut{color:var(--mut)}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--bd);white-space:nowrap}
code,.mono{font-family:ui-monospace,monospace;font-size:.88em;word-break:break-all;white-space:normal}
button,select,input{font:inherit;color:inherit;background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:6px 10px}
button{cursor:pointer;background:var(--ac);color:#fff;border-color:var(--ac)}button.sec{background:var(--card);color:var(--fg);border-color:var(--bd)}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
.qr svg{width:240px;height:240px;background:#fff;border-radius:8px;padding:8px}svg text{fill:var(--fg);font-size:11px}
"#;

/// Favicon SVG compact inline (identique à `rust-mesh/assets/icon.svg`, encodé URL).
const FAVICON_DATA_URI: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%231e3a8a'/%3E%3Cstop offset='100%25' stop-color='%232563eb'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath d='M32 4L56 13V31C56 46 45.5 55.5 32 60C18.5 55.5 8 46 8 31V13Z' fill='url(%23g)'/%3E%3Cpath d='M32 7.2L53 15.1V31C53 44.1 43.8 52.6 32 56.7C20.2 52.6 11 44.1 11 31V15.1Z' fill='none' stroke='%2393c5fd' stroke-opacity='.45' stroke-width='1.5'/%3E%3Cg stroke='%23e0f2fe' stroke-width='2.4' stroke-linecap='round'%3E%3Cline x1='32' y1='19' x2='20' y2='39'/%3E%3Cline x1='32' y1='19' x2='44' y2='39'/%3E%3Cline x1='20' y1='39' x2='44' y2='39'/%3E%3Cline x1='32' y1='19' x2='32' y2='32'/%3E%3Cline x1='20' y1='39' x2='32' y2='32'/%3E%3Cline x1='44' y1='39' x2='32' y2='32'/%3E%3C/g%3E%3Ccircle cx='32' cy='19' r='4.2' fill='%23fff'/%3E%3Ccircle cx='20' cy='39' r='4.2' fill='%23fff'/%3E%3Ccircle cx='44' cy='39' r='4.2' fill='%23fff'/%3E%3Ccircle cx='32' cy='32' r='4.5' fill='%2334d399' stroke='%23fff' stroke-width='1.8'/%3E%3C/svg%3E";

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn page(title: &str, body: &str) -> String {
    let safe_title = escape_html(title);
    format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"{FAVICON_DATA_URI}\"><title>{safe_title}</title><style>{CSS}</style></head><body><main>{body}</main></body></html>"
    )
}

pub fn status_page() -> String {
    page(
        "Statut du nœud — MVM",
        r##"<div style="display:flex;align-items:center;gap:10px"><svg viewBox="0 0 64 64" width="26" height="26" aria-hidden="true" style="flex-shrink:0"><defs><linearGradient id="mvm-bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#1e3a8a"/><stop offset="100%" stop-color="#2563eb"/></linearGradient></defs><path d="M32 4L56 13V31C56 46 45.5 55.5 32 60C18.5 55.5 8 46 8 31V13Z" fill="url(#mvm-bg)"/><path d="M32 7.2L53 15.1V31C53 44.1 43.8 52.6 32 56.7C20.2 52.6 11 44.1 11 31V15.1Z" fill="none" stroke="#93c5fd" stroke-opacity=".45" stroke-width="1.5"/><g stroke="#e0f2fe" stroke-width="2.4" stroke-linecap="round"><line x1="32" y1="19" x2="20" y2="39"/><line x1="32" y1="19" x2="44" y2="39"/><line x1="20" y1="39" x2="44" y2="39"/><line x1="32" y1="19" x2="32" y2="32"/><line x1="20" y1="39" x2="32" y2="32"/><line x1="44" y1="39" x2="32" y2="32"/></g><circle cx="32" cy="19" r="4.2" fill="#fff"/><circle cx="20" cy="39" r="4.2" fill="#fff"/><circle cx="44" cy="39" r="4.2" fill="#fff"/><circle cx="32" cy="32" r="4.5" fill="#34d399" stroke="#fff" stroke-width="1.8"/></svg><h1 id="t">Statut du nœud</h1></div><p class="mut" id="sub">chargement…</p>
<div class="card"><h2>Carte</h2><svg id="map" viewBox="0 0 600 340" width="100%" role="img" aria-label="Carte du mesh"></svg><div id="rel" style="margin-top:8px"></div><p class="mut" style="margin:4px 0 0">Cliquez un nœud pour voir ses liens. Trait fin : lien annoncé par un autre nœud.</p></div>
<div class="card" id="exc" style="display:none"><h2>Sorties Internet</h2><table><thead><tr><th></th><th>Nom</th><th>IP mesh</th><th>État</th><th>Chemin</th><th>RTT</th><th>Handshake</th><th>DNS</th></tr></thead><tbody id="exits"></tbody></table><p class="mut" id="exs" style="margin:6px 0 0"></p></div>
<div class="card" id="dsc" style="display:none"><h2>DNS partagés</h2><table><thead><tr><th>Domaine</th><th>Nœud</th><th>Serveurs</th><th>Utilisation</th></tr></thead><tbody id="dsh"></tbody></table><p class="mut" id="dss" style="margin:6px 0 0"></p></div>
<div class="card"><h2>Pairs</h2><table><thead><tr><th>Nom</th><th>IP mesh</th><th>Endpoint</th><th>Chemin</th><th>RTT</th><th>Handshake</th><th>Reçu</th><th>Émis</th><th>Débit ↓</th><th>Débit ↑</th><th>Capacités</th></tr></thead><tbody id="peers"></tbody></table></div>
<p class="mut"><a href="/api/status">JSON</a></p>
<script>
const $=id=>document.getElementById(id),prev={};
const fb=n=>{const u=['o','Ko','Mo','Go','To'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
const fr=n=>n==null?'—':fb(n)+'/s';
function td(tr,t,c){const d=document.createElement('td');d.textContent=t;if(c)d.className=c;tr.appendChild(d)}
function svg(n,a,p){const e=document.createElementNS('http://www.w3.org/2000/svg',n);for(const k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e}
let last=null,sel=null;
function nodesOf(s){const m=new Map();m.set(s.node_id,{id:s.node_id,name:s.node_name,ip:s.mesh_ip,self:true});
for(const p of s.peers)m.set(p.node_id,{id:p.node_id,name:p.name,ip:p.mesh_ip,self:false,p});
for(const e of s.topology||[])for(const k of [e.a,e.b])if(!m.has(k))m.set(k,{id:k,name:k.slice(0,8),ip:null,self:false,far:true});
return [...m.values()]}
const col=e=>e.path=='lan'?'#16a34a':e.path=='internet'?'#2563eb':e.path=='relay'?'#d97706':'#98a2b3';
function draw(s){last=s;const m=$('map');m.replaceChildren();const ns=nodesOf(s);if(!sel||!ns.some(n=>n.id==sel))sel=s.node_id;
const cx=300,cy=165,n=ns.length;ns.forEach((o,i)=>{const a=2*Math.PI*i/Math.max(n,1)-Math.PI/2;o.x=cx+190*Math.cos(a);o.y=cy+120*Math.sin(a)});
const by=new Map(ns.map(o=>[o.id,o]));const es=s.topology||[];
const order=es.slice().sort((x,y)=>(x.a==sel||x.b==sel)-(y.a==sel||y.b==sel));
for(const e of order){const A=by.get(e.a),B=by.get(e.b);if(!A||!B)continue;const hl=e.a==sel||e.b==sel;
svg('line',{x1:A.x,y1:A.y,x2:B.x,y2:B.y,stroke:col(e),'stroke-width':hl?3:(e.source=='local'?1.6:1),'stroke-opacity':hl?1:.45},m)}
for(const o of ns){const live=o.self||(!(o.p&&o.p.offline)&&es.some(e=>(e.a==o.id||e.b==o.id)&&(e.a==s.node_id||e.b==s.node_id)));
const g=svg('g',{style:'cursor:pointer'},m);g.addEventListener('click',()=>{sel=o.id;draw(last)});
svg('circle',{cx:o.x,cy:o.y,r:o.self?13:10,fill:o.self?'#2563eb':live?'#16a34a':'#98a2b3',stroke:o.id==sel?'#f59e0b':'none','stroke-width':3},g);
const t=svg('text',{x:o.x,y:o.y+(o.y<cy?-18:26),'text-anchor':'middle'},g);t.textContent=o.name+(o.self?' (ce nœud)':'')+(o.p&&o.p.offline?' (hors ligne)':'')}
links(s,by)}
function links(s,by){const d=$('rel'),o=by.get(sel);d.replaceChildren();if(!o)return;
const h=document.createElement('strong');h.textContent=o.name+(o.ip?' ('+o.ip+')':'')+' — relié à :';d.appendChild(h);
const es=(s.topology||[]).filter(e=>e.a==sel||e.b==sel);
if(!es.length){const p=document.createElement('div');p.className='mut';p.textContent='aucun lien connu';d.appendChild(p);return}
const ul=document.createElement('ul');for(const e of es){const q=by.get(e.a==sel?e.b:e.a),li=document.createElement('li');
li.textContent=(q?q.name+(q.ip?' ('+q.ip+')':''):'?')+' · '+(e.path=='lan'?'LAN':e.path=='internet'?'Internet':e.path=='relay'?'Relais':'chemin inconnu')+(e.rtt_ms!=null?' · '+e.rtt_ms+' ms':'')+(e.source=='local'?'':' · annoncé par un pair');ul.appendChild(li)}d.appendChild(ul)}
async function tick(){try{const s=await(await fetch('/api/status',{cache:'no-store'})).json(),now=Date.now()/1000;
$('t').textContent='Nœud '+s.node_name+' — '+s.mesh_name;
$('sub').textContent='IP mesh '+(s.mesh_ip||'—')+(s.mesh_ip6?' · IPv6 '+s.mesh_ip6:'')+' · port UDP '+s.listen_port+' · NAT '+({aucun:'aucun',independant:'indépendant',dependant:'dépendant (symétrique)'}[s.nat_type]||'inconnu')+((s.public_endpoints||[]).length?' · public '+s.public_endpoints.join(', '):'')+' · '+s.peers.filter(p=>!p.offline).length+' pair(s) joignable(s)'+(s.peers.some(p=>p.offline)?' · '+s.peers.filter(p=>p.offline).length+' hors ligne':'')+(s.cert_expires_at?' · certificat expire le '+new Date(s.cert_expires_at*1000).toLocaleDateString():'');
const tb=$('peers');tb.replaceChildren();
for(const p of s.peers){const o=prev[p.node_id];let dr=null,du=null;if(o&&now>o.t){dr=(p.rx_bytes-o.rx)/(now-o.t);du=(p.tx_bytes-o.tx)/(now-o.t);if(dr<0||du<0){dr=du=null}}
prev[p.node_id]={t:now,rx:p.rx_bytes,tx:p.tx_bytes};
const tr=document.createElement('tr');if(p.offline){tr.style.opacity='.5'}td(tr,(p.offline?p.name+' (hors ligne)':p.name)+(p.mesh?' · mesh voisin':''));td(tr,p.mesh_ip||'—','mono');td(tr,p.endpoint||'—','mono');td(tr,p.path=='lan'?'LAN':p.path=='internet'?'Internet':p.path=='relay'?'Relais':'—');
td(tr,p.rtt_ms!=null?p.rtt_ms+' ms':'—');td(tr,p.last_handshake_secs!=null?'il y a '+p.last_handshake_secs+' s':'—',p.last_handshake_secs!=null&&p.last_handshake_secs<180?'ok':'warn');
td(tr,fb(p.rx_bytes));td(tr,fb(p.tx_bytes));td(tr,fr(dr));td(tr,fr(du));td(tr,(p.capabilities||[]).map(c=>c==='ssh'?'ssh:'+(p.ssh_port||22):c==='screen'?'screen:'+(p.screen_proto||'vnc'):c).join(', ')||'—');tb.appendChild(tr)}
const ex=$('exits');ex.replaceChildren();const xs=s.exit_nodes||[];$('exc').style.display=xs.length||s.exit_offering||s.exit_selected?'':'none';
for(const x of xs){const tr=document.createElement('tr');if(!x.online)tr.style.opacity='.5';td(tr,x.elected?'●':x.selected?'○':'','ok');td(tr,x.name+(x.v6?' (IPv4+IPv6)':''));td(tr,x.mesh_ip||'—','mono');td(tr,x.online?'en ligne':'hors ligne',x.online?'ok':'warn');
td(tr,x.path=='relay'?'Relais':x.path=='lan'||x.path=='internet'?'Direct':'—');td(tr,x.rtt_ms!=null?x.rtt_ms+' ms':'—');td(tr,x.last_handshake_secs!=null?'il y a '+x.last_handshake_secs+' s':'—');td(tr,x.dns||'—','mono');ex.appendChild(tr)}
const ds=$('dsh');ds.replaceChildren();const dl=[...(s.dns_share_own||[]).map(r=>({domain:r.domain,node:s.node_name+' (ce nœud)',servers:r.servers,own:true})),...(s.dns_shared||[])];$('dsc').style.display=dl.length?'':'none';
for(const d of dl){const tr=document.createElement('tr');td(tr,d.domain,'mono');td(tr,d.node);td(tr,(d.servers||[]).join(', '),'mono');td(tr,d.own?'annoncé':(s.dns_use_shared?(d.used?'utilisé':'non utilisé'):'ignoré'),d.own||d.used?'ok':'mut');ds.appendChild(tr)}
$('dss').textContent=s.dns_use_shared?'Utilisation des DNS partagés activée (mesh dns shared off pour la couper).':'Utilisation des DNS partagés coupée (mesh dns shared on).';
$('exs').textContent=(s.exit_offering?'Ce nœud offre une sortie Internet'+(s.exit_offering_v6?' (IPv4 + IPv6)':'')+'. ':'')+(s.exit_selected?'Sortie choisie : '+((xs.find(x=>x.elected)||xs.find(x=>x.selected)||{}).name||'inconnue')+(s.exit_route_v6?' (IPv4 + IPv6)':'')+(s.exit_mode&&s.exit_mode!='fixe'?' ('+s.exit_mode+')':'')+(s.exit_route_on?'':' (injoignable : trafic direct)')+(s.exit_kill_switch?' · kill switch':'')+'. ':'')+'Choix : mesh exit use <nom> (CLI) ou l\u2019application Android.';
draw(s)}catch(e){$('sub').textContent='statut indisponible'}}
tick();setInterval(tick,2000);
</script>"##,
    )
}

pub fn portal_home(mesh_name: &str) -> String {
    let body = r##"<h1>Rejoindre le mesh <span id="mn"></span></h1><p class="mut" id="who"></p>
<div class="card"><h2>Scanner avec l'application rust-mesh</h2><div class="row"><div class="qr" id="qr">…</div>
<div><p>Ce code est valable 10 minutes et à usage unique ; il se renouvelle automatiquement.</p><p class="mono" id="qurl"></p>
<p class="mut">Sur un poste : <code id="cmd"></code></p></div></div></div>
<div class="card"><h2>Créer un lien d'invitation</h2><div class="row">
<label>Durée<br><select id="ttl"><option value="900">15 minutes</option><option value="86400" selected>24 heures</option><option value="604800">7 jours</option></select></label>
<label>Usages<br><input id="uses" type="number" min="1" max="10" value="1" style="width:5em"></label>
<label>Note<br><input id="note" maxlength="80" placeholder="ex. téléphone de Léa"></label>
<label class="adm" style="display:none"><input id="inv" type="checkbox"> peut inviter</label>
<button id="mk">Créer un lien d'invitation</button></div><p id="msg" class="bad"></p></div>
<div class="card"><h2 id="lt">Mes liens actifs</h2><table><thead><tr><th>Lien</th><th>Note</th><th class="own">Propriétaire</th><th>Expire</th><th>Usages</th><th></th></tr></thead><tbody id="links"></tbody></table></div>
<script>
const $=id=>document.getElementById(id),H={'X-Requested-With':'mesh-portal','Content-Type':'application/json'};
function td(tr,t,c){const d=document.createElement('td');d.textContent=t;if(c)d.className=c;tr.appendChild(d);return d}
async function qr(){try{const r=await fetch('/api/qr',{cache:'no-store'});if(!r.ok)throw 0;const j=await r.json();$('qr').innerHTML=j.svg;$('qurl').textContent=j.url;$('cmd').textContent='mesh join '+j.url;
setTimeout(qr,Math.max(5,Math.min(60,j.expires_at-Date.now()/1000-150))*1000)}catch(e){setTimeout(qr,10000)}}
async function list(){const r=await fetch('/api/codes',{cache:'no-store'});if(!r.ok)return;const j=await r.json();
$('who').textContent='Connecté : '+j.user+(j.is_admin?' (administrateur)':'');$('mn').textContent=j.mesh_name;
$('lt').textContent=j.is_admin?'Tous les liens actifs':'Mes liens actifs';document.querySelectorAll('.adm').forEach(e=>e.style.display=j.is_admin?'':'none');document.querySelectorAll('.own').forEach(e=>e.style.display=j.is_admin?'':'none');
const tb=$('links');tb.replaceChildren();for(const c of j.codes){const tr=document.createElement('tr');
const a=td(tr,'');const l=document.createElement('a');l.href=c.url;l.textContent=c.url.length>48?c.url.slice(0,45)+'…':c.url;a.className='mono';a.appendChild(l);
const cp=document.createElement('button');cp.className='sec';cp.textContent='Copier';cp.onclick=()=>navigator.clipboard&&navigator.clipboard.writeText(c.url);a.appendChild(cp);
td(tr,c.note+(c.can_invite?' (peut inviter)':''));const o=td(tr,c.owner_name);o.className='own';o.style.display=j.is_admin?'':'none';
td(tr,new Date(c.expires_at*1000).toLocaleString());td(tr,c.uses_left+' / '+c.max_uses);
const b=td(tr,'');const rb=document.createElement('button');rb.className='sec';rb.textContent='Révoquer';rb.onclick=async()=>{await fetch('/api/codes/'+c.id+'/revoke',{method:'POST',headers:H,body:'{}'});list()};b.appendChild(rb);tb.appendChild(tr)}}
$('mk').onclick=async()=>{$('msg').textContent='';const r=await fetch('/api/codes',{method:'POST',headers:H,body:JSON.stringify({ttl_secs:+$('ttl').value,max_uses:+$('uses').value,note:$('note').value,can_invite:$('inv').checked})});
if(!r.ok){$('msg').textContent='Création impossible ('+r.status+')';return}$('note').value='';list()};
qr();list();setInterval(list,30000);
</script>"##;
    page(&format!("Rejoindre {mesh_name}"), body)
}

/// Page d'atterrissage de `/j/<code>` : identique quel que soit le code (aucune fuite d'information).
pub fn landing() -> String {
    page(
        "Rejoindre le mesh — MVM",
        r##"<div style="display:flex;align-items:center;gap:10px"><svg viewBox="0 0 64 64" width="26" height="26" aria-hidden="true" style="flex-shrink:0"><defs><linearGradient id="mvm-bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#1e3a8a"/><stop offset="100%" stop-color="#2563eb"/></linearGradient></defs><path d="M32 4L56 13V31C56 46 45.5 55.5 32 60C18.5 55.5 8 46 8 31V13Z" fill="url(#mvm-bg)"/><path d="M32 7.2L53 15.1V31C53 44.1 43.8 52.6 32 56.7C20.2 52.6 11 44.1 11 31V15.1Z" fill="none" stroke="#93c5fd" stroke-opacity=".45" stroke-width="1.5"/><g stroke="#e0f2fe" stroke-width="2.4" stroke-linecap="round"><line x1="32" y1="19" x2="20" y2="39"/><line x1="32" y1="19" x2="44" y2="39"/><line x1="20" y1="39" x2="44" y2="39"/><line x1="32" y1="19" x2="32" y2="32"/><line x1="20" y1="39" x2="32" y2="32"/><line x1="44" y1="39" x2="32" y2="32"/></g><circle cx="32" cy="19" r="4.2" fill="#fff"/><circle cx="20" cy="39" r="4.2" fill="#fff"/><circle cx="44" cy="39" r="4.2" fill="#fff"/><circle cx="32" cy="32" r="4.5" fill="#34d399" stroke="#fff" stroke-width="1.8"/></svg><h1>Rejoindre le mesh</h1></div>
<div class="card"><p><a id="open" href="#"><button>Ouvrir dans l'app MVM</button></a></p>
<p class="mut">Si l'application est installée, ce lien l'ouvre directement (Android). Sinon :</p>
<ul><li>Téléchargez l'application : <a href="https://vpn.mortier.live/#telecharger">téléchargements MVM</a></li>
<li>Sur un poste, exécutez : <code id="cmd">mesh join &lt;lien&gt;</code></li></ul></div>
<script>
// Android : l'App Link « *.mortier.live » ne se vérifie pas (Android vérifie le domaine parent pour un joker),
// le lien resterait dans le navigateur. Une URL intent:// ouvre l'app par son schéma rustmesh://join?url=…
// (le fragment #ak= est encodé dans le paramètre), sinon la page des téléchargements.
const u=location.href,rel='https://vpn.mortier.live/#telecharger';
document.getElementById('open').href=/Android/i.test(navigator.userAgent)
  ?'intent://join?url='+encodeURIComponent(u)+'#Intent;scheme=rustmesh;package=com.rustmesh.vpn;S.browser_fallback_url='+encodeURIComponent(rel)+';end'
  :u;
document.getElementById('cmd').textContent='mesh join '+u;</script>"##,
    )
}

/// Console d'administration réservée au réseau local (Contrats v17) : UI/UX inspirée de l'admin Tailscale (Machines, Topologie, DNS & Sorties, Fédérations).
pub fn console_page() -> String {
    page(
        "Console du mesh",
        &r##"<style>
:root{--bg:#f9f9f8;--fg:#1f1e1d;--mut:#6f6d6a;--card:#ffffff;--bd:#e5e3e0;--ac:#3b5ccc;--ac-h:#2f4eb2;--ok:#15b077;--warn:#d97706;--bad:#dc2626;--pill-bg:#ebe9e6;--pill-fg:#444341;--blue-bg:#dde8ff;--blue-fg:#1d4ed8;--green-bg:#dcfce7;--green-fg:#15803d;--purple-bg:#f3e8ff;--purple-fg:#6b21a8;--row-h:#f4f3f1}
@media(prefers-color-scheme:dark){:root{--bg:#121316;--fg:#eceef2;--mut:#98a0ab;--card:#1a1c21;--bd:#2b2f38;--ac:#5978f3;--ac-h:#6f8bff;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--pill-bg:#282c34;--pill-fg:#d0d5dd;--blue-bg:#1e2e5c;--blue-fg:#93c5fd;--green-bg:#143825;--green-fg:#86efac;--purple-bg:#331d4a;--purple-fg:#d8b4fe;--row-h:#20232a}}
body{background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
main{max-width:1240px;margin:0 auto;padding:0 24px 48px}
.ts-topbar{display:flex;align-items:center;justify-content:space-between;padding:14px 0;border-bottom:1px solid var(--bd);gap:12px;flex-wrap:wrap}
.ts-brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px}
.ts-dots{display:grid;grid-template-columns:repeat(3,4px);gap:2px}.ts-dots span{width:4px;height:4px;border-radius:50%;background:var(--fg);opacity:.75}.ts-dots span:nth-child(2),.ts-dots span:nth-child(5){opacity:.25}
.ts-nav{display:flex;gap:4px;border-bottom:1px solid var(--bd);margin:0 0 24px;overflow-x:auto}
.ts-tab{background:transparent;color:var(--mut);border:none;border-bottom:2px solid transparent;border-radius:0;padding:12px 14px;font-weight:500;font-size:14px;cursor:pointer}
.ts-tab:hover{color:var(--fg)}.ts-tab.act{color:var(--fg);border-bottom-color:var(--ac);font-weight:600}
.ts-hdr{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin:8px 0 18px;flex-wrap:wrap}
.ts-hdr h1{font-size:26px;font-weight:600;margin:0 0 4px;letter-spacing:-.01em}
.ts-hdr p{margin:0;color:var(--mut);font-size:14px}
.btn-primary{background:var(--ac);color:#fff;border:1px solid var(--ac);border-radius:6px;padding:8px 14px;font-weight:500;font-size:14px;display:inline-flex;align-items:center;gap:6px;cursor:pointer}
.btn-primary:hover{background:var(--ac-h);border-color:var(--ac-h)}
.ts-toolbar{display:flex;gap:10px;align-items:center;margin:0 0 14px;flex-wrap:wrap}
.ts-search{flex:1;min-width:240px;position:relative}
.ts-search input{width:100%;padding:8px 12px 8px 34px;border-radius:6px;border:1px solid var(--bd);background:var(--card);font-size:14px}
.ts-search input:focus{outline:2px solid var(--ac);border-color:transparent}
.ts-search-ic{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--mut);pointer-events:none;font-size:14px}
.ts-filter-btn{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:8px 12px;font-weight:500;display:inline-flex;align-items:center;gap:6px}
.ts-count-bar{display:flex;align-items:center;justify-content:space-between;margin:10px 0 12px;gap:10px;flex-wrap:wrap}
.ts-count-pill{display:inline-block;background:var(--pill-bg);color:var(--pill-fg);font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px}
.ts-table-wrap{background:transparent;overflow:visible}
table.ts-table{width:100%;border-collapse:collapse}
table.ts-table thead th{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);padding:10px 12px;border-bottom:1px solid var(--bd);text-align:left}
table.ts-table tbody tr{border-bottom:1px solid var(--bd);transition:background .1s}
table.ts-table tbody tr:hover{background:var(--row-h)}
table.ts-table tbody td{padding:14px 12px;vertical-align:top;white-space:normal}
.m-title{display:flex;align-items:center;gap:8px;font-weight:600;font-size:14.5px;color:var(--fg)}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}
.dot.on{background:var(--ok)}.dot.off{background:#c6c4c2}.dot.rev{background:var(--bad)}
.m-sub{color:var(--mut);font-size:13px;margin:2px 0 0 16px}
.m-badges{display:flex;flex-wrap:wrap;gap:5px;margin:6px 0 0 16px}
.badge{display:inline-flex;align-items:center;font-size:11.5px;font-weight:500;padding:1px 7px;border-radius:4px;line-height:1.45}
.badge.neutral{background:var(--pill-bg);color:var(--pill-fg)}
.badge.blue{background:var(--blue-bg);color:var(--blue-fg)}
.badge.green{background:var(--green-bg);color:var(--green-fg)}
.badge.purple{background:var(--purple-bg);color:var(--purple-fg)}
.badge.tag{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:999px;padding:1px 9px}
.addr-wrap,.act-wrap{position:relative;display:inline-block}
.addr-btn{background:transparent;color:var(--fg);border:1px solid transparent;border-radius:5px;padding:3px 7px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13.5px;display:inline-flex;align-items:center;gap:5px;cursor:pointer}
.addr-btn:hover{background:var(--pill-bg)}
.dots-btn{background:transparent;color:var(--mut);border:1px solid transparent;border-radius:5px;padding:4px 9px;font-weight:700;letter-spacing:1px;cursor:pointer}
.dots-btn:hover{background:var(--pill-bg);color:var(--fg)}
.pop{position:absolute;z-index:50;top:100%;right:0;margin-top:4px;background:var(--card);border:1px solid var(--bd);border-radius:8px;box-shadow:0 10px 25px rgba(0,0,0,.12);min-width:250px;padding:6px;display:none}
.pop.left{left:0;right:auto;min-width:290px}
.pop.open{display:block}
.pop-item{display:flex;align-items:center;justify-content:space-between;gap:10px;width:100%;text-align:left;background:transparent;color:var(--fg);border:none;border-radius:5px;padding:7px 10px;font-size:13px;cursor:pointer}
.pop-item:hover{background:var(--row-h)}
.pop-item.danger{color:var(--bad)}
.pop-sep{height:1px;background:var(--bd);margin:4px 0}
.pop-lbl{font-size:11px;font-weight:600;text-transform:uppercase;color:var(--mut);padding:4px 10px 2px}
.ver-main{display:flex;align-items:center;gap:6px;font-size:13.5px;color:var(--fg)}
.ver-sub{color:var(--mut);font-size:12.5px;margin-top:2px}
td .sec{padding:3px 8px}
</style>
<header class="ts-topbar">
  <div class="ts-brand">
    <svg viewBox="0 0 64 64" width="24" height="24" aria-hidden="true"><defs><linearGradient id="mvm-bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#1e3a8a"/><stop offset="100%" stop-color="#2563eb"/></linearGradient></defs><path d="M32 4L56 13V31C56 46 45.5 55.5 32 60C18.5 55.5 8 46 8 31V13Z" fill="url(#mvm-bg)"/><path d="M32 7.2L53 15.1V31C53 44.1 43.8 52.6 32 56.7C20.2 52.6 11 44.1 11 31V15.1Z" fill="none" stroke="#93c5fd" stroke-opacity=".45" stroke-width="1.5"/><g stroke="#e0f2fe" stroke-width="2.4" stroke-linecap="round"><line x1="32" y1="19" x2="20" y2="39"/><line x1="32" y1="19" x2="44" y2="39"/><line x1="20" y1="39" x2="44" y2="39"/><line x1="32" y1="19" x2="32" y2="32"/><line x1="20" y1="39" x2="32" y2="32"/><line x1="44" y1="39" x2="32" y2="32"/></g><circle cx="32" cy="19" r="4.2" fill="#fff"/><circle cx="20" cy="39" r="4.2" fill="#fff"/><circle cx="44" cy="39" r="4.2" fill="#fff"/><circle cx="32" cy="32" r="4.5" fill="#34d399" stroke="#fff" stroke-width="1.8"/></svg>
    <span id="t">homelab</span>
    <span class="badge neutral" id="rep-pill" style="font-weight:500">chargement…</span>
  </div>
  <div class="mut" id="sub" style="font-size:12.5px">chargement…</div>
</header>
<nav class="ts-nav">
  <button class="ts-tab act" id="tabm">Machines</button>
  <button class="ts-tab" id="tabt">Topologie &amp; DNS</button>
  <button class="ts-tab" id="tabf">Fédérations</button>
  <button class="ts-tab" id="tabe">Egress &amp; Multi-Sites</button>
</nav>

<div id="tab-mesh">
  <div class="ts-hdr">
    <div>
      <h1>Machines</h1>
      <p>Gérez les appareils connectés à votre réseau mesh. <a href="/api/console/overview" style="color:var(--ac);text-decoration:none">Voir le JSON</a></p>
    </div>
    <button class="btn-primary" id="btn-add-dev">Ajouter un appareil ▾</button>
  </div>

  <div class="card" id="invite-card" style="display:none;margin-bottom:18px">
    <h2>Inviter un appareil</h2>
    <div class="row">
      <label>Validité<br><select id="ttl"><option value="900">15 min</option><option value="3600" selected>1 h</option><option value="86400">1 jour</option><option value="604800">7 jours</option></select></label>
      <label>Utilisations<br><input id="uses" type="number" min="1" max="20" value="1" style="width:6em"></label>
      <label>Note<br><input id="note" maxlength="80" placeholder="ex. OnePlus 9, PC portable…"></label>
      <label><input id="inv" type="checkbox"> peut inviter à son tour</label>
      <label id="rl_wrap" style="display:none"><input id="rl" type="checkbox"> connexion Keycloak requise</label>
      <button id="mk" class="btn-primary">Créer l'invitation</button>
    </div>
    <div id="out" style="display:none;margin-top:12px"><div class="row" style="align-items:start"><div class="qr" id="qr"></div><div style="flex:1;min-width:240px"><p>Scannez ce QR avec l'application rust-mesh, ou ouvrez le lien sur l'appareil :</p><p class="mono" id="link"></p><button class="sec" id="cp">Copier le lien</button> <span class="mut" id="exp"></span></div></div></div>
    <p class="mut" id="imsg" style="margin:6px 0 0"></p>
  </div>

  <div class="ts-toolbar">
    <div class="ts-search">
      <span class="ts-search-ic">🔍</span>
      <input id="qsearch" type="search" placeholder="Rechercher par nom, propriétaire, tag, rôle, IP, chemin…">
    </div>
    <select id="qfilter" class="ts-filter-btn">
      <option value="">Filtres : Tous les appareils</option>
      <option value="online">En ligne uniquement</option>
      <option value="offline">Hors ligne</option>
      <option value="exit">Exit Node (sortie Internet)</option>
      <option value="subnets">Subnets (routeur LAN)</option>
      <option value="authority">Autorité / Votant Raft</option>
      <option value="dns">DNS partagé</option>
      <option value="ssh">SSH actif</option>
    </select>
    <label class="mut" style="font-size:13px;display:inline-flex;align-items:center;gap:5px;cursor:pointer"><input id="showrev" type="checkbox"> Révoqués</label>
  </div>

  <div class="ts-count-bar">
    <span class="ts-count-pill" id="mcount">0 machines</span>
    <span class="mut" id="nmsg" style="font-size:13px"></span>
  </div>

  <div class="ts-table-wrap">
    <table class="ts-table">
      <thead>
        <tr>
          <th style="width:44%">MACHINE</th>
          <th style="width:24%">ADDRESSES ⓘ</th>
          <th style="width:26%">VERSION &amp; CHEMIN</th>
          <th style="width:6%;text-align:right"></th>
        </tr>
      </thead>
      <tbody id="nodes"></tbody>
    </table>
  </div>

  <div id="sec-topo" style="margin-top:28px">
    <div class="card"><h2>Carte du réseau mesh</h2><svg id="map" viewBox="0 0 600 320" width="100%" role="img" aria-label="Carte du mesh"></svg><div id="rel" style="margin-top:8px"></div><p class="mut" style="margin:4px 0 0">Vue de la réplique d'autorité qui répond. Vert : LAN, bleu : Internet direct (IPv6 / IPv4), orange : relais WSS. Cliquez un nœud pour inspecter ses liens.</p></div>
    <div class="row" style="align-items:stretch">
      <div class="card" style="flex:1;min-width:300px"><h2>Sorties Internet (Exit Nodes)</h2><table><thead><tr><th>Nom</th><th>IP mesh</th><th>État</th><th>Chemin</th><th>RTT</th><th>DNS</th></tr></thead><tbody id="exits"></tbody></table><p class="mut" style="margin:6px 0 0">Choisissez votre sortie dans l'application Android ou via <code>mesh exit use &lt;nom&gt;</code>.</p></div>
      <div class="card" style="flex:1;min-width:300px"><h2>DNS partagés (Split DNS)</h2><table><thead><tr><th>Domaine</th><th>Nœud</th><th>Serveurs</th></tr></thead><tbody id="dsh"></tbody></table><p class="mut" style="margin:6px 0 0">Les appareils du mesh (y compris en 4G) résolvent ces domaines internes à travers le tunnel.</p></div>
    </div>
    <div class="card"><h2>Invitations actives</h2><table><thead><tr><th>Note</th><th>Créée par</th><th>Expire</th><th>Restant</th><th></th></tr></thead><tbody id="codes"></tbody></table></div>
  </div>
</div>

<div id="tab-egress" style="display:none">
<div class="card"><h2>Ceinture Egress (sortie centralisée sans MITM TLS)</h2>
<p class="mut" style="margin-top:0">Réservé aux administrateurs. Répliqué par Raft AEAD PQ et propagé dans le contexte signé du mesh.</p>
<p id="eg_rt" class="mono mut" style="margin:4px 0 8px">État runtime : chargement…</p>
<div class="row">
  <label>Mode de sortie<br><select id="eg_mode"><option value="direct">direct</option><option value="optional-exit">optional-exit</option><option value="forced-exit">forced-exit</option></select></label>
  <label>Passerelles EgressGateway<br><input id="eg_gws" placeholder="ex. gw-siege-1, gw-siege-2"></label>
  <label><input id="eg_ks" type="checkbox"> Verrouiller Kill-Switch</label>
  <label><input id="eg_lan" type="checkbox" checked> Autoriser LAN</label>
</div>
<div class="row" style="margin-top:8px">
  <label><input id="eg_fen" type="checkbox"> Activer le filtrage Egress</label>
  <label><input id="eg_dot" type="checkbox" checked> Bloquer DoT (853)</label>
  <label><input id="eg_doh" type="checkbox" checked> Bloquer DoH public</label>
  <label><input id="eg_ddns" type="checkbox" checked> Bloquer DNS direct (53)</label>
  <label><input id="eg_sni" type="checkbox" checked> Inspection SNI passif</label>
  <label><input id="eg_rawip" type="checkbox"> Bloquer IP brutes HTTPS</label>
  <label>Seuil upload (Mo/h)<br><input id="eg_up" type="number" min="0" value="500" style="width:6em"></label>
</div>
<div class="row" style="margin-top:8px">
  <label style="flex:1;min-width:240px">Liste blanche métier (1 par ligne)<br><textarea id="eg_wl" rows="4" style="width:100%" placeholder="*.esante.gouv.fr&#10;*.mssante.fr&#10;*.ameli.fr"></textarea></label>
  <label style="flex:1;min-width:240px">Liste noire (AdGuard / hosts / domaines)<br><textarea id="eg_bl" rows="4" style="width:100%" placeholder="||wetransfer.com^&#10;||dropbox.com^&#10;drive.google.com"></textarea></label>
</div>
<div class="row" style="margin-top:8px">
  <button id="eg_save">Enregistrer la politique Egress</button>
  <button class="sec" id="eg_preset">Préréglage Santé</button>
  <span id="eg_msg" class="mut"></span>
</div>
</div>
<div class="card"><h2>Passerelles de site (SiteGateway &amp; ACL inter-sites)</h2>
<table><thead><tr><th>Site ID</th><th>Nom</th><th>Passerelle</th><th>Routes annoncées</th><th>ACL inter-sites</th><th>Egress parent</th></tr></thead><tbody id="eg_sites"></tbody></table>
</div>
<div class="card"><h2>Événements et alertes Egress</h2>
<table><thead><tr><th>Date</th><th>Action</th><th>Endpoint</th><th>Domaine / SNI</th><th>Port</th><th>Protocole</th><th>Motif</th></tr></thead><tbody id="eg_events"></tbody></table>
</div>
</div>

<div id="tab-fed" style="display:none">
<div class="card"><h2>Proposer une fédération</h2>
<p class="mut" style="margin-top:0">Choisissez ce que ce mesh met à disposition de l'autre, puis donnez le lien (valable 15 minutes, usage unique) à l'administrateur de l'autre mesh : il le colle dans sa propre console.</p>
<div class="row"><label>Rôles exportés<br><input id="o_roles" placeholder="ex. exit, dns"></label><label>Nœuds exportés<br><input id="o_nodes" placeholder="ex. nas, imprimante"></label>
<label>Sous-réseaux<br><input id="o_subnets" placeholder="ex. 192.168.1.0/24"></label><label><input id="o_exits" type="checkbox"> sorties Internet</label>
<label>Durée de l'accord (jours)<br><input id="o_days" type="number" min="1" max="400" value="90" style="width:6em"></label><button id="o_mk">Créer l'offre</button></div>
<div id="o_out" style="display:none;margin-top:12px"><p>Lien à transmettre à l'autre administrateur :</p><p class="mono" id="o_link"></p><button class="sec" id="o_cp">Copier</button></div>
<p class="mut" id="o_msg" style="margin:6px 0 0"></p>
<table style="margin-top:8px"><thead><tr><th>Offre en attente</th><th>Exporte</th><th>Expire</th><th></th></tr></thead><tbody id="offers"></tbody></table></div>
<div class="card"><h2>Accepter une offre reçue</h2>
<div class="row"><label style="flex:1;min-width:280px">Lien reçu<br><input id="a_link" style="width:100%" placeholder="https://…/f/…#ak=…"></label><button class="sec" id="a_look">Voir l'offre</button></div>
<div id="a_det" style="display:none;margin-top:12px"><p id="a_txt"></p><p class="mut">Ce que CE mesh exporte en retour :</p>
<div class="row"><label>Rôles<br><input id="a_roles"></label><label>Nœuds<br><input id="a_nodes"></label><label>Sous-réseaux<br><input id="a_subnets"></label><label><input id="a_exits" type="checkbox"> sorties Internet</label><button id="a_ok">Signer et accepter</button></div></div>
<p class="mut" id="a_msg" style="margin:6px 0 0"></p></div>
<div class="card"><h2>Pairs étrangers vus</h2><table><thead><tr><th>Nœud</th><th>Mesh d'origine</th><th>IP</th><th>État</th><th>Chemin</th><th>RTT</th><th>Reçu</th><th>Émis</th></tr></thead><tbody id="fpeers"></tbody></table>
<p class="mut" style="margin:6px 0 0">Nœuds d'un mesh voisin acceptés par un accord actif (certificat vérifié avec la clé d'autorité de l'accord, nœud exporté, non révoqué). Vue de la réplique qui répond ; chaque appareil applique le même filtrage.</p></div>
<div class="card"><h2>Flux par accord</h2><table><thead><tr><th>Mesh pair</th><th>Pairs vus</th><th>Direct / relais</th><th>Octets entrants</th><th>Octets sortants</th><th>Paquets (in / out)</th><th>Sorties partagées utilisées</th></tr></thead><tbody id="ftraf"></tbody></table>
<p class="mut" id="ftr_note" style="margin:6px 0 0"></p></div>
<div class="card"><h2>Migration : accueillir un mesh voisin</h2><p class="mut" style="margin:0 0 6px">Sur le mesh d'accueil : créez une campagne (un code multi-usage, un seul usage par appareil) et donnez le lien à l'administrateur du mesh qui migre. Un accord actif entre les deux meshes est requis.</p>
<div class="row"><label>Libellé <input id="c_note" maxlength="80" placeholder="mesh qui migre"></label><label>Appareils <input id="c_n" type="number" min="1" max="500" value="10" style="width:5em"></label><label>Jours <input id="c_days" type="number" min="1" max="30" value="7" style="width:4em"></label><label class="mut"><input id="c_inv" type="checkbox"> droit d'inviter</label><button id="c_mk">Créer la campagne</button></div>
<div id="c_msg" class="mut"></div><table><thead><tr><th>Lien d'accueil</th><th>Libellé</th><th>Expire</th><th>Restant</th><th></th></tr></thead><tbody id="camps"></tbody></table>
<h2 style="margin-top:14px">Migration : rejoindre un autre mesh</h2><p class="mut" style="margin:0 0 6px">Sur le mesh qui disparaît : collez le lien d'accueil. Chaque appareil revérifie l'ordre (accord actif, empreinte de l'autorité) avant de rejoindre le nouveau mesh, puis quitte celui-ci. Un appareil peut refuser (<code>allow_migration = false</code>).</p>
<div class="row"><label>Lien d'accueil <input id="m_link" style="width:28em" class="mono"></label><label>Échéance (jours) <input id="m_days" type="number" min="1" max="30" value="7" style="width:4em"></label><label class="mut"><input id="m_leave" type="checkbox" checked> quitter ce mesh après</label><button id="m_go">Lancer la migration</button></div>
<div id="m_msg" class="mut"></div><div id="m_cur" style="display:none"><p id="m_txt" style="margin:6px 0"></p><table><thead><tr><th>Appareil</th><th>État</th><th>Détail</th><th>Vu</th></tr></thead><tbody id="mnodes"></tbody></table><button class="sec" id="m_cancel">Annuler la migration</button></div></div>
<div class="card"><h2>Accords de fédération</h2><table><thead><tr><th>Mesh pair</th><th>Empreinte</th><th>Nous exportons</th><th>Il exporte</th><th>Expire</th><th>Approuvé par</th><th>État</th><th></th></tr></thead><tbody id="feds"></tbody></table>
<p class="mut" id="f_msg" style="margin:6px 0 0">Un accord actif ouvre la confiance croisée : chaque appareil n'accepte que les nœuds exportés par le voisin et n'expose que ce que ce mesh exporte. La révocation (de l'un ou l'autre côté) coupe aussitôt les liens.</p></div>
</div>
<script>
const $=id=>document.getElementById(id),H={'Content-Type':'application/json','X-Requested-With':'mesh-console'};
const fb=n=>{if(n==null)return'—';const u=['o','Ko','Mo','Go','To'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
const pth=p=>p=='lan'?'LAN':p=='internet'?'Direct (IPv6/IPv4)':p=='relay'?'Relais WSS':'—';
function td(tr,t,c){const d=document.createElement('td');d.textContent=t;if(c)d.className=c;tr.appendChild(d);return d}
function btn(t,cls,f){const b=document.createElement('button');b.textContent=t;b.className=cls||'sec';b.style.marginRight='4px';b.onclick=f;return b}
function mkBadge(t,cls,title){const s=document.createElement('span');s.className='badge '+(cls||'neutral');s.textContent=t;if(title)s.title=title;return s}
function svg(n,a,p){const e=document.createElementNS('http://www.w3.org/2000/svg',n);for(const k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e}
async function call(m,u,b){const r=await fetch(u,{method:m,headers:H,body:b?JSON.stringify(b):undefined});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('erreur '+r.status));return j}
let last=null,sel=null,openPop=null;
document.addEventListener('click',()=>{if(openPop){openPop.classList.remove('open');openPop=null}});
function togglePop(p,ev){ev.stopPropagation();if(openPop&&openPop!==p)openPop.classList.remove('open');const o=p.classList.toggle('open');openPop=o?p:null}
function copyTxt(val,lbl){if(navigator.clipboard)navigator.clipboard.writeText(val);$('nmsg').textContent=(lbl||val)+' copié dans le presse-papiers.'}
$('btn-add-dev').onclick=()=>{const c=$('invite-card');c.style.display=c.style.display==='none'?'':'none'};
function draw(o){const m=$('map');m.replaceChildren();const s=o.status;if(!s){const t=svg('text',{x:300,y:160,'text-anchor':'middle'},m);t.textContent='statut de la réplique indisponible';return}
const ns=o.nodes.filter(n=>!n.revoked).map(n=>({id:n.node_id,name:n.name,ip:n.mesh_ip,self:n.is_self,on:n.online}));
for(const e of s.topology||[])for(const k of [e.a,e.b])if(!ns.some(n=>n.id==k))ns.push({id:k,name:k.slice(0,8),ip:null,self:false,on:false});
if(!sel||!ns.some(n=>n.id==sel))sel=s.node_id;const cx=300,cy=155,n=ns.length;
ns.forEach((q,i)=>{const a=2*Math.PI*i/Math.max(n,1)-Math.PI/2;q.x=cx+190*Math.cos(a);q.y=cy+115*Math.sin(a)});
const by=new Map(ns.map(q=>[q.id,q])),es=s.topology||[];const col=e=>e.path=='lan'?'#15b077':e.path=='internet'?'#3b5ccc':e.path=='relay'?'#d97706':'#98a2b3';
for(const e of es.slice().sort((x,y)=>(x.a==sel||x.b==sel)-(y.a==sel||y.b==sel))){const A=by.get(e.a),B=by.get(e.b);if(!A||!B)continue;const hl=e.a==sel||e.b==sel;
svg('line',{x1:A.x,y1:A.y,x2:B.x,y2:B.y,stroke:col(e),'stroke-width':hl?3:1.3,'stroke-opacity':hl?1:.45},m)}
for(const q of ns){const g=svg('g',{style:'cursor:pointer'},m);g.addEventListener('click',()=>{sel=q.id;draw(last)});
svg('circle',{cx:q.x,cy:q.y,r:q.self?13:10,fill:q.self?'#3b5ccc':q.on?'#15b077':'#98a2b3',stroke:q.id==sel?'#f59e0b':'none','stroke-width':3},g);
const t=svg('text',{x:q.x,y:q.y+(q.y<cy?-18:26),'text-anchor':'middle'},g);t.textContent=q.name+(q.on||q.self?'':' (hors ligne)')}
const d=$('rel'),q=by.get(sel);d.replaceChildren();if(!q)return;const h=document.createElement('strong');h.textContent=q.name+(q.ip?' ('+q.ip+')':'')+' — relié à :';d.appendChild(h);
const ul=document.createElement('ul');for(const e of es.filter(e=>e.a==sel||e.b==sel)){const r=by.get(e.a==sel?e.b:e.a),li=document.createElement('li');li.textContent=(r?r.name:'?')+' · '+pth(e.path)+(e.rtt_ms!=null?' · '+e.rtt_ms+' ms':'');ul.appendChild(li)}
if(!ul.children.length){const li=document.createElement('li');li.className='mut';li.textContent='aucun lien connu';ul.appendChild(li)}d.appendChild(ul)}

function matchFilter(n,q,flt){
  const roles=n.roles||[],caps=n.capabilities||[],routes=n.routes||[];
  if(flt==='online'&&!n.online)return false;
  if(flt==='offline'&&n.online)return false;
  if(flt==='exit'&&!roles.includes('exit'))return false;
  if(flt==='subnets'&&!routes.length)return false;
  if(flt==='authority'&&!roles.includes('authority'))return false;
  if(flt==='dns'&&!roles.includes('dns'))return false;
  if(flt==='ssh'&&!caps.includes('ssh'))return false;
  if(!q)return true;
  const hay=[n.name,n.mesh_ip,n.mesh_ip6,n.owner,n.endpoint,n.path,...roles,...caps,...routes].filter(Boolean).join(' ').toLowerCase();
  return hay.includes(q);
}

function render(o){last=o;const s=o.status,mh=o.mesh,sfx=mh.dns_suffix||(mh.name+'.mesh');
$('t').textContent=mh.name;
$('rep-pill').textContent=s?('réplique '+s.node_name):'autorité';
const live=o.nodes.filter(n=>!n.revoked),on=live.filter(n=>n.online).length;
$('sub').textContent=on+'/'+live.length+' en ligne · UUID '+mh.uuid;
const q=($('qsearch').value||'').trim().toLowerCase(),flt=$('qfilter').value;
const tb=$('nodes');tb.replaceChildren();
let shown=0;
for(const n of o.nodes){
  if(n.revoked&&!$('showrev').checked)continue;
  if(!matchFilter(n,q,flt))continue;
  shown++;
  const tr=document.createElement('tr');
  if(n.revoked)tr.style.opacity='.5';
  const roles=n.roles||[],caps=n.capabilities||[],routes=n.routes||[];
  const tags=roles.filter(r=>r.startsWith('tag:'));
  const fqdn=n.name+'.'+sfx;

  // Colonne 1 : MACHINE (point de statut + nom + propriétaire/tags + badges Tailscale)
  const tdM=document.createElement('td');
  const title=document.createElement('div');title.className='m-title';
  const dot=document.createElement('span');dot.className='dot '+(n.revoked?'rev':n.online?'on':'off');
  title.appendChild(dot);
  const nm=document.createElement('span');nm.textContent=n.name;title.appendChild(nm);
  tdM.appendChild(title);

  const sub=document.createElement('div');sub.className='m-sub';
  sub.textContent=n.owner||(roles.includes('authority')?'k8s-system · réplique Raft':'membre du mesh');
  tdM.appendChild(sub);

  const bwrap=document.createElement('div');bwrap.className='m-badges';
  for(const tg of tags)bwrap.appendChild(mkBadge(tg,'tag'));
  if(n.revoked)bwrap.appendChild(mkBadge('Révoqué','neutral'));
  else if(n.expires_at)bwrap.appendChild(mkBadge('Expire le '+new Date(n.expires_at*1000).toLocaleDateString(),'neutral'));
  else bwrap.appendChild(mkBadge('Expiry disabled','neutral'));
  if(routes.length)bwrap.appendChild(mkBadge('Subnets','blue','Sous-réseaux routés : '+routes.join(', ')));
  if(roles.includes('exit'))bwrap.appendChild(mkBadge(n.exit_v6?'Exit Node (v4+v6)':'Exit Node','blue'));
  if(roles.includes('authority'))bwrap.appendChild(mkBadge('Authority','purple'));
  if(roles.includes('dns'))bwrap.appendChild(mkBadge('DNS','purple'));
  if(caps.includes('ssh'))bwrap.appendChild(mkBadge('SSH'+(n.ssh_port&&n.ssh_port!=22?':'+n.ssh_port:''),'green'));
  if(caps.includes('files'))bwrap.appendChild(mkBadge('Files','green'));
  if(caps.includes('screen'))bwrap.appendChild(mkBadge((n.screen_proto||'VNC').toUpperCase(),'green'));
  tdM.appendChild(bwrap);
  tr.appendChild(tdM);

  // Colonne 2 : ADDRESSES (bouton IPv4 + menu déroulant copier IPv4 / IPv6 / MagicDNS / Endpoint / Subnets)
  const tdA=document.createElement('td');
  const aw=document.createElement('div');aw.className='addr-wrap';
  const ab=document.createElement('button');ab.className='addr-btn';
  ab.textContent=(n.mesh_ip||'—')+' ▾';
  const ap=document.createElement('div');ap.className='pop left';
  const addCopyRow=(lbl,val)=>{if(!val)return;const it=document.createElement('button');it.className='pop-item';
    const sp1=document.createElement('span');sp1.className='mono';sp1.textContent=val;
    const sp2=document.createElement('span');sp2.className='mut';sp2.style.fontSize='11px';sp2.textContent=lbl;
    it.appendChild(sp1);it.appendChild(sp2);it.onclick=()=>copyTxt(val,lbl+' ('+val+')');ap.appendChild(it)};
  const l1=document.createElement('div');l1.className='pop-lbl';l1.textContent='Adresses du mesh (cliquer pour copier)';ap.appendChild(l1);
  addCopyRow('IPv4',n.mesh_ip);
  addCopyRow('IPv6 ULA',n.mesh_ip6);
  addCopyRow('MagicDNS',fqdn);
  if(n.endpoint){const sep=document.createElement('div');sep.className='pop-sep';ap.appendChild(sep);addCopyRow('Endpoint direct',n.endpoint)}
  if(routes.length){const sep=document.createElement('div');sep.className='pop-sep';ap.appendChild(sep);addCopyRow('Subnets',routes.join(', '))}
  ab.onclick=ev=>togglePop(ap,ev);
  aw.appendChild(ab);aw.appendChild(ap);tdA.appendChild(aw);
  if(routes.length){const rsub=document.createElement('div');rsub.className='mut mono';rsub.style.fontSize='12px';rsub.style.paddingLeft='7px';rsub.textContent=routes.join(', ');tdA.appendChild(rsub)}
  tr.appendChild(tdA);

  // Colonne 3 : VERSION & CHEMIN
  const tdV=document.createElement('td');
  const vm=document.createElement('div');vm.className='ver-main';
  const isV6=n.endpoint&&n.endpoint.startsWith('[');
  const pathTxt=n.is_self?'Cette réplique (locale)':isV6?'Direct IPv6':n.path=='lan'?'Direct LAN':n.path=='internet'?'Direct IPv4':n.path=='relay'?'Relais WSS':(n.online?'Connecté':'Hors ligne');
  vm.textContent=(n.version||'__RUST_MESH_VERSION__')+' · '+pathTxt+(n.rtt_ms!=null?' ('+n.rtt_ms+' ms)':'');
  tdV.appendChild(vm);
  const vs=document.createElement('div');vs.className='ver-sub';
  const parts=[];
  if(n.endpoint)parts.push(n.endpoint);
  if(n.nat_type&&n.nat_type!=='inconnu')parts.push('NAT '+n.nat_type);
  if(n.rx_bytes||n.tx_bytes)parts.push('↓ '+fb(n.rx_bytes||0)+' ↑ '+fb(n.tx_bytes||0));
  else if(n.last_handshake_secs!=null)parts.push('handshake il y a '+n.last_handshake_secs+' s');
  vs.textContent=parts.join(' · ')||(n.is_self?'Autorité active':'—');
  tdV.appendChild(vs);
  tr.appendChild(tdV);

  // Colonne 4 : Menu d'actions •••
  const tdAct=document.createElement('td');tdAct.style.textAlign='right';
  if(!n.revoked){
    const xw=document.createElement('div');xw.className='act-wrap';
    const xb=document.createElement('button');xb.className='dots-btn';xb.textContent='•••';xb.title='Actions';
    const xp=document.createElement('div');xp.className='pop';
    const addAct=(txt,fn,cls)=>{const b=document.createElement('button');b.className='pop-item'+(cls?' '+cls:'');b.textContent=txt;b.onclick=async()=>{xp.classList.remove('open');openPop=null;await fn()};xp.appendChild(b)};
    addAct('Copier l\u2019adresse IPv4 ('+n.mesh_ip+')',()=>copyTxt(n.mesh_ip,'IPv4'));
    if(n.mesh_ip6)addAct('Copier l\u2019adresse IPv6',()=>copyTxt(n.mesh_ip6,'IPv6'));
    const sep1=document.createElement('div');sep1.className='pop-sep';xp.appendChild(sep1);
    const rlLbl=document.createElement('div');rlLbl.className='pop-lbl';rlLbl.textContent='Rôles & capacités';xp.appendChild(rlLbl);
    for(const [r,label] of [['exit','Exit Node (sortie Internet)'],['dns','DNS partagé'],['invite','Peut inviter des appareils']]){
      const has=roles.includes(r);
      addAct((has?'✓ ':'+ ')+label,async()=>{try{await call('POST','/api/console/nodes/'+n.node_id+'/role',{role:r,grant:!has});$('nmsg').textContent='Rôle '+r+(has?' retiré à ':' accordé à ')+n.name+'.';tick()}catch(e){$('nmsg').textContent=e.message}});
    }
    addAct('Ajouter une étiquette (tag:…)…',async()=>{const t=prompt('Nom de l\u2019étiquette pour '+n.name+' (ex. homelab, serveur, mobile) :','homelab');if(!t)return;try{await call('POST','/api/console/nodes/'+n.node_id+'/tag',{tag:t.trim(),grant:true});$('nmsg').textContent='Étiquette ajoutée à '+n.name+'.';tick()}catch(e){$('nmsg').textContent=e.message}});
    for(const tg of tags){
      addAct('Retirer '+tg,async()=>{try{await call('POST','/api/console/nodes/'+n.node_id+'/tag',{tag:tg,grant:false});$('nmsg').textContent='Étiquette '+tg+' retirée de '+n.name+'.';tick()}catch(e){$('nmsg').textContent=e.message}});
    }
    if(!roles.includes('authority')){
      const sep2=document.createElement('div');sep2.className='pop-sep';xp.appendChild(sep2);
      addAct('Révoquer l\u2019appareil…',async()=>{const why=prompt('Révoquer '+n.name+' ? Il sera coupé du mesh. Motif :','perdu');if(why===null)return;try{await call('POST','/api/console/nodes/'+n.node_id+'/revoke',{reason:why});$('nmsg').textContent=n.name+' révoqué.';tick()}catch(e){$('nmsg').textContent=e.message}},'danger');
    }
    xb.onclick=ev=>togglePop(xp,ev);
    xw.appendChild(xb);xw.appendChild(xp);tdAct.appendChild(xw);
  }
  tr.appendChild(tdAct);
  tb.appendChild(tr);
}
$('mcount').textContent=shown+' machine'+(shown>1?'s':'');

const ex=$('exits');ex.replaceChildren();const xs=(s&&s.exit_nodes)||[];if(!xs.length){const tr=document.createElement('tr');td(tr,'aucune sortie annoncée','mut');ex.appendChild(tr)}
for(const x of xs){const tr=document.createElement('tr');if(!x.online)tr.style.opacity='.5';td(tr,x.name+(x.v6?' (IPv4+IPv6)':''));td(tr,x.mesh_ip||'—','mono');td(tr,x.online?'en ligne':'hors ligne',x.online?'ok':'warn');td(tr,x.path=='relay'?'Relais':x.path?'Direct':'—');td(tr,x.rtt_ms!=null?x.rtt_ms+' ms':'—');td(tr,x.dns||'—','mono');ex.appendChild(tr)}
const dsb=$('dsh');dsb.replaceChildren();const dl=[...((s&&s.dns_share_own)||[]).map(r=>({domain:r.domain,node:s.node_name,servers:r.servers})),...((s&&s.dns_shared)||[])];if(!dl.length){const tr=document.createElement('tr');td(tr,'aucun DNS partagé annoncé','mut');dsb.appendChild(tr)}
for(const d of dl){const tr=document.createElement('tr');td(tr,d.domain,'mono');td(tr,d.node);td(tr,(d.servers||[]).join(', '),'mono');dsb.appendChild(tr)}
const cb=$('codes');cb.replaceChildren();if(!o.codes.length){const tr=document.createElement('tr');td(tr,'aucune invitation en cours','mut');cb.appendChild(tr)}
for(const c of o.codes){const tr=document.createElement('tr');td(tr,(c.note||'—')+(c.can_invite?' (peut inviter)':''));td(tr,c.owner_name||'—');td(tr,new Date(c.expires_at*1000).toLocaleString());td(tr,c.uses_left+' / '+c.max_uses);
td(tr,'').appendChild(btn('Annuler','sec',async()=>{try{await call('DELETE','/api/console/codes/'+c.id);tick()}catch(e){$('imsg').textContent=e.message}}));cb.appendChild(tr)}
draw(o)}
let LOGIN_REQ=false;
async function needLogin(el){if(!LOGIN_REQ)return null;const s=await call('POST','/api/console/login/start',{});const u=s.verification_uri_complete||s.verification_uri;el.textContent='Connexion Keycloak : ouvrez '+u+' (code '+s.user_code+') puis revenez ici…';window.open(u,'_blank','noopener');for(let i=0;i<300;i++){await new Promise(r=>setTimeout(r,2000));const j=await call('GET','/api/console/login/'+s.login_id);if(j.state=='ok'){el.textContent='Connecté : '+j.identity;return s.login_id}if(j.state=='failed')throw new Error(j.error)}throw new Error('connexion expirée')}
function setLogin(v){LOGIN_REQ=!!v;$('rl_wrap').style.display=LOGIN_REQ?'':'none'}
async function tick(){try{const o=await(await fetch('/api/console/overview',{cache:'no-store'})).json();setLogin(o.login_required);render(o)}catch(e){$('sub').textContent='console indisponible : '+e.message}}
$('showrev').onchange=()=>last&&render(last);
$('qsearch').oninput=()=>last&&render(last);
$('qfilter').onchange=()=>last&&render(last);
$('mk').onclick=async()=>{$('imsg').textContent='';try{const c=await call('POST','/api/console/codes',{ttl_secs:+$('ttl').value,max_uses:+$('uses').value,note:$('note').value,can_invite:$('inv').checked,require_login:$('rl').checked});
$('qr').innerHTML=c.qr_svg||'';$('link').textContent=c.url;$('exp').textContent='expire le '+new Date(c.expires_at*1000).toLocaleString();$('out').style.display='';tick()}catch(e){$('imsg').textContent=e.message}};
$('cp').onclick=()=>navigator.clipboard&&navigator.clipboard.writeText($('link').textContent).then(()=>{$('cp').textContent='Copié'});
const LST=v=>v.split(',').map(x=>x.trim()).filter(Boolean);
const rdx=p=>({roles:LST($(p+'_roles').value),nodes:LST($(p+'_nodes').value),subnets:LST($(p+'_subnets').value),exits:$(p+'_exits').checked});
const exT=e=>{const r=[];if(e.roles&&e.roles.length)r.push('rôles '+e.roles.join(', '));if(e.nodes&&e.nodes.length)r.push('nœuds '+e.nodes.join(', '));if(e.subnets&&e.subnets.length)r.push('réseaux '+e.subnets.join(', '));if(e.exits)r.push('sorties Internet');return r.join(' · ')||'rien'};
const dt=s=>new Date(s*1000).toLocaleDateString();
const FST={active:['actif','ok'],pending:['à venir','warn'],expired:['expiré','mut'],revoked:['révoqué','bad'],invalid:['invalide','bad']};
function setTab(which){
  const isFed=which==='fed',isEg=which==='egress';
  $('tab-mesh').style.display=(isFed||isEg)?'none':'';
  $('tab-fed').style.display=isFed?'':'none';
  $('tab-egress').style.display=isEg?'':'none';
  $('tabm').className='ts-tab'+(which==='machines'?' act':'');
  $('tabt').className='ts-tab'+(which==='topo'?' act':'');
  $('tabf').className='ts-tab'+(isFed?' act':'');
  $('tabe').className='ts-tab'+(isEg?' act':'');
  if(which==='topo')$('sec-topo').scrollIntoView({behavior:'smooth'});
  if(isFed){fedTick();migTick()}
  if(isEg){egressTick()}
}
$('tabm').onclick=()=>setTab('machines');
$('tabt').onclick=()=>setTab('topo');
$('tabf').onclick=()=>setTab('fed');
$('tabe').onclick=()=>setTab('egress');
let EG_CUR=null,EG_PRESET=null;
async function egressTick(){try{const o=await(await fetch('/api/console/egress',{cache:'no-store'})).json();EG_CUR=o.egress||{};EG_PRESET=o.health_preset||null;
const st=o.status||{};$('eg_rt').textContent='Proxy DNS : '+(st.dns_proxy_running?'actif':'arrêté')+' · Kill-Switch OS : '+(st.kill_switch_applied?'appliqué':'inactif')+' · Paquets bloqués : '+(st.blocked_packets||0)+' · Alertes upload : '+(st.upload_alerts||0);
const f=EG_CUR.filter||{};$('eg_mode').value=EG_CUR.mode||'direct';$('eg_gws').value=(EG_CUR.egress_gateways||[]).join(', ');
$('eg_ks').checked=!!EG_CUR.kill_switch_locked;$('eg_lan').checked=EG_CUR.allow_lan!==false;$('eg_fen').checked=!!f.enabled;
$('eg_dot').checked=f.block_dot!==false;$('eg_doh').checked=f.block_doh!==false;$('eg_ddns').checked=f.block_direct_dns!==false;
$('eg_sni').checked=f.sni_inspection!==false;$('eg_rawip').checked=!!f.block_raw_ip_connections;$('eg_up').value=f.upload_alert_mb_per_hour!=null?f.upload_alert_mb_per_hour:500;
$('eg_wl').value=(f.whitelist_domains||[]).join('\n');$('eg_bl').value=(f.blacklist_domains||[]).join('\n');
const sb=$('eg_sites');sb.replaceChildren();const ss=EG_CUR.site_gateways||[];if(!ss.length){const tr=document.createElement('tr');td(tr,'aucune passerelle de site configurée','mut');sb.appendChild(tr)}
for(const s of ss){const tr=document.createElement('tr');td(tr,s.site_id,'mono');td(tr,s.site_name||'—');td(tr,s.gateway_node,'mono');td(tr,(s.advertised_routes||[]).join(', '),'mono');td(tr,(s.allowed_peer_sites||[]).join(', ')||'cloisonné');td(tr,s.allow_egress_via_parent?'oui':'non');sb.appendChild(tr)}
const eb=$('eg_events');eb.replaceChildren();const evs=o.events||[];if(!evs.length){const tr=document.createElement('tr');td(tr,'aucun événement Egress enregistré','mut');eb.appendChild(tr)}
for(const e of evs){const tr=document.createElement('tr');td(tr,new Date(e.timestamp*1000).toLocaleString());td(tr,e.action,e.action==='deny'?'bad':(e.action==='alert'?'warn':'ok'));td(tr,e.endpoint_id,'mono');td(tr,e.domain_or_sni||'—','mono');td(tr,String(e.dst_port),'mono');td(tr,e.protocol);td(tr,e.reason);eb.appendChild(tr)}
}catch(e){$('eg_msg').textContent='indisponible : '+e.message}}
$('eg_preset').onclick=()=>{if(!EG_PRESET)return;$('eg_fen').checked=true;$('eg_wl').value=(EG_PRESET.whitelist_domains||[]).join('\n');$('eg_bl').value=(EG_PRESET.blacklist_domains||[]).join('\n');$('eg_msg').textContent='Préréglage Santé chargé (cliquez Enregistrer)'};
$('eg_save').onclick=async()=>{$('eg_msg').textContent='';try{const pol=Object.assign({},EG_CUR||{},{mode:$('eg_mode').value,egress_gateways:LST($('eg_gws').value),kill_switch_locked:$('eg_ks').checked,allow_lan:$('eg_lan').checked,filter:Object.assign({},(EG_CUR&&EG_CUR.filter)||{},{enabled:$('eg_fen').checked,block_dot:$('eg_dot').checked,block_doh:$('eg_doh').checked,block_direct_dns:$('eg_ddns').checked,sni_inspection:$('eg_sni').checked,block_raw_ip_connections:$('eg_rawip').checked,upload_alert_mb_per_hour:+$('eg_up').value,whitelist_domains:$('eg_wl').value.split('\n').map(x=>x.trim()).filter(Boolean),blacklist_domains:$('eg_bl').value.split('\n').map(x=>x.trim()).filter(Boolean)})});await call('POST','/api/console/egress',pol);$('eg_msg').textContent='Politique Egress enregistrée et répliquée.';egressTick()}catch(e){$('eg_msg').textContent=e.message}};
async function migTick(){try{const o=await(await fetch('/api/console/migration',{cache:'no-store'})).json();
const cb=$('camps');cb.replaceChildren();if(!o.campaigns.length){const tr=document.createElement('tr');td(tr,'aucune campagne','mut');cb.appendChild(tr)}
for(const x of o.campaigns){const tr=document.createElement('tr');td(tr,x.url,'mono');td(tr,x.note);td(tr,dt(x.expires_at));td(tr,x.uses_left+' / '+x.max_uses);td(tr,'').appendChild(btn('Révoquer','sec',async()=>{try{await call('DELETE','/api/console/codes/'+x.id);migTick()}catch(e){$('c_msg').textContent=e.message}}));cb.appendChild(tr)}
const m=o.migration||{};$('m_cur').style.display=m.order?'':'none';if(m.order){const c=m.counts||{};$('m_txt').textContent='Ordre n°'+m.order.serial+' vers « '+m.order.to_mesh+' » (empreinte '+m.order.to_fingerprint+'), échéance '+dt(m.order.deadline)+(m.order.leave_after_join?', quitter ce mesh ensuite':', rester dans ce mesh')+'. En attente : '+(c.pending||0)+', rejoint : '+(c.joined||0)+', quitté : '+(c.left||0)+', échec : '+(c.failed||0)+'.';
const nb=$('mnodes');nb.replaceChildren();for(const n of m.nodes){const tr=document.createElement('tr');td(tr,n.name);td(tr,n.state,n.state=='failed'?'warn':(n.state=='pending'?'mut':'ok'));td(tr,n.detail||'—');td(tr,n.at?dt(n.at):'—');nb.appendChild(tr)}}
}catch(e){$('m_msg').textContent='indisponible : '+e.message}}
$('c_mk').onclick=async()=>{$('c_msg').textContent='';try{const c=await call('POST','/api/console/migration/campaigns',{note:$('c_note').value,devices:+$('c_n').value,days:+$('c_days').value,can_invite:$('c_inv').checked});$('c_msg').textContent='Campagne créée : donnez ce lien à l\'administrateur du mesh qui migre : '+c.url;migTick()}catch(e){$('c_msg').textContent=e.message}};
$('m_go').onclick=async()=>{$('m_msg').textContent='';if(!confirm('Ordonner à tous les appareils de ce mesh de rejoindre le mesh du lien ?'))return;try{const r=await call('POST','/api/console/migration/start',{join_link:$('m_link').value,days:+$('m_days').value,leave_after_join:$('m_leave').checked});$('m_msg').textContent='Migration lancée vers « '+r.to_mesh+' ».';$('m_link').value='';migTick()}catch(e){$('m_msg').textContent=e.message}};
$('m_cancel').onclick=async()=>{try{await call('DELETE','/api/console/migration');$('m_msg').textContent='Migration annulée (les appareils déjà passés restent dans le nouveau mesh).';migTick()}catch(e){$('m_msg').textContent=e.message}};
async function fedTick(){try{const o=await(await fetch('/api/console/federation',{cache:'no-store'})).json();setLogin(o.login_required);
const fp=$('fpeers');fp.replaceChildren();const fps=((last&&last.status&&last.status.peers)||[]).filter(p=>p.mesh);if(!fps.length){const tr=document.createElement('tr');td(tr,'aucun pair étranger vu','mut');fp.appendChild(tr)}
for(const p of fps){const tr=document.createElement('tr');if(p.offline)tr.style.opacity='.5';td(tr,p.name);td(tr,p.mesh);td(tr,p.mesh_ip||'—','mono');td(tr,p.state=='connected'?'connecté':p.state,p.state=='connected'?'ok':'warn');td(tr,pth(p.path));td(tr,p.rtt_ms!=null?p.rtt_ms+' ms':'—');td(tr,fb(p.rx_bytes));td(tr,fb(p.tx_bytes));fp.appendChild(tr)}
const fdb=$('feds');fdb.replaceChildren();if(!o.federations.length){const tr=document.createElement('tr');td(tr,'aucun accord','mut');fdb.appendChild(tr)}
for(const f of o.federations){const tr=document.createElement('tr');if(f.state!='active')tr.style.opacity='.6';td(tr,f.peer_name+' ('+f.peer_ipv4_range+')');td(tr,f.peer_fingerprint,'mono');td(tr,exT(f.exports_out));td(tr,exT(f.exports_in));
td(tr,dt(f.not_after));td(tr,(f.signed_by_local?'nous : '+f.signed_by_local:'')+(f.signed_by_local&&f.signed_by_peer?' · ':'')+(f.signed_by_peer?'eux : '+f.signed_by_peer:'')||'—','mut');const st=FST[f.state]||[f.state,''];td(tr,st[0]+(f.revoked_by?' par '+f.revoked_by:''),st[1]);const a=td(tr,'');
if(f.state=='active'||f.state=='pending')a.appendChild(btn('Révoquer','sec',async()=>{if(!confirm('Révoquer l\'accord avec '+f.peer_name+' ?'))return;try{const r=await call('POST','/api/console/federation/'+f.peer_mesh_id+'/'+f.serial+'/revoke',{});$('f_msg').textContent='Accord révoqué'+(r.peer_notified?' ; l\'autre autorité est prévenue.':' ; l\'autre autorité est injoignable, prévenez son administrateur.');fedTick()}catch(e){$('f_msg').textContent=e.message}}));fdb.appendChild(tr)}
const ft=$('ftraf');ft.replaceChildren();if(!o.federations.length){const tr=document.createElement('tr');td(tr,'aucun accord','mut');ft.appendChild(tr)}
for(const f of o.federations){const q=f.traffic||{};const tr=document.createElement('tr');if(f.state!='active')tr.style.opacity='.6';td(tr,f.peer_name);td(tr,String(q.peers_seen||0));td(tr,(q.peers_direct||0)+' / '+(q.peers_relay||0));td(tr,fb(q.rx_bytes||0));td(tr,fb(q.tx_bytes||0));td(tr,(q.rx_packets||0)+' / '+(q.tx_packets||0));td(tr,String(q.exits_used||0));ft.appendChild(tr)}
$('ftr_note').textContent=o.traffic_node?'Compteurs depuis le démarrage de la réplique d\'autorité « '+o.traffic_node+' » qui sert cette console : ils ne comptent que le trafic vu par ce nœud (la console n\'interroge pas les autres appareils). Rien n\'est conservé après un redémarrage.':'Statut de la réplique indisponible : aucun compteur.';
const ob=$('offers');ob.replaceChildren();if(!o.offers.length){const tr=document.createElement('tr');td(tr,'aucune offre en attente','mut');ob.appendChild(tr)}
for(const x of o.offers){const tr=document.createElement('tr');td(tr,x.url,'mono');td(tr,exT(x.exports));td(tr,new Date(x.expires_at*1000).toLocaleTimeString());td(tr,'').appendChild(btn('Annuler','sec',async()=>{try{await call('DELETE','/api/console/federation/offers/'+x.id);fedTick()}catch(e){$('o_msg').textContent=e.message}}));ob.appendChild(tr)}
}catch(e){$('f_msg').textContent='indisponible : '+e.message}}
$('o_mk').onclick=async()=>{$('o_msg').textContent='';try{const lid=await needLogin($('o_msg'));const c=await call('POST','/api/console/federation/offers',{exports:rdx('o'),duration_days:+$('o_days').value,login_id:lid});$('o_link').textContent=c.url;$('o_out').style.display='';fedTick()}catch(e){$('o_msg').textContent=e.message}};
$('o_cp').onclick=()=>navigator.clipboard&&navigator.clipboard.writeText($('o_link').textContent).then(()=>{$('o_cp').textContent='Copié'});
$('a_look').onclick=async()=>{$('a_msg').textContent='';$('a_det').style.display='none';try{const v=await call('POST','/api/console/federation/preview',{link:$('a_link').value});
$('a_txt').textContent='Le mesh « '+v.peer.name+' » (empreinte '+v.peer.fingerprint+', plage '+v.peer.ipv4_range+') propose : '+exT(v.exports_offered)+', jusqu\'au '+dt(v.not_after)+'. Vérifiez l\'empreinte auprès de son administrateur.';$('a_det').style.display=''}catch(e){$('a_msg').textContent=e.message}};
$('a_ok').onclick=async()=>{$('a_msg').textContent='';try{const lid=await needLogin($('a_msg'));const r=await call('POST','/api/console/federation/accept',{link:$('a_link').value,exports:rdx('a'),login_id:lid});$('a_msg').textContent='Accord signé par les deux autorités avec '+r.peer+'.';$('a_det').style.display='none';$('a_link').value='';fedTick()}catch(e){$('a_msg').textContent=e.message}};
tick();setInterval(()=>{if(!openPop)tick()},5000);setInterval(()=>{if($('tab-fed').style.display!='none'){fedTick();migTick()}},5000);
</script>"##.replace("__RUST_MESH_VERSION__", env!("CARGO_PKG_VERSION")),
    )
}
