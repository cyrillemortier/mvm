//! Pages HTML publiques (`/billing/{code}`) et console d'administration (`GET /` sur port admin).

use crate::store::Contract;

const FAVICON: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%231e3a8a'/%3E%3Cstop offset='100%25' stop-color='%232563eb'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath d='M32 4L56 13V31C56 46 45.5 55.5 32 60C18.5 55.5 8 46 8 31V13Z' fill='url(%23g)'/%3E%3Cpath d='M32 7.2L53 15.1V31C53 44.1 43.8 52.6 32 56.7C20.2 52.6 11 44.1 11 31V15.1Z' fill='none' stroke='%2393c5fd' stroke-opacity='.45' stroke-width='1.5'/%3E%3Cg stroke='%23e0f2fe' stroke-width='2.4' stroke-linecap='round'%3E%3Cline x1='32' y1='19' x2='20' y2='39'/%3E%3Cline x1='32' y1='19' x2='44' y2='39'/%3E%3Cline x1='20' y1='39' x2='44' y2='39'/%3E%3Cline x1='32' y1='19' x2='32' y2='32'/%3E%3Cline x1='20' y1='39' x2='32' y2='32'/%3E%3Cline x1='44' y1='39' x2='32' y2='32'/%3E%3C/g%3E%3Ccircle cx='32' cy='19' r='4.2' fill='%23fff'/%3E%3Ccircle cx='20' cy='39' r='4.2' fill='%23fff'/%3E%3Ccircle cx='44' cy='39' r='4.2' fill='%23fff'/%3E%3Ccircle cx='32' cy='32' r='4.5' fill='%2334d399' stroke='%23fff' stroke-width='1.8'/%3E%3C/svg%3E";

const MVM_LOGO_SVG: &str = r##"<svg viewBox="0 0 64 64" width="28" height="28" aria-hidden="true" style="flex-shrink:0"><defs><linearGradient id="mvm-bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#1e3a8a"/><stop offset="100%" stop-color="#2563eb"/></linearGradient></defs><path d="M32 4L56 13V31C56 46 45.5 55.5 32 60C18.5 55.5 8 46 8 31V13Z" fill="url(#mvm-bg)"/><path d="M32 7.2L53 15.1V31C53 44.1 43.8 52.6 32 56.7C20.2 52.6 11 44.1 11 31V15.1Z" fill="none" stroke="#93c5fd" stroke-opacity=".45" stroke-width="1.5"/><g stroke="#e0f2fe" stroke-width="2.4" stroke-linecap="round"><line x1="32" y1="19" x2="20" y2="39"/><line x1="32" y1="19" x2="44" y2="39"/><line x1="20" y1="39" x2="44" y2="39"/><line x1="32" y1="19" x2="32" y2="32"/><line x1="20" y1="39" x2="32" y2="32"/><line x1="44" y1="39" x2="32" y2="32"/></g><circle cx="32" cy="19" r="4.2" fill="#fff"/><circle cx="20" cy="39" r="4.2" fill="#fff"/><circle cx="44" cy="39" r="4.2" fill="#fff"/><circle cx="32" cy="32" r="4.5" fill="#34d399" stroke="#fff" stroke-width="1.8"/></svg>"##;

const BASE_CSS: &str = r#"
:root{--bg:#f8fafc;--surface:#fff;--ink:#0f172a;--muted:#64748b;--bd:#e2e8f0;--ac:#2563eb;--ok:#059669;--warn:#d97706;--bad:#dc2626}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,Segoe UI,Inter,sans-serif}
main{max-width:1160px;margin:0 auto;padding:24px 18px 48px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid var(--bd);padding-bottom:14px;margin-bottom:22px;flex-wrap:wrap}
h1{font-size:1.45rem;margin:0}h2{font-size:1.05rem;margin:0 0 10px}
.card{background:var(--surface);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:16px}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
@media(max-width:820px){.kpis{grid-template-columns:repeat(2,1fr)}}
.kpi-v{font-size:1.6rem;font-weight:800;letter-spacing:-.02em}.kpi-l{font-size:.78rem;color:var(--muted)}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:.75rem;font-weight:600;background:#e2e8f0;color:#334155}
.pill.active{background:#ecfdf5;color:#047857}.pill.grace{background:#fffbeb;color:#b45309}.pill.throttled,.pill.revoked{background:#fef2f2;color:#b91c1c}
table{width:100%;border-collapse:collapse}th,td{padding:8px 10px;border-bottom:1px solid var(--bd);text-align:left;font-size:.86rem}
th{font-size:.74rem;text-transform:uppercase;color:var(--muted);letter-spacing:.04em}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.82rem}
button,input,select{font:inherit;padding:6px 10px;border-radius:7px;border:1px solid var(--bd);background:var(--surface);color:var(--ink)}
button{cursor:pointer;background:var(--ac);color:#fff;border-color:var(--ac);font-weight:600}
button.sec{background:var(--surface);color:var(--ink);border-color:var(--bd)}
button.warn{background:var(--warn);border-color:var(--warn)}button.bad{background:var(--bad);border-color:var(--bad)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:end}.mut{color:var(--muted)}
"#;

pub fn escape_html(s: &str) -> String {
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

pub fn billing_page(c: &Contract, stripe_url: Option<&str>) -> String {
    let code = escape_html(&c.network_code);
    let plan = escape_html(c.plan.as_str());
    let st = c.status.as_str();
    let bw = if c.bandwidth_kbps == 0 {
        "Illimité".to_string()
    } else {
        format!("Bridé à {} Kbit/s", c.bandwidth_kbps)
    };
    let cta = match stripe_url {
        Some(u) if u.starts_with("https://") => {
            let safe_u = escape_html(u);
            format!(
                r#"<a href="{safe_u}?client_reference_id={code}" style="display:inline-block;padding:10px 16px;background:#2563eb;color:#fff;border-radius:8px;text-decoration:none;font-weight:600">Renouveler / Upgrader →</a>"#
            )
        }
        _ => format!(
            r#"<a href="mailto:cyrille@mortier.live?subject=Renouvellement%20rust-mesh%20{code}" style="display:inline-block;padding:10px 16px;background:#2563eb;color:#fff;border-radius:8px;text-decoration:none;font-weight:600">Demander un renouvellement / upgrade →</a>"#
        ),
    };
    format!(
        r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><link rel="icon" type="image/svg+xml" href="{FAVICON}">
<title>Licence {code} — MVM</title><style>{BASE_CSS}</style></head><body><main>
<header><div style="display:flex;align-items:center;gap:10px">{MVM_LOGO_SVG}<h1>Licence réseau <span class="mono">{code}</span></h1></div><span class="pill {st}">{st}</span></header>
<div class="kpis">
  <div class="card"><div class="kpi-l">Palier</div><div class="kpi-v">{plan}</div></div>
  <div class="card"><div class="kpi-l">Machines actives / Quota</div><div class="kpi-v">{act} / {max}</div></div>
  <div class="card"><div class="kpi-l">Débit autorisé</div><div class="kpi-v" style="font-size:1.15rem">{bw}</div></div>
  <div class="card"><div class="kpi-l">Réactivation</div><div class="kpi-v" style="font-size:1.15rem">&lt; 2 s (SSE)</div></div>
</div>
<div class="card">
  <h2>Gestion du contrat</h2>
  <p class="mut">Dès validation de votre renouvellement ou changement de palier, votre autorité <code>rust-mesh</code> reçoit automatiquement le nouveau bail signé par flux SSE en moins de 2 secondes, sans redémarrer vos tunnels WireGuard.</p>
  <p>{cta}</p>
</div>
<div class="card">
  <h2>Paliers disponibles</h2>
  <table><thead><tr><th>Palier</th><th>Quota</th><th>Tarif</th><th>Points clés</th></tr></thead><tbody>
    <tr><td><strong>Free</strong></td><td>≤ 10 machines</td><td>0 €/mois</td><td>P2P WireGuard + ML-KEM-768, relais communautaire</td></tr>
    <tr><td><strong>Solo / Plus</strong></td><td>≤ 25 machines</td><td>4,90 €/mois (49 €/an)</td><td>+0,25 €/machine supp., Remote Desktop WSS haut débit, Exit Nodes illimités</td></tr>
    <tr><td><strong>Pro / Team</strong></td><td>10–250 machines</td><td>1,50 €/machine/mois</td><td>SSO OIDC/Keycloak, ACL tags, Raft 3 nœuds + FROST 2/3, fédération</td></tr>
    <tr><td><strong>Enterprise</strong></td><td>Illimité</td><td>Sur devis</td><td>Licence offline air-gapped, SLA &amp; support dédié</td></tr>
  </tbody></table>
</div>
</main></body></html>"#,
        act = c.active_devices,
        max = c.max_devices,
    )
}

pub fn admin_page(pubkey_hex: &str) -> String {
    let pk = escape_html(pubkey_hex);
    r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><link rel="icon" type="image/svg+xml" href="__FAVICON__">
<title>Tour de Contrôle — MVM</title><style>__CSS__</style></head><body><main>
<header>
  <div style="display:flex;align-items:center;gap:10px">__LOGO__<div><h1>Tour de Contrôle — MVM</h1><div class="mut">Clé publique Ed25519 : <code id="pk">__PK__</code></div></div></div>
  <button class="sec" id="refresh">Actualiser</button>
</header>
<div class="kpis">
  <div class="card"><div class="kpi-l">Réseaux actifs</div><div class="kpi-v" id="k-active">—</div></div>
  <div class="card"><div class="kpi-l">Machines totales</div><div class="kpi-v" id="k-dev">—</div></div>
  <div class="card"><div class="kpi-l">En grâce / Bridés</div><div class="kpi-v" id="k-warn">—</div></div>
  <div class="card"><div class="kpi-l">MRR estimé</div><div class="kpi-v" id="k-mrr">—</div></div>
</div>
<div class="card">
  <h2>Créer un contrat réseau</h2>
  <div class="row">
    <label>Libellé interne<br><input id="f-label" placeholder="ex. Homelab Cyrille" maxlength="80"></label>
    <label>Palier<br><select id="f-plan"><option value="free">Free (10)</option><option value="solo" selected>Solo (25)</option><option value="pro">Pro (100)</option><option value="enterprise">Enterprise</option></select></label>
    <label>Quota machines<br><input id="f-max" type="number" min="1" max="100000" value="25" style="width:7em"></label>
    <label>Durée (jours, 0=illimité)<br><input id="f-days" type="number" min="0" max="3650" value="365" style="width:7em"></label>
    <button id="f-create">Créer et signer</button>
  </div>
  <div id="created" style="display:none;margin-top:12px">
    <div class="mut">Certificat réseau signé (<code>mesh license set …</code>) :</div>
    <div class="row" style="margin-top:4px"><code id="c-tok" style="word-break:break-all;flex:1"></code><button class="sec" id="c-copy">Copier</button></div>
  </div>
</div>
<div class="card">
  <h2>Contrats</h2>
  <table><thead><tr><th>Code</th><th>Libellé</th><th>Palier</th><th>Machines</th><th>Statut</th><th>Débit</th><th>Actions</th></tr></thead><tbody id="rows"></tbody></table>
</div>
<script>
const $=id=>document.getElementById(id);
async function api(m,p,b){const r=await fetch(p,{method:m,headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});if(!r.ok)throw new Error(await r.text());return r.json()}
function td(tr,t,cls){const d=document.createElement('td');d.textContent=t;if(cls)d.className=cls;tr.appendChild(d);return d}
async function load(){
  const d=await api('GET','/api/admin/contracts');
  $('k-active').textContent=d.kpis.active_networks;
  $('k-dev').textContent=d.kpis.total_devices;
  $('k-warn').textContent=d.kpis.grace_or_throttled;
  $('k-mrr').textContent=(d.kpis.mrr_cents/100).toFixed(2)+' €';
  const tb=$('rows');tb.replaceChildren();
  for(const c of d.contracts){
    const tr=document.createElement('tr');
    td(tr,c.network_code,'mono');td(tr,c.label||'—');td(tr,c.plan);
    td(tr,c.active_devices+' / '+c.max_devices+' (pic '+c.peak_devices_30d+')');
    const stTd=td(tr,'');const sp=document.createElement('span');sp.className='pill '+c.status;sp.textContent=c.status;stTd.appendChild(sp);
    td(tr,c.bandwidth_kbps?c.bandwidth_kbps+' Kbit/s':'illimité');
    const act=td(tr,'');act.className='row';
    const mk=(txt,cls,fn)=>{const b=document.createElement('button');b.textContent=txt;if(cls)b.className=cls;b.onclick=async()=>{await fn();load()};act.appendChild(b)};
    mk('+30j / Réactiver','',()=>api('POST','/api/admin/contracts/'+c.network_code+'/renew',{days:30}));
    mk('Quota','sec',async()=>{const m=prompt('Nouveau quota machines pour '+c.network_code,c.max_devices);if(!m)return;await api('PATCH','/api/admin/contracts/'+c.network_code,{max_devices:+m})});
    mk('Brider 512k','warn',()=>api('POST','/api/admin/contracts/'+c.network_code+'/throttle',{}));
    mk('Révoquer','bad',()=>confirm('Révoquer '+c.network_code+' ?')&&api('POST','/api/admin/contracts/'+c.network_code+'/revoke',{}));
    tb.appendChild(tr);
  }
}
$('f-create').onclick=async()=>{
  const r=await api('POST','/api/admin/contracts',{label:$('f-label').value,plan:$('f-plan').value,max_devices:+$('f-max').value,duration_days:+$('f-days').value});
  $('c-tok').textContent=r.cert_token;$('created').style.display='';load();
};
$('c-copy').onclick=()=>navigator.clipboard&&navigator.clipboard.writeText($('c-tok').textContent);
$('refresh').onclick=load;
load();
</script>
</main></body></html>"#
    .replace("__FAVICON__", FAVICON)
    .replace("__LOGO__", MVM_LOGO_SVG)
    .replace("__CSS__", BASE_CSS)
    .replace("__PK__", &pk)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3 / 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn discover_join_page(
    mesh_name: &str,
    mesh_id_hex: &str,
    code: &str,
    ak_fp: &str,
    full_join_url: &str,
) -> String {
    let name = escape_html(mesh_name);
    let mid = escape_html(mesh_id_hex);
    let short_mid = escape_html(&mesh_id_hex[..12.min(mesh_id_hex.len())]);
    let code_esc = escape_html(code);
    let ak_esc = escape_html(ak_fp);
    let full_esc = escape_html(full_join_url);
    let deep_link = escape_html(&format!("rustmesh://join?url={}", percent_encode(full_join_url)));

    r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><link rel="icon" type="image/svg+xml" href="__FAVICON__">
<title>Rejoindre __NAME__ — MVM Discover Souverain</title><style>__CSS__
main{max-width:680px}
.cta{display:inline-block;padding:10px 18px;background:var(--ac);color:#fff;border-radius:8px;text-decoration:none;font-weight:600}
.box{background:#f1f5f9;border:1px solid var(--bd);border-radius:8px;padding:10px 12px;word-break:break-all;font-size:.82rem}
</style></head><body><main>
<header>
  <div style="display:flex;align-items:center;gap:10px">__LOGO__<div><h1>Rejoindre le réseau MVM via Discover Souverain</h1><div class="mut">Rendez-vous aveugle Zero-Knowledge · aucun secret sur le serveur</div></div></div>
  <span class="pill active">__SHORT_MID__</span>
</header>
<div class="card">
  <h2>Réseau : __NAME__</h2>
  <p class="mut">L'autorité du réseau signe votre certificat localement depuis son appareil dès réception de votre demande d'adhésion.</p>
  <p><strong>Identifiant mesh :</strong> <code title="__MID__">__MID__</code><br>
     <strong>Empreinte autorité :</strong> <code>__AK__</code><br>
     <strong>Code d'invitation :</strong> <code>__CODE__</code></p>
  <div class="row" style="margin-top:14px">
    <a class="cta" id="deep-link" href="__DEEP__">Ouvrir dans MVM / rust-mesh</a>
    <button class="sec" id="copy-btn" type="button">Copier le lien complet</button>
  </div>
  <div id="copy-msg" class="mut" style="margin-top:8px;min-height:1.2em"></div>
</div>
<div class="card">
  <h2>Lien d'adhésion complet</h2>
  <div class="box mono" id="join-url">__FULL__</div>
  <p class="mut" style="margin-top:10px;margin-bottom:0">Si l'application ne s'ouvre pas automatiquement, copiez ce lien et collez-le dans <strong>Rejoindre un réseau</strong>.</p>
</div>
<script>
const full=document.getElementById('join-url').textContent;
document.getElementById('copy-btn').onclick=async()=>{
  const u=location.hash&&location.hash.includes('ak=')?location.href:full;
  try{await navigator.clipboard.writeText(u);document.getElementById('copy-msg').textContent='Lien copié dans le presse-papiers.';}
  catch{document.getElementById('copy-msg').textContent='Copie automatique indisponible : sélectionnez le lien ci-dessous.';}
};
</script>
</main></body></html>"#
        .replace("__FAVICON__", FAVICON)
    .replace("__LOGO__", MVM_LOGO_SVG)
        .replace("__CSS__", BASE_CSS)
        .replace("__NAME__", &name)
        .replace("__MID__", &mid)
        .replace("__SHORT_MID__", &short_mid)
        .replace("__CODE__", &code_esc)
        .replace("__AK__", &ak_esc)
        .replace("__DEEP__", &deep_link)
        .replace("__FULL__", &full_esc)
}
