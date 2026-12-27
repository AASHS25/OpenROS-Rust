//! RouterOS-compatible HTTP/HTTPS REST API (`/rest/*`) and embedded WebFig UI.
//!
//! Security model mirrors OpenROS `openros-api`:
//! - HTTP Basic Auth verified against [`openros_auth::AuthStore`] (`Policy::RestApi` / `Policy::Web`,
//!   plus `Policy::Write` for `POST`/`PUT`/`PATCH`/`DELETE`).
//! - CSRF protection: browser requests carrying `Origin` or `Cookie` headers MUST include
//!   `X-OpenROS-Request: 1` for state-changing requests.
//! - Optional TLS 1.2/1.3 via `rustls` + `tokio-rustls`.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use openros_auth::{AuthStore, Policy};
use openros_engine::Engine;
use openros_sys::SystemBackend;
use rustls::ServerConfig;
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MAX_HTTP_BYTES: usize = 256 * 1024;

const WEBFIG_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenROS-Rust WebFig</title>
<style>
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;display:flex;min-height:100vh}
  aside{width:230px;background:#111827;border-right:1px solid #1f2937;padding:14px 10px;display:flex;flex-direction:column;gap:2px;overflow-y:auto}
  aside h1{font-size:17px;margin:0 0 8px 8px;color:#f97316;letter-spacing:.3px}
  .sec{font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:.8px;margin:10px 8px 4px;font-weight:700}
  aside button{background:transparent;color:#cbd5e1;border:0;text-align:left;padding:7px 11px;border-radius:7px;cursor:pointer;font-size:13px}
  aside button:hover,aside button.active{background:#1e293b;color:#fff}
  .shell{flex:1;display:flex;flex-direction:column;min-width:0}
  header{background:#111827;border-bottom:1px solid #1f2937;padding:10px 20px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  header .title{font-weight:700;color:#f8fafc;margin-right:auto}
  main{flex:1;padding:20px;overflow:auto}
  .card{background:#111827;border:1px solid #1f2937;border-radius:11px;padding:16px;margin-bottom:14px}
  h2{margin:0 0 10px;font-size:16px;color:#f8fafc}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #1f2937;word-break:break-word}
  th{color:#94a3b8;font-weight:600;text-transform:uppercase;font-size:11px}
  input,select,textarea{background:#0b1120;color:#f8fafc;border:1px solid #334155;border-radius:6px;padding:6px 9px;font-size:13px}
  .btn{background:#f97316;color:#fff;border:0;border-radius:6px;padding:6px 12px;cursor:pointer;font-size:12px;font-weight:600}
  .btn.sec-btn{background:#1e293b;color:#e2e8f0;border:1px solid #334155}
  .btn.safe-on{background:#dc2626}
  .btn.del{background:#dc2626;padding:4px 8px;font-size:11px}
  .row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
  pre{background:#020617;border:1px solid #1e293b;padding:12px;border-radius:8px;overflow:auto;font-size:12px;min-height:180px;max-height:460px;white-space:pre-wrap}
  .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;background:#1e293b;color:#38bdf8}
  #authbar{margin-top:auto;padding-top:10px;border-top:1px solid #1f2937;display:flex;flex-direction:column;gap:6px}
</style>
</head>
<body>
<aside>
  <h1>OpenROS-Rust</h1>
  <div class="sec">Overview</div>
  <button class="active" onclick="showTab('dashboard',this)">Dashboard</button>
  <button onclick="showTab('interfaces',this)">Interfaces &amp; Bridge</button>
  <button onclick="showTab('vlans',this)">VLANs &amp; Bridge FDB</button>
  <button onclick="showTab('wireguard',this)">WireGuard VPN</button>
  <button onclick="showTab('tunnels',this)">GRE / IPIP / VXLAN / VRRP</button>
  <button onclick="showTab('ipsec_ppp',this)">IPsec &amp; PPPoE</button>
  <button onclick="showTab('queues',this)">Queues (QoS)</button>
  <div class="sec">IP &amp; Routing</div>
  <button onclick="showTab('addresses',this)">IP Addresses</button>
  <button onclick="showTab('routes',this)">IP Routes</button>
  <button onclick="showTab('bgp_ospf',this)">BGP / OSPF / FRR</button>
  <button onclick="showTab('arp',this)">ARP &amp; Neighbors</button>
  <button onclick="showTab('dhcp',this)">DHCP Client / Server</button>
  <button onclick="showTab('dns',this)">DNS Settings &amp; Static</button>
  <button onclick="showTab('firewall',this)">Firewall &amp; NAT</button>
  <button onclick="showTab('ipv6',this)">IPv6 &amp; Firewall6</button>
  <button onclick="showTab('services',this)">IP Services &amp; Settings</button>
  <div class="sec">System</div>
  <button onclick="showTab('users',this)">Users &amp; Groups</button>
  <button onclick="showTab('ntp',this)">NTP Client</button>
  <button onclick="showTab('scripts',this)">Scripts &amp; Scheduler</button>
  <button onclick="showTab('files',this)">Files &amp; Backup</button>
  <button onclick="showTab('log',this)">Log</button>
  <button onclick="showTab('torch',this)">Torch Live Monitor</button>
  <button onclick="showTab('terminal',this)">Web Terminal</button>
  <div id="authbar">
    <input id="u" value="admin" placeholder="User">
    <input id="p" type="password" value="" placeholder="Password (empty)">
    <button class="btn" onclick="renderTab()">Login / Refresh</button>
  </div>
</aside>
<div class="shell">
  <header>
    <span class="title" id="hdr_id">OpenROS-Rust WebFig</span>
    <button class="btn sec-btn" onclick="execQuick('/undo')">Undo</button>
    <button class="btn sec-btn" onclick="execQuick('/redo')">Redo</button>
    <button class="btn sec-btn" id="safe_btn" onclick="toggleSafe()">Safe Mode: OFF</button>
    <button class="btn sec-btn" onclick="renderTab()">Refresh</button>
  </header>
  <main id="content"></main>
</div>
<script>
let currentTab = 'dashboard';
let safeActive = false;
function authHdr(){
  const u = document.getElementById('u').value || 'admin';
  const p = document.getElementById('p').value || '';
  return {'Authorization':'Basic '+btoa(u+':'+p),'X-OpenROS-Request':'1','Content-Type':'application/json'};
}
async function api(method, path, body){
  const opts = {method, headers: authHdr()};
  if(body !== undefined) opts.body = JSON.stringify(body);
  const r = await fetch(path, opts);
  const txt = await r.text();
  let data; try{data=JSON.parse(txt)}catch{data=txt}
  if(!r.ok) throw new Error(data.message || ('HTTP '+r.status));
  return data;
}
async function execCmd(command){
  return api('POST','/rest/exec',{command});
}
async function execQuick(cmd){
  try{ await execCmd(cmd); renderTab(); }catch(e){ alert(e.message); }
}
async function toggleSafe(){
  await execQuick(safeActive ? 'safe-mode release' : 'safe-mode take');
  safeActive = !safeActive;
  const b = document.getElementById('safe_btn');
  b.textContent = safeActive ? 'Safe Mode: ON' : 'Safe Mode: OFF';
  b.className = safeActive ? 'btn safe-on' : 'btn sec-btn';
}
function showTab(t, btn){
  currentTab = t;
  document.querySelectorAll('aside button').forEach(b=>b.classList.remove('active'));
  if(btn) btn.classList.add('active');
  renderTab();
}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function tbl(cols, rows, act){
  let h = '<table><thead><tr>'+cols.map(c=>'<th>'+esc(c)+'</th>').join('')+(act?'<th>Action</th>':'')+'</tr></thead><tbody>';
  for(const r of (rows||[])){
    h += '<tr>'+cols.map(c=>'<td>'+esc(r[c]??'')+'</td>').join('')+(act?'<td>'+act(r)+'</td>':'')+'</tr>';
  }
  return h + '</tbody></table>';
}
async function renderTab(){
  const el = document.getElementById('content');
  try{
    if(currentTab==='dashboard'){
      const [id, res] = await Promise.all([api('GET','/rest/system/identity'), api('GET','/rest/system/resource')]);
      const r = res[0]||{}; const n = (id[0]||{}).name||'OpenROS';
      document.getElementById('hdr_id').textContent = n + ' · WebFig';
      el.innerHTML = `<div class="card"><h2>${esc(n)} <span class="badge">${esc(r.version||'OpenROS-Rust')}</span></h2>
        <div class="row">
          <input id="new_id" value="${esc(n)}" placeholder="Router Identity">
          <button class="btn" onclick="execQuick('/system identity set name='+JSON.stringify(document.getElementById('new_id').value))">Set Identity</button>
        </div>
        ${tbl(['kernel','architecture','uptime','free-memory','total-memory','cpu-count'], [r])}</div>`;
    } else if(currentTab==='interfaces'){
      const [ifaces, brs, ports] = await Promise.all([
        api('GET','/rest/interface'), api('GET','/rest/interface/bridge'), api('GET','/rest/interface/bridge/port')
      ]);
      el.innerHTML = `<div class="card"><h2>Interfaces</h2>${tbl(['name','type','mtu','mac-address','disabled'], ifaces, r=>
        `<button class="btn sec-btn" onclick="execQuick('/interface ${r.disabled==='yes'?'enable':'disable'} ${esc(r.name)}')">${r.disabled==='yes'?'Enable':'Disable'}</button>`)}</div>
      <div class="card"><h2>Bridges</h2>
        <div class="row"><input id="br_n" placeholder="bridge1"><button class="btn" onclick="execQuick('/interface bridge add name='+document.getElementById('br_n').value)">Add Bridge</button></div>
        ${tbl(['.id','name','mtu','vlan-filtering','disabled'], brs, r=>`<button class="btn del" onclick="execQuick('/interface bridge remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Bridge Ports</h2>
        <div class="row"><input id="bp_b" placeholder="bridge1"><input id="bp_i" placeholder="ether2"><button class="btn" onclick="execQuick('/interface bridge port add bridge='+document.getElementById('bp_b').value+' interface='+document.getElementById('bp_i').value)">Add Port</button></div>
        ${tbl(['.id','bridge','interface','pvid'], ports, r=>`<button class="btn del" onclick="execQuick('/interface bridge port remove ${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='vlans'){
      const [rows, bvlans, hosts, bflt] = await Promise.all([
        api('GET','/rest/interface/vlan'), api('GET','/rest/interface/bridge/vlan'),
        api('GET','/rest/interface/bridge/host'), api('GET','/rest/interface/bridge/filter')
      ]);
      el.innerHTML = `<div class="card"><h2>802.1Q VLAN Interfaces</h2>
        <div class="row"><input id="vl_n" placeholder="vlan10"><input id="vl_i" placeholder="ether1" value="ether1"><input id="vl_id" placeholder="10">
        <button class="btn" onclick="execQuick('/interface vlan add name='+document.getElementById('vl_n').value+' interface='+document.getElementById('vl_i').value+' vlan-id='+document.getElementById('vl_id').value)">Add VLAN</button></div>
        ${tbl(['.id','name','interface','vlan-id','mtu','disabled'], rows, r=>`<button class="btn del" onclick="execQuick('/interface vlan remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Bridge VLAN Filtering Table</h2>
        <div class="row"><input id="bv_b" placeholder="bridge1"><input id="bv_v" placeholder="vlan-ids (10)"><input id="bv_t" placeholder="tagged (ether1)"><input id="bv_u" placeholder="untagged (ether2)">
        <button class="btn" onclick="execQuick('/interface bridge vlan add bridge='+document.getElementById('bv_b').value+' vlan-ids='+document.getElementById('bv_v').value+(document.getElementById('bv_t').value?' tagged='+document.getElementById('bv_t').value:'')+(document.getElementById('bv_u').value?' untagged='+document.getElementById('bv_u').value:''))">Add Bridge VLAN</button></div>
        ${tbl(['.id','bridge','vlan-ids','tagged','untagged','disabled'], bvlans, r=>`<button class="btn del" onclick="execQuick('/interface bridge vlan remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Bridge Hosts (FDB) &amp; L2 Filter</h2>
        ${tbl(['mac-address','on-interface','bridge','vid','local'], hosts)}
        ${tbl(['.id','chain','action','in-interface','mac-protocol'], bflt)}</div>`;
    } else if(currentTab==='addresses'){
      const rows = await api('GET','/rest/ip/address');
      el.innerHTML = `<div class="card"><h2>IP Addresses</h2>
        <div class="row">
          <input id="ip_a" placeholder="192.168.88.1/24"><input id="ip_i" placeholder="ether1" value="ether1"><input id="ip_c" placeholder="comment">
          <button class="btn" onclick="addIp()">Add IP</button>
        </div>
        ${tbl(['.id','address','network','interface','disabled','comment'], rows, r=>`<button class="btn del" onclick="delIp('${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='routes'){
      const rows = await api('GET','/rest/ip/route');
      el.innerHTML = `<div class="card"><h2>IP Routes</h2>
        <div class="row">
          <input id="rt_d" placeholder="0.0.0.0/0" value="0.0.0.0/0"><input id="rt_g" placeholder="gateway">
          <button class="btn" onclick="addRoute()">Add Route</button>
        </div>
        ${tbl(['.id','dst-address','gateway','distance','disabled','comment'], rows, r=>`<button class="btn del" onclick="delRoute('${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='arp'){
      const [rows, neighs, v6n] = await Promise.all([
        api('GET','/rest/ip/arp'), api('GET','/rest/ip/neighbor'), api('GET','/rest/ipv6/neighbor')
      ]);
      el.innerHTML = `<div class="card"><h2>ARP Table</h2>${tbl(['.id','address','mac-address','interface','vrf','status'], rows)}</div>
      <div class="card"><h2>MNDP Neighbors (UDP 5678)</h2>${tbl(['interface','address','mac-address','identity','platform','version'], neighs)}</div>
      <div class="card"><h2>IPv6 Neighbors (NDP)</h2>${tbl(['address','interface','mac-address','status'], v6n)}</div>`;
    } else if(currentTab==='dhcp'){
      const [cli, srv, pools, nets, leases] = await Promise.all([
        api('GET','/rest/ip/dhcp-client'), api('GET','/rest/ip/dhcp-server'), api('GET','/rest/ip/pool'),
        api('GET','/rest/ip/dhcp-server/network'), api('GET','/rest/ip/dhcp-server/lease')
      ]);
      el.innerHTML = `<div class="card"><h2>DHCP Client</h2>
        <div class="row"><input id="dc_i" placeholder="ether1" value="ether1"><button class="btn" onclick="execQuick('/ip dhcp-client add interface='+document.getElementById('dc_i').value)">Add Client</button></div>
        ${tbl(['.id','interface','status','address','gateway','disabled'], cli, r=>`<button class="btn del" onclick="execQuick('/ip dhcp-client remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>IP Pools</h2>
        <div class="row"><input id="pl_n" placeholder="lan-pool"><input id="pl_r" placeholder="192.168.88.100-192.168.88.199"><button class="btn" onclick="execQuick('/ip pool add name='+document.getElementById('pl_n').value+' ranges='+document.getElementById('pl_r').value)">Add Pool</button></div>
        ${tbl(['.id','name','ranges'], pools, r=>`<button class="btn del" onclick="execQuick('/ip pool remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>DHCP Servers</h2>
        <div class="row"><input id="ds_n" placeholder="lan"><input id="ds_i" placeholder="ether2"><input id="ds_p" placeholder="lan-pool"><button class="btn" onclick="execQuick('/ip dhcp-server add name='+document.getElementById('ds_n').value+' interface='+document.getElementById('ds_i').value+' address-pool='+document.getElementById('ds_p').value)">Add Server</button></div>
        ${tbl(['.id','name','interface','address-pool'], srv, r=>`<button class="btn del" onclick="execQuick('/ip dhcp-server remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>DHCP Networks &amp; Leases</h2>
        ${tbl(['.id','address','gateway','dns-server'], nets)}
        ${tbl(['.id','address','mac-address','server'], leases)}</div>`;
    } else if(currentTab==='dns'){
      const [dns, st] = await Promise.all([api('GET','/rest/ip/dns'), api('GET','/rest/ip/dns/static')]);
      const d = dns[0]||{};
      el.innerHTML = `<div class="card"><h2>DNS Settings</h2>
        <div class="row">
          <input id="dns_s" value="${esc(d.servers||'')}" placeholder="8.8.8.8,1.1.1.1">
          <select id="dns_r"><option value="no" ${d['allow-remote-requests']==='no'?'selected':''}>Remote: no</option><option value="yes" ${d['allow-remote-requests']==='yes'?'selected':''}>Remote: yes</option></select>
          <button class="btn" onclick="execQuick('/ip dns set servers='+document.getElementById('dns_s').value+' allow-remote-requests='+document.getElementById('dns_r').value)">Save DNS</button>
        </div></div>
      <div class="card"><h2>DNS Static Records</h2>
        <div class="row"><input id="dst_n" placeholder="router.lan"><input id="dst_a" placeholder="192.168.88.1"><button class="btn" onclick="execQuick('/ip dns static add name='+document.getElementById('dst_n').value+' address='+document.getElementById('dst_a').value)">Add Static</button></div>
        ${tbl(['.id','name','type','address'], st, r=>`<button class="btn del" onclick="execQuick('/ip dns static remove ${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='firewall'){
      const [flt, nat, al] = await Promise.all([
        api('GET','/rest/ip/firewall/filter'), api('GET','/rest/ip/firewall/nat'), api('GET','/rest/ip/firewall/address-list')
      ]);
      el.innerHTML = `<div class="card"><h2>Firewall Filter</h2>
        <div class="row"><select id="ff_c"><option>input</option><option>forward</option><option>output</option></select>
        <select id="ff_a"><option>accept</option><option>drop</option><option>reject</option></select>
        <input id="ff_p" placeholder="protocol (tcp/udp/icmp)"><input id="ff_dp" placeholder="dst-port">
        <button class="btn" onclick="addFlt()">Add Filter</button></div>
        ${tbl(['.id','chain','action','in-interface','protocol','dst-port'], flt, r=>`<button class="btn del" onclick="execQuick('/ip firewall filter remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Firewall NAT</h2>
        <div class="row"><select id="fn_c"><option>srcnat</option><option>dstnat</option></select>
        <select id="fn_a"><option>masquerade</option><option>src-nat</option><option>dst-nat</option></select>
        <input id="fn_o" placeholder="out-interface (ether1)">
        <button class="btn" onclick="addNat()">Add NAT</button></div>
        ${tbl(['.id','chain','action','out-interface','to-addresses'], nat, r=>`<button class="btn del" onclick="execQuick('/ip firewall nat remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Address Lists</h2>${tbl(['.id','list','address'], al, r=>`<button class="btn del" onclick="execQuick('/ip firewall address-list remove ${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='ipv6'){
      const [v6a, v6f, v6al, v6p, v6d] = await Promise.all([
        api('GET','/rest/ipv6/address'), api('GET','/rest/ipv6/firewall/filter'),
        api('GET','/rest/ipv6/firewall/address-list'), api('GET','/rest/ipv6/pool'), api('GET','/rest/ipv6/dhcp-server')
      ]);
      el.innerHTML = `<div class="card"><h2>IPv6 Addresses</h2>
        <div class="row"><input id="v6_a" placeholder="2001:db8::1/64"><input id="v6_i" placeholder="ether1" value="ether1">
        <button class="btn" onclick="execQuick('/ipv6 address add address='+document.getElementById('v6_a').value+' interface='+document.getElementById('v6_i').value)">Add IPv6</button></div>
        ${tbl(['.id','address','interface','disabled'], v6a)}</div>
      <div class="card"><h2>IPv6 Firewall Filter (nftables ip6)</h2>
        <div class="row"><select id="v6f_c"><option>input</option><option>forward</option><option>output</option></select>
        <select id="v6f_a"><option>accept</option><option>drop</option><option>reject</option></select>
        <input id="v6f_p" placeholder="protocol (icmpv6/tcp/udp)">
        <button class="btn" onclick="execQuick('/ipv6 firewall filter add chain='+document.getElementById('v6f_c').value+' action='+document.getElementById('v6f_a').value+(document.getElementById('v6f_p').value?' protocol='+document.getElementById('v6f_p').value:''))">Add Rule</button></div>
        ${tbl(['.id','chain','action','protocol','src-address','dst-address'], v6f, r=>`<button class="btn del" onclick="execQuick('/ipv6 firewall filter remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>IPv6 Pools, DHCPv6 &amp; Address Lists</h2>
        ${tbl(['.id','name','prefix','prefix-length'], v6p)}
        ${tbl(['.id','name','interface','address-pool'], v6d)}
        ${tbl(['.id','list','address'], v6al)}</div>`;
    } else if(currentTab==='services'){
      const [rows, ipset, v6set] = await Promise.all([
        api('GET','/rest/ip/service'), api('GET','/rest/ip/settings'), api('GET','/rest/ipv6/settings')
      ]);
      el.innerHTML = `<div class="card"><h2>IP Services</h2>${tbl(['name','port','address','disabled'], rows)}</div>
      <div class="card"><h2>IPv4 Kernel Settings (sysctl)</h2>${tbl(['ip-forward','rp-filter','tcp-syncookies','send-redirects','accept-redirects'], ipset)}</div>
      <div class="card"><h2>IPv6 Kernel Settings (sysctl)</h2>${tbl(['forward','accept-router-advertisements','disable-ipv6'], v6set)}</div>`;
    } else if(currentTab==='users'){
      const [us, gs] = await Promise.all([api('GET','/rest/user'), api('GET','/rest/user/group')]);
      el.innerHTML = `<div class="card"><h2>Users</h2>
        <div class="row"><input id="un" placeholder="username"><select id="ug"><option>full</option><option>write</option><option>read</option></select><input id="up" type="password" placeholder="password">
        <button class="btn" onclick="execQuick('/user add name='+document.getElementById('un').value+' group='+document.getElementById('ug').value+' password='+JSON.stringify(document.getElementById('up').value))">Add User</button></div>
        ${tbl(['.id','name','group','disabled','comment'], us, r=>`<button class="btn del" onclick="execQuick('/user remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Groups</h2>${tbl(['name','policy'], gs)}</div>`;
    } else if(currentTab==='scripts'){
      const [sc, sh] = await Promise.all([api('GET','/rest/system/script'), api('GET','/rest/system/scheduler')]);
      el.innerHTML = `<div class="card"><h2>Scripts</h2>
        <div class="row"><input id="sc_n" placeholder="name"><input id="sc_s" style="flex:1" placeholder=':put "hello"'>
        <button class="btn" onclick="execQuick('/system script add name='+document.getElementById('sc_n').value+' source='+JSON.stringify(document.getElementById('sc_s').value))">Add Script</button></div>
        ${tbl(['.id','name','source'], sc, r=>`<button class="btn sec-btn" onclick="execQuick('/system script run '+JSON.stringify('${esc(r.name)}'))">Run</button> <button class="btn del" onclick="execQuick('/system script remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Scheduler</h2>${tbl(['.id','name','interval','on-event','disabled'], sh)}</div>`;
    } else if(currentTab==='files'){
      const rows = await api('GET','/rest/file');
      el.innerHTML = `<div class="card"><h2>Backup &amp; Files</h2>
        <div class="row"><input id="bk_n" placeholder="backup-name" value="router"><input id="bk_p" type="password" placeholder="passphrase">
        <button class="btn" onclick="execQuick('/system backup save name='+document.getElementById('bk_n').value+(document.getElementById('bk_p').value?' password='+JSON.stringify(document.getElementById('bk_p').value):''))">Save Backup</button></div>
        ${tbl(['name','type','size'], rows, r=>`<button class="btn del" onclick="execQuick('/file remove '+JSON.stringify('${esc(r.name)}'))">Remove</button>`)}</div>`;
    } else if(currentTab==='log'){
      const res = await execCmd('/log print');
      el.innerHTML = `<div class="card"><h2>System &amp; Daemon Log</h2><pre>${esc(res.text||'(empty)')}</pre></div>`;
    } else if(currentTab==='wireguard'){
      const [wgs, peers] = await Promise.all([api('GET','/rest/interface/wireguard'), api('GET','/rest/interface/wireguard/peers')]);
      el.innerHTML = `<div class="card"><h2>WireGuard Interfaces</h2>
        <div class="row"><input id="wg_n" placeholder="wg0" value="wg0"><input id="wg_p" placeholder="13231" value="13231">
        <button class="btn" onclick="execQuick('/interface wireguard add name='+document.getElementById('wg_n').value+' listen-port='+document.getElementById('wg_p').value)">Add WireGuard</button></div>
        ${tbl(['.id','name','listen-port','mtu','public-key','disabled'], wgs, r=>`<button class="btn del" onclick="execQuick('/interface wireguard remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>WireGuard Peers</h2>
        <div class="row"><input id="wgp_i" placeholder="wg0" value="wg0"><input id="wgp_k" placeholder="public-key"><input id="wgp_a" placeholder="10.10.0.2/32">
        <button class="btn" onclick="execQuick('/interface wireguard peers add interface='+document.getElementById('wgp_i').value+' public-key='+JSON.stringify(document.getElementById('wgp_k').value)+' allowed-address='+document.getElementById('wgp_a').value)">Add Peer</button></div>
        ${tbl(['.id','interface','public-key','allowed-address','endpoint-address'], peers, r=>`<button class="btn del" onclick="execQuick('/interface wireguard peers remove ${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='tunnels'){
      const [vx, bd, vr, eo, gre, ipip, sit] = await Promise.all([
        api('GET','/rest/interface/vxlan'), api('GET','/rest/interface/bonding'),
        api('GET','/rest/interface/vrrp'), api('GET','/rest/interface/eoip'),
        api('GET','/rest/interface/gre'), api('GET','/rest/interface/ipip'), api('GET','/rest/interface/6to4')
      ]);
      el.innerHTML = `<div class="card"><h2>GRE / IPIP / 6to4 Tunnels</h2>
        <div class="row"><select id="tn_t"><option value="gre">GRE</option><option value="ipip">IPIP</option><option value="6to4">6to4 (SIT)</option></select>
        <input id="tn_n" placeholder="gre1"><input id="tn_l" placeholder="local-address"><input id="tn_r" placeholder="remote-address">
        <button class="btn" onclick="execQuick('/interface '+document.getElementById('tn_t').value+' add name='+document.getElementById('tn_n').value+(document.getElementById('tn_l').value?' local-address='+document.getElementById('tn_l').value:'')+(document.getElementById('tn_r').value?' remote-address='+document.getElementById('tn_r').value:''))">Add Tunnel</button></div>
        ${tbl(['.id','name','local-address','remote-address','mtu'], gre)}
        ${tbl(['.id','name','local-address','remote-address','mtu'], ipip)}
        ${tbl(['.id','name','local-address','remote-address','mtu'], sit)}</div>
      <div class="card"><h2>VXLAN Tunnels</h2>
        <div class="row"><input id="vx_n" placeholder="vxlan100"><input id="vx_v" placeholder="VNI (100)"><input id="vx_p" placeholder="8472" value="8472">
        <button class="btn" onclick="execQuick('/interface vxlan add name='+document.getElementById('vx_n').value+' vni='+document.getElementById('vx_v').value+' port='+document.getElementById('vx_p').value)">Add VXLAN</button></div>
        ${tbl(['.id','name','vni','port','mtu'], vx, r=>`<button class="btn del" onclick="execQuick('/interface vxlan remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Bonding</h2>
        <div class="row"><input id="bd_n" placeholder="bond1"><input id="bd_m" value="802.3ad">
        <button class="btn" onclick="execQuick('/interface bonding add name='+document.getElementById('bd_n').value+' mode='+document.getElementById('bd_m').value)">Add Bond</button></div>
        ${tbl(['.id','name','mode','slaves','mtu'], bd, r=>`<button class="btn del" onclick="execQuick('/interface bonding remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>VRRP &amp; EoIP</h2>
        ${tbl(['.id','name','interface','vrid','priority'], vr)}
        ${tbl(['.id','name','remote-address','tunnel-id','keepalive'], eo)}</div>`;
    } else if(currentTab==='queues'){
      const [qs, qt] = await Promise.all([api('GET','/rest/queue/simple'), api('GET','/rest/queue/type')]);
      el.innerHTML = `<div class="card"><h2>Simple Queues (Linux tc QoS)</h2>
        <div class="row"><input id="q_n" placeholder="wan-limit"><input id="q_t" placeholder="ether1" value="ether1"><input id="q_m" placeholder="10M/50M" value="10M/50M"><select id="q_k"><option>cake</option><option>fq-codel</option></select>
        <button class="btn" onclick="execQuick('/queue simple add name='+document.getElementById('q_n').value+' target='+document.getElementById('q_t').value+' max-limit='+document.getElementById('q_m').value+' queue='+document.getElementById('q_k').value)">Add Queue</button></div>
        ${tbl(['.id','name','target','max-limit','queue','priority'], qs, r=>`<button class="btn del" onclick="execQuick('/queue simple remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>Queue Types</h2>${tbl(['.id','name','kind'], qt)}</div>`;
    } else if(currentTab==='bgp_ospf'){
      const [bgp, ospf, flt, tbls] = await Promise.all([
        api('GET','/rest/routing/bgp/connection'), api('GET','/rest/routing/ospf/area'),
        api('GET','/rest/routing/filter/rule'), api('GET','/rest/routing/table')
      ]);
      el.innerHTML = `<div class="card"><h2>BGP Connections (FRR bgpd)</h2>
        <div class="row"><input id="bg_n" placeholder="isp1"><input id="bg_la" placeholder="local-as (65001)"><input id="bg_ra" placeholder="remote-as (65002)"><input id="bg_ip" placeholder="remote-address">
        <button class="btn" onclick="execQuick('/routing bgp connection add name='+document.getElementById('bg_n').value+' local-as='+document.getElementById('bg_la').value+' remote-as='+document.getElementById('bg_ra').value+' remote-address='+document.getElementById('bg_ip').value)">Add BGP</button></div>
        ${tbl(['.id','name','local-as','remote-as','remote-address','disabled'], bgp, r=>`<button class="btn del" onclick="execQuick('/routing bgp connection remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>OSPF Areas (FRR ospfd)</h2>
        <div class="row"><input id="os_n" placeholder="backbone"><input id="os_a" placeholder="0.0.0.0" value="0.0.0.0">
        <button class="btn" onclick="execQuick('/routing ospf area add name='+document.getElementById('os_n').value+' area-id='+document.getElementById('os_a').value)">Add Area</button></div>
        ${tbl(['.id','name','area-id','disabled'], ospf)}</div>
      <div class="card"><h2>Routing Filters &amp; Tables</h2>
        ${tbl(['.id','chain','prefix','action','local-pref'], flt)}
        ${tbl(['.id','name','fib','disabled'], tbls)}</div>`;
    } else if(currentTab==='ipsec_ppp'){
      const [peers, pppoe] = await Promise.all([
        api('GET','/rest/ip/ipsec/peer'), api('GET','/rest/interface/pppoe-client')
      ]);
      el.innerHTML = `<div class="card"><h2>IPsec Peers (strongSwan / swanctl)</h2>
        <div class="row"><input id="is_n" placeholder="hq"><input id="is_a" placeholder="remote-ip">
        <button class="btn" onclick="execQuick('/ip ipsec peer add name='+document.getElementById('is_n').value+' address='+document.getElementById('is_a').value)">Add IPsec Peer</button></div>
        ${tbl(['.id','name','address','profile','exchange-mode','disabled'], peers, r=>`<button class="btn del" onclick="execQuick('/ip ipsec peer remove ${esc(r['.id'])}')">Remove</button>`)}</div>
      <div class="card"><h2>PPPoE Clients (pppd)</h2>
        <div class="row"><input id="pp_n" placeholder="pppoe-out1"><input id="pp_i" value="ether1"><input id="pp_u" placeholder="username"><input id="pp_p" type="password" placeholder="password">
        <button class="btn" onclick="execQuick('/interface pppoe-client add name='+document.getElementById('pp_n').value+' interface='+document.getElementById('pp_i').value+' user='+document.getElementById('pp_u').value+' password='+JSON.stringify(document.getElementById('pp_p').value))">Add PPPoE</button></div>
        ${tbl(['.id','name','interface','user','disabled'], pppoe, r=>`<button class="btn del" onclick="execQuick('/interface pppoe-client remove ${esc(r['.id'])}')">Remove</button>`)}</div>`;
    } else if(currentTab==='torch'){
      const res = await execCmd('/tool torch print');
      el.innerHTML = `<div class="card"><h2>Torch Live Flow Monitor</h2><pre>${esc(res.text||'(no flows)')}</pre></div>`;
    } else if(currentTab==='ntp'){
      const rows = await api('GET','/rest/system/ntp/client');
      const n = rows[0]||{};
      el.innerHTML = `<div class="card"><h2>NTP / SNTP Client</h2>
        <div class="row"><select id="ntp_e"><option value="no" ${n.enabled==='no'?'selected':''}>Disabled</option><option value="yes" ${n.enabled==='yes'?'selected':''}>Enabled</option></select>
        <input id="ntp_s" value="${esc(n.servers||'pool.ntp.org')}" placeholder="pool.ntp.org">
        <button class="btn" onclick="execQuick('/system ntp client set enabled='+document.getElementById('ntp_e').value+' servers='+document.getElementById('ntp_s').value)">Save NTP</button></div>
        ${tbl(['enabled','mode','servers','status','synced-server','system-offset'], rows)}</div>`;
    } else if(currentTab==='terminal'){
      el.innerHTML = `<div class="card"><h2>Web Terminal</h2>
        <div class="row"><input id="cmd" style="flex:1" placeholder="/ping 127.0.0.1 count=2" onkeydown="if(event.key==='Enter')runCmd()">
        <button class="btn" onclick="runCmd()">Run</button></div>
        <pre id="term">OpenROS-Rust 0.1.0 (Linux 7.3 LTS)\nhttps://www.dionipe.id\n\n</pre></div>`;
    }
  }catch(e){
    el.innerHTML = `<div class="card"><h2>Error</h2><pre>${esc(e.message)}</pre></div>`;
  }
}
async function addIp(){
  await api('PUT','/rest/ip/address',{address:document.getElementById('ip_a').value,interface:document.getElementById('ip_i').value,comment:document.getElementById('ip_c').value});
  renderTab();
}
async function delIp(id){ await api('DELETE','/rest/ip/address/'+encodeURIComponent(id)); renderTab(); }
async function addRoute(){
  await api('PUT','/rest/ip/route',{'dst-address':document.getElementById('rt_d').value,gateway:document.getElementById('rt_g').value});
  renderTab();
}
async function delRoute(id){ await api('DELETE','/rest/ip/route/'+encodeURIComponent(id)); renderTab(); }
async function addFlt(){
  let cmd = '/ip firewall filter add chain='+document.getElementById('ff_c').value+' action='+document.getElementById('ff_a').value;
  const p = document.getElementById('ff_p').value.trim(); if(p) cmd += ' protocol='+p;
  const dp = document.getElementById('ff_dp').value.trim(); if(dp) cmd += ' dst-port='+dp;
  await execQuick(cmd);
}
async function addNat(){
  let cmd = '/ip firewall nat add chain='+document.getElementById('fn_c').value+' action='+document.getElementById('fn_a').value;
  const o = document.getElementById('fn_o').value.trim(); if(o) cmd += ' out-interface='+o;
  await execQuick(cmd);
}
async function runCmd(){
  const c = document.getElementById('cmd').value.trim(); if(!c) return;
  const out = document.getElementById('term');
  out.textContent += '> ' + c + '\n';
  try{ const res = await execCmd(c); out.textContent += (res.text || JSON.stringify(res.rows)) + '\n'; }
  catch(e){ out.textContent += 'error: ' + e.message + '\n'; }
}
renderTab();
</script>
</body>
</html>
"#;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(&'static str, &'static str)>,
}

impl HttpResponse {
    pub fn json(status: u16, reason: &'static str, value: &JsonValue) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json",
            body: serde_json::to_vec_pretty(value).unwrap_or_default(),
            extra_headers: Vec::new(),
        }
    }

    pub fn html(body: &str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: body.as_bytes().to_vec(),
            extra_headers: Vec::new(),
        }
    }

    pub fn unauthorized() -> Self {
        let mut r = Self::json(
            401,
            "Unauthorized",
            &json!({"error": 401, "message": "Unauthorized"}),
        );
        r.extra_headers
            .push(("WWW-Authenticate", "Basic realm=\"OpenROS-Rust\""));
        r
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// Parse a raw HTTP/1.1 request buffer.
pub fn parse_http_request(raw: &[u8]) -> Option<HttpRequest> {
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw[header_end + 4..].to_vec();
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn decode_basic_auth(header: &str) -> Option<(String, String)> {
    let b64 = header.strip_prefix("Basic ")?.trim();
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

/// Handle a single REST / WebFig HTTP request against `engine` and `auth`.
pub fn handle_http_request<B: SystemBackend>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> HttpResponse {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);

    // Embedded WebFig UI
    if matches!(path_only, "/" | "/index.html" | "/webfig" | "/webfig/") && req.method == "GET" {
        return HttpResponse::html(WEBFIG_HTML);
    }

    if !path_only.starts_with("/rest/") {
        return HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": 404, "message": "not found"}),
        );
    }

    // Authenticate via HTTP Basic Auth
    let Some(auth_hdr) = req.headers.get("authorization") else {
        return HttpResponse::unauthorized();
    };
    let Some((user, pass)) = decode_basic_auth(auth_hdr) else {
        return HttpResponse::unauthorized();
    };
    let is_write = !matches!(req.method.as_str(), "GET" | "HEAD");
    let actor = {
        let guard = auth.lock().expect("auth mutex poisoned");
        match guard.authenticate(&user, &pass, Policy::RestApi) {
            Ok(canonical) => {
                if is_write && !guard.has_policy(&canonical, Policy::Write) {
                    return HttpResponse::json(
                        403,
                        "Forbidden",
                        &json!({"error": 403, "message": "not enough permissions"}),
                    );
                }
                canonical
            }
            Err(_) => return HttpResponse::unauthorized(),
        }
    };

    // CSRF protection for browser requests carrying Origin or Cookie
    if is_write
        && (req.headers.contains_key("origin") || req.headers.contains_key("cookie"))
        && req.headers.get("x-openros-request").map(String::as_str) != Some("1")
    {
        return HttpResponse::json(
            403,
            "Forbidden",
            &json!({"error": 403, "message": "missing X-OpenROS-Request: 1 CSRF header"}),
        );
    }

    let menu_path = path_only.trim_start_matches("/rest/").trim_end_matches('/');

    // Direct command execution endpoint for WebFig Terminal: POST /rest/exec {"command":"..."}
    if menu_path == "exec" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"command\": \"...\"}"}),
            );
        };
        let Some(cmd_line) = val.get("command").and_then(|v| v.as_str()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing 'command' string"}),
            );
        };
        let res = {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            guard.execute(cmd_line, &actor)
        };
        return match res {
            Ok(out) => HttpResponse::json(200, "OK", &json!({"text": out.text, "rows": out.rows})),
            Err(err) => {
                HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err}))
            }
        };
    }

    let (cmd, extra_args) = match req.method.as_str() {
        "GET" => (format!("/{menu_path} print"), Vec::new()),
        "PUT" => {
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            (format!("/{menu_path} add"), attrs)
        }
        "POST" => {
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            // RouterOS REST supports POST /rest/system/identity/set or POST /rest/ip/address/add
            if menu_path.ends_with("/print")
                || menu_path.ends_with("/add")
                || menu_path.ends_with("/set")
                || menu_path.ends_with("/remove")
                || menu_path.ends_with("/enable")
                || menu_path.ends_with("/disable")
            {
                (format!("/{menu_path}"), attrs)
            } else {
                (format!("/{menu_path} set"), attrs)
            }
        }
        "DELETE" => {
            // /rest/ip/address/*1 -> /ip/address remove *1
            if let Some((parent, item_id)) = menu_path.rsplit_once('/') {
                (format!("/{parent} remove {item_id}"), Vec::new())
            } else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "DELETE requires item id"}),
                );
            }
        }
        _ => {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": 405, "message": "method not allowed"}),
            );
        }
    };

    let full_cmd = if extra_args.is_empty() {
        cmd
    } else {
        format!("{cmd} {}", extra_args.join(" "))
    };

    let exec_res = {
        let mut guard = engine.lock().expect("engine mutex poisoned");
        guard.execute(&full_cmd, &actor)
    };

    match exec_res {
        Ok(out) => {
            let payload = if out.rows.len() == 1 && out.rows[0].contains_key("ret") {
                json!(out.rows[0])
            } else {
                json!(out.rows)
            };
            let status = if req.method == "PUT" { 201 } else { 200 };
            let reason = if req.method == "PUT" { "Created" } else { "OK" };
            HttpResponse::json(status, reason, &payload)
        }
        Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err})),
    }
}

fn parse_json_attrs(body: &[u8]) -> Result<Vec<String>, ()> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let val: JsonValue = serde_json::from_slice(body).map_err(|_| ())?;
    let obj = val.as_object().ok_or(())?;
    let mut args = Vec::new();
    for (k, v) in obj {
        let s = match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Bool(b) => if *b { "yes" } else { "no" }.into(),
            JsonValue::Number(n) => n.to_string(),
            _ => continue,
        };
        let quoted = if !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c == '"') {
            s
        } else {
            format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
        };
        args.push(format!("{k}={quoted}"));
    }
    Ok(args)
}

/// Authenticate an SSTP user against `/ppp/secret` + allocate an IP from `/ip/pool`
/// and handle the MS-SSTP duplex tunnel over an already TLS-terminated stream.
pub async fn handle_sstp_connection<S, B>(
    mut stream: S,
    initial_trailing: &[u8],
    peer_addr: String,
    engine: Arc<Mutex<Engine<B>>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend,
{
    let (enabled, default_profile, mtu) = {
        let g = engine.lock().expect("engine mutex poisoned");
        let row = g
            .backend()
            .list_generic("interface/sstp-server/server")
            .into_iter()
            .next()
            .unwrap_or_default();
        (
            row.get("enabled").map(String::as_str) == Some("yes"),
            row.get("default-profile")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "default".into()),
            row.get("max-mtu")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1500),
        )
    };
    if !enabled {
        stream
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            .await?;
        stream.flush().await?;
        return Ok(());
    }

    let eng_auth = Arc::clone(&engine);
    let eng_clean = Arc::clone(&engine);
    openros_daemons::sstp::serve_sstp_session(
        stream,
        initial_trailing,
        peer_addr,
        mtu,
        move |user, pass, caller| {
            let snap = {
                let g = eng_auth.lock().expect("engine mutex poisoned");
                g.backend().snapshot()
            };
            let secrets = snap
                .generic_tables
                .get("ppp/secret")
                .cloned()
                .unwrap_or_default();
            let valid = secrets.iter().any(|s| {
                s.get("disabled").map(String::as_str) != Some("yes")
                    && s.get("name").map(String::as_str) == Some(user)
                    && s.get("password").map(String::as_str).unwrap_or("") == pass
                    && matches!(
                        s.get("service").map(String::as_str).unwrap_or("any"),
                        "any" | "" | "sstp"
                    )
            });
            if !valid {
                return Err("authentication failed".into());
            }
            let (local_ip, remote_ip, pool_name, dns_servers) =
                openros_engine::allocate_ppp_session_ips(&snap, user, "sstp", &default_profile)?;
            let now_epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let sid = format!("*SSTP_{user}_{now_epoch}");
            openros_engine::register_active_ppp_session(openros_engine::PppActiveSession {
                id: sid.clone(),
                name: user.to_string(),
                service: "sstp".into(),
                caller_id: caller.to_string(),
                encoding: "TLS1.2-AES256-GCM".into(),
                address: remote_ip.to_string(),
                local_address: local_ip.to_string(),
                interface: format!("<sstp-{user}>"),
                pool: pool_name.unwrap_or_default(),
                started_epoch: now_epoch,
                session_id: (now_epoch & 0xFFFF_FFFF) as u32,
                pid: 0,
                radius: false,
                comment: String::new(),
            });
            if let Ok(mut g) = eng_auth.lock() {
                g.record_log(
                    "ppp,info",
                    format!("sstp user '{user}' logged in from {caller}, assigned {remote_ip}"),
                );
            }
            Ok(openros_daemons::sstp::SstpAuthLease {
                username: user.to_string(),
                local_ip,
                remote_ip,
                dns_servers,
                session_id: sid,
            })
        },
        move |lease| {
            let _ = openros_engine::disconnect_active_ppp_session(&lease.session_id);
            if let Ok(mut g) = eng_clean.lock() {
                g.record_log(
                    "ppp,info",
                    format!(
                        "sstp user '{}' logged out, released {}",
                        lease.username, lease.remote_ip
                    ),
                );
            }
        },
    )
    .await
}

async fn handle_conn<S, B>(
    mut stream: S,
    peer_addr: String,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    while raw.len() < MAX_HTTP_BYTES {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            if raw.starts_with(b"SSTP_DUPLEX_POST ") {
                let trailing = raw[hdr_end + 4..].to_vec();
                return handle_sstp_connection(stream, &trailing, peer_addr, engine).await;
            }
            let head = String::from_utf8_lossy(&raw[..hdr_end]);
            let clen = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            expected_total = Some(hdr_end + 4 + clen);
        }
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
    }
    if raw.is_empty() {
        return Ok(());
    }
    let resp = match parse_http_request(&raw) {
        Some(req) => handle_http_request(&req, &engine, &auth),
        None => HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": 400, "message": "malformed HTTP request"}),
        ),
    };
    stream.write_all(&resp.to_wire_bytes()).await?;
    stream.flush().await
}

/// Start the async HTTP/HTTPS REST + WebFig server.
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    tls: Option<Arc<ServerConfig>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let acceptor = tls.map(TlsAcceptor::from);
    eprintln!(
        "openros-rest ({}) listening on {addr}",
        if acceptor.is_some() { "HTTPS" } else { "HTTP" }
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        let peer_ip = peer.ip().to_string();
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Some(acc) = acceptor {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let _ = handle_conn(tls_stream, peer_ip, engine, auth).await;
                }
            } else {
                let _ = handle_conn(stream, peer_ip, engine, auth).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::MockBackend;

    fn basic_hdr(user: &str, pass: &str) -> String {
        let enc = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {enc}")
    }

    #[test]
    fn rest_auth_csrf_crud_and_webfig() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        // 1. WebFig HTML at /webfig/
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let resp_ui = handle_http_request(&req_ui, &engine, &auth);
        assert_eq!(resp_ui.status, 200);
        assert!(String::from_utf8_lossy(&resp_ui.body).contains("OpenROS-Rust WebFig"));

        // 2. Unauthenticated REST GET -> 401
        let req_noauth = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        assert_eq!(handle_http_request(&req_noauth, &engine, &auth).status, 401);

        // 3. Browser PUT with Origin but without X-OpenROS-Request: 1 -> 403 CSRF
        let mut csrf_hdrs = BTreeMap::new();
        csrf_hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        csrf_hdrs.insert("origin".into(), "https://evil.example".into());
        let req_csrf = HttpRequest {
            method: "PUT".into(),
            path: "/rest/ip/address".into(),
            headers: csrf_hdrs,
            body: br#"{"address":"192.168.88.1/24","interface":"ether1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_csrf, &engine, &auth).status, 403);

        // 4. Valid PUT with X-OpenROS-Request: 1 -> 201 Created
        let mut ok_hdrs = BTreeMap::new();
        ok_hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        ok_hdrs.insert("origin".into(), "https://localhost".into());
        ok_hdrs.insert("x-openros-request".into(), "1".into());
        let req_put = HttpRequest {
            method: "PUT".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"address":"192.168.88.1/24","interface":"ether1"}"#.to_vec(),
        };
        let resp_put = handle_http_request(&req_put, &engine, &auth);
        assert_eq!(resp_put.status, 201);
        assert!(String::from_utf8_lossy(&resp_put.body).contains("*1"));

        // 5. GET /rest/ip/address -> 200 with added item
        let req_get = HttpRequest {
            method: "GET".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs,
            body: Vec::new(),
        };
        let resp_get = handle_http_request(&req_get, &engine, &auth);
        assert_eq!(resp_get.status, 200);
        assert!(String::from_utf8_lossy(&resp_get.body).contains("192.168.88.1/24"));
    }
}
