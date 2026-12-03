// Code generated from the original Python sources (app.py and
// sonicwall_compare.py): the large static HTML / CSS / JS blocks, lifted
// verbatim so the Go app renders exactly the same pages. Edit freely.

package main

// reportCSS is the stylesheet of every generated report.
const reportCSS = `
<style>
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
     margin:0;background:#f6f7f9;color:#1c2530}
header{background:#0b2540;color:#fff;padding:22px 28px}
header h1{margin:0;font-size:20px}
header .sub{opacity:.8;font-size:13px;margin-top:4px}
main{max-width:1150px;margin:0 auto;padding:24px 28px 60px}
h2{font-size:16px;margin:32px 0 10px;border-bottom:2px solid #e2e6ea;
   padding-bottom:6px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;
      box-shadow:0 1px 2px rgba(0,0,0,.06);margin-bottom:8px}
th,td{border:1px solid #e2e6ea;padding:7px 10px;text-align:left;
      vertical-align:top}
th{background:#eef1f4;font-weight:600}
tr:nth-child(even) td{background:#fafbfc}
.diff{background:#fff4e0 !important}
.pass{color:#0a7f3f;font-weight:700}.fail{color:#c0392b;font-weight:700}
.review{color:#b8860b;font-weight:700}
.pill{display:inline-block;padding:3px 11px;border-radius:12px;font-size:11px;
      font-weight:700;color:#fff;white-space:nowrap}
.green{background:#0a7f3f}.red{background:#c0392b}.orange{background:#d98324}
.gray{background:#6b7a8f}
td.cell{text-align:center;font-weight:700;font-size:20px;line-height:1;
        width:130px;background:#fff !important}
.sym-green{color:#0a7f3f}.sym-red{color:#c0392b}
.sym-orange{color:#d98324}.sym-gray{color:#aab4bf}
.lg{display:inline-block;width:20px;text-align:center;font-weight:700;
    font-size:16px;vertical-align:middle}
.score{display:inline-block;padding:4px 12px;border-radius:14px;font-weight:700;
       color:#fff;margin-right:6px;font-size:13px}
.copybtn{background:#0b2540;color:#fff;border:0;padding:8px 14px;
         border-radius:6px;cursor:pointer;font-size:13px;margin-top:8px}
.copybtn:hover{background:#123a63}
tr.r-red td{background:#fdecea !important}
tr.r-orange td{background:#fdf3e3 !important}
tr.r-green td{background:#eaf6ef !important}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;
       font-weight:700;color:#fff}
.CRITICAL{background:#7b1113}.HIGH{background:#c0392b}
.MEDIUM{background:#d98324}.LOW{background:#6b7a8f}
.on{color:#0a7f3f;font-weight:600}.off{color:#c0392b;font-weight:600}
.muted{color:#7a8794}
.card{background:#fff;border:1px solid #e2e6ea;border-radius:8px;padding:16px;
      margin-bottom:18px;box-shadow:0 1px 2px rgba(0,0,0,.05)}
.card h3{margin:0 0 12px;font-size:15px}
small{color:#7a8794}
</style>
`

// appCSS is the stylesheet of the web app pages.
const appCSS = `
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
     margin:0;background:#f6f7f9;color:#1c2530}
header{background:#0b2540;color:#fff;padding:18px 28px;display:flex;
       align-items:baseline;gap:14px}
header h1{margin:0;font-size:19px}
header a{color:#9fc3ec;text-decoration:none;font-size:13px}
header .sub{opacity:.75;font-size:13px}
main{max-width:1000px;margin:0 auto;padding:26px 28px 60px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;
      box-shadow:0 1px 2px rgba(0,0,0,.06)}
th,td{border:1px solid #e2e6ea;padding:9px 12px;text-align:left}
th{background:#eef1f4;font-weight:600}
tr:nth-child(even) td{background:#fafbfc}
a{color:#0b5cad}
.btn{display:inline-block;background:#0b2540;color:#fff;border:0;
     padding:10px 18px;border-radius:6px;cursor:pointer;font-size:14px;
     text-decoration:none}
.btn:hover{background:#123a63}
.btn[disabled]{opacity:.5;cursor:default}
.bar{display:flex;gap:12px;margin-bottom:18px;align-items:center}
.bar input{flex:1;padding:10px 12px;border:1px solid #cdd5dd;border-radius:6px;
           font-size:14px}
.act{display:flex;gap:4px;justify-content:flex-end;white-space:nowrap}
td.acts{width:1%}
.ico{background:none;border:0;padding:5px;border-radius:5px;cursor:pointer;
     color:#5a6b7c;display:inline-flex;align-items:center;line-height:0}
.ico svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2;
         stroke-linecap:round;stroke-linejoin:round}
.ico:hover{background:#e8eef5;color:#0b5cad}
.ico.del:hover{background:#fdeeec;color:#c0392b}
.ico[disabled]{opacity:.4;cursor:default}
.ren{display:flex;gap:4px;align-items:center}
#hist th:first-child{width:30%}
.ren input[type=text]{flex:1;width:100%;min-width:0;padding:5px 8px;
                      font-size:13px;border-radius:5px}
.ren .err{color:#c0392b;font-size:12px;margin-left:4px}
.muted{color:#7a8794}
#drop{border:2px dashed #9db2c6;border-radius:10px;padding:46px 20px;
      text-align:center;color:#5a6b7c;background:#fff;cursor:pointer;
      margin:14px 0;font-size:15px}
#drop.hov{border-color:#0b5cad;background:#eef5fc;color:#0b5cad}
#list{list-style:none;padding:0;margin:0 0 14px}
#list li{background:#fff;border:1px solid #e2e6ea;border-radius:6px;
         padding:8px 12px;margin-bottom:6px;display:flex;
         justify-content:space-between;align-items:center;font-size:13px}
#list button{background:none;border:0;color:#c0392b;cursor:pointer}
label{display:block;margin:14px 0 6px;font-weight:600;font-size:14px}
input[type=text]{width:100%;padding:10px 12px;border:1px solid #cdd5dd;
                 border-radius:6px;font-size:14px}
#status{margin-top:14px;font-size:14px;color:#b8860b;min-height:20px}
.summary{background:#fff;border-bottom:1px solid #e2e6ea;padding:12px 22px;
         display:flex;flex-wrap:wrap;gap:10px 26px;align-items:center;
         font-size:13px;color:#3a4a5a}
.summary .nm{font-weight:700;color:#0b2540;font-size:15px}
.summary .fw{background:#eef1f4;border-radius:20px;padding:3px 12px;
             font-weight:600;color:#123a63}
.summary .meta{color:#7a8794}
.layout{display:flex;height:calc(100vh - 108px)}
nav{width:270px;background:#0e2a49;padding:16px 12px;flex-shrink:0;
    overflow-y:auto}
nav .navhead{color:#7fa8d4;font-size:11px;text-transform:uppercase;
             letter-spacing:.08em;font-weight:700;margin:4px 10px 12px}
.step{display:flex;gap:12px;align-items:flex-start;color:#cfe0f2;
      text-decoration:none;padding:12px 12px;border-radius:8px;margin-bottom:6px;
      transition:background .12s}
.step:hover{background:#173d63}
.step.active{background:#1f4d7a;box-shadow:inset 3px 0 0 #6db3f2}
.step .num{flex-shrink:0;width:26px;height:26px;border-radius:50%;
           background:#274e75;color:#cfe0f2;font-weight:700;font-size:13px;
           display:flex;align-items:center;justify-content:center}
.step.active .num{background:#6db3f2;color:#0b2540}
.step .txt b{display:block;color:#fff;font-size:14px;margin-bottom:2px}
.step .txt small{color:#9fbad8;font-size:11.5px;line-height:1.35;display:block}
nav .home{display:block;color:#9fbad8;text-decoration:none;font-size:13px;
          padding:10px 12px;margin-top:8px;border-top:1px solid #274e75}
nav .home:hover{color:#fff}
iframe{flex:1;border:0;background:#f6f7f9}
.banner{background:#fdf3e3;border:1px solid #d98324;color:#8a5a10;
        padding:10px 16px;font-size:13px}
.homecard{display:block;background:#0b2540;color:#fff;border-radius:10px;
          padding:18px 22px;text-decoration:none;margin-bottom:22px}
.homecard:hover{background:#123a63}
.homecard b{font-size:17px;display:block}
.homecard small{opacity:.8;font-size:13px}
.homecard .tags{margin-top:10px}
.homecard .tags span{display:inline-block;background:#1f4d7a;border-radius:20px;
                     padding:3px 11px;font-size:12px;margin:3px 4px 0 0}
.stdcat{background:#fff;border:1px solid #e2e6ea;border-radius:10px;
        margin:18px 0;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.05)}
.stdcat h2{margin:0;padding:14px 20px;background:#0b2540;color:#fff;
           font-size:16px;display:flex;gap:10px;align-items:center}
.stdcat ul{list-style:none;margin:0;padding:4px 0}
.stdcat li{padding:13px 20px;border-top:1px solid #eef1f4}
.stdcat li:first-child{border-top:0}
.stdcat .req{font-size:14px;color:#20303f;line-height:1.55}
.stdcat .req b{color:#0b2540}
.stdcat .ref{font-size:11.5px;color:#8a97a4;margin-top:5px}
.stdcat .ref b{color:#5a6b7c}
</style>
`

// homeJS drives search, rename and delete on the home page.
const homeJS = `
function flt(){var q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('#hist tr[data-s]').forEach(function(r){
r.style.display=r.dataset.s.indexOf(q)>=0?'':'none';});}
function delA(id){if(!confirm('Delete this analysis and its reports?'))return;
fetch('/api/delete/'+id,{method:'POST'}).then(function(){location.reload();});}
function renA(id){
  var a=document.getElementById('nm'+id); if(!a)return;
  var td=a.parentNode, tr=td.parentNode, old=a.textContent;
  var box=document.createElement('div'); box.className='ren';
  box.innerHTML="<input type='text' maxlength='120' aria-label='Analysis name'>"
    +"<button class='ico' title='Save (Enter)'>"+ICO_CHECK+"</button>"
    +"<button class='ico' title='Cancel (Esc)'>"+ICO_X+"</button>"
    +"<span class='err'></span>";
  var inp=box.querySelector('input'), btns=box.querySelectorAll('button'),
      err=box.querySelector('.err');
  inp.value=old;
  function done(){td.innerHTML='';td.appendChild(a);}
  function save(){
    var v=inp.value.trim();
    if(!v||v===old){done();return;}
    btns[0].disabled=true; err.textContent='';
    fetch('/api/rename/'+id,{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({name:v})})
    .then(function(r){return r.json();})
    .then(function(j){
      if(j.error){err.textContent=j.error;btns[0].disabled=false;return;}
      a.textContent=j.name;
      tr.dataset.s=(j.name+' '+(tr.dataset.rest||'')).toLowerCase();
      done();})
    .catch(function(){err.textContent='Rename failed';btns[0].disabled=false;});
  }
  btns[0].onclick=save; btns[1].onclick=done;
  inp.onkeydown=function(e){
    if(e.key==='Enter'){e.preventDefault();save();}
    else if(e.key==='Escape'){done();}};
  td.innerHTML=''; td.appendChild(box); inp.focus(); inp.select();
}
`

// icoPencil is an inline SVG icon.
const icoPencil = "<svg viewBox='0 0 24 24'><path d='M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z'/></svg>"

// icoTrash is an inline SVG icon.
const icoTrash = "<svg viewBox='0 0 24 24'><polyline points='3 6 5 6 21 6'/><path d='M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6'/><path d='M10 11v6M14 11v6'/><path d='M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2'/></svg>"

// icoCheck is an inline SVG icon.
const icoCheck = "<svg viewBox='0 0 24 24'><polyline points='20 6 9 17 4 12'/></svg>"

// icoX is an inline SVG icon.
const icoX = "<svg viewBox='0 0 24 24'><line x1='18' y1='6' x2='6' y2='18'/><line x1='6' y1='6' x2='18' y2='18'/></svg>"

// autoNote is appended to any DELETE-type step that lists auto-generated rules.
const autoNote = "Rules tagged [auto-created] are generated by SonicWall from a setting — an interface Management checkbox, a VPN policy's 'Management via this SA', or GMS/NSM. Turn OFF that setting and the rule disappears on its own; do NOT hand-delete it."

// wizardBody is the New Analysis page.
const wizardBody = `
<main>
<h2 style='margin-top:0'>New analysis</h2>
<label for='name'>1&#41; Name the analysis</label>
<input type='text' id='name' placeholder='e.g. Fidelity — July 2026 audit'>
<label>2&#41; Add the EXP config files (.zip downloads — 10+ supported)</label>
<div id='drop'>Drag &amp; drop the EXP .zip files here, or click to browse</div>
<ul id='list'></ul>
<div class='bar'>
  <span id='count' class='muted'>0 file(s)</span>
  <span style='flex:1'></span>
  <a href='/' style='margin-right:14px'>cancel</a>
  <button class='btn' id='go'>3&#41; Process &amp; build reports</button>
</div>
<div id='status'></div>
</main>
<script>
var files=[];
var drop=document.getElementById('drop');
var picker=document.createElement('input');
picker.type='file';picker.multiple=true;picker.accept='.zip,.exp';
drop.addEventListener('dragover',function(e){e.preventDefault();
drop.classList.add('hov');});
drop.addEventListener('dragleave',function(){drop.classList.remove('hov');});
drop.addEventListener('drop',function(e){e.preventDefault();
drop.classList.remove('hov');addF(e.dataTransfer.files);});
drop.addEventListener('click',function(){picker.click();});
picker.addEventListener('change',function(){addF(picker.files);
picker.value='';});
function addF(fl){for(var i=0;i<fl.length;i++){files.push(fl[i]);}render();}
function rm(i){files.splice(i,1);render();}
function render(){var ul=document.getElementById('list');ul.innerHTML='';
files.forEach(function(f,i){var li=document.createElement('li');
var s=document.createElement('span');
s.textContent=f.name+'  ('+Math.round(f.size/1024)+' KB)';
var b=document.createElement('button');b.textContent='remove';
b.onclick=function(){rm(i);};li.appendChild(s);li.appendChild(b);
ul.appendChild(li);});
document.getElementById('count').textContent=files.length+' file(s)';}
function b64(buf){var s='',b=new Uint8Array(buf);
for(var i=0;i<b.length;i+=32768){
s+=String.fromCharCode.apply(null,b.subarray(i,i+32768));}
return btoa(s);}
document.getElementById('go').addEventListener('click',async function(){
var st=document.getElementById('status');
if(!files.length){st.textContent='Add at least one EXP .zip file first.';
return;}
var btn=this;btn.disabled=true;
st.textContent='Processing '+files.length+' file(s)… this can take a '+
'few seconds per firewall.';
try{
var payload={name:document.getElementById('name').value,files:[]};
for(var i=0;i<files.length;i++){
payload.files.push({name:files[i].name,
data:b64(await files[i].arrayBuffer())});}
var r=await fetch('/api/analyze',{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
var j=await r.json();
if(j.id){location='/analysis/'+j.id;}
else{st.textContent='Error: '+(j.error||'unknown');btn.disabled=false;}
}catch(e){st.textContent='Error: '+e;btn.disabled=false;}
});
</script>`

// pdfBar is the Save-as-PDF toolbar of the remediation report.
const pdfBar = `
<div id='pdfbar'>
<button onclick='pdfSave()'>&#8681; Save as PDF</button>
<span>Adds a title page with the audit name &amp; processed date — choose
&ldquo;Save as PDF&rdquo; as the destination in the print dialog.</span>
</div>`

// remediationScript: copy / download buttons of the remediation tickets.
const remediationScript = `<script>
function copyTicket(i){var t=document.getElementById('tick'+i);
if(navigator.clipboard&&navigator.clipboard.writeText){
navigator.clipboard.writeText(t.value);}else{
t.style.display='block';t.select();document.execCommand('copy');
t.style.display='none';}}
function downloadDoc(i){
var body=document.getElementById('doc'+i).innerHTML;
var title=document.getElementById('title'+i).textContent;
var fname=document.getElementById('fname'+i).textContent;
var css='<style>body{font-family:Calibri,"Segoe UI",Arial,sans-serif;'
+'font-size:11pt;color:#1c2530;line-height:1.45}'
+'h1{font-size:16pt;color:#0b2540;border-bottom:2px solid #0b2540;'
+'padding-bottom:6px;margin-bottom:14px}'
+'b{color:#0b2540}'
+'pre{font-family:Consolas,"Courier New",monospace;font-size:9.5pt;'
+'white-space:pre-wrap;background:#f6f8fa;border:1px solid #e4e8ec;'
+'padding:10px;line-height:1.5}</style>';
var html='<html xmlns:o="urn:schemas-microsoft-com:office:office" '
+'xmlns:w="urn:schemas-microsoft-com:office:word" '
+'xmlns="http://www.w3.org/TR/REC-html40"><head><meta charset="utf-8">'
+'<title>'+title+'</title>'+css+'</head><body>'
+'<div style="font-size:9pt;letter-spacing:2px;color:#0b5cad;'
+'font-weight:bold">AUDITHAT.COM</div><h1>'+title+'</h1>'+body
+'</body></html>';
var blob=new Blob(['\ufeff'+html],{type:'application/msword'});
var url=URL.createObjectURL(blob);
var a=document.createElement('a');a.href=url;a.download=fname+'.doc';
document.body.appendChild(a);a.click();document.body.removeChild(a);
setTimeout(function(){URL.revokeObjectURL(url);},1000);}
</script>`

// schemaSQL (re)creates the per-analysis SQLite tables.
const schemaSQL = `
        DROP TABLE IF EXISTS files;
        DROP TABLE IF EXISTS zones;
        DROP TABLE IF EXISTS interfaces;
        DROP TABLE IF EXISTS rules;
        DROP TABLE IF EXISTS mgmt_rules;
        DROP TABLE IF EXISTS licenses;
        DROP TABLE IF EXISTS vpn_auth;
        CREATE TABLE files(
            id INTEGER PRIMARY KEY, source TEXT, fw_name TEXT, serial TEXT,
            model TEXT, build TEXT, ips_global TEXT, cfs_global TEXT,
            friendly TEXT, tenant TEXT, sslvpn TEXT, gvc TEXT);
        CREATE TABLE rules(
            file_id INT, enabled TEXT, action TEXT, src_zone TEXT,
            dst_zone TEXT, src_obj TEXT, src_iplist TEXT, dst_obj TEXT,
            service TEXT, comment TEXT);
        CREATE TABLE licenses(
            file_id INT, code TEXT, name TEXT, status TEXT, exp TEXT,
            count TEXT, maxc TEXT);
        CREATE TABLE zones(
            file_id INT, name TEXT, ztype TEXT, cfs TEXT, idp TEXT,
            gav TEXT, asp TEXT, intra TEXT);
        CREATE TABLE interfaces(
            file_id INT, name TEXT, comment TEXT, vlan TEXT, parent TEXT,
            ip TEXT, mask TEXT, https TEXT, ssh TEXT);
        CREATE TABLE mgmt_rules(
            file_id INT, enabled TEXT, action TEXT, src_zone TEXT,
            dst_zone TEXT, src_desc TEXT, src_count TEXT, service TEXT);
        CREATE TABLE vpn_auth(
            file_id INT, sslvpn TEXT, l2tp TEXT, auth_method TEXT,
            directory TEXT, radius_servers TEXT, ldap_servers TEXT,
            saml TEXT, duo TEXT, admin_totp TEXT, mfa TEXT);
    `

// reportSummaries: one-paragraph description of each report (print cover).
var reportSummaries = map[string]string{
	"differences": "A side-by-side comparison of the audited SonicWall firewalls — device details, per-zone security services, VLANs, management access, VPN authentication &amp; MFA, local users, licensing, content filtering and Geo-IP — with every difference highlighted.",
	"compliance":  "Pass / fail results for each firewall against every standard in this audit's firewall configuration policy.",
	"findings":    "Risky and loose firewall rules, externally open ports, and content-filter &amp; Geo-IP gaps found on each firewall.",
	"summary":     "An at-a-glance overview of the remediation work — task counts per firewall, which fixes are shared across the fleet, and a compact task list per firewall.",
	"remediation": "Per-firewall remediation tickets — the concrete tasks, steps and options to bring each firewall up to standard.",
}

// tplHome is the home page body (analysis history).
func tplHome(cats, rows string) string {
	return `
<main>
<a class='homecard' href='/standards'>
  <b>&#128220; Firewall Standards / Rules</b>
  <small>The full set of configuration standards every firewall is audited
  against — categorized and mapped to PCI DSS, NIST 800-53, CIS &amp; FFIEC.</small>
  <div class='tags'>` + cats + `</div>
</a>

<h2 style='margin:0 0 10px;font-size:16px'>Analyses</h2>
<div class='bar'>
  <input id='q' placeholder='Search analyses by name, firewall, date…'
         oninput='flt()'>
  <a class='btn' href='/new'>+ New Analysis</a>
</div>
<table id='hist'>
<tr><th>Analysis</th><th>Processed</th><th># Firewalls</th><th>Firewalls</th>
<th></th></tr>
` + rows + `
</table>
</main>
<script>
var ICO_CHECK=` + pyJSONString(icoCheck) + ", ICO_X=" + pyJSONString(icoX) + `;
` + homeJS + `
</script>`
}

// tplSettings is the Settings page body; name and url are already escaped.
func tplSettings(name, url, logoPrev, noneNote string) string {
	return `
<main style='max-width:660px'>
<h2 style='margin-top:0'>Settings</h2>
<div style='background:#fff;border:1px solid #e2e6ea;border-radius:10px;
     padding:20px 22px'>
<h3 style='margin:0 0 4px;font-size:15px'>Branding</h3>
<p class='muted' style='margin:0 0 10px;font-size:13px'>Shown in place of
AuditHat.com across the app, on every report, and on the printed PDF title
page. Applies immediately — no re-run needed.</p>
<label for='bname'>Company name</label>
<input type='text' id='bname' value="` + name + `"
       placeholder='AuditHat.com'>
<label for='burl'>Company URL</label>
<input type='text' id='burl' value="` + url + `"
       placeholder='https://example.com'>
<label>Logo</label>
<div style='display:flex;gap:14px;align-items:center;min-height:32px'>
` + logoPrev + noneNote + `
</div>
<div class='bar' style='margin:12px 0 6px'>
<button class='btn' id='pick' style='padding:8px 14px;font-size:13px'>
Upload logo&hellip;</button>
<button class='del' id='rm'>remove logo</button>
</div>
<small>PNG, JPG, SVG or GIF, up to 2&nbsp;MB — automatically converted to
WebP and sized for print on upload. Shown next to the company name in
headers and large on the PDF title page.</small>
</div>
<div class='bar' style='margin-top:18px'>
<span id='status' class='muted'></span>
<span style='flex:1'></span>
<a href='/' style='margin-right:14px'>back</a>
<button class='btn' id='save'>Save settings</button>
</div>
</main>
<script>
var logoVal=null; /* null = keep current, '' = remove, 'data:...' = new */
var picker=document.createElement('input');
picker.type='file';picker.accept='image/*';
document.getElementById('pick').addEventListener('click',function(e){
e.preventDefault();picker.click();});
/* re-encode as WebP, capped at 1200x600 (plenty for the print cover);
   falls back to the original data if the browser can't encode WebP */
function toWebp(src,cb){
var img=new Image();
img.onload=function(){
try{
var w=img.naturalWidth||img.width,h=img.naturalHeight||img.height;
if(!w||!h){cb(src);return;}
var sc=Math.min(1,1200/w,600/h);
var c=document.createElement('canvas');
c.width=Math.round(w*sc);c.height=Math.round(h*sc);
c.getContext('2d').drawImage(img,0,0,c.width,c.height);
var out=c.toDataURL('image/webp',0.9);
cb(out.indexOf('data:image/webp')===0?out:src);
}catch(e){cb(src);}
};
img.onerror=function(){cb(src);};
img.src=src;
}
picker.addEventListener('change',function(){
var f=picker.files[0];if(!f)return;
if(f.size>2*1024*1024){alert('Logo must be 2 MB or smaller.');return;}
var r=new FileReader();
r.onload=function(){toWebp(r.result,function(out){logoVal=out;
var im=document.getElementById('logoImg');
im.src=logoVal;im.style.display='block';
var n=document.getElementById('noLogo');if(n)n.style.display='none';});};
r.readAsDataURL(f);picker.value='';});
document.getElementById('rm').addEventListener('click',function(e){
e.preventDefault();logoVal='';
document.getElementById('logoImg').style.display='none';
var n=document.getElementById('noLogo');if(n)n.style.display='';});
document.getElementById('save').addEventListener('click',function(){
var p={name:document.getElementById('bname').value,
url:document.getElementById('burl').value};
if(logoVal!==null){p.logo=logoVal;}
var btn=this;btn.disabled=true;
fetch('/api/settings',{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify(p)})
.then(function(r){return r.json();}).then(function(j){
btn.disabled=false;
if(j.ok){document.getElementById('status').textContent='Saved.';
setTimeout(function(){location.reload();},400);}
else{alert('Error: '+(j.error||'unknown'));}
}).catch(function(e){btn.disabled=false;alert('Error: '+e);});
});
</script>`
}

// tplShell is the analysis page: summary bar, audit-step nav and report frame.
func tplShell(banner, summary, steps, rid, firstReport string) string {
	return `
` + banner + `
` + summary + `
<div class='layout'>
<nav><div class='navhead'>Audit steps</div>` + steps + `
<a class='home' href='/'>&larr; All analyses</a></nav>
<iframe id='fr' src='/analysis/` + rid + "/report/" + firstReport + `'></iframe>
</div>
<script>
document.querySelectorAll('a.step').forEach(function(a){
a.addEventListener('click',function(e){e.preventDefault();
document.querySelectorAll('a.step').forEach(function(x){
x.classList.remove('active');});
a.classList.add('active');
document.getElementById('fr').src='/analysis/` + rid + `/report/'+a.dataset.t;});
});
document.getElementById('printr').addEventListener('click',function(){
var w=document.getElementById('fr').contentWindow;
try{if(w.pdfSave){w.pdfSave();}else{w.focus();w.print();}}
catch(e){alert('Print failed: '+e);}
});
document.getElementById('rerun').addEventListener('click',function(){
var b=this;b.disabled=true;b.textContent='Re-running…';
fetch('/api/rerun/` + rid + `',{method:'POST'}).then(function(r){
return r.json();}).then(function(j){
if(j.ok){location.reload();}
else{alert('Re-run failed: '+(j.error||'unknown'));
b.disabled=false;b.innerHTML='&#8635; Re-run report';}
}).catch(function(e){alert('Re-run failed: '+e);
b.disabled=false;b.innerHTML='&#8635; Re-run report';});
});
</script>`
}

// tplPrintCover is injected into a report as it is served: print CSS, the
// print-only title page and pdfSave(). Text arguments are already escaped.
func tplPrintCover(bar, logoImg, brandName, name, lbl, summary, fwLine, ts, urlLine, jsTitle string) string {
	return `
<style>
#pdfbar{position:sticky;top:0;z-index:60;display:flex;align-items:center;
  gap:14px;background:#fff;border-bottom:1px solid #e2e6ea;padding:10px 28px}
#pdfbar button{background:#0b2540;color:#fff;border:0;border-radius:6px;
  padding:9px 18px;font-size:13.5px;font-weight:600;cursor:pointer}
#pdfbar button:hover{background:#123a63}
#pdfbar span{font-size:12px;color:#7a8794}
#pdfcover{display:none}
@media print{
  #pdfbar{display:none}
  button{display:none !important}
  body{background:#fff}
  *{-webkit-print-color-adjust:exact !important;
     print-color-adjust:exact !important}
  #pdfcover{display:flex;flex-direction:column;justify-content:center;
    align-items:center;text-align:center;height:92vh;page-break-after:always}
  main div[style*='border-radius:10px']{break-inside:avoid}
}
@page{margin:12mm}
</style>
` + bar + `
<div id='pdfcover'>
` + logoImg + `
<div style='font-size:14px;letter-spacing:3px;font-weight:700;color:#0b5cad;
  text-transform:uppercase'>` + brandName + `</div>
<div style='font-size:36px;font-weight:700;color:#0b2540;margin:16px 0 8px'>
` + name + `</div>
<div style='font-size:19px;color:#33465a;margin-bottom:18px'>
Firewall ` + lbl + ` Report</div>
<div style='font-size:14px;color:#3a4a5a;max-width:560px;line-height:1.6;
  margin-bottom:26px'>` + summary + `</div>
` + fwLine + `
<div style='font-size:14px;color:#7a8794'>Processed ` + ts + `</div>
` + urlLine + `
</div>
<script>function pdfSave(){document.title=` + jsTitle + `;window.print();}</script>
`
}

// tplExport is the whole analysis as one self-contained HTML file. Text
// arguments are already escaped.
func tplExport(name, dateStr, logo, brandName, exported, nf, fwChips, ts, steps, frames string) string {
	return `<!doctype html><html><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>` + name + " — reports — " + dateStr + `</title>
` + appCSS + `
<style>
.layout iframe.rep{display:none}
.layout iframe.rep.active{display:block}
</style></head><body>
<header>` + logo + "<h1>" + brandName + `</h1>
<span class='sub'>SonicWall EXP Audit</span><span class='sub'>Audit report</span>
<span style='flex:1'></span>
<span class='sub'>Exported ` + exported + `</span></header>
<div class='summary'>
<span class='nm'>` + name + `</span>
<span class='meta'>` + nf + " firewall(s)</span>" + fwChips + `
<span class='meta'>processed ` + ts + `</span>
<span style='flex:1'></span>
<button class='btn' id='printr' style='padding:7px 14px;font-size:13px'>
&#128424; Print report</button></div>
<div class='layout'>
<nav><div class='navhead'>Audit steps</div>` + steps + `
<span class='home'>Exported from ` + brandName + `</span></nav>
` + frames + `
</div>
<script>
document.querySelectorAll('a.step').forEach(function(a){
a.addEventListener('click',function(e){e.preventDefault();
document.querySelectorAll('a.step').forEach(function(x){
x.classList.remove('active');});
a.classList.add('active');
document.querySelectorAll('iframe.rep').forEach(function(f){
f.classList.toggle('active',f.dataset.t===a.dataset.t);});});
});
document.getElementById('printr').addEventListener('click',function(){
var f=document.querySelector('iframe.rep.active');if(!f)return;
var w=f.contentWindow;
try{if(w.pdfSave){w.pdfSave();}else{w.focus();w.print();}}
catch(e){alert('Print failed: '+e);}
});
</script></body></html>`
}

// tplTaskCard is one remediation task card. Text arguments are already escaped.
func tplTaskCard(tint, bar, n, area, total, pri, action, instr, why, standard string) string {
	return "<div style='margin:20px 0 0;border:1px solid #e0e5ea;border-radius:10px;overflow:hidden'><div style='padding:12px 16px;background:" + tint + ";border-left:6px solid " + bar + "'><table style='border:0;background:none;box-shadow:none;width:100%;margin:0'><tr style='background:none'><td style='border:0;padding:0;width:34px;vertical-align:middle'><span style='display:inline-block;width:30px;height:30px;line-height:30px;text-align:center;border-radius:50%;background:" + bar + ";color:#fff;font-weight:700;font-size:14px'>" + n + "</span></td><td style='border:0;padding:0 10px;vertical-align:middle;font-weight:700;font-size:16px;color:#0b2540'>" + area + "<span style='color:#7a8794;font-weight:400;font-size:12px'> &nbsp;· Task " + n + " of " + total + "</span></td><td style='border:0;padding:0;text-align:right;vertical-align:middle'><span style='background:" + bar + ";color:#fff;font-weight:700;font-size:11px;padding:4px 11px;border-radius:12px'>" + pri + "</span></td></tr></table></div><div style='padding:15px 18px'><div style='font-size:14px;line-height:1.55;margin-bottom:10px'><b>What to do:</b> " + action + "</div>" + instr + "<div style='background:#eef5fb;border-left:4px solid #8fb4d8;padding:9px 13px;border-radius:6px;font-size:13px;line-height:1.55;color:#33465a'><b>Why:</b> " + why + "</div><div style='margin-top:9px;font-size:11.5px;color:#8a97a4'><b>Standard:</b> " + standard + "</div></div></div>"
}

// stdVars are the policy values quoted on the Firewall Standards page.
type stdVars struct {
	adminZones, sshZones, sshMax, jb, maxIPs, dc, dcLegacy string
	tz, trusted, mfa, vuz                                  string
}

// standardsContent: category title -> (requirement html, standard reference).
func standardsContent(v stdVars, vlanLines [][2]string) map[string][][2]string {
	const n53 = "NIST SP 800-53"
	out := map[string][][2]string{}
	var items [][2]string
	items = nil
	items = append(items, [2]string{"The admin interface (HTTPS/HTTP/SNMP) <b>and</b> SSH may only be reached from the <b>" + v.adminZones + "</b> zone. VPN, WAN, and all other VLANs must be denied management access.",
		n53 + " AC-6, SC-7; CIS Control 12.6; PCI DSS 1.3, 2.2.7; FFIEC"})
	items = append(items, [2]string{"SSH must be <b>enabled</b>, reachable only from <b>" + v.sshZones + "</b>, and restricted to at most <b>" + v.sshMax + "</b> admin IP(s).",
		n53 + " AC-6; CIS Control 12; PCI DSS 1.3, 2.2.7"})
	items = append(items, [2]string{"Admin/SSH source must be the jumpbox object <b>" + v.jb + "</b> (the host running the Connect Secure agent) — max <b>" + v.maxIPs + "</b> IPs. Unrestricted (Any-source) management access is a red flag.",
		n53 + " AC-6, SC-7; CIS Control 12; PCI DSS 1.3"})
	items = append(items, [2]string{"Cleartext <b>HTTP</b> management must be disabled — HTTPS only.",
		n53 + " SC-8; PCI DSS 2.2.7; CIS Control 4"})
	items = append(items, [2]string{"<b>NSM management</b> must be implemented — the GMS/NSM management channel enabled and firewall management allowed from the <b>" + esc(v.dc) + "</b> (NSM) addresses. The fleet is managed centrally by NSM.",
		n53 + " CM-6, CM-7; CIS Control 4; client NSM standard"})
	items = append(items, [2]string{"Management from outside the LAN is permitted only from the <b>" + esc(v.dc) + "</b> address object. Those rules are <b>kept</b>; a legacy <b>" + esc(v.dcLegacy) + "</b> group must be renamed to <b>" + esc(v.dc) + "</b>, not deleted.",
		n53 + " CM-6, SC-7; CIS Control 4, 12; client management standard"})
	out["Firewall Management & Admin Access"] = items
	items = nil
	items = append(items, [2]string{"<b>IPS/IDS</b> (Intrusion Prevention) must be enabled globally and applied to the <b>" + v.tz + "</b> zone.",
		"PCI DSS 11.5.1; " + n53 + " SI-4; CIS Control 13; FFIEC"})
	items = append(items, [2]string{"<b>Content Filtering</b> must be enabled on the <b>" + v.tz + "</b> zone.",
		"PCI DSS 5; CIS Control 9; FFIEC"})
	items = append(items, [2]string{"Blocked content-filter categories must be <b>consistent across all firewalls</b> — if one firewall blocks a category, all must (strictest firewall is the baseline).",
		"Client standardization policy; CIS Control 9; FFIEC"})
	out["Threat Protection — IPS & Content Filtering"] = items
	items = nil
	items = append(items, [2]string{"<b>" + v.tz + "</b> is the trusted / main internal network. Only trusted zones (<b>" + v.trusted + "</b>) may reach it. Any other VLAN/zone into the " + v.tz + " is a red flag.",
		"PCI DSS 1.3, 1.4; " + n53 + " SC-7; CIS Control 12; FFIEC"})
	items = append(items, vlanLines...)
	out["Network Segmentation — VLANs & Trusted LAN"] = items
	items = nil
	items = append(items, [2]string{"VPN authentication must integrate with <b>Active Directory / LDAP</b> or <b>Entra ID</b> (no local-only accounts).",
		"FFIEC; " + n53 + " AC-2; CIS Control 6"})
	items = append(items, [2]string{"If SSL VPN is configured, <b>" + v.mfa + "</b> MFA is required. If MFA will not be added, <b>disable SSL VPN</b> until it is.",
		"FFIEC Authentication (2021); PCI DSS 8.4.2, 8.5; " + n53 + " IA-2(1)"})
	items = append(items, [2]string{"<b>VPN user-to-user traffic is blocked</b> (intra-zone communication off on " + v.vuz + ").",
		n53 + " SC-7, AC-4; CIS Control 12; PCI DSS 1.3"})
	items = append(items, [2]string{"The <b>" + v.tz + " must not initiate</b> connections to VPN users (" + v.tz + " &rarr; " + v.vuz + " blocked). VPN users may reach the " + v.tz + " and specific resources, not the reverse.",
		n53 + " SC-7, AC-4; CIS Control 12"})
	out["VPN & Remote Access"] = items
	items = nil
	items = append(items, [2]string{"<b>No WAN-inbound service</b> may be open to any source, except expected VPN listeners (IKE, SSL VPN).",
		"PCI DSS 1.2, 1.3, 1.4; " + n53 + " SC-7; CIS Control 12"})
	items = append(items, [2]string{"The firewall must <b>not answer ping from the Internet (WAN)</b>. Internal (LAN) ping is allowed and useful for monitoring.",
		n53 + " SC-7; CIS Control 12"})
	items = append(items, [2]string{"Branch-to-branch (<b>WAN &rarr; " + v.tz + "</b>) rules must be pinned to the known branch LAN subnets on both ends (source = other branches' LANs, destination = this branch's " + v.tz + ") — never 'Any'.",
		"PCI DSS 1.2, 1.3; " + n53 + " SC-7; CIS Control 12"})
	out["Perimeter & External Exposure"] = items
	items = nil
	items = append(items, [2]string{"Geo-IP enforcement enabled, with <b>block unknown/unclassified IPs</b> and <b>botnet filtering</b> on.",
		"FFIEC risk-based controls; defense-in-depth"})
	items = append(items, [2]string{"Blocked countries must be <b>consistent across all firewalls</b> (strictest baseline). Includes high-risk / OFAC-relevant regions.",
		"OFAC sanctions awareness; FFIEC; client standardization"})
	out["Geo-IP Filtering"] = items
	return out
}
