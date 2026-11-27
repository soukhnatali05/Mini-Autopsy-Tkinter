"""Render the aggregated findings as a self-contained single-page HTML report
(sidebar navigation, a dashboard overview with charts, and per-category views
with searchable / paginated tables and an image gallery) plus a
machine-readable findings.json.

The page is one static HTML file with the data embedded as JSON and a small
amount of vanilla JS — no server, no external libraries, works offline.
"""
import os
import json
import datetime

# metrics shown on the dashboard: (stat key, label)
METRIC_KEYS = [
    ("accounts", "User accounts"),
    ("installed_programs", "Installed programs"),
    ("hacking_tools", "Hacking tools"),
    ("network_cards", "Network cards"),
    ("usb_devices", "USB devices"),
    ("recycled_executables", "Recycle-bin exes"),
    ("deleted_files", "Deleted files"),
    ("images_recovered", "Images recovered"),
]

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mini-autopsy — __CASE__</title>
<style>
 :root{--accent:#1f4e79;--accent2:#2f6fb0;--ink:#1f2933;--muted:#6b7280;--line:#e5e7eb;--bg:#f4f6fb;--side:#14263b;}
 *{box-sizing:border-box} html,body{margin:0;height:100%}
 body{font:14.5px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);background:var(--bg);display:flex}
 /* sidebar */
 #side{width:232px;min-width:232px;background:var(--side);color:#cdd9e5;height:100vh;position:sticky;top:0;display:flex;flex-direction:column}
 #side .brand{padding:18px 18px 6px;color:#fff;font:600 17px Segoe UI}
 #side .brand small{display:block;color:#8aa0b6;font:400 11px Segoe UI;margin-top:2px}
 #nav{padding:10px 8px;flex:1;overflow:auto}
 .navitem{display:flex;align-items:center;gap:10px;padding:9px 12px;margin:2px 0;border-radius:8px;cursor:pointer;color:#c3d1e0;font-size:13.5px}
 .navitem:hover{background:#1e344f}
 .navitem.active{background:var(--accent2);color:#fff}
 .navitem .dot{width:8px;height:8px;border-radius:50%;background:#5b84b1}
 .navitem .n{margin-left:auto;background:#24415f;color:#bcd;border-radius:10px;font-size:11px;padding:0 7px}
 .navitem.active .n{background:#1a4f86}
 #side .foot{padding:10px 16px;border-top:1px solid #24415f;font-size:11px;color:#8aa0b6;word-break:break-all}
 /* main */
 #main{flex:1;height:100vh;overflow:auto;padding:26px 34px}
 h1{font-size:21px;margin:0 0 2px} .sub{color:var(--muted);margin:0 0 20px;font-size:13px;overflow-wrap:anywhere}
 .cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px;margin:0 0 22px}
 .card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:14px 16px;overflow:hidden}
 .card .k{color:var(--muted);font-size:12px} .card .v{font:700 26px Segoe UI;color:var(--accent);overflow-wrap:anywhere;word-break:break-word}
 .card .v.mono{font-size:12.5px;font-weight:600;line-height:1.35}
 .panel{background:#fff;border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:0 0 18px}
 .panel h2{margin:0 0 12px;font-size:15px}
 table{width:100%;border-collapse:collapse;font-size:13.5px}
 th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
 th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
 tr.proof td{background:#fff7ed}
 .facts td.l{color:var(--muted);width:240px} .facts td.v{font-weight:600}
 .facts td.v small{display:block;color:var(--muted);font-weight:400}
 .toolbar{display:flex;gap:10px;align-items:center;margin:0 0 8px}
 .toolbar input{flex:1;max-width:340px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;font-size:13px}
 .pager{display:flex;gap:10px;align-items:center;margin-top:10px;color:var(--muted);font-size:12.5px}
 .pager button{border:1px solid var(--line);background:#fff;border-radius:7px;padding:5px 11px;cursor:pointer}
 .pager button:disabled{opacity:.4;cursor:default}
 .tag{background:#fde2e1;color:#b42318;border-radius:6px;padding:1px 7px;font-size:11px;font-weight:600}
 .gallery{display:flex;flex-wrap:wrap;gap:8px}
 .g{position:relative;display:block;border:1px solid var(--line);border-radius:8px;overflow:hidden;background:#111}
 .g img{display:block;width:120px;height:120px;object-fit:cover}
 .g span{position:absolute;bottom:0;left:0;right:0;background:rgba(15,23,42,.72);color:#fff;font-size:10px;text-align:center;padding:1px}
 .chart .row{display:flex;align-items:center;gap:10px;margin:6px 0}
 .chart .lab{width:150px;font-size:12.5px;color:var(--ink)}
 .chart .bar{height:16px;background:var(--accent2);border-radius:4px}
 .chart .num{font-weight:700;color:var(--accent)}
 .mono{font-family:Consolas,monospace;font-size:12px}
</style></head><body>
<aside id="side">
  <div class="brand">mini-autopsy<small>__CASE__</small></div>
  <div id="nav"></div>
  <div class="foot">MD5 __MD5__</div>
</aside>
<main id="main"></main>
<script>window.DATA = __DATA__;</script>
<script>
const D = window.DATA, main = document.getElementById('main'), nav = document.getElementById('nav');
const PAGESIZE = 25;
function el(t,c,txt){const e=document.createElement(t);if(c)e.className=c;if(txt!=null)e.textContent=txt;return e;}

function buildNav(){
  const items=[{id:'overview',title:'Overview',n:null}];
  D.modules.forEach(m=>items.push({id:m.module,title:m.title.split(' — ')[0],n:count(m)}));
  items.push({id:'custody',title:'Chain of custody',n:D.custody.length});
  items.forEach(it=>{
    const d=el('div','navitem');d.dataset.id=it.id;
    d.appendChild(el('span','dot'));d.appendChild(el('span','t',it.title));
    if(it.n!=null)d.appendChild(el('span','n',String(it.n)));
    d.onclick=()=>show(it.id);nav.appendChild(d);
  });
}
function count(m){
  let c=0; (m.tables||[]).forEach(t=>c+=t.rows.length);
  if(m.images)c=Math.max(c,m.images.length);
  return c||null;
}
function show(id){
  [...nav.children].forEach(n=>n.classList.toggle('active',n.dataset.id===id));
  main.innerHTML=''; if(id==='overview')return overview();
  if(id==='custody')return custody();
  const m=D.modules.find(x=>x.module===id); if(m)module(m);
}
function overview(){
  main.appendChild(hdr('Analysis overview', D.image.name+'  ·  '+D.image.size_gb+' GB  ·  generated '+D.generated));
  // chips
  const chips=el('div','cards');
  [['Image size',D.image.size_gb+' GB'],['MD5',D.image.md5],['SHA-256',D.image.sha256.slice(0,20)+'…'],
   ['Partitions',String(D.image.partitions)],['Modules',String(D.modules.length)]].forEach(([k,v])=>{
     const c=el('div','card');c.appendChild(el('div','k',k));const vv=el('div','v',v);vv.classList.add('mono');c.appendChild(vv);chips.appendChild(c);});
  main.appendChild(chips);
  // metric cards
  const cards=el('div','cards');
  D.metrics.forEach(mt=>{const c=el('div','card');c.appendChild(el('div','k',mt.label));c.appendChild(el('div','v',String(mt.value)));cards.appendChild(c);});
  main.appendChild(cards);
  // bar chart
  const p=el('div','panel');p.appendChild(el('h2',null,'Artifacts found'));
  const ch=el('div','chart');const max=Math.max(1,...D.metrics.map(m=>m.value));
  D.metrics.forEach(mt=>{const r=el('div','row');r.appendChild(el('div','lab',mt.label));
    const b=el('div','bar');b.style.width=Math.round(18+ (mt.value/max)*520)+'px';r.appendChild(b);
    r.appendChild(el('div','num',String(mt.value)));ch.appendChild(r);});
  p.appendChild(ch);main.appendChild(p);
}
function module(m){
  main.appendChild(hdr(m.title, moduleSub(m)));
  if(m.findings&&m.findings.length){
    const p=el('div','panel');p.appendChild(el('h2',null,'Key findings'));
    const tb=el('table');tb.className='facts';
    m.findings.forEach(f=>{const tr=el('tr');if(/PROOF|IDENTITY/.test(f.label))tr.className='proof';
      tr.appendChild(el('td','l',f.label));const v=el('td','v');v.appendChild(document.createTextNode(f.value));
      if(f.detail){const s=el('small',null,f.detail);v.appendChild(s);}tr.appendChild(v);tb.appendChild(tr);});
    p.appendChild(tb);main.appendChild(p);
  }
  (m.tables||[]).forEach(t=>main.appendChild(tablePanel(t)));
  if(m.images&&m.images.length)main.appendChild(galleryPanel(m.images));
}
function moduleSub(m){
  const s=m.stats||{};return Object.keys(s).map(k=>k.replace(/_/g,' ')+': '+s[k]).join('  ·  ');
}
function tablePanel(t){
  const p=el('div','panel');p.appendChild(el('h2',null,t.name));
  const bar=el('div','toolbar');const inp=el('input');inp.placeholder='Filter '+t.rows.length+' rows…';bar.appendChild(inp);p.appendChild(bar);
  const wrap=el('div');p.appendChild(wrap);
  let page=0,filter='';
  function draw(){
    const rows=filter?t.rows.filter(r=>r.join(' ').toLowerCase().includes(filter)):t.rows;
    const pages=Math.max(1,Math.ceil(rows.length/PAGESIZE));if(page>=pages)page=0;
    wrap.innerHTML='';const tb=el('table');const thead=el('tr');
    t.columns.forEach(c=>thead.appendChild(el('th',null,c)));tb.appendChild(thead);
    rows.slice(page*PAGESIZE,page*PAGESIZE+PAGESIZE).forEach(r=>{const tr=el('tr');
      r.forEach((cell,i)=>{const td=el('td');if(String(cell)==='HACKING TOOL'){td.appendChild(el('span','tag','HACKING TOOL'));}
        else td.textContent=cell;if(i===r.length-1)td.className='mono';tr.appendChild(td);});tb.appendChild(tr);});
    wrap.appendChild(tb);
    const pg=el('div','pager');const prev=el('button',null,'‹ Prev');const next=el('button',null,'Next ›');
    prev.disabled=page<=0;next.disabled=page>=pages-1;prev.onclick=()=>{page--;draw();};next.onclick=()=>{page++;draw();};
    pg.appendChild(prev);pg.appendChild(el('span',null,'Page '+(page+1)+' of '+pages+'  ('+rows.length+' rows)'));pg.appendChild(next);
    wrap.appendChild(pg);
  }
  inp.oninput=()=>{filter=inp.value.toLowerCase();page=0;draw();};draw();return p;
}
function galleryPanel(imgs){
  const p=el('div','panel');p.appendChild(el('h2',null,'Recovered images ('+imgs.length+')'));
  const g=el('div','gallery');imgs.forEach(im=>{const a=document.createElement('a');a.className='g';a.href=im.full;a.target='_blank';a.title=im.label+' ('+im.dim+')';
    const img=document.createElement('img');img.src=im.thumb;img.loading='lazy';a.appendChild(img);a.appendChild(el('span',null,im.dim));g.appendChild(a);});
  p.appendChild(g);return p;
}
function custody(){
  main.appendChild(hdr('Chain of custody', D.custody.length+' actions logged — every artifact hashed'));
  const t={name:'Custody log',columns:['Time (UTC)','Action','Target','MD5'],
    rows:D.custody.map(e=>[e.time_utc||'',e.action||'',e.target||'',(e.md5||'').slice(0,32)])};
  main.appendChild(tablePanel(t));
}
function hdr(title,sub){const d=document.createDocumentFragment();d.appendChild(el('h1',null,title));d.appendChild(el('p','sub',sub||''));return d;}
buildNav();show('overview');
</script></body></html>"""


def render(out_dir, case, image, img_hash, results, custody, modules):
    os.makedirs(out_dir, exist_ok=True)
    generated = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()

    stats = {}
    for r in results:
        stats.update(r.get("stats", {}))
    metrics = [{"label": lbl, "value": stats[k]} for k, lbl in METRIC_KEYS if k in stats]

    data = {
        "case": case,
        "generated": generated,
        "version": "2.0.0",
        "image": {"name": "+".join(os.path.basename(p) for p in image.parts),
                  "size_gb": "%.2f" % (image.size / 1e9), "size_bytes": image.size,
                  "partitions": len(image.partitions),
                  "md5": img_hash.get("md5", "—"), "sha256": img_hash.get("sha256", "—")},
        "partitions": image.partitions,
        "metrics": metrics,
        "modules": results,
        "custody": custody.events,
    }

    json_path = os.path.join(out_dir, "findings.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    html = (PAGE
            .replace("__CASE__", case)
            .replace("__MD5__", img_hash.get("md5", "—"))
            .replace("__DATA__", json.dumps(data)))
    html_path = os.path.join(out_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    return html_path, json_path
