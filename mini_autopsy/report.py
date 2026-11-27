"""Render the aggregated findings as a styled HTML report (jinja2) plus a
machine-readable findings.json."""
import os
import json
import datetime
from jinja2 import Template

HTML = Template("""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>mini-autopsy report — {{ case }}</title>
<style>
 :root{--ink:#1f2933;--accent:#1f4e79;--muted:#6b7280;--line:#e5e7eb;--bg:#f8fafc;}
 *{box-sizing:border-box} body{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);margin:0;background:var(--bg);}
 header{background:var(--accent);color:#fff;padding:28px 40px;}
 header h1{margin:0;font-size:24px} header .sub{opacity:.85;margin-top:4px}
 main{max-width:960px;margin:0 auto;padding:28px 40px;}
 .meta{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 24px}
 .chip{background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px 12px;font-size:13px}
 .chip b{color:var(--accent)}
 section{background:#fff;border:1px solid var(--line);border-radius:12px;margin:0 0 18px;overflow:hidden}
 section>h2{margin:0;padding:14px 18px;font-size:16px;background:#f1f5f9;border-bottom:1px solid var(--line)}
 table{width:100%;border-collapse:collapse}
 td{padding:9px 18px;border-top:1px solid var(--line);vertical-align:top}
 td.l{color:var(--muted);width:230px;font-size:13px}
 td.v{font-weight:600}
 td.v .d{display:block;font-weight:400;color:var(--muted);font-size:12.5px;margin-top:2px;word-break:break-word}
 .proof td{background:#fff7ed}
 footer{color:var(--muted);font-size:12.5px;text-align:center;padding:20px}
 code{background:#f1f5f9;padding:1px 5px;border-radius:4px}
 .gallery{display:flex;flex-wrap:wrap;gap:8px;padding:14px 18px}
 .g{position:relative;display:block;border:1px solid var(--line);border-radius:8px;overflow:hidden;text-decoration:none;background:#111}
 .g img{display:block;width:118px;height:118px;object-fit:cover}
 .g span{position:absolute;bottom:0;left:0;right:0;background:rgba(15,23,42,.72);color:#fff;font-size:10px;text-align:center;padding:1px 2px}
</style></head><body>
<header>
  <h1>mini-autopsy — triage report</h1>
  <div class="sub">{{ case }} · generated {{ generated }} · v{{ version }}</div>
</header>
<main>
 <div class="meta">
   <div class="chip"><b>Image</b> {{ image_name }}</div>
   <div class="chip"><b>Size</b> {{ size_gb }} GB</div>
   <div class="chip"><b>MD5</b> {{ md5 }}</div>
   <div class="chip"><b>SHA-256</b> {{ sha256[:24] }}…</div>
   <div class="chip"><b>Modules</b> {{ modules|join(', ') }}</div>
 </div>
 {% for mod in results %}
 <section>
   <h2>{{ mod.title }}</h2>
   <table>
   {% for f in mod.findings %}
     <tr class="{{ 'proof' if 'PROOF' in f.label or 'IDENTITY' in f.label else '' }}">
       <td class="l">{{ f.label }}</td>
       <td class="v">{{ f.value }}{% if f.detail %}<span class="d">{{ f.detail }}</span>{% endif %}</td>
     </tr>
   {% endfor %}
   </table>
   {% if mod.images %}
   <div class="gallery">
     {% for im in mod.images %}
       <a class="g" href="{{ im.full }}" target="_blank" title="{{ im.label }} ({{ im.dim }})">
         <img src="{{ im.thumb }}" loading="lazy" alt="">
         <span>{{ im.dim }}</span>
       </a>
     {% endfor %}
   </div>
   {% endif %}
 </section>
 {% endfor %}
 <section>
   <h2>Chain of custody</h2>
   <table>
     <tr><td class="l">Actions logged</td><td class="v">{{ custody_count }}<span class="d">see chain_of_custody.json</span></td></tr>
     <tr><td class="l">Artifacts hashed</td><td class="v">{{ artifacts_hashed }}</td></tr>
   </table>
 </section>
</main>
<footer>mini-autopsy is a teaching triage tool, not a replacement for a full forensic suite. Cross-validate findings against Autopsy.</footer>
</body></html>""")


def render(out_dir, case, image, img_hash, results, custody, modules):
    os.makedirs(out_dir, exist_ok=True)
    generated = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    findings_json = {
        "case": case,
        "generated_utc": generated,
        "image": {"name": "+".join(os.path.basename(p) for p in image.parts),
                  "size_bytes": image.size, **img_hash},
        "partitions": image.partitions,
        "modules": results,
    }
    json_path = os.path.join(out_dir, "findings.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(findings_json, f, indent=2)

    html = HTML.render(
        case=case, generated=generated, version="1.0.0",
        image_name="+".join(os.path.basename(p) for p in image.parts),
        size_gb="%.2f" % (image.size / 1e9),
        md5=img_hash.get("md5", "—"), sha256=img_hash.get("sha256", "—"),
        modules=modules, results=results,
        custody_count=len(custody.events),
        artifacts_hashed=sum(1 for e in custody.events if e["action"] in ("hash-artifact", "hash-image")),
    )
    html_path = os.path.join(out_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    return html_path, json_path
