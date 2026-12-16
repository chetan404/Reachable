"""Step 7: render a single self-contained HTML report (no external assets)."""
import html

TIER_CLASS = {"Critical": "t-critical", "High": "t-high", "Medium": "t-medium", "Low": "t-low", "Not reachable": "t-none"}
EVIDENCE_LABEL = {
    "function": "function-level", "package": "package-level", "transitive": "transitive",
    "function-unused": "function never called", "imported-unreachable": "unreachable import", "not-used": "package not used",
}

CSS = """
:root{--bg:#0e131d;--card:#161d2b;--line:#27324a;--text:#e8edf7;--muted:#9aa7c0;--accent:#6ea8ff;
--critical:#ff5c6c;--high:#ff9b45;--medium:#f2cf57;--low:#78d68c;--none:#7b879f}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:28px 18px 60px}h1{margin:0 0 4px;font-size:28px}h2{margin:36px 0 12px;font-size:19px}
h4{margin:14px 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.muted{color:var(--muted)}code{font:13px ui-monospace,Menlo,Consolas,monospace;background:#0b1019;padding:1px 6px;border-radius:5px}
.hero{display:flex;gap:18px;flex-wrap:wrap;align-items:stretch;margin:16px 0}
.headline{flex:2 1 340px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px}
.headline .big{font-size:34px;font-weight:700;line-height:1.15}.headline .big span{color:var(--accent)}
.tiles{flex:3 1 380px;display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}.tile b{display:block;font-size:26px}
.funnel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}
.frow{display:grid;grid-template-columns:230px 1fr 44px;gap:12px;align-items:center;margin:8px 0}
.bar{background:#0b1019;border-radius:8px;height:22px;overflow:hidden}.bar i{display:block;height:100%;background:linear-gradient(90deg,#4f86e8,#6ea8ff);border-radius:8px;transition:width .35s}
.frow .n{font-weight:700;text-align:right}
.compare{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:760px){.compare{grid-template-columns:1fr}.frow{grid-template-columns:1fr 1fr 40px}}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;max-height:420px;overflow:auto}
.panel ul{margin:8px 0 0;padding-left:18px}.panel li{margin:4px 0}
.badge{display:inline-block;min-width:74px;text-align:center;font-weight:700;font-size:12px;padding:2px 9px;border-radius:999px;color:#10131a}
.t-critical{background:var(--critical)}.t-high{background:var(--high)}.t-medium{background:var(--medium)}.t-low{background:var(--low)}.t-none{background:var(--none);color:#fff}
details.item{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:10px 0}
details.item>summary{cursor:pointer;padding:12px 14px;list-style:none;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
details.item>summary::-webkit-details-marker{display:none}
details.item .body{padding:2px 16px 16px;border-top:1px solid var(--line)}
ol.path{list-style:none;margin:6px 0;padding:0}ol.path li{display:flex;gap:10px;align-items:baseline;padding:6px 10px;margin:4px 0;background:#0b1019;border-left:3px solid var(--accent);border-radius:6px}
ol.path li.last{border-left-color:var(--critical)}ol.path .where{margin-left:auto;color:var(--muted);font:12px ui-monospace,Menlo,monospace}
.fix{background:#10253a;border:1px solid #1f4268;border-radius:8px;padding:8px 12px}
.item.fixed{opacity:.35;text-decoration:line-through}
.sim label{display:block;padding:8px 12px;margin:6px 0;background:var(--card);border:1px solid var(--line);border-radius:10px;cursor:pointer}
.sim input{margin-right:8px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
td,th{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}th{color:var(--muted);font-weight:600}
tr.item.fixed td{opacity:.35;text-decoration:line-through}
footer{margin-top:40px;color:var(--muted);font-size:13px}
"""

JS = """
(function(){
var boxes=[].slice.call(document.querySelectorAll('.fixbox'));
var items=[].slice.call(document.querySelectorAll('.item'));
var total=items.length;
function set(id,n){var e=document.getElementById(id);if(e)e.textContent=n;}
function bar(id,n){var e=document.getElementById(id);if(e)e.style.width=(total?Math.round(n/total*100):0)+'%';}
function recalc(){
  var on={};boxes.forEach(function(b){if(b.checked)on[b.value]=1;});
  var c={alerts:0,used:0,reach:0,prio:0};
  items.forEach(function(el){
    var fixed=!!on[el.getAttribute('data-fix')];
    el.classList.toggle('fixed',fixed);
    if(fixed)return;
    c.alerts++;
    if(el.getAttribute('data-used')==='1')c.used++;
    if(el.getAttribute('data-reach')==='1')c.reach++;
    if(el.getAttribute('data-prio')==='1')c.prio++;
  });
  ['alerts','used','reach','prio'].forEach(function(k){set('n-'+k,c[k]);bar('b-'+k,c[k]);});
}
boxes.forEach(function(b){b.addEventListener('change',recalc);});
})();
"""


def esc(x):
    return html.escape(str(x), quote=True)


def _flags(f):
    used = f["evidence"] not in ("not-used", "imported-unreachable")
    return (f'data-fix="{esc(f.get("fix_key") or "")}" data-used="{int(used)}" '
            f'data-reach="{int(f["reachable"])}" data-prio="{int(f["tier"] in ("Critical", "High"))}"')


def _path_html(path):
    steps = path["steps"]
    rows = []
    for i, s in enumerate(steps):
        cls = ' class="last"' if i == len(steps) - 1 else ""
        rows.append(f'<li{cls}><code>{esc(s["label"])}</code><span class="where">{esc(s["where"])}</span></li>')
    return f'<ol class="path">{"".join(rows)}</ol>'


def _finding_html(f):
    paths = "".join(
        f'<h4>Proof: call path{" (alternative)" if i else ""}</h4>{_path_html(p)}' for i, p in enumerate(f["paths"][:2])
    )
    reasons = "".join(f"<li>{esc(r)}</li>" for r in f["reasons"])
    note = f'<p class="muted">Advisory note: {esc(f["symbol_note"])}</p>' if f.get("symbol_note") else ""
    return f"""
<details class="item" {_flags(f)}>
  <summary><span class="badge {TIER_CLASS[f['tier']]}">{esc(f['tier'])}</span>
    <b>{esc(f['package'])} {esc(f['version'])}</b> <code>{esc(f['id'])}</code>
    <span class="muted">CVSS {f['cvss']} &middot; {esc(EVIDENCE_LABEL[f['evidence']])} &middot; {esc(f['exposure'])} &middot; score {f['score']}</span></summary>
  <div class="body">
    <p>{esc(f.get('explanation', ''))}</p>
    {paths}
    <h4>Why this score</h4><ul>{reasons}</ul>
    {note}
    <p class="fix"><b>Fix:</b> {esc(f.get('fix', ''))}</p>
    <p class="muted">Confidence: {esc(f['confidence'])} &middot; explanation by {esc(f.get('explanation_source', 'template'))}</p>
  </div>
</details>"""


def render(results):
    meta, fn, findings = results["meta"], results["funnel"], results["findings"]
    reach = [f for f in findings if f["reachable"]]
    not_reach = [f for f in findings if not f["reachable"]]
    prio = [f for f in findings if f["tier"] in ("Critical", "High")]
    tiers = results["tiers"]
    warn = "".join(f"<li>{esc(w)}</li>" for w in meta["warnings"])
    warn_html = f'<div class="panel" style="max-height:none;border-color:#6b5a1e"><b>Notes</b><ul>{warn}</ul></div>' if warn else ""

    stages = [("alerts", "Scanner alerts (every CVE found)", fn["alerts"]),
              ("used", "In packages your code uses", fn["in_used_code"]),
              ("reach", "Vulnerable code is reachable", fn["reachable"]),
              ("prio", "Priority: Critical + High", fn["priority"])]
    funnel = "".join(
        f'<div class="frow"><span>{esc(label)}</span><div class="bar"><i id="b-{k}" style="width:{round(n / max(fn["alerts"], 1) * 100)}%"></i></div>'
        f'<span class="n" id="n-{k}">{n}</span></div>' for k, label, n in stages)

    before = "".join(f"<li><code>{esc(f['id'])}</code> {esc(f['package'])} {esc(f['version'])} <span class='muted'>({esc(f['severity'].title())})</span></li>"
                     for f in sorted(findings, key=lambda x: (x['package'].lower(), x['id'])))
    after = "".join(
        f"<li><span class='badge {TIER_CLASS[f['tier']]}'>{esc(f['tier'])}</span> <b>{esc(f['package'])}</b> <code>{esc(f['id'])}</code><br>"
        f"<span class='muted'>{esc(' &rarr; '.join(s['label'] for s in f['paths'][0]['steps']).replace('&rarr;', '→'))}</span></li>"
        for f in prio) or "<li class='muted'>No critical or high findings.</li>"

    sim = "".join(
        f'<label><input class="fixbox" type="checkbox" value="{esc(p["key"])}"> Upgrade <b>{esc(p["package"])}</b> '
        f'{esc(p["from"])} &rarr; {esc(p["to"])} <span class="muted">(clears {p["clears"]} alert(s), {p["clears_priority"]} priority)</span></label>'
        for p in results["fix_plan"]) or "<p class='muted'>No fixes available.</p>"

    nr_rows = "".join(
        f'<tr class="item" {_flags(f)}><td><code>{esc(f["id"])}</code></td><td>{esc(f["package"])} {esc(f["version"])}</td>'
        f'<td>{esc(EVIDENCE_LABEL[f["evidence"]])}</td><td>{esc(" ".join(f["reasons"]))}</td></tr>' for f in not_reach)

    tier_tiles = "".join(f'<div class="tile"><b>{tiers.get(t, 0)}</b><span class="muted">{t}</span></div>'
                         for t in ("Critical", "High", "Medium", "Low"))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Reachable report: {esc(meta['target_name'])}</title><style>{CSS}</style></head>
<body><div class="wrap">
<h1>Reachable</h1>
<div class="muted">Supply-chain risk, proven by call path &middot; target <code>{esc(meta['target_name'])}</code> &middot; {esc(meta['generated'])}</div>
<div class="hero">
  <div class="headline"><div class="big"><span>{fn['alerts']}</span> alerts &rarr; <span>{fn['priority']}</span> proven priority risks</div>
    <p class="muted">{fn['not_reachable']} alerts are proven not reachable. {fn['reachable'] - fn['priority']} reachable alerts are lower priority.
    Advisory source: {esc(meta['advisory_source'])}.</p></div>
  <div class="tiles">{tier_tiles}<div class="tile"><b>{fn['packages']}</b><span class="muted">Packages</span></div>
  <div class="tile"><b>{fn['not_reachable']}</b><span class="muted">Not reachable</span></div></div>
</div>
{warn_html}
<h2>The funnel</h2><div class="funnel">{funnel}</div>
<h2>Before vs after</h2>
<div class="compare"><div class="panel"><b>Typical scanner output</b> <span class="muted">(flat list, no context)</span><ul>{before}</ul></div>
<div class="panel"><b>Reachable output</b> <span class="muted">(proven, prioritised)</span><ul>{after}</ul></div></div>
<h2>Fix simulator</h2><p class="muted">Tick an upgrade to see the funnel and findings update.</p><div class="sim">{sim}</div>
<h2>Reachable findings ({len(reach)})</h2>{''.join(_finding_html(f) for f in reach) or "<p class='muted'>None.</p>"}
<h2>Proven not reachable ({len(not_reach)})</h2>
<table><tr><th>Advisory</th><th>Package</th><th>Evidence</th><th>Why it is not reachable</th></tr>{nr_rows}</table>
<h2>Limitations</h2>
<ul class="muted"><li>Static analysis cannot see dynamic calls (getattr, plugin loading, eval) or code outside the analysed folder.</li>
<li>Function-level data comes from a hand-curated symbol map for a subset of advisories; the rest are reported at package level with lower confidence.</li>
<li>Reachable means "an entry point can reach the vulnerable code", not "this is exploitable". Conditions in the advisory still apply.</li>
<li>Only Python projects with pinned requirements are supported in this version.</li></ul>
<footer>Reachable {esc(meta['tool_version'])} &middot; defensive analysis of local source and public advisories only.</footer>
</div><script>{JS}</script></body></html>"""
