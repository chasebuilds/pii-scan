"""Self-contained frosted-glass HTML report (no external fonts, scripts or images).

Only masked values are embedded. The heatmap is inline SVG built here so the output is deterministic.
"""

from __future__ import annotations

import html
import json
import math
from collections import Counter, defaultdict

from . import __version__
from .detectors import BY_ID, DETECTORS
from .scanner import ScanResult

_ORDER = [d.id for d in DETECTORS]


def _esc(s) -> str:
    return html.escape(str(s), quote=True)


def heatmap_svg(result: ScanResult, max_files: int = 40) -> str:
    counts: dict[str, Counter] = defaultdict(Counter)
    for f in result.findings:
        counts[f.file][f.detector] += 1
    if not counts:
        return '<p class="note">No findings, so no heatmap.</p>'
    types = [t for t in _ORDER if any(t in c for c in counts.values())]
    files = sorted(counts, key=lambda p: (-sum(counts[p].values()), p))[:max_files]
    peak = max(n for c in counts.values() for n in c.values())
    lw, cw, ch, top = 230, 46, 26, 96
    w, h = lw + cw * len(types) + 8, top + ch * len(files) + 8
    parts = [f'<svg class="heat" viewBox="0 0 {w} {h}" width="{w}" role="img" aria-label="Heatmap of files by PII type">']
    for j, t in enumerate(types):
        x = lw + j * cw + cw / 2
        parts.append(f'<text x="{x:.0f}" y="{top - 8}" transform="rotate(-55 {x:.0f} {top - 8})" class="hx">{_esc(t)}</text>')
    for i, p in enumerate(files):
        y = top + i * ch
        label = p if len(p) <= 34 else "..." + p[-31:]
        parts.append(f'<text x="{lw - 8}" y="{y + ch / 2 + 4:.0f}" text-anchor="end" class="hy"><title>{_esc(p)}</title>{_esc(label)}</text>')
        for j, t in enumerate(types):
            n = counts[p].get(t, 0)
            x = lw + j * cw
            if n:
                op = 0.18 + 0.82 * math.log1p(n) / math.log1p(peak)
                parts.append(f'<rect x="{x + 2}" y="{y + 2}" width="{cw - 4}" height="{ch - 4}" rx="6" style="fill:var(--me);opacity:{op:.2f}">'
                             f'<title>{_esc(p)}: {n} {_esc(t)}</title></rect>')
                parts.append(f'<text x="{x + cw / 2:.0f}" y="{y + ch / 2 + 4:.0f}" text-anchor="middle" class="hv{" hi" if op > 0.6 else ""}">{n}</text>')
            else:
                parts.append(f'<rect x="{x + 2}" y="{y + 2}" width="{cw - 4}" height="{ch - 4}" rx="6" class="h0"/>')
    parts.append("</svg>")
    more = len(counts) - len(files)
    return "".join(parts) + (f'<p class="hint">{more} more files not shown.</p>' if more > 0 else "")


CSS = """
:root{--wall:#cdb9a3;--wall-2:#e9ddcf;--wood:#6b4a33;--wood-2:#8a6447;--floor:#b89a80;--glow:#fff6e6;--leaf:#6f7f52;--sofa-1:#4a3a30;--sofa-2:#2c221c;
--ink:#2a2019;--ink-2:rgba(42,32,25,.62);--ink-3:rgba(42,32,25,.38);--glass:rgba(255,250,244,.20);--glass-edge:rgba(255,255,255,.55);--card:rgba(255,252,248,.52);
--card-hi:rgba(255,255,255,.78);--solidcard:rgba(255,252,248,.82);--shadow:rgba(70,40,20,.22);--me:#e2583a;--good:#1f9a72;--good-bg:rgba(31,154,114,.14);
--bad:#c8452c;--bad-bg:rgba(226,88,58,.14);--warn:#a8670f;--warn-bg:rgba(200,130,20,.15);--solid:#2a2019;--solid-fg:#fbf5ee;
--f-ui:"Onest","Segoe UI",system-ui,-apple-system,sans-serif;--f-num:"Geist Mono",ui-monospace,"Cascadia Mono",Consolas,monospace;--r-lg:28px;--r-md:18px;--r-pill:999px}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;
--ink:#f6ece2;--ink-2:rgba(246,236,226,.66);--ink-3:rgba(246,236,226,.38);--glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);
--card-hi:rgba(70,54,42,.75);--solidcard:rgba(40,30,23,.88);--shadow:rgba(0,0,0,.45);--me:#ff7a55;--good:#4fd1a1;--good-bg:rgba(79,209,161,.14);--bad:#ff8a6a;
--bad-bg:rgba(255,122,85,.16);--warn:#f0b45a;--warn-bg:rgba(240,180,90,.15);--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}}
:root[data-theme="dark"]{--wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;--ink:#f6ece2;
--ink-2:rgba(246,236,226,.66);--ink-3:rgba(246,236,226,.38);--glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);
--card-hi:rgba(70,54,42,.75);--solidcard:rgba(40,30,23,.88);--shadow:rgba(0,0,0,.45);--me:#ff7a55;--good:#4fd1a1;--good-bg:rgba(79,209,161,.14);--bad:#ff8a6a;
--bad-bg:rgba(255,122,85,.16);--warn:#f0b45a;--warn-bg:rgba(240,180,90,.15);--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}
*{box-sizing:border-box}html,body{min-height:100%}
body{margin:0;background:var(--wall);color:var(--ink);font-family:var(--f-ui);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
.num{font-family:var(--f-num);font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.room{position:fixed;inset:0;z-index:0;overflow:hidden;background:radial-gradient(60% 50% at 78% 18%,var(--glow),transparent 70%),linear-gradient(180deg,var(--wall-2) 0%,var(--wall) 62%,var(--floor) 62.2%,var(--floor) 100%)}
.room i{position:absolute;display:block}
.room .panel{left:0;top:0;width:13%;height:70%;background:repeating-linear-gradient(90deg,var(--wood) 0 18px,var(--wood-2) 18px 22px)}
.room .cabinet{right:5%;top:22%;width:17%;height:44%;border-radius:6px;background:repeating-linear-gradient(180deg,var(--wood-2) 0 31%,var(--wood) 31% 33.3%);box-shadow:inset 0 -14px 0 rgba(0,0,0,.18)}
.room .cabinet::after{content:"";position:absolute;left:42%;top:12%;width:16%;height:76%;background:repeating-linear-gradient(180deg,var(--glow) 0 4%,transparent 4% 33.3%);opacity:.7}
.room .window{right:26%;top:10%;width:20%;height:30%;border-radius:4px;background:linear-gradient(160deg,var(--glow),var(--wall-2));opacity:.9}
.room .sofa{left:-4%;bottom:8%;width:34%;height:22%;border-radius:40px 40px 12px 12px;background:linear-gradient(180deg,var(--sofa-1),var(--sofa-2))}
.room .lamp{left:26%;top:18%;width:160px;height:160px;border-radius:50%;background:radial-gradient(circle,var(--glow) 0%,transparent 65%)}
.room .plant{right:1%;bottom:14%;width:120px;height:240px;border-radius:60px 60px 20px 20px;background:radial-gradient(ellipse at 50% 30%,var(--leaf),transparent 70%)}
.room .table{left:40%;bottom:4%;width:26%;height:9%;border-radius:50%;background:radial-gradient(ellipse,var(--wood-2),var(--wood) 70%,transparent 72%)}
.glass{background:var(--glass);-webkit-backdrop-filter:blur(26px) saturate(150%);backdrop-filter:blur(26px) saturate(150%);border:1px solid var(--glass-edge);box-shadow:inset 0 1px 0 var(--glass-edge),0 24px 60px -20px var(--shadow)}
.card{background:var(--card);border:1px solid var(--glass-edge);border-radius:var(--r-md);box-shadow:inset 0 1px 0 var(--glass-edge);transition:transform .25s cubic-bezier(.2,.8,.2,1),background .25s}
.card.lift:hover{transform:translateY(-4px);background:var(--card-hi)}.card.solid-read{background:var(--solidcard)}
.app{position:relative;z-index:1;max-width:1180px;margin:0 auto;display:flex;flex-direction:column;gap:14px;padding:18px 16px 110px}
.bar{display:flex;align-items:center;gap:12px;padding:7px 8px;border-radius:var(--r-pill)}
.who{display:flex;align-items:center;gap:10px;font-weight:600;font-size:13px;white-space:nowrap}
.who b{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--solid);color:var(--solid-fg);font-size:11px;letter-spacing:.04em}
.mid{flex:1;min-width:0;display:flex;align-items:center;gap:8px;max-width:440px;margin:0 auto;padding:7px 14px;border-radius:var(--r-pill);background:var(--card);font-size:13px;color:var(--ink-2);overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.mid .orb{flex:none;width:14px;height:14px;border-radius:50%;background:radial-gradient(circle at 35% 35%,#fff,var(--me) 55%,#3f6532)}
.chip{font-size:12px;padding:6px 12px;border-radius:var(--r-pill);background:var(--card);white-space:nowrap;color:var(--ink-2)}
.stage{border-radius:var(--r-lg);padding:clamp(18px,3vw,30px);min-height:60vh}
.head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:12px;margin-bottom:20px}
h1{margin:0;font-size:clamp(24px,3.4vw,32px);font-weight:600;letter-spacing:-.025em}
.sub{margin:4px 0 0;color:var(--ink-2);max-width:70ch}
.tag{font-family:var(--f-num);font-size:11px;padding:7px 12px;border-radius:var(--r-pill);background:var(--solid);color:var(--solid-fg);white-space:nowrap}
.view{animation:unfrost .45s cubic-bezier(.2,.8,.2,1) both;display:flex;flex-direction:column;gap:14px}
@keyframes unfrost{from{filter:blur(14px);opacity:.25;transform:scale(.985)}to{filter:none;opacity:1;transform:none}}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.tile{padding:16px 18px;display:flex;flex-direction:column;gap:6px;min-width:0}
.tile .lbl{font-size:12px;color:var(--ink-2)}.tile .big{font-size:30px;font-weight:500}.tile .big small{font-size:16px;opacity:.5}
.tile.solid{background:var(--solid);color:var(--solid-fg);border-color:transparent}.tile.solid .lbl,.tile.solid .note{color:inherit;opacity:.75}
.note{font-size:12px;color:var(--ink-2)}
.pill{display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:600;padding:2px 8px;border-radius:var(--r-pill);width:fit-content;white-space:nowrap}
.pill.high{background:var(--bad-bg);color:var(--bad)}.pill.medium{background:var(--warn-bg);color:var(--warn)}.pill.low{background:var(--good-bg);color:var(--good)}.pill.flat{background:var(--card);color:var(--ink-2)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:14px}
.panel-card{padding:18px 20px;min-width:0}.panel-card h2{margin:0 0 8px;font-size:15px;font-weight:600}.panel-card p{margin:0 0 10px;max-width:72ch}
.row-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:12px}.row-head h2{margin:0}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:500;color:var(--ink-2);font-size:12px;padding:0 10px 10px;white-space:nowrap}
td{padding:9px 10px;border-top:1px solid var(--glass-edge);vertical-align:top}tbody tr:hover td{background:var(--card)}
td.n,th.n{text-align:right;white-space:nowrap}.scroll{overflow-x:auto}.scroll table{min-width:560px}
.heatwrap{overflow-x:auto}.heat .hx,.heat .hy{font:11.5px var(--f-ui);fill:var(--ink-2)}.heat .hv{font:600 11px var(--f-num);fill:var(--ink)}.heat .hv.hi{fill:#fff}
.heat .h0{fill:var(--ink-3);opacity:.08}
.ctl{display:flex;flex-wrap:wrap;gap:8px}
.ctl select,.ctl input{font:inherit;font-size:13px;color:var(--ink);background:var(--card-hi);border:1px solid var(--glass-edge);border-radius:var(--r-pill);padding:7px 12px}
.hint{font-size:11.5px;color:var(--ink-3);margin-top:10px}.mono{font-family:var(--f-num);font-size:12.5px}
.bars{display:flex;flex-direction:column;gap:6px}.bars .r{display:grid;grid-template-columns:minmax(110px,180px) 1fr 4em;gap:10px;align-items:center;font-size:13px}
.bars .t{height:12px;border-radius:6px;background:var(--card)}.bars .t i{display:block;height:100%;border-radius:6px;background:var(--me)}
ul.plain{margin:0;padding-left:18px;display:flex;flex-direction:column;gap:6px;max-width:72ch}
.dock{position:fixed;z-index:5;left:50%;transform:translateX(-50%);bottom:16px;display:flex;gap:4px;padding:6px;border-radius:var(--r-pill);max-width:calc(100vw - 24px);overflow-x:auto}
.dock button{font:inherit;font-size:13px;font-weight:500;color:var(--ink-2);background:transparent;border:0;padding:9px 15px;border-radius:var(--r-pill);cursor:pointer;transition:background .2s,color .2s;white-space:nowrap}
.dock button:hover{color:var(--ink)}.dock button[aria-current="page"]{background:var(--card-hi);color:var(--ink);box-shadow:0 4px 14px -6px var(--shadow)}
button:focus-visible,select:focus-visible,input:focus-visible{outline:2px solid var(--me);outline-offset:2px}
@media (prefers-reduced-motion:reduce){.view{animation:none}.card{transition:none}}
@media (max-width:860px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.bar .chip{display:none}}
@media (max-width:520px){.who span{display:none}.tile .big{font-size:24px}.dock button{padding:9px 11px;font-size:12.5px}}
"""

JS = """
const D = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const sev = s => `<span class="pill ${s}">${s}</span>`;
function overview() {
  const s = D.summary, types = Object.entries(s.by_type).sort((a, b) => b[1] - a[1]), peak = Math.max(1, ...types.map(t => t[1]));
  return `<div class="head"><div><h1>${esc(D.title)}</h1><p class="sub">Personal data found in ${s.files_with_pii} of ${s.files_scanned} files.
    Values are masked everywhere in this report. Confidence blends the structural check with nearby keywords and column headers.</p></div>
    <span class="tag">pii-scan ${esc(D.version)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Findings</span><span class="big num">${s.findings}</span><span class="note">${types.length} PII types</span></div>
    <div class="card lift tile"><span class="lbl">High severity</span><span class="big num">${s.by_severity.high}</span><span class="pill high">cards, SSNs, accounts, IDs</span></div>
    <div class="card lift tile"><span class="lbl">Files with PII</span><span class="big num">${s.files_with_pii}<small>/${s.files_scanned}</small></span><span class="pill flat">${s.files_skipped} skipped</span></div>
    <div class="card lift tile"><span class="lbl">Suppressed</span><span class="big num">${s.suppressed_inline + s.suppressed_baseline}</span><span class="note">${s.suppressed_inline} inline, ${s.suppressed_baseline} baseline</span></div>
  </div>
  <section class="card panel-card"><div class="row-head"><h2>Files by PII type</h2><span class="note">darker = more findings, hover a cell for the count</span></div>
    <div class="heatwrap">${D.heatmap}</div></section>
  <section class="card panel-card"><h2>Findings by type</h2><div class="bars">${types.map(([t, n]) =>
    `<div class="r"><span>${esc(t)}</span><span class="t"><i style="width:${(100 * n / peak).toFixed(1)}%"></i></span><span class="num">${n}</span></div>`).join("")}</div></section>`;
}
function findings() {
  const types = [...new Set(D.findings.map(f => f.detector))].sort();
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Masked values only: last 4 for cards and accounts, first and last characters for emails.</p></div>
    <span class="tag">${D.findings.length} rows</span></div>
  <section class="card panel-card solid-read"><div class="row-head"><div class="ctl">
    <select id="ft" aria-label="Filter by type"><option value="">All types</option>${types.map(t => `<option>${esc(t)}</option>`).join("")}</select>
    <select id="fs" aria-label="Filter by severity"><option value="">All severities</option><option>high</option><option>medium</option><option>low</option></select>
    <input id="fq" type="search" placeholder="Filter by file" aria-label="Filter by file"></div><span class="note" id="fc"></span></div>
    <div class="scroll"><table><thead><tr><th>Type</th><th>Severity</th><th>Masked value</th><th class="n">Confidence</th><th>Location</th><th>Why</th></tr></thead>
    <tbody id="fb"></tbody></table></div><p class="hint">Showing up to 500 rows; use the JSON or SARIF output for everything.</p></section>`;
}
function drawFindings() {
  const t = document.getElementById("ft").value, s = document.getElementById("fs").value, q = document.getElementById("fq").value.toLowerCase();
  const rows = D.findings.filter(f => (!t || f.detector === t) && (!s || f.severity === s) && (!q || f.location.toLowerCase().includes(q)));
  document.getElementById("fc").textContent = `${rows.length} match`;
  document.getElementById("fb").innerHTML = rows.slice(0, 500).map(f => `<tr><td>${esc(f.detector)}</td><td>${sev(f.severity)}</td>
    <td class="mono">${esc(f.masked)}</td><td class="n num">${f.confidence.toFixed(2)}</td><td>${esc(f.location)}</td><td class="note">${esc(f.reasons.join("; "))}</td></tr>`).join("");
}
function columns() {
  return `<div class="head"><div><h1>Column classification</h1><p class="sub">Each table column is classified from its header plus a sample of values. Share is the fraction of sampled values that validate as that type.</p></div>
    <span class="tag">${D.columns.length} columns</span></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>File</th><th>Sheet</th><th>Column</th><th>Class</th><th class="n">Share</th><th class="n">Sampled</th><th>Basis</th></tr></thead><tbody>
  ${D.columns.map(c => `<tr><td>${esc(c.file)}</td><td>${esc(c.sheet || "")}</td><td class="mono">${esc(c.column)}</td><td>${c.detector ? `<span class="pill high">${esc(c.detector)}</span>` : `<span class="pill flat">none</span>`}</td>
    <td class="n num">${(100 * c.share).toFixed(0)}%</td><td class="n num">${c.sampled}</td><td class="note">${esc(c.basis)}</td></tr>`).join("")}</tbody></table></div></section>`;
}
function inventory() {
  return `<div class="head"><div><h1>Data inventory</h1><p class="sub">Which personal data types each file holds, how many, and in which columns. A starting point for a record of processing, not a legal determination.</p></div></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>File</th><th>PII type</th><th class="n">Count</th><th>Severity</th><th>Columns</th></tr></thead><tbody>
  ${D.inventory.map(r => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td class="n num">${esc(r[3])}</td><td>${r[4] ? sev(r[4]) : ""}</td><td class="mono">${esc(r[6])}</td></tr>`).join("")}</tbody></table></div></section>`;
}
function about() {
  return `<div class="head"><div><h1>How to read this</h1><p class="sub">What the scanner can and cannot tell you.</p></div></div>
  <div class="grid2"><section class="card panel-card"><h2>Method</h2><ul class="plain">
    <li>Each detector has its own validator: Luhn plus issuer ranges for cards, SSA rules for SSNs, MOD 97 for IBANs, the 3-7-1 checksum for routing numbers.</li>
    <li>Confidence starts from the detector's base and moves with nearby keywords, column headers, column agreement and placeholder checks.</li>
    <li>Names, birth dates, passport, license and member numbers are reported only with a label or header nearby.</li></ul></section>
  <section class="card panel-card"><h2>Limits</h2><ul class="plain">
    <li>Names and addresses are heuristics. It is US-centric beyond IBANs and cards.</li>
    <li>No OCR and no image scanning. Scanned PDFs without a text layer are invisible.</li>
    <li>Not legal or compliance advice. It can help with GDPR or CCPA data mapping as general information only.</li></ul></section></div>`;
}
const VIEWS = {overview, findings, columns, inventory, about};
function show(name, keep) {
  const cur = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[cur]()}</div>`;
  if (cur === "findings") { ["ft", "fs", "fq"].forEach(id => document.getElementById(id).addEventListener("input", drawFindings)); drawFindings(); }
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === cur ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keep) { try { history.replaceState(null, "", "#" + cur) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
"""


def render(result: ScanResult, summary: dict, inventory: list[list[str]], title: str) -> str:
    data = {
        "title": title, "version": __version__, "summary": summary, "heatmap": heatmap_svg(result), "inventory": inventory,
        "findings": [{"detector": f.detector, "severity": f.severity, "confidence": f.confidence, "masked": f.masked,
                      "location": f.location(), "reasons": f.reasons} for f in result.findings],
        "columns": [c.to_dict() for c in result.columns],
        "rules": {d.id: BY_ID[d.id].name for d in DETECTORS},
    }
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/").replace("<!--", "<\\!--")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title><style>{CSS}</style></head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="window"></i><i class="cabinet"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass"><div class="who"><b>PII</b><span>Data discovery</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span>{summary["findings"]} findings, values masked</div>
    <span class="chip">offline scan, nothing left this machine</span></header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button><button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="columns">Columns</button><button type="button" data-view="inventory">Inventory</button>
  <button type="button" data-view="about">About</button>
</nav>
<script type="application/json" id="data">{blob}</script>
<script>{JS}</script>
</body></html>
"""
