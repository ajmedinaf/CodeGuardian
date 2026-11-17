"""Offline HTML report for validated CodeGuardian review results."""

from collections import Counter
from html import escape
from pathlib import Path


def _safe(value: object) -> str:
    return escape(str(value or ""), quote=True)


def _card(suggestion: dict, index: int) -> str:
    severity = str(suggestion.get("severity", "INFO")).upper()
    source = str(suggestion.get("source", "sonarqube")).lower()
    file_path = _safe(suggestion.get("file", ""))
    line = _safe(suggestion.get("line", ""))
    problem = _safe(suggestion.get("problem", ""))
    solution = _safe(suggestion.get("solution", ""))
    before = _safe(suggestion.get("original_code", ""))
    after = _safe(suggestion.get("proposed_code", ""))
    sonar_key = _safe(suggestion.get("sonar_key", ""))
    status = _safe(suggestion.get("validation_status", "validated") or "validated")
    complexity = ""
    if suggestion.get("original_complexity") or suggestion.get("proposed_complexity"):
        complexity = (
            '<div class="complexity">'
            f'<span>Actual: {_safe(suggestion.get("original_complexity"))}</span>'
            f'<span>Propuesta: {_safe(suggestion.get("proposed_complexity"))}</span>'
            '</div>'
        )
    return (
        f'<article class="finding" data-severity="{_safe(severity)}" data-source="{_safe(source)}">'
        '<div class="finding-top">'
        f'<span class="finding-number">{index:02d}</span>'
        f'<span class="severity">{_safe(severity)}</span>'
        f'<span class="source">{_safe(source)}</span>'
        f'<span class="status">{status}</span>'
        '</div>'
        f'<h3>{file_path}<span class="line">:{line}</span></h3>'
        f'<div class="sonar-key">{sonar_key}</div>'
        f'<p class="problem">{problem}</p>'
        f'<p class="solution">{solution}</p>'
        f'{complexity}'
        '<details><summary>Examinar código original y propuesta</summary>'
        '<div class="code-grid">'
        '<section><h4>01 / Original</h4>'
        f'<pre class="before"><code>{before}</code></pre></section>'
        '<section><h4>02 / Propuesta</h4>'
        f'<pre class="after"><code>{after}</code></pre></section>'
        '</div></details></article>'
    )


_PAGE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>CodeGuardian | Informe técnico</title>
<style>
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:#0a0e16;color:#ebeff7;font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}
body:before{content:"";display:block;position:absolute;inset:0 0 auto;height:520px;z-index:-1;background:radial-gradient(ellipse at 70% 0%,#13425e66,transparent 55%),radial-gradient(ellipse at 10% 0%,#32356744,transparent 60%)}
.wrap{max-width:1220px;margin:auto;padding:36px 34px 90px}.nav{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #263044;padding-bottom:24px;gap:16px}
.brand{font-size:22px;letter-spacing:-.8px;font-weight:800}.brand b{color:#7de1db}.eyebrow{letter-spacing:2px;text-transform:uppercase;color:#93a3bf;font-size:11px;font-weight:700}
.doc-type{border:1px solid #35435b;color:#b6c8df;border-radius:99px;padding:5px 14px;font-size:12px}
.hero{padding:64px 0 35px;display:grid;grid-template-columns:1.8fr 1fr;gap:30px;align-items:end}
h1{font-size:clamp(34px,5vw,64px);line-height:1.07;letter-spacing:-2.8px;margin:15px 0 20px;max-width:800px}
h1 em{color:#7de1db;font-style:normal}.lead{color:#aab7cd;max-width:670px}
.meta{border:1px solid #293348;background:#111927a8;padding:24px;border-radius:18px}
.meta dl{margin:0;display:grid;gap:12px}.meta div{display:grid;grid-template-columns:90px 1fr;gap:10px}
.meta dt{color:#8191aa}.meta dd{margin:0;overflow-wrap:anywhere;font-family:Consolas,monospace;font-size:12px;color:#dbe7f8}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin:24px 0 45px}
.stat{background:#121c2b;border:1px solid #2b3950;border-radius:16px;padding:22px}
.stat strong{display:block;font-weight:700;font-size:36px;line-height:1.2;letter-spacing:-2px;color:#e9f5ff}
.stat span{font-size:12px;color:#96a9c1;letter-spacing:.6px}
.workflow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:0 0 55px}.workflow span{border:1px solid #304159;border-radius:8px;padding:8px 12px;background:#152238;color:#bed0e2;font-size:12px}
.workflow i{color:#62d9d5;font-style:normal}
.heading{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:24px}
h2{margin:0;font-size:28px;letter-spacing:-1px}.filters{display:flex;gap:8px;flex-wrap:wrap}
.filters button{border:1px solid #33445f;background:#111a29;color:#b4c4db;border-radius:8px;padding:8px 13px;cursor:pointer;font:inherit;font-size:12px}
.filters button.active,.filters button:hover{background:#193744;border-color:#55baba;color:#a9ffed}
.findings{display:grid;gap:16px}.finding{border:1px solid #2b3a51;border-radius:16px;background:#121a28;padding:27px;min-width:0}
.finding[hidden]{display:none}.finding-top{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.finding-number{color:#7b8eaa;font-family:monospace;margin-right:3px}
.severity,.source,.status{border:1px solid #3b5069;color:#ccd9ec;border-radius:5px;font:600 10px/1.5 ui-monospace,monospace;letter-spacing:.6px;padding:3px 8px}
.severity{border-color:#88614b;color:#f4b98e}.source{border-color:#3e6979;color:#9edbe5}
.status{margin-left:auto;border-color:#365c53;color:#8dd5b1}
h3{font:600 18px/1.4 Consolas,monospace;overflow-wrap:anywhere;margin:16px 0 2px;letter-spacing:-.3px}
.line{color:#60c5b9}.sonar-key{font:11px Consolas,monospace;color:#8292aa;overflow-wrap:anywhere}
.problem{white-space:pre-wrap;color:#dfebf9;margin:20px 0 8px}.solution{white-space:pre-wrap;color:#9ad9c7;margin:0 0 15px}
.complexity{display:flex;gap:12px;flex-wrap:wrap;padding:11px;border-radius:8px;background:#0d2830;color:#b6e3df;font-size:12px;margin-bottom:15px}
details{margin-top:14px;border-top:1px solid #2b3850;padding-top:14px}
summary{color:#9dd7e6;font-size:13px;cursor:pointer;font-weight:700;user-select:none}
.code-grid{display:grid;grid-template-columns:1fr 1fr;gap:15px;margin-top:18px;min-width:0}
h4{font-size:11px;letter-spacing:1.6px;color:#a9b7c9;text-transform:uppercase;margin:0 0 8px}
pre{background:#0a121f;border-radius:9px;padding:16px;margin:0;font:12px/1.65 Consolas,Menlo,monospace;overflow:auto;max-height:500px;min-height:80px;tab-size:4}
pre.before{border:1px solid #644b4a;color:#e1c1be}pre.after{border:1px solid #2c645d;color:#b0e1d4}
.empty{border:1px dashed #41516b;border-radius:16px;padding:36px;color:#aab8cd}
footer{border-top:1px solid #2e3a50;margin-top:46px;padding-top:22px;color:#8494ae;font-size:12px}
@media(max-width:840px){.hero{grid-template-columns:1fr}.stats{grid-template-columns:1fr 1fr}.code-grid{grid-template-columns:1fr}}
@media(max-width:540px){.wrap{padding:20px 16px 50px}.stats{grid-template-columns:1fr 1fr}.stat{padding:14px}.stat strong{font-size:27px}.meta div{grid-template-columns:1fr}.hero{padding-top:35px}h1{letter-spacing:-1.2px}}
</style>
</head>
<body><div class="wrap">
<header class="nav"><div class="brand">CODE<b>GUARDIAN</b></div><span class="doc-type">TECHNICAL REVIEW REPORT</span></header>
<main>
<div class="hero"><div><div class="eyebrow">Análisis estático + revisión asistida por IA</div>
<h1>Calidad de código,<br><em>con evidencia.</em></h1>
<p class="lead">Resultado de propuestas revisadas contra el código fuente. Cada modificación debe evaluarse y aprobarse por una persona antes de incorporarla al repositorio.</p>
</div><aside class="meta"><dl>__METADATA__</dl></aside></div>
<section class="stats" aria-label="Resumen de análisis">__STATS__</section>
<div class="workflow"><span>01 SonarQube</span><i>→</i><span>02 Contexto</span><i>→</i><span>03 Modelo LLM</span><i>→</i><span>04 Validación</span><i>→</i><span>05 Revisión humana</span></div>
<section><div class="heading"><h2>Sugerencias verificables</h2>
<div class="filters" aria-label="Filtrar propuestas">
<button type="button" data-filter="all" class="active">Todas</button>
<button type="button" data-filter="sonarqube">SonarQube</button>
<button type="button" data-filter="optimization">Optimización</button>
</div></div>
<div class="findings">__CARDS__</div></section>
</main>
<footer>CodeGuardian · Informe generado localmente · Las comprobaciones de aplicabilidad y sintaxis no garantizan equivalencia funcional.</footer>
</div>
<script>
const buttons=document.querySelectorAll('[data-filter]');
const cards=document.querySelectorAll('.finding');
buttons.forEach(button=>button.addEventListener('click',()=>{
  const selected=button.dataset.filter;
  buttons.forEach(item=>item.classList.toggle('active',item===button));
  cards.forEach(card=>{card.hidden=selected!=='all'&&card.dataset.source!==selected;});
}));
</script>
</body></html>
"""


def render_html_report(data: dict) -> str:
    suggestions = data.get("suggestions") or []
    if not isinstance(suggestions, list):
        raise ValueError("Expected a list of suggestions in CodeGuardian results")
    sources = Counter(str(item.get("source", "sonarqube")).lower() for item in suggestions)
    sev = Counter(str(item.get("severity", "")).upper() for item in suggestions)
    metadata = (
        ("Repositorio", data.get("repository")),
        ("Proyecto", data.get("project_key")),
        ("Commit", str(data.get("head_commit") or "")[:12] or "Sin identificar"),
        ("Generado", data.get("generated_at")),
    )
    metadata_html = "".join(
        f'<div><dt>{_safe(key)}</dt><dd>{_safe(value)}</dd></div>'
        for key, value in metadata
    )
    stats = (
        (len(suggestions), "Propuestas validadas"),
        (sum(sev.get(key, 0) for key in ("BLOCKER", "CRITICAL", "HIGH")), "Prioridad alta"),
        (sources.get("sonarqube", 0), "SonarQube"),
        (sources.get("optimization", 0) + sources.get("performance", 0), "Optimización"),
    )
    stats_html = "".join(
        f'<div class="stat"><strong>{value}</strong><span>{_safe(label)}</span></div>'
        for value, label in stats
    )
    cards = "".join(_card(item, index) for index, item in enumerate(suggestions, 1))
    if not cards:
        cards = '<div class="empty">No hay propuestas validadas para este análisis.</div>'
    return (
        _PAGE.replace("__METADATA__", metadata_html)
        .replace("__STATS__", stats_html)
        .replace("__CARDS__", cards)
    )


def write_html_report(path: str | Path, data: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html_report(data), encoding="utf-8")
