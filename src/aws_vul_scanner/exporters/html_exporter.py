from __future__ import annotations

from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from aws_vul_scanner.models import ScanResult

TEMPLATE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "templates"

FALLBACK_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS Vulnerability Scan Report - {{ result.scan_id[:8] }}</title>
<style>
  :root{--critical:#dc2626;--high:#ea580c;--medium:#ca8a04;--low:#2563eb;--info:#6b7280}
  *{margin:0;padding:0;box-sizing:border-box}
  body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#1e293b;line-height:1.6}
  .container{max-width:1200px;margin:0 auto;padding:2rem}
  h1{font-size:1.8rem;margin-bottom:.5rem}
  h2{font-size:1.4rem;margin:2rem 0 1rem;border-bottom:2px solid #e2e8f0;padding-bottom:.5rem}
  h3{font-size:1.1rem;margin:1.5rem 0 .5rem}
  .meta{color:#64748b;margin-bottom:2rem}
  .summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin:1rem 0}
  .card{background:#fff;border-radius:8px;padding:1.5rem;box-shadow:0 1px 3px rgba(0,0,0,.1)}
  .card h4{font-size:.85rem;color:#64748b;text-transform:uppercase;letter-spacing:.05em}
  .card .value{font-size:2rem;font-weight:700;margin-top:.25rem}
  .severity-CRITICAL{color:var(--critical)}.severity-HIGH{color:var(--high)}
  .severity-MEDIUM{color:var(--medium)}.severity-LOW{color:var(--low)}.severity-INFO{color:var(--info)}
  .badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.75rem;font-weight:600;color:#fff}
  .badge-CRITICAL{background:var(--critical)}.badge-HIGH{background:var(--high)}
  .badge-MEDIUM{background:var(--medium)}.badge-LOW{background:var(--low)}.badge-INFO{background:var(--info)}
  table{width:100%;border-collapse:collapse;margin:1rem 0}
  th,td{text-align:left;padding:.75rem 1rem;border-bottom:1px solid #e2e8f0}
  th{background:#f1f5f9;font-size:.85rem;text-transform:uppercase;letter-spacing:.05em}
  tr:hover{background:#f8fafc}
  .finding{background:#fff;border-radius:8px;padding:1.5rem;margin:1rem 0;box-shadow:0 1px 3px rgba(0,0,0,.1);border-left:4px solid #e2e8f0}
  .finding-CRITICAL{border-left-color:var(--critical)}.finding-HIGH{border-left-color:var(--high)}
  .finding-MEDIUM{border-left-color:var(--medium)}.finding-LOW{border-left-color:var(--low)}
  .chain{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:1.5rem;margin:1rem 0}
  .step{padding:.5rem 0 .5rem 1.5rem;border-left:2px solid #f59e0b;margin:.25rem 0}
  code{background:#f1f5f9;padding:2px 6px;border-radius:4px;font-size:.85em}
  .bar{height:24px;border-radius:4px;display:flex;overflow:hidden;margin:.5rem 0}
  .bar span{display:block;height:100%}
</style>
</head>
<body>
<div class="container">
<h1>AWS Vulnerability Scan Report</h1>
<div class="meta">
  Scan ID: <code>{{ result.scan_id }}</code> |
  Mode: {{ result.mode }} |
  Started: {{ result.started_at }} |
  Status: {{ result.status }}
</div>

<div class="summary-grid">
  <div class="card"><h4>Total Resources</h4><div class="value">{{ result.resources | length }}</div></div>
  <div class="card"><h4>Total Findings</h4><div class="value">{{ result.findings | length }}</div></div>
  <div class="card"><h4>Attack Chains</h4><div class="value">{{ result.attack_chains | length }}</div></div>
  <div class="card"><h4>Accounts Scanned</h4><div class="value">{{ result.accounts | length }}</div></div>
</div>

{% if severity_counts %}
<h2>Severity Distribution</h2>
<div class="bar">
  {% for sev, count in severity_counts.items() %}
  {% if count > 0 %}
  <span class="badge-{{ sev }}" style="width:{{ (count / total_findings * 100) | round(1) }}%" title="{{ sev }}: {{ count }}"></span>
  {% endif %}
  {% endfor %}
</div>
<div class="summary-grid">
  {% for sev, count in severity_counts.items() %}
  <div class="card"><h4>{{ sev }}</h4><div class="value severity-{{ sev }}">{{ count }}</div></div>
  {% endfor %}
</div>
{% endif %}

{% if result.attack_chains %}
<h2>Attack Chains</h2>
{% for chain in result.attack_chains %}
<div class="chain">
  <h3><span class="badge badge-{{ chain.severity.value }}">{{ chain.severity.value }}</span> {{ chain.title }}</h3>
  <p>
    {% if chain.source == "deterministic" %}<span class="badge" style="background:#065f46;color:#fff">PROVEN · graph</span>{% else %}<span class="badge" style="background:#7c3aed;color:#fff">LLM</span>{% endif %}
    {% if chain.objective %}<span class="badge" style="background:#334155;color:#fff">{{ chain.objective | replace("_", " ") }}</span>{% endif %}
    <span class="badge" style="background:#475569;color:#fff">confidence {{ (chain.confidence * 100) | round | int }}%</span>
    {% if chain.entry_point %}<span class="badge" style="background:#b45309;color:#fff">entry: {{ chain.entry_point }}</span>{% endif %}
  </p>
  <p>{{ chain.description }}</p>
  {% if chain.mitre_techniques %}<p><strong>MITRE ATT&CK:</strong> {{ chain.mitre_techniques | join(', ') }}</p>{% endif %}
  {% for step in chain.steps %}
  <div class="step"><strong>Step {{ step.order }}:</strong> [{{ step.service }}] {{ step.description }}{% if step.technique %} <em>({{ step.technique }}{% if step.mitre %} · {{ step.mitre }}{% endif %})</em>{% endif %} <code>{{ step.resource_id }}</code></div>
  {% endfor %}
  {% if chain.blast_radius %}<p><strong>Blast radius:</strong> {{ chain.blast_radius | join('; ') }}</p>{% endif %}
  {% if chain.mitigation %}<p><strong>Mitigation:</strong> {{ chain.mitigation }}</p>{% endif %}
</div>
{% endfor %}
{% endif %}

<h2>Findings by Service</h2>
{% for service, findings in findings_by_service.items() %}
<h3>{{ service }} ({{ findings | length }})</h3>
{% for f in findings %}
<div class="finding finding-{{ f.severity.value }}">
  <span class="badge badge-{{ f.severity.value }}">{{ f.severity.value }}</span>
  <strong>{{ f.title }}</strong><br>
  <code>{{ f.resource_id }}</code> ({{ f.region }})<br>
  <p>{{ f.description }}</p>
  {% if f.standards %}<p><strong>Standards:</strong> {{ f.standards | join(', ') }}</p>{% endif %}
  {% if f.recommendation %}<p><strong>Recommendation:</strong> {{ f.recommendation }}</p>{% endif %}
  {% if f.attack_vector %}<p><strong>Attack Vector:</strong> {{ f.attack_vector }}</p>{% endif %}
</div>
{% endfor %}
{% endfor %}

<h2>Resource Inventory</h2>
<table>
<thead><tr><th>Service</th><th>Type</th><th>ID</th><th>Name</th><th>Region</th><th>Account</th></tr></thead>
<tbody>
{% for r in result.resources %}
<tr><td>{{ r.service }}</td><td>{{ r.resource_type }}</td><td><code>{{ r.resource_id }}</code></td><td>{{ r.resource_name }}</td><td>{{ r.region }}</td><td>{{ r.account_id }}</td></tr>
{% endfor %}
</tbody>
</table>

</div>
</body>
</html>"""


def export_html(result: ScanResult, output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    severity_counts = Counter(f.severity.value for f in result.findings)
    ordered = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        ordered[sev] = severity_counts.get(sev, 0)

    findings_by_service: dict[str, list] = {}
    for f in sorted(result.findings, key=lambda x: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(x.severity.value, 5))):
        findings_by_service.setdefault(f.service, []).append(f)

    total_findings = len(result.findings) or 1

    try:
        env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html.j2")
    except Exception:
        env = Environment(autoescape=select_autoescape(["html"]))
        template = env.from_string(FALLBACK_TEMPLATE)

    html = template.render(
        result=result,
        severity_counts=ordered,
        total_findings=total_findings,
        findings_by_service=findings_by_service,
    )

    with open(output_path, "w", encoding="utf-8") as fp:
        fp.write(html)

    return output_path


def export_html_string(result: ScanResult) -> str:
    severity_counts = Counter(f.severity.value for f in result.findings)
    ordered = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        ordered[sev] = severity_counts.get(sev, 0)

    findings_by_service: dict[str, list] = {}
    for f in result.findings:
        findings_by_service.setdefault(f.service, []).append(f)

    total_findings = len(result.findings) or 1

    try:
        env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html.j2")
    except Exception:
        env = Environment(autoescape=select_autoescape(["html"]))
        template = env.from_string(FALLBACK_TEMPLATE)

    return template.render(
        result=result,
        severity_counts=ordered,
        total_findings=total_findings,
        findings_by_service=findings_by_service,
    )
