"""Report rendering: JSON, Markdown, and self-contained HTML."""
from __future__ import annotations

import hashlib
import html as html_lib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .config import MODEL_CHAIN, get_base_url
from .findings import _merge_findings
from .llm import active_model, models_used
from .schemas import Coverage, FinalReport, ScanSummary, VerifiedFinding
from .utils import _merge_unique_strings, redact_secrets, utc_now

if TYPE_CHECKING:
    from .nodes import AgentState


# ------------------------------- Report Generation ----------------------------

_SEVERITY_COLORS = {
    "CRITICAL": "#b3121b",
    "HIGH": "#d9480f",
    "MEDIUM": "#b7791f",
    "LOW": "#2b6cb0",
    "INFO": "#4a5568",
}


def render_html_report(report: FinalReport) -> str:
    """Standalone, self-contained HTML report with evidence and remediation per finding."""
    esc = html_lib.escape
    meta = report.scan_metadata
    s = report.summary

    severity_cards = "".join(
        f'<div class="count" style="border-color:{_SEVERITY_COLORS[name]}">'
        f'<span class="num">{getattr(s, name.lower())}</span>'
        f'<span class="label">{name}</span></div>'
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )

    toc = "".join(
        f'<li><a href="#{esc(f.id)}" style="color:{_SEVERITY_COLORS.get(f.severity, "#333")}">'
        f'<strong>{esc(f.id)}</strong> — {esc(f.title)} '
        f'<span class="pill" style="background:{_SEVERITY_COLORS.get(f.severity, "#333")}">'
        f'{esc(f.severity)}</span></a></li>'
        for f in report.verified_findings
    ) or "<li>No verified findings.</li>"

    sections: list[str] = []
    for f in report.verified_findings:
        color = _SEVERITY_COLORS.get(f.severity, "#333")
        refs = ""
        if f.references:
            refs = "<ul>" + "".join(f'<li>{esc(str(r))}</li>' for r in f.references) + "</ul>"
        cwe = f'<tr><th>CWE / category</th><td>{esc(f.cwe or f.category)}</td></tr>'
        sections.append(f"""
<section class="finding" id="{esc(f.id)}">
  <div class="finding-head" style="border-left:8px solid {color}">
    <div>
      <h2>{esc(f.id)} — {esc(f.title)}</h2>
      <p class="loc">{esc(f.file)}:{f.line_start}-{f.line_end}</p>
    </div>
    <div class="badges">
      <span class="pill" style="background:{color}">{esc(f.severity)}</span>
      <span class="pill outline">Confidence: {esc(f.confidence)}</span>
      <span class="pill outline">{esc(f.status)}</span>
    </div>
  </div>
  <table class="meta">
    <tr><th>File</th><td><code>{esc(f.file)}</code></td></tr>
    <tr><th>Lines</th><td>{f.line_start}–{f.line_end}</td></tr>
    {cwe}
  </table>
  <h3>Evidence</h3>
  <pre class="evidence"><code>{esc(f.evidence)}</code></pre>
  <h3>What the code does / why it is risky</h3>
  <p>{esc(f.description)}</p>
  <h3>Security impact</h3>
  <p>{esc(f.impact)}</p>
  <h3>Attack scenario (defensive)</h3>
  <p>{esc(f.attack_scenario)}</p>
  <h3>Verification</h3>
  <p>{esc(f.verification_notes or "Verified against the cited source lines.")}</p>
  <div class="fix">
    <h3>How to fix it</h3>
    <p>{esc(f.recommendation)}</p>
  </div>
  {f"<h3>References</h3>{refs}" if refs else ""}
</section>""")

    limitations = "".join(f"<li>{esc(n)}</li>" for n in report.coverage.areas_not_fully_reviewed) \
        or "<li>None recorded.</li>"
    areas = "".join(f"<li>{esc(a)}</li>" for a in report.coverage.areas_reviewed) \
        or "<li>None recorded.</li>"
    notes = "".join(f"<li>{esc(n)}</li>" for n in report.coverage.notes)

    if report.unverified_findings:
        unverified_items = "".join(
            f'<li><strong>{esc(f.id)}</strong> — {esc(f.title)} '
            f'<code>{esc(f.file)}:{f.line_start}</code> '
            f'<span class="pill outline">{esc(f.severity)}</span></li>'
            for f in report.unverified_findings
        )
        unverified_block = (
            '<div class="box unverified"><h2>Unverified findings (manual review required)</h2>'
            f'<p>{len(report.unverified_findings)} candidate(s) could not be verified because the '
            'verification model was unavailable. They are not included in the summary counts.</p>'
            f'<ul>{unverified_items}</ul></div>'
        )
    else:
        unverified_block = ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Report — {esc(str(meta.get('repository', 'repository')))}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         background: #f6f7f9; color: #1a202c; line-height: 1.55; }}
  main {{ max-width: 1000px; margin: 0 auto; padding: 32px 20px 64px; }}
  header.hero {{ background: #101828; color: #fff; padding: 28px 32px; border-radius: 14px; }}
  header.hero h1 {{ margin: 0 0 6px; font-size: 1.7rem; }}
  header.hero p {{ margin: 2px 0; color: #cbd5e1; font-size: .92rem; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 22px 0; }}
  .count {{ background: #fff; border-top: 6px solid #333; border-radius: 10px; padding: 12px 18px;
            min-width: 104px; box-shadow: 0 1px 2px rgba(0,0,0,.07); }}
  .count .num {{ display: block; font-size: 1.9rem; font-weight: 700; }}
  .count .label {{ font-size: .72rem; letter-spacing: .08em; color: #4a5568; }}
  .risk {{ font-size: 1.05rem; font-weight: 700; }}
  nav.toc {{ background: #fff; border-radius: 12px; padding: 16px 20px; margin-bottom: 24px;
             box-shadow: 0 1px 2px rgba(0,0,0,.07); }}
  nav.toc h2 {{ margin: 0 0 8px; font-size: 1rem; }}
  nav.toc ol {{ margin: 0; padding-left: 20px; }}
  nav.toc li {{ margin: 4px 0; }}
  a {{ text-decoration: none; }}
  .finding {{ background: #fff; border-radius: 12px; padding: 22px 24px; margin: 22px 0;
              box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
  .finding-head {{ display: flex; justify-content: space-between; gap: 16px; align-items: flex-start;
                   padding-left: 14px; margin-bottom: 10px; }}
  .finding-head h2 {{ margin: 0; font-size: 1.18rem; }}
  .loc {{ margin: 4px 0 0; color: #4a5568; font-family: Consolas, monospace; font-size: .86rem; }}
  .badges {{ display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }}
  .pill {{ color: #fff; border-radius: 999px; padding: 3px 10px; font-size: .72rem; font-weight: 700;
           white-space: nowrap; }}
  .pill.outline {{ background: #edf2f7; color: #2d3748; }}
  h3 {{ font-size: .98rem; margin: 18px 0 6px; color: #101828; }}
  p {{ margin: 4px 0 0; }}
  pre.evidence {{ background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px;
                  overflow-x: auto; font-size: .84rem; }}
  table.meta {{ border-collapse: collapse; width: 100%; margin: 6px 0 4px; font-size: .9rem; }}
  table.meta th, table.meta td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #e2e8f0; }}
  table.meta th {{ width: 150px; color: #4a5568; font-weight: 600; }}
  .fix {{ background: #f0fff4; border: 1px solid #c6f6d5; border-radius: 8px; padding: 4px 16px 12px;
          margin-top: 14px; }}
  .fix h3 {{ color: #22543d; }}
  .box {{ background: #fff; border-radius: 12px; padding: 18px 22px; margin: 22px 0;
          box-shadow: 0 1px 2px rgba(0,0,0,.07); }}
  .unverified {{ border-left: 6px solid #b7791f; }}
  footer {{ margin-top: 36px; color: #4a5568; font-size: .85rem; border-top: 1px solid #e2e8f0;
            padding-top: 14px; }}
</style>
</head>
<body>
<main>
  <header class="hero">
    <h1>Autonomous Security Review Report</h1>
    <p><strong>{esc(str(meta.get('repository', '')))}</strong> · {esc(str(meta.get('source_type', '')))}</p>
    <p>Model: {esc(str(meta.get('model', '')))} · Generated: {esc(str(meta.get('scan_completed_at', '')))}</p>
    <p>Files reviewed: {meta.get('files_reviewed', 0)}/{meta.get('files_discovered', 0)} ·
       Steps: {meta.get('steps_completed', 0)} · Tokens: {meta.get('total_tokens', 0)}</p>
  </header>

  <div class="cards">
    <div class="count" style="border-color:#101828">
      <span class="num">{s.total_findings}</span><span class="label">FINDINGS</span>
    </div>
    {severity_cards}
  </div>
  <p class="risk">Overall risk: <span style="color:{_SEVERITY_COLORS.get(s.overall_risk, '#333')}">
    {esc(s.overall_risk)}</span> · Merge gate: {esc(str(meta.get('merge_status', 'not_requested')))}</p>

  <nav class="toc">
    <h2>Findings</h2>
    <ol>{toc}</ol>
  </nav>

  {''.join(sections) if sections else '<div class="box"><p>No verified findings were logged.</p></div>'}

  {unverified_block}

  <div class="box">
    <h2>Review coverage</h2>
    <h3>Areas reviewed</h3><ul>{areas}</ul>
    <h3>Areas not fully reviewed</h3><ul>{limitations}</ul>
    <h3>Notes</h3><ul>{notes}</ul>
  </div>

  <footer>
    <p>{esc(report.disclaimer)}</p>
    <p>Candidate findings rejected during verification: {report.unverified_or_rejected_count}.
       AI findings are potential issues and require human validation.</p>
  </footer>
</main>
</body>
</html>
"""


def build_and_write_reports(state: AgentState, output_dir: Path) -> tuple[Path, Path, Path, dict[str, Any]]:
    # Final safety net: merge semantic duplicates and drop recon notes so the
    # report counts never depend on how the model happened to phrase a title.
    findings = _merge_findings(state["verified_findings"], [])
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (
        severity_order.get(str(f.get("severity", "")).upper(), 9),
        str(f.get("file", "")),
        int(f.get("line_start", 0) or 0),
    ))

    # Mask any secret-shaped text the model may have echoed before it reaches disk.
    safe_all: list[dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        for key in ("evidence", "description", "impact", "attack_scenario",
                    "recommendation", "verification_notes"):
            if isinstance(item.get(key), str):
                item[key] = redact_secrets(item[key])
        safe_all.append(item)

    verified_findings = [
        f for f in safe_all if str(f.get("status", "VERIFIED")).upper() != "UNVERIFIED"
    ]
    unverified_findings = [
        f for f in safe_all if str(f.get("status", "")).upper() == "UNVERIFIED"
    ]

    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    counts = {
        s.lower(): sum(1 for f in verified_findings if f.get("severity") == s)
        for s in severities
    }

    if counts["critical"]:
        overall_risk = "CRITICAL"
    elif counts["high"]:
        overall_risk = "HIGH"
    elif counts["medium"]:
        overall_risk = "MEDIUM"
    elif counts["low"]:
        overall_risk = "LOW"
    elif counts["info"]:
        overall_risk = "INFO"
    else:
        overall_risk = "NONE"

    limitations = list(state["limitations"])
    unread = max(0, len(state["inventory"]) - len(state["read_files"]))
    if unread:
        limitations.append(f"{len(state['read_files'])}/{len(state['inventory'])} files read; {unread} unread.")
    else:
        # Coverage is complete: stale per-chunk failure notes from earlier runs
        # would contradict the 100% coverage figure shown in the report.
        stale_coverage = re.compile(
            r"coverage chunk .*failed|unread file\(s\) were not scheduled|"
            r"could not be read after two coverage|files read; \d+ unread",
            re.IGNORECASE,
        )
        limitations = [l for l in limitations if not stale_coverage.search(str(l))]
    if state["rejected_count"]:
        limitations.append(f"{state['rejected_count']} candidate finding(s) rejected during verification pass.")
    # Collapse per-run reconnaissance counters into one stable statement; counts
    # from earlier runs must not accumulate into a misleading total.
    recon_present = any("reconnaissance observation" in str(l) for l in limitations)
    limitations = [l for l in limitations if "reconnaissance observation" not in str(l)]
    if recon_present:
        limitations.append(
            "Reconnaissance observations (entry points, controller advice) are never "
            "reported as vulnerabilities."
        )
    limitations = _merge_unique_strings(limitations, [], limit=50)

    summary = ScanSummary(total_findings=len(verified_findings), overall_risk=overall_risk, **counts)
    reviewed_areas = [
        f"{step.get('step_id', '?')} ({step.get('step_type', '?')}): {step.get('objective', '')}"
        for step in state["completed_steps"]
    ]
    coverage = Coverage(
        areas_reviewed=reviewed_areas,
        areas_not_fully_reviewed=list(limitations),
        notes=[f"{len(state['read_files'])} distinct file(s) actually read via tools."],
    )

    report = FinalReport(
        scan_metadata={
            "repository": state["repository"],
            "source_type": state["source_type"],
            "branch": state.get("branch"),
            "commit_sha": state.get("commit_sha"),
            "pr_number": state.get("pr_number"),
            "model": active_model(),
            "models_used": models_used(),
            "provider_chain": [f"{ref.provider}/{ref.model}" for ref in MODEL_CHAIN],
            "provider_base_url": get_base_url(),
            "scan_started_at": state["started_at"],
            "scan_completed_at": utc_now(),
            "files_discovered": len(state["inventory"]),
            "files_reviewed": len(state["read_files"]),
            "steps_completed": len(state["completed_steps"]),
            "total_tokens": state["total_tokens"],
            "merge_status": state.get("merge_status", "not_requested"),
            "review_limitations": limitations,
        },
        summary=summary,
        verified_findings=[VerifiedFinding.model_validate(f) for f in verified_findings],
        unverified_findings=[VerifiedFinding.model_validate(f) for f in unverified_findings],
        unverified_or_rejected_count=state["rejected_count"] + len(unverified_findings),
        coverage=coverage,
        disclaimer="Verified AI-assisted security review; human sign-off required before merging changes.",
    )
    report_dict = report.model_dump()

    output_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(state["repository"].encode("utf-8")).hexdigest()[:10]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"agent_findings_{digest}_{stamp}.json"
    md_path = output_dir / f"agent_report_{digest}_{stamp}.md"
    html_path = output_dir / f"agent_report_{digest}_{stamp}.html"

    json_path.write_text(json.dumps(report_dict, indent=2, ensure_ascii=False), encoding="utf-8")

    md_lines = [
        "# Autonomous Security Agent Report",
        "",
        f"- **Repository:** {report.scan_metadata['repository']}",
        f"- **Source Type:** {report.scan_metadata['source_type']}",
        f"- **Model:** {report.scan_metadata['model']}",
        f"- **Models used:** {', '.join(report.scan_metadata.get('models_used') or []) or 'none'}",
        f"- **Files Reviewed:** {report.scan_metadata['files_reviewed']}/{report.scan_metadata['files_discovered']}",
        f"- **Steps Completed:** {report.scan_metadata['steps_completed']}",
        f"- **Total Tokens:** {report.scan_metadata['total_tokens']}",
        f"- **Merge Gate Status:** {report.scan_metadata['merge_status']}",
        "",
        "## Summary",
        "",
        f"- **Overall Risk:** {report.summary.overall_risk}",
        f"- **Verified Findings:** {report.summary.total_findings}",
        f"- Critical: {report.summary.critical} | High: {report.summary.high} | "
        f"Medium: {report.summary.medium} | Low: {report.summary.low} | Info: {report.summary.info}",
        "",
        "## Verified Findings",
        "",
    ]
    if not report.verified_findings:
        md_lines.append("No verified findings logged.")
    for f in report.verified_findings:
        md_lines.extend([
            f"### {f.id} — {f.title}",
            f"- **Severity:** {f.severity} | **Confidence:** {f.confidence}",
            f"- **Location:** `{f.file}:{f.line_start}-{f.line_end}`",
            f"- **CWE / category:** {f.cwe or f.category}",
            f"- **Evidence:** `{f.evidence[:300]}`",
            f"- **Description:** {f.description}",
            f"- **Impact:** {f.impact}",
            f"- **Attack scenario (defensive):** {f.attack_scenario}",
            f"- **Verification:** {f.verification_notes}",
            f"- **Recommendation:** {f.recommendation}",
        ])
        if f.references:
            md_lines.append("- **References:** " + "; ".join(str(r) for r in f.references))
        md_lines.append("")

    if report.unverified_findings:
        md_lines.extend([
            "## Unverified Findings (manual review required)",
            "",
            f"{len(report.unverified_findings)} candidate(s) could not be verified because the "
            "verification model was unavailable. They are not included in the summary counts.",
            "",
        ])
        for f in report.unverified_findings:
            md_lines.extend([
                f"### {f.id} — {f.title}",
                f"- **Severity:** {f.severity} | **Confidence:** {f.confidence}",
                f"- **Location:** `{f.file}:{f.line_start}-{f.line_end}`",
                f"- **Evidence:** `{f.evidence[:300]}`",
                f"- **Verification:** {f.verification_notes}",
                "",
            ])

    md_lines.extend([
        "## Coverage & Limitations",
        "",
        f"- Candidate findings rejected by verification: {report.unverified_or_rejected_count}",
    ])
    for note in report.coverage.areas_not_fully_reviewed:
        md_lines.append(f"- {note}")
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return json_path, md_path, html_path, report_dict
