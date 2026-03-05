"""
SecureMesh -- Report Generation Module.

Generates comprehensive security assessment reports in three formats:

    * **HTML Dashboard** -- Rich interactive single-file dashboard with SVG risk
      gauge, compliance heatmap, vulnerability chart, activity timeline, and
      executive summary.  Dark cybersecurity theme, fully self-contained.
    * **Markdown Report** -- Structured text report suitable for version control,
      pull-request reviews, or offline documentation.
    * **JSON Export** -- Machine-readable structured data for integration with
      SIEMs, ticketing systems, or downstream analytics pipelines.

Input is the dictionary produced by ``OrchestrationResult.to_dict()``.

Relies *only* on the Python standard library (no pip dependencies).
Compatible with Python 3.9+ (no backslashes inside f-string expressions).

Author: Akintade Akinokun
"""

from __future__ import annotations

import datetime
import json
import math
import os
import textwrap
import uuid
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
#  Utility helpers
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

_SEVERITY_COLORS = {
    "CRITICAL": "#ff4444",
    "HIGH": "#ff8800",
    "MEDIUM": "#ffcc00",
    "LOW": "#44cc44",
    "INFO": "#4488ff",
}

_SEVERITY_BADGES_MD = {
    "CRITICAL": "🔴 CRITICAL",
    "HIGH": "🟠 HIGH",
    "MEDIUM": "🟡 MEDIUM",
    "LOW": "🟢 LOW",
    "INFO": "🔵 INFO",
}


def _severity_sort_key(item: Dict) -> int:
    """Return numeric key so CRITICAL sorts first."""
    sev = item.get("severity", "INFO").upper()
    return _SEVERITY_ORDER.get(sev, 99)


def _extract_vulnerabilities(data: Dict) -> List[Dict]:
    """Pull vulnerability artifacts from agent_results -> RECON."""
    vulns: List[Dict] = []
    recon = data.get("agent_results", {}).get("RECON", {})
    for artifact in recon.get("artifacts", []):
        if artifact.get("artifact_type") in ("vulnerability", "vuln_finding"):
            vulns.append(artifact)
        artifact_data = artifact.get("data", {})
        if isinstance(artifact_data, dict) and artifact_data.get("vulnerabilities"):
            vulns.extend(artifact_data["vulnerabilities"])
    return sorted(vulns, key=_severity_sort_key)


def _extract_compliance(data: Dict) -> List[Dict]:
    """Pull compliance artifacts from agent_results -> COMPLIANCE."""
    items: List[Dict] = []
    comp = data.get("agent_results", {}).get("COMPLIANCE", {})
    for artifact in comp.get("artifacts", []):
        if artifact.get("artifact_type") in ("compliance_score", "compliance"):
            items.append(artifact)
        artifact_data = artifact.get("data", {})
        if isinstance(artifact_data, dict) and artifact_data.get("frameworks"):
            items.extend(artifact_data["frameworks"])
    return items


def _extract_threat_actors(data: Dict) -> List[Dict]:
    """Pull threat actor artifacts from agent_results -> THREAT_INTEL."""
    actors: List[Dict] = []
    ti = data.get("agent_results", {}).get("THREAT_INTEL", {})
    for artifact in ti.get("artifacts", []):
        if artifact.get("artifact_type") in ("threat_actor", "threat_intel"):
            actors.append(artifact)
        artifact_data = artifact.get("data", {})
        if isinstance(artifact_data, dict) and artifact_data.get("actors"):
            actors.extend(artifact_data["actors"])
    return actors


def _extract_recommendations(data: Dict) -> List[Dict]:
    """Pull recommendations from RISK_ANALYST artifacts."""
    recs: List[Dict] = []
    ra = data.get("agent_results", {}).get("RISK_ANALYST", {})
    for artifact in ra.get("artifacts", []):
        if artifact.get("artifact_type") == "recommendation":
            recs.append(artifact)
        artifact_data = artifact.get("data", {})
        if isinstance(artifact_data, dict) and artifact_data.get("recommendations"):
            recs.extend(artifact_data["recommendations"])
    return sorted(recs, key=_severity_sort_key)


def _grade_color(grade: str) -> str:
    """Return CSS color for a risk grade letter."""
    mapping = {
        "A": "#44cc44", "B": "#88cc44", "C": "#ffcc00",
        "D": "#ff8800", "F": "#ff4444",
    }
    return mapping.get(grade.upper(), "#aaaaaa")


def _score_color(score: float) -> str:
    """Return CSS color based on numeric risk score (0-100)."""
    if score <= 25:
        return "#44cc44"
    if score <= 50:
        return "#88cc44"
    if score <= 75:
        return "#ff8800"
    return "#ff4444"


def _html_escape(text: str) -> str:
    """Minimal HTML escaping for user-provided strings."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _now_iso() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


# ═══════════════════════════════════════════════════════════════════════════
#  HTML Report Generator
# ═══════════════════════════════════════════════════════════════════════════

class HTMLReportGenerator:
    """Generates an interactive, self-contained HTML security dashboard.

    The output is a single ``.html`` file with all CSS and JS inlined.
    The visual theme is dark with green/cyan cybersecurity accents.
    """

    def generate(self, data: Dict, output_path: str = "securemesh_report.html") -> str:
        """Generate full HTML report and write to *output_path*.

        Returns the absolute path of the written file.
        """
        html_parts: List[str] = [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="UTF-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
            "<title>SecureMesh Security Dashboard</title>",
            "<style>",
            self._get_css(),
            "</style>",
            "</head>",
            "<body>",
            self._build_header(data),
            '<div class="container">',
            self._build_risk_gauge(data.get("risk_score", 0), data.get("risk_grade", "?")),
            self._build_executive_summary(data),
            self._build_agent_status_cards(data),
            self._build_vulnerability_table(data),
            self._build_compliance_heatmap(data),
            self._build_threat_intel_section(data),
            self._build_recommendations(data),
            self._build_activity_timeline(data),
            "</div>",  # .container
            self._build_footer(),
            "</body>",
            "</html>",
        ]
        html = "\n".join(html_parts)
        abs_path = os.path.abspath(output_path)
        with open(abs_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        return abs_path

    # ------------------------------------------------------------------
    #  Section builders
    # ------------------------------------------------------------------

    def _build_header(self, data: Dict) -> str:
        pipeline = _html_escape(data.get("pipeline_name", "Security Assessment"))
        pipe_id = _html_escape(data.get("pipeline_id", "n/a"))
        return textwrap.dedent(f"""\
        <header class="top-header">
          <div class="brand">
            <span class="logo">&#9737;</span>
            <span class="brand-name">SecureMesh</span>
            <span class="brand-sub">Enterprise AI Security Orchestrator</span>
          </div>
          <div class="header-meta">
            <span class="pipeline-name">{pipeline}</span>
            <span class="pipeline-id">{pipe_id}</span>
          </div>
        </header>""")

    def _build_risk_gauge(self, score: float, grade: str) -> str:
        """SVG semi-circle gauge with colored zones and a needle."""
        # Clamp score to 0-100
        score = max(0.0, min(100.0, float(score)))
        # Needle angle: 0 score -> -90deg (left), 100 -> +90deg (right)
        angle = -90 + (score / 100.0) * 180
        color = _score_color(score)
        grade_col = _grade_color(grade)
        needle_x2 = 150 + 95 * math.cos(math.radians(180 - (score / 100.0) * 180))
        needle_y2 = 160 - 95 * math.sin(math.radians(180 - (score / 100.0) * 180))
        nx2 = f"{needle_x2:.1f}"
        ny2 = f"{needle_y2:.1f}"
        score_str = f"{score:.0f}"

        return textwrap.dedent(f"""\
        <section class="section gauge-section">
          <h2 class="section-title">Risk Score</h2>
          <div class="gauge-wrapper">
            <svg viewBox="0 0 300 180" class="gauge-svg">
              <!-- Background arc zones -->
              <path d="M 20 160 A 130 130 0 0 1 85 42" stroke="#44cc44" stroke-width="18"
                    fill="none" stroke-linecap="round" opacity="0.3"/>
              <path d="M 85 42 A 130 130 0 0 1 150 30" stroke="#88cc44" stroke-width="18"
                    fill="none" stroke-linecap="round" opacity="0.3"/>
              <path d="M 150 30 A 130 130 0 0 1 215 42" stroke="#ff8800" stroke-width="18"
                    fill="none" stroke-linecap="round" opacity="0.3"/>
              <path d="M 215 42 A 130 130 0 0 1 280 160" stroke="#ff4444" stroke-width="18"
                    fill="none" stroke-linecap="round" opacity="0.3"/>
              <!-- Needle -->
              <line x1="150" y1="160" x2="{nx2}" y2="{ny2}"
                    stroke="{color}" stroke-width="3" stroke-linecap="round"/>
              <circle cx="150" cy="160" r="6" fill="{color}"/>
              <!-- Score text -->
              <text x="150" y="135" text-anchor="middle"
                    fill="{color}" font-size="36" font-weight="bold">{score_str}</text>
              <text x="150" y="155" text-anchor="middle"
                    fill="#888" font-size="14">/100</text>
              <!-- Zone labels -->
              <text x="30" y="175" fill="#44cc44" font-size="10">Low</text>
              <text x="110" y="25" fill="#88cc44" font-size="10">Medium</text>
              <text x="235" y="175" fill="#ff4444" font-size="10">High</text>
            </svg>
            <div class="grade-badge" style="background:{grade_col};">{_html_escape(grade)}</div>
            <div class="gauge-legend">
              <span class="legend-item"><span class="dot" style="background:#44cc44"></span> 0-25 Low</span>
              <span class="legend-item"><span class="dot" style="background:#88cc44"></span> 26-50 Medium</span>
              <span class="legend-item"><span class="dot" style="background:#ff8800"></span> 51-75 High</span>
              <span class="legend-item"><span class="dot" style="background:#ff4444"></span> 76-100 Critical</span>
            </div>
          </div>
        </section>""")

    def _build_executive_summary(self, data: Dict) -> str:
        vulns = _extract_vulnerabilities(data)
        sev_counts: Dict[str, int] = {}
        for v in vulns:
            s = v.get("severity", "INFO").upper()
            sev_counts[s] = sev_counts.get(s, 0) + 1
        total_vulns = len(vulns)
        crit_count = sev_counts.get("CRITICAL", 0)
        high_count = sev_counts.get("HIGH", 0)
        med_count = sev_counts.get("MEDIUM", 0)
        low_count = sev_counts.get("LOW", 0)

        duration = data.get("duration_seconds", 0)
        dur_str = f"{duration:.1f}s"
        steps_done = data.get("steps_completed", 0)
        steps_fail = data.get("steps_failed", 0)
        total_steps = data.get("total_steps", 0)
        start = _html_escape(data.get("start_time", ""))
        end = _html_escape(data.get("end_time", ""))

        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Executive Summary</h2>
          <div class="summary-grid">
            <div class="summary-card">
              <div class="summary-value">{total_vulns}</div>
              <div class="summary-label">Total Vulnerabilities</div>
              <div class="severity-pills">
                <span class="pill critical">{crit_count} Critical</span>
                <span class="pill high">{high_count} High</span>
                <span class="pill medium">{med_count} Medium</span>
                <span class="pill low">{low_count} Low</span>
              </div>
            </div>
            <div class="summary-card">
              <div class="summary-value">{steps_done}/{total_steps}</div>
              <div class="summary-label">Pipeline Steps Completed</div>
              <div class="summary-detail">Failed: {steps_fail}</div>
            </div>
            <div class="summary-card">
              <div class="summary-value">{dur_str}</div>
              <div class="summary-label">Assessment Duration</div>
              <div class="summary-detail">{start} &rarr; {end}</div>
            </div>
          </div>
        </section>""")

    def _build_vulnerability_table(self, data: Dict) -> str:
        vulns = _extract_vulnerabilities(data)
        if not vulns:
            return '<section class="section"><h2 class="section-title">Vulnerabilities</h2><p class="empty">No vulnerabilities found.</p></section>'

        rows: List[str] = []
        for v in vulns:
            sev = v.get("severity", "INFO").upper()
            color = _SEVERITY_COLORS.get(sev, "#aaa")
            cve = _html_escape(v.get("cve_id", v.get("id", "N/A")))
            desc = _html_escape(v.get("description", v.get("title", "")))
            cvss = v.get("cvss_score", v.get("cvss", ""))
            cvss_display = f"{cvss}" if cvss else "-"
            product = _html_escape(v.get("affected_product", v.get("asset", "")))
            row = (
                f'<tr>'
                f'<td><span class="severity-badge" style="background:{color};">{sev}</span></td>'
                f'<td class="mono">{cve}</td>'
                f'<td>{desc}</td>'
                f'<td>{cvss_display}</td>'
                f'<td>{product}</td>'
                f'</tr>'
            )
            rows.append(row)

        rows_joined = "\n            ".join(rows)
        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Vulnerability Findings</h2>
          <div class="table-wrap">
            <table class="vuln-table">
              <thead>
                <tr><th>Severity</th><th>CVE / ID</th><th>Description</th><th>CVSS</th><th>Asset</th></tr>
              </thead>
              <tbody>
            {rows_joined}
              </tbody>
            </table>
          </div>
        </section>""")

    def _build_compliance_heatmap(self, data: Dict) -> str:
        items = _extract_compliance(data)
        if not items:
            return '<section class="section"><h2 class="section-title">Compliance Posture</h2><p class="empty">No compliance data.</p></section>'

        bars: List[str] = []
        for item in items:
            name = _html_escape(item.get("framework", item.get("name", "Unknown")))
            score = float(item.get("score", item.get("percentage", 0)))
            score_str = f"{score:.1f}"
            # Color gradient: red < 50, orange 50-70, yellow 70-85, green > 85
            if score >= 85:
                bar_color = "#44cc44"
            elif score >= 70:
                bar_color = "#88cc44"
            elif score >= 50:
                bar_color = "#ff8800"
            else:
                bar_color = "#ff4444"
            width_pct = f"{min(score, 100):.0f}"
            bar = (
                f'<div class="compliance-row">'
                f'<span class="compliance-name">{name}</span>'
                f'<div class="progress-bar">'
                f'<div class="progress-fill" style="width:{width_pct}%;background:{bar_color};"></div>'
                f'</div>'
                f'<span class="compliance-score" style="color:{bar_color};">{score_str}%</span>'
                f'</div>'
            )
            bars.append(bar)

        bars_joined = "\n          ".join(bars)
        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Compliance Posture</h2>
          <div class="compliance-grid">
          {bars_joined}
          </div>
        </section>""")

    def _build_threat_intel_section(self, data: Dict) -> str:
        actors = _extract_threat_actors(data)
        if not actors:
            return '<section class="section"><h2 class="section-title">Threat Intelligence</h2><p class="empty">No threat actor data.</p></section>'

        cards: List[str] = []
        for actor in actors:
            name = _html_escape(actor.get("name", actor.get("actor", "Unknown")))
            risk = _html_escape(actor.get("risk_level", actor.get("severity", "MEDIUM")))
            origin = _html_escape(actor.get("origin", actor.get("country", "Unknown")))
            ttps_raw = actor.get("ttps", actor.get("techniques", []))
            if isinstance(ttps_raw, list):
                ttps_list = ", ".join(str(t) for t in ttps_raw[:5])
            else:
                ttps_list = str(ttps_raw)
            targets_raw = actor.get("targets", actor.get("target_sectors", []))
            if isinstance(targets_raw, list):
                targets_list = ", ".join(str(t) for t in targets_raw[:5])
            else:
                targets_list = str(targets_raw)
            confidence = actor.get("confidence", actor.get("confidence_score", "N/A"))

            risk_upper = risk.upper()
            badge_color = _SEVERITY_COLORS.get(risk_upper, "#aaa")
            card = (
                f'<div class="threat-card">'
                f'<div class="threat-header">'
                f'<span class="threat-name">{name}</span>'
                f'<span class="severity-badge" style="background:{badge_color};">{risk_upper}</span>'
                f'</div>'
                f'<div class="threat-detail"><strong>Origin:</strong> {origin}</div>'
                f'<div class="threat-detail"><strong>TTPs:</strong> {_html_escape(ttps_list)}</div>'
                f'<div class="threat-detail"><strong>Targets:</strong> {_html_escape(targets_list)}</div>'
                f'<div class="threat-detail"><strong>Confidence:</strong> {confidence}</div>'
                f'</div>'
            )
            cards.append(card)

        cards_joined = "\n          ".join(cards)
        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Threat Intelligence</h2>
          <div class="threat-grid">
          {cards_joined}
          </div>
        </section>""")

    def _build_activity_timeline(self, data: Dict) -> str:
        logs = data.get("activity_log", [])
        if not logs:
            return '<section class="section"><h2 class="section-title">Activity Timeline</h2><p class="empty">No activity recorded.</p></section>'

        event_colors = {
            "a2a_send": "#00cccc",
            "a2a_receive": "#00cc88",
            "mcp_call": "#cc88ff",
            "mcp_response": "#8888ff",
            "state_change": "#ffcc00",
            "discovery": "#ff8800",
            "info": "#888888",
            "error": "#ff4444",
        }

        entries: List[str] = []
        for log in logs:
            ts = _html_escape(log.get("timestamp", ""))
            etype = log.get("event_type", "info")
            summary = _html_escape(log.get("summary", ""))
            dot_color = event_colors.get(etype, "#888")
            etype_display = _html_escape(etype.upper().replace("_", " "))
            entry = (
                f'<div class="timeline-entry">'
                f'<div class="timeline-dot" style="background:{dot_color};"></div>'
                f'<div class="timeline-content">'
                f'<span class="timeline-time">{ts}</span>'
                f'<span class="timeline-type" style="color:{dot_color};">[{etype_display}]</span>'
                f'<span class="timeline-summary">{summary}</span>'
                f'</div>'
                f'</div>'
            )
            entries.append(entry)

        entries_joined = "\n          ".join(entries)
        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Activity Timeline</h2>
          <div class="timeline">
          {entries_joined}
          </div>
        </section>""")

    def _build_agent_status_cards(self, data: Dict) -> str:
        agents = data.get("agent_results", {})
        if not agents:
            return ""

        agent_icons = {
            "RECON": "&#128269;",        # magnifying glass
            "COMPLIANCE": "&#9989;",      # check mark
            "THREAT_INTEL": "&#128373;",  # detective
            "RISK_ANALYST": "&#128202;",  # chart
        }
        agent_colors = {
            "RECON": "#00cccc",
            "COMPLIANCE": "#44cc44",
            "THREAT_INTEL": "#cc44cc",
            "RISK_ANALYST": "#cccc00",
        }

        cards: List[str] = []
        for agent_name, result in agents.items():
            status = result.get("status", "unknown")
            artifact_count = len(result.get("artifacts", []))
            icon = agent_icons.get(agent_name, "&#9881;")
            color = agent_colors.get(agent_name, "#888")
            status_class = "status-ok" if status == "completed" else "status-fail"
            name_escaped = _html_escape(agent_name)
            status_escaped = _html_escape(status.upper())
            card = (
                f'<div class="agent-card" style="border-top:3px solid {color};">'
                f'<div class="agent-icon" style="color:{color};">{icon}</div>'
                f'<div class="agent-name">{name_escaped}</div>'
                f'<div class="agent-status {status_class}">{status_escaped}</div>'
                f'<div class="agent-artifacts">{artifact_count} artifacts</div>'
                f'</div>'
            )
            cards.append(card)

        cards_joined = "\n          ".join(cards)
        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Agent Status</h2>
          <div class="agent-grid">
          {cards_joined}
          </div>
        </section>""")

    def _build_recommendations(self, data: Dict) -> str:
        recs = _extract_recommendations(data)
        if not recs:
            return '<section class="section"><h2 class="section-title">Recommendations</h2><p class="empty">No recommendations generated.</p></section>'

        items: List[str] = []
        for i, rec in enumerate(recs, 1):
            sev = rec.get("severity", rec.get("priority", "MEDIUM")).upper()
            badge_color = _SEVERITY_COLORS.get(sev, "#aaa")
            title = _html_escape(rec.get("title", rec.get("recommendation", "Recommendation")))
            desc = _html_escape(rec.get("description", rec.get("detail", "")))
            idx = str(i)
            item = (
                f'<div class="rec-item">'
                f'<div class="rec-number">{idx}</div>'
                f'<div class="rec-body">'
                f'<div class="rec-header">'
                f'<span class="severity-badge" style="background:{badge_color};">{sev}</span>'
                f'<span class="rec-title">{title}</span>'
                f'</div>'
                f'<div class="rec-desc">{desc}</div>'
                f'</div>'
                f'</div>'
            )
            items.append(item)

        items_joined = "\n          ".join(items)
        return textwrap.dedent(f"""\
        <section class="section">
          <h2 class="section-title">Recommendations</h2>
          <div class="recommendations">
          {items_joined}
          </div>
        </section>""")

    def _build_footer(self) -> str:
        now = _now_iso()
        return textwrap.dedent(f"""\
        <footer class="report-footer">
          <div class="footer-brand">
            <span class="logo">&#9737;</span> SecureMesh &mdash;
            Enterprise AI Security Orchestrator
          </div>
          <div class="footer-meta">
            Report generated: {now} | Author: Akintade Akinokun
          </div>
          <div class="footer-disclaimer">
            This report is auto-generated. Validate findings with manual review
            before taking remediation action.
          </div>
        </footer>""")

    # ------------------------------------------------------------------
    #  CSS
    # ------------------------------------------------------------------

    def _get_css(self) -> str:
        """Comprehensive dark-theme CSS with responsive layout."""
        return textwrap.dedent("""\
        /* === SecureMesh Dashboard CSS === */
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: #0a0e17;
            color: #c8d6e5;
            line-height: 1.6;
            min-height: 100vh;
        }
        .top-header {
            background: linear-gradient(135deg, #0d1b2a 0%, #1b2838 100%);
            border-bottom: 2px solid #00cccc;
            padding: 1.2rem 2rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
        }
        .brand { display: flex; align-items: center; gap: 0.7rem; }
        .logo { font-size: 1.8rem; color: #00cccc; }
        .brand-name { font-size: 1.5rem; font-weight: 700; color: #ffffff; letter-spacing: 1px; }
        .brand-sub { font-size: 0.8rem; color: #5588aa; margin-left: 0.5rem; }
        .header-meta { text-align: right; }
        .pipeline-name { display: block; color: #88ccee; font-weight: 600; }
        .pipeline-id { display: block; color: #556677; font-size: 0.8rem; font-family: monospace; }
        .container { max-width: 1200px; margin: 0 auto; padding: 1.5rem; }
        .section {
            background: #111827;
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
        }
        .section-title {
            color: #00cccc;
            font-size: 1.15rem;
            margin-bottom: 1rem;
            padding-bottom: 0.4rem;
            border-bottom: 1px solid #1e293b;
            letter-spacing: 0.5px;
        }
        /* Gauge */
        .gauge-section { text-align: center; }
        .gauge-wrapper { display: flex; flex-direction: column; align-items: center; }
        .gauge-svg { max-width: 320px; }
        .grade-badge {
            display: inline-block;
            font-size: 1.6rem;
            font-weight: 800;
            padding: 0.3rem 1.2rem;
            border-radius: 8px;
            color: #000;
            margin-top: 0.5rem;
        }
        .gauge-legend {
            display: flex; gap: 1rem; margin-top: 0.8rem; flex-wrap: wrap;
            justify-content: center;
        }
        .legend-item { font-size: 0.8rem; display: flex; align-items: center; gap: 0.3rem; }
        .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
        /* Summary grid */
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1rem;
        }
        .summary-card {
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 1.2rem;
            text-align: center;
        }
        .summary-value { font-size: 2rem; font-weight: 700; color: #ffffff; }
        .summary-label { font-size: 0.85rem; color: #8899aa; margin-top: 0.3rem; }
        .summary-detail { font-size: 0.75rem; color: #556677; margin-top: 0.5rem; font-family: monospace; }
        .severity-pills { display: flex; gap: 0.4rem; justify-content: center; margin-top: 0.6rem; flex-wrap: wrap; }
        .pill {
            font-size: 0.7rem; padding: 0.15rem 0.5rem; border-radius: 10px;
            font-weight: 600;
        }
        .pill.critical { background: rgba(255,68,68,0.2); color: #ff4444; }
        .pill.high { background: rgba(255,136,0,0.2); color: #ff8800; }
        .pill.medium { background: rgba(255,204,0,0.2); color: #ffcc00; }
        .pill.low { background: rgba(68,204,68,0.2); color: #44cc44; }
        /* Agent grid */
        .agent-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
        }
        .agent-card {
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 1rem;
            text-align: center;
        }
        .agent-icon { font-size: 2rem; margin-bottom: 0.3rem; }
        .agent-name { font-weight: 700; font-size: 0.95rem; color: #ddd; font-family: monospace; }
        .agent-status { font-size: 0.8rem; margin-top: 0.3rem; font-weight: 600; }
        .status-ok { color: #44cc44; }
        .status-fail { color: #ff4444; }
        .agent-artifacts { font-size: 0.75rem; color: #667788; margin-top: 0.3rem; }
        /* Vulnerability table */
        .table-wrap { overflow-x: auto; }
        .vuln-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
        .vuln-table th {
            text-align: left; padding: 0.6rem; color: #00cccc;
            border-bottom: 2px solid #1e293b; font-weight: 600;
        }
        .vuln-table td { padding: 0.6rem; border-bottom: 1px solid #1a2332; }
        .vuln-table tr:hover { background: rgba(0,204,204,0.05); }
        .severity-badge {
            display: inline-block; padding: 0.15rem 0.55rem; border-radius: 4px;
            font-size: 0.7rem; font-weight: 700; color: #000; text-transform: uppercase;
        }
        .mono { font-family: monospace; font-size: 0.8rem; }
        /* Compliance */
        .compliance-grid { display: flex; flex-direction: column; gap: 0.8rem; }
        .compliance-row {
            display: flex; align-items: center; gap: 1rem;
        }
        .compliance-name { width: 140px; font-weight: 600; font-size: 0.9rem; color: #ccddee; flex-shrink: 0; }
        .progress-bar {
            flex: 1; height: 22px; background: #1a2332; border-radius: 11px; overflow: hidden;
        }
        .progress-fill { height: 100%; border-radius: 11px; transition: width 0.5s; }
        .compliance-score { width: 60px; text-align: right; font-weight: 700; font-size: 0.9rem; }
        /* Threat cards */
        .threat-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 1rem;
        }
        .threat-card {
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 1rem;
        }
        .threat-header {
            display: flex; justify-content: space-between; align-items: center;
            margin-bottom: 0.6rem;
        }
        .threat-name { font-weight: 700; color: #ff88cc; font-size: 1rem; }
        .threat-detail { font-size: 0.82rem; color: #8899aa; margin-top: 0.3rem; }
        /* Recommendations */
        .recommendations { display: flex; flex-direction: column; gap: 0.7rem; }
        .rec-item {
            display: flex; gap: 0.8rem; background: #0f172a;
            border: 1px solid #1e293b; border-radius: 8px; padding: 0.8rem;
        }
        .rec-number {
            flex-shrink: 0; width: 28px; height: 28px; border-radius: 50%;
            background: #1e293b; color: #00cccc; display: flex; align-items: center;
            justify-content: center; font-weight: 700; font-size: 0.85rem;
        }
        .rec-body { flex: 1; }
        .rec-header { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.3rem; }
        .rec-title { font-weight: 600; color: #ddd; }
        .rec-desc { font-size: 0.82rem; color: #8899aa; }
        /* Timeline */
        .timeline { position: relative; padding-left: 24px; }
        .timeline::before {
            content: ''; position: absolute; left: 7px; top: 0; bottom: 0;
            width: 2px; background: #1e293b;
        }
        .timeline-entry { display: flex; align-items: flex-start; margin-bottom: 0.6rem; position: relative; }
        .timeline-dot {
            flex-shrink: 0; width: 12px; height: 12px; border-radius: 50%;
            margin-right: 0.7rem; margin-top: 0.3rem; position: relative; z-index: 1;
        }
        .timeline-content { flex: 1; }
        .timeline-time { font-family: monospace; font-size: 0.75rem; color: #556677; margin-right: 0.5rem; }
        .timeline-type { font-size: 0.75rem; font-weight: 600; margin-right: 0.5rem; }
        .timeline-summary { font-size: 0.82rem; color: #aabbcc; }
        /* Footer */
        .report-footer {
            background: #0d1b2a; border-top: 1px solid #1e293b;
            padding: 1.5rem 2rem; text-align: center; margin-top: 2rem;
        }
        .footer-brand { color: #00cccc; font-weight: 600; margin-bottom: 0.3rem; }
        .footer-meta { font-size: 0.8rem; color: #556677; }
        .footer-disclaimer { font-size: 0.72rem; color: #445566; margin-top: 0.5rem; font-style: italic; }
        .empty { color: #556677; font-style: italic; }
        /* Responsive */
        @media (max-width: 768px) {
            .top-header { flex-direction: column; align-items: flex-start; gap: 0.5rem; }
            .header-meta { text-align: left; }
            .summary-grid { grid-template-columns: 1fr; }
            .agent-grid { grid-template-columns: 1fr 1fr; }
            .compliance-row { flex-direction: column; align-items: stretch; }
            .compliance-name { width: auto; }
            .compliance-score { width: auto; text-align: left; }
        }
        """)


# ═══════════════════════════════════════════════════════════════════════════
#  Markdown Report Generator
# ═══════════════════════════════════════════════════════════════════════════

class MarkdownReportGenerator:
    """Generates a structured Markdown security assessment report.

    Suitable for version control, documentation, or pull-request reviews.
    """

    def generate(self, data: Dict, output_path: str = "securemesh_report.md") -> str:
        """Generate full Markdown report and write to *output_path*.

        Returns the absolute path of the written file.
        """
        sections: List[str] = [
            self._md_header(data),
            self._md_executive_summary(data),
            self._md_risk_score(data),
            self._md_vulnerability_findings(data),
            self._md_compliance_posture(data),
            self._md_threat_intelligence(data),
            self._md_recommendations(data),
            self._md_agent_activity_log(data),
            self._md_appendix(data),
        ]
        content = "\n\n---\n\n".join(sections)
        abs_path = os.path.abspath(output_path)
        with open(abs_path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return abs_path

    # ------------------------------------------------------------------
    #  Section builders
    # ------------------------------------------------------------------

    def _md_header(self, data: Dict) -> str:
        pipeline = data.get("pipeline_name", "Security Assessment")
        pipe_id = data.get("pipeline_id", "N/A")
        ctx_id = data.get("context_id", "N/A")
        start = data.get("start_time", "")
        end = data.get("end_time", "")
        lines = [
            "# SecureMesh Security Assessment Report",
            "",
            f"**Pipeline:** {pipeline}",
            f"**Pipeline ID:** `{pipe_id}`",
            f"**Context ID:** `{ctx_id}`",
            f"**Period:** {start} to {end}",
            f"**Generated:** {_now_iso()}",
            f"**Author:** Akintade Akinokun",
        ]
        return "\n".join(lines)

    def _md_executive_summary(self, data: Dict) -> str:
        vulns = _extract_vulnerabilities(data)
        sev_counts: Dict[str, int] = {}
        for v in vulns:
            s = v.get("severity", "INFO").upper()
            sev_counts[s] = sev_counts.get(s, 0) + 1
        total_vulns = len(vulns)
        steps_done = data.get("steps_completed", 0)
        steps_fail = data.get("steps_failed", 0)
        total_steps = data.get("total_steps", 0)
        duration = data.get("duration_seconds", 0)

        crit = sev_counts.get("CRITICAL", 0)
        high = sev_counts.get("HIGH", 0)
        med = sev_counts.get("MEDIUM", 0)
        low = sev_counts.get("LOW", 0)

        lines = [
            "## Executive Summary",
            "",
            f"The automated security assessment completed **{steps_done}/{total_steps}** "
            f"pipeline steps in **{duration:.1f} seconds** with **{steps_fail} failure(s)**.",
            "",
            f"A total of **{total_vulns} vulnerabilities** were identified:",
            "",
            f"| Severity | Count |",
            f"|----------|-------|",
            f"| CRITICAL | {crit} |",
            f"| HIGH     | {high} |",
            f"| MEDIUM   | {med} |",
            f"| LOW      | {low} |",
        ]
        return "\n".join(lines)

    def _md_risk_score(self, data: Dict) -> str:
        score = data.get("risk_score", 0)
        grade = data.get("risk_grade", "?")

        # Build a simple ASCII gauge
        filled = int(score / 5)  # 0-20 blocks
        empty = 20 - filled
        bar = "[" + "#" * filled + "-" * empty + "]"

        lines = [
            "## Risk Score",
            "",
            f"**Overall Risk Score:** {score:.1f} / 100",
            f"**Risk Grade:** {grade}",
            "",
            f"```",
            f"  {bar} {score:.0f}/100  Grade: {grade}",
            f"```",
            "",
            "| Range  | Rating   |",
            "|--------|----------|",
            "| 0-25   | Low      |",
            "| 26-50  | Medium   |",
            "| 51-75  | High     |",
            "| 76-100 | Critical |",
        ]
        return "\n".join(lines)

    def _md_vulnerability_findings(self, data: Dict) -> str:
        vulns = _extract_vulnerabilities(data)
        lines = [
            "## Vulnerability Findings",
            "",
        ]
        if not vulns:
            lines.append("_No vulnerabilities found._")
            return "\n".join(lines)

        lines.extend([
            "| Severity | CVE / ID | Description | CVSS | Asset |",
            "|----------|----------|-------------|------|-------|",
        ])
        for v in vulns:
            sev = v.get("severity", "INFO").upper()
            badge = _SEVERITY_BADGES_MD.get(sev, sev)
            cve = v.get("cve_id", v.get("id", "N/A"))
            desc = v.get("description", v.get("title", ""))
            # Truncate long descriptions for table readability
            if len(desc) > 80:
                desc = desc[:77] + "..."
            cvss = v.get("cvss_score", v.get("cvss", "-"))
            product = v.get("affected_product", v.get("asset", ""))
            lines.append(f"| {badge} | `{cve}` | {desc} | {cvss} | {product} |")

        return "\n".join(lines)

    def _md_compliance_posture(self, data: Dict) -> str:
        items = _extract_compliance(data)
        lines = [
            "## Compliance Posture",
            "",
        ]
        if not items:
            lines.append("_No compliance data available._")
            return "\n".join(lines)

        lines.extend([
            "| Framework | Score | Status |",
            "|-----------|-------|--------|",
        ])
        for item in items:
            name = item.get("framework", item.get("name", "Unknown"))
            score = float(item.get("score", item.get("percentage", 0)))
            if score >= 85:
                status = "PASS"
            elif score >= 70:
                status = "PARTIAL"
            else:
                status = "FAIL"
            lines.append(f"| {name} | {score:.1f}% | {status} |")

        return "\n".join(lines)

    def _md_threat_intelligence(self, data: Dict) -> str:
        actors = _extract_threat_actors(data)
        lines = [
            "## Threat Intelligence",
            "",
        ]
        if not actors:
            lines.append("_No threat actor data available._")
            return "\n".join(lines)

        for actor in actors:
            name = actor.get("name", actor.get("actor", "Unknown"))
            risk = actor.get("risk_level", actor.get("severity", "MEDIUM")).upper()
            origin = actor.get("origin", actor.get("country", "Unknown"))
            ttps = actor.get("ttps", actor.get("techniques", []))
            targets = actor.get("targets", actor.get("target_sectors", []))
            confidence = actor.get("confidence", actor.get("confidence_score", "N/A"))

            if isinstance(ttps, list):
                ttps_str = ", ".join(str(t) for t in ttps)
            else:
                ttps_str = str(ttps)
            if isinstance(targets, list):
                targets_str = ", ".join(str(t) for t in targets)
            else:
                targets_str = str(targets)

            lines.extend([
                f"### {name}",
                "",
                f"- **Risk Level:** {risk}",
                f"- **Origin:** {origin}",
                f"- **TTPs:** {ttps_str}",
                f"- **Targets:** {targets_str}",
                f"- **Confidence:** {confidence}",
                "",
            ])

        return "\n".join(lines)

    def _md_recommendations(self, data: Dict) -> str:
        recs = _extract_recommendations(data)
        lines = [
            "## Recommendations",
            "",
        ]
        if not recs:
            lines.append("_No recommendations generated._")
            return "\n".join(lines)

        for i, rec in enumerate(recs, 1):
            sev = rec.get("severity", rec.get("priority", "MEDIUM")).upper()
            title = rec.get("title", rec.get("recommendation", "Recommendation"))
            desc = rec.get("description", rec.get("detail", ""))
            lines.extend([
                f"{i}. **[{sev}]** {title}",
                f"   {desc}",
                "",
            ])

        return "\n".join(lines)

    def _md_agent_activity_log(self, data: Dict) -> str:
        logs = data.get("activity_log", [])
        lines = [
            "## Agent Activity Log",
            "",
        ]
        if not logs:
            lines.append("_No activity recorded._")
            return "\n".join(lines)

        lines.extend([
            "| Timestamp | Event Type | Summary |",
            "|-----------|------------|---------|",
        ])
        for log in logs:
            ts = log.get("timestamp", "")
            etype = log.get("event_type", "info").upper().replace("_", " ")
            summary = log.get("summary", "")
            if len(summary) > 100:
                summary = summary[:97] + "..."
            lines.append(f"| `{ts}` | {etype} | {summary} |")

        return "\n".join(lines)

    def _md_appendix(self, data: Dict) -> str:
        agents = data.get("agent_results", {})
        lines = [
            "## Appendix: Agent Details",
            "",
        ]
        for agent_name, result in agents.items():
            status = result.get("status", "unknown")
            artifact_count = len(result.get("artifacts", []))
            lines.extend([
                f"### {agent_name}",
                "",
                f"- **Status:** {status}",
                f"- **Artifacts:** {artifact_count}",
                "",
            ])

        lines.extend([
            "---",
            "",
            "_Report generated by SecureMesh Enterprise AI Security Orchestrator._",
            f"_Author: Akintade Akinokun | {_now_iso()}_",
        ])
        return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════════════
#  JSON Report Generator
# ═══════════════════════════════════════════════════════════════════════════

class JSONReportGenerator:
    """Generates a machine-readable JSON security report.

    Structures the orchestration results into a normalized schema suitable
    for ingestion by SIEMs, ticketing systems, or analytics pipelines.
    """

    def generate(self, data: Dict, output_path: str = "securemesh_report.json") -> str:
        """Generate JSON report and write to *output_path*.

        Returns the absolute path of the written file.
        """
        vulns = _extract_vulnerabilities(data)
        compliance = _extract_compliance(data)
        actors = _extract_threat_actors(data)
        recs = _extract_recommendations(data)

        # Compute severity breakdown
        sev_counts: Dict[str, int] = {}
        for v in vulns:
            s = v.get("severity", "INFO").upper()
            sev_counts[s] = sev_counts.get(s, 0) + 1

        report = {
            "report_metadata": {
                "generator": "SecureMesh Report Generator",
                "version": "1.0.0",
                "author": "Akintade Akinokun",
                "generated_at": _now_iso(),
                "report_id": "rpt-" + uuid.uuid4().hex[:12],
            },
            "pipeline": {
                "name": data.get("pipeline_name"),
                "id": data.get("pipeline_id"),
                "context_id": data.get("context_id"),
                "steps_completed": data.get("steps_completed"),
                "steps_failed": data.get("steps_failed"),
                "total_steps": data.get("total_steps"),
                "start_time": data.get("start_time"),
                "end_time": data.get("end_time"),
                "duration_seconds": data.get("duration_seconds"),
            },
            "risk": {
                "score": data.get("risk_score"),
                "grade": data.get("risk_grade"),
                "rating": self._score_to_rating(data.get("risk_score", 0)),
            },
            "vulnerabilities": {
                "total": len(vulns),
                "severity_breakdown": sev_counts,
                "findings": vulns,
            },
            "compliance": {
                "frameworks": compliance,
            },
            "threat_intelligence": {
                "actors": actors,
            },
            "recommendations": recs,
            "agent_results": data.get("agent_results", {}),
            "activity_log": data.get("activity_log", []),
        }

        abs_path = os.path.abspath(output_path)
        with open(abs_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
        return abs_path

    @staticmethod
    def _score_to_rating(score: float) -> str:
        """Convert numeric risk score to human-readable rating."""
        score = float(score)
        if score <= 25:
            return "LOW"
        if score <= 50:
            return "MEDIUM"
        if score <= 75:
            return "HIGH"
        return "CRITICAL"


# ═══════════════════════════════════════════════════════════════════════════
#  Report Suite (all formats at once)
# ═══════════════════════════════════════════════════════════════════════════

class ReportSuite:
    """Generate all report formats at once.

    Creates an output directory and generates HTML, Markdown, and JSON
    reports into it.
    """

    def __init__(self, output_dir: str = "securemesh_reports") -> None:
        self.output_dir = output_dir
        self.html = HTMLReportGenerator()
        self.markdown = MarkdownReportGenerator()
        self.json = JSONReportGenerator()

    def generate_all(self, data: Dict) -> Dict[str, str]:
        """Generate HTML, Markdown, and JSON reports.

        Returns a dict mapping format name to absolute file path.
        """
        os.makedirs(self.output_dir, exist_ok=True)
        html_path = self.html.generate(
            data, os.path.join(self.output_dir, "securemesh_report.html")
        )
        md_path = self.markdown.generate(
            data, os.path.join(self.output_dir, "securemesh_report.md")
        )
        json_path = self.json.generate(
            data, os.path.join(self.output_dir, "securemesh_report.json")
        )
        return {
            "html": html_path,
            "markdown": md_path,
            "json": json_path,
        }


# ═══════════════════════════════════════════════════════════════════════════
#  Self-Test
# ═══════════════════════════════════════════════════════════════════════════

def _build_sample_data() -> Dict[str, Any]:
    """Create realistic sample data mimicking OrchestrationResult.to_dict()."""
    return {
        "pipeline_name": "Full Security Assessment",
        "pipeline_id": "pipe-a1b2c3d4e5f6",
        "context_id": "ctx-f6e5d4c3b2a1",
        "steps_completed": 4,
        "steps_failed": 0,
        "total_steps": 4,
        "risk_score": 42.0,
        "risk_grade": "B",
        "start_time": "2026-02-15T14:23:01",
        "end_time": "2026-02-15T14:23:06",
        "duration_seconds": 5.2,
        "agent_results": {
            "RECON": {
                "status": "completed",
                "artifacts": [
                    {
                        "artifact_type": "vulnerability",
                        "severity": "CRITICAL",
                        "cve_id": "CVE-2024-21762",
                        "description": "FortiOS out-of-bound write in sslvpnd - allows remote code execution via crafted HTTP requests",
                        "cvss_score": 9.8,
                        "affected_product": "FortiGate FW-01",
                        "asset": "fw-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "CRITICAL",
                        "cve_id": "CVE-2024-3400",
                        "description": "Palo Alto PAN-OS command injection in GlobalProtect gateway",
                        "cvss_score": 10.0,
                        "affected_product": "PA-5260",
                        "asset": "pa-gw.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "HIGH",
                        "cve_id": "CVE-2024-1709",
                        "description": "ConnectWise ScreenConnect authentication bypass allowing unauthorized access",
                        "cvss_score": 8.4,
                        "affected_product": "ScreenConnect Server",
                        "asset": "rmm.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "HIGH",
                        "cve_id": "CVE-2023-44228",
                        "description": "Apache Struts path traversal leading to remote code execution",
                        "cvss_score": 8.1,
                        "affected_product": "Struts 2.5.30",
                        "asset": "web-app-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "HIGH",
                        "cve_id": "CVE-2024-0204",
                        "description": "GoAnywhere MFT authentication bypass in admin panel",
                        "cvss_score": 7.8,
                        "affected_product": "GoAnywhere MFT",
                        "asset": "mft.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "HIGH",
                        "cve_id": "CVE-2023-46805",
                        "description": "Ivanti Connect Secure authentication bypass",
                        "cvss_score": 7.6,
                        "affected_product": "Ivanti Connect Secure",
                        "asset": "vpn.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "HIGH",
                        "cve_id": "CVE-2024-23897",
                        "description": "Jenkins arbitrary file read via CLI args4j parsing",
                        "cvss_score": 7.5,
                        "affected_product": "Jenkins 2.426",
                        "asset": "ci.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-22243",
                        "description": "Spring Framework URL parsing server-side request forgery",
                        "cvss_score": 6.5,
                        "affected_product": "Spring Boot 3.1",
                        "asset": "api.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-21413",
                        "description": "Microsoft Outlook remote code execution via preview pane",
                        "cvss_score": 6.3,
                        "affected_product": "MS Outlook 365",
                        "asset": "mail.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2023-50164",
                        "description": "Apache Struts file upload path traversal",
                        "cvss_score": 6.0,
                        "affected_product": "Struts 6.3.0",
                        "asset": "web-app-02.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-20931",
                        "description": "Oracle WebLogic T3/IIOP deserialization vulnerability",
                        "cvss_score": 5.9,
                        "affected_product": "WebLogic 14.1",
                        "asset": "wls.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-1086",
                        "description": "Linux kernel nf_tables use-after-free privilege escalation",
                        "cvss_score": 5.5,
                        "affected_product": "Ubuntu 22.04",
                        "asset": "db-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-22252",
                        "description": "VMware ESXi XHCI USB controller use-after-free",
                        "cvss_score": 5.3,
                        "affected_product": "ESXi 8.0",
                        "asset": "esxi-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-21351",
                        "description": "Windows SmartScreen security feature bypass",
                        "cvss_score": 5.1,
                        "affected_product": "Windows Server 2022",
                        "asset": "dc-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "MEDIUM",
                        "cve_id": "CVE-2024-22024",
                        "description": "Ivanti Connect Secure XXE in SAML component",
                        "cvss_score": 5.0,
                        "affected_product": "Ivanti Connect Secure",
                        "asset": "vpn.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-0567",
                        "description": "GnuTLS certificate chain verification weakness",
                        "cvss_score": 3.7,
                        "affected_product": "GnuTLS 3.8.2",
                        "asset": "app-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-0553",
                        "description": "GnuTLS RSA-PSK timing side-channel information disclosure",
                        "cvss_score": 3.5,
                        "affected_product": "GnuTLS 3.8.2",
                        "asset": "app-02.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2023-51765",
                        "description": "Postfix SMTP smuggling allowing email spoofing",
                        "cvss_score": 3.3,
                        "affected_product": "Postfix 3.8",
                        "asset": "mail-relay.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-22365",
                        "description": "Linux PAM namespace parsing denial of service",
                        "cvss_score": 3.1,
                        "affected_product": "PAM 1.5.3",
                        "asset": "auth.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-0841",
                        "description": "Linux kernel HugeTLB NULL pointer dereference",
                        "cvss_score": 2.8,
                        "affected_product": "Ubuntu 22.04",
                        "asset": "db-02.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-22195",
                        "description": "Jinja2 HTML attribute injection via xmlattr filter",
                        "cvss_score": 2.6,
                        "affected_product": "Jinja2 3.1.2",
                        "asset": "api.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-0690",
                        "description": "Ansible information disclosure in no_log module parameters",
                        "cvss_score": 2.4,
                        "affected_product": "Ansible 2.16",
                        "asset": "ansible.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-20918",
                        "description": "Oracle JDK Hotspot JIT compilation information leak",
                        "cvss_score": 2.2,
                        "affected_product": "JDK 21.0.1",
                        "asset": "java-app.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-20952",
                        "description": "Oracle JDK Security component improper certificate validation",
                        "cvss_score": 2.1,
                        "affected_product": "JDK 21.0.1",
                        "asset": "java-app.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-21319",
                        "description": "Microsoft .NET denial of service in X.509 certificate chain building",
                        "cvss_score": 2.0,
                        "affected_product": ".NET 8.0",
                        "asset": "dotnet-svc.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-0646",
                        "description": "Linux kernel kTLS out-of-bounds write in splice_read",
                        "cvss_score": 1.8,
                        "affected_product": "Ubuntu 22.04",
                        "asset": "k8s-node-01.corp.local",
                    },
                    {
                        "artifact_type": "vulnerability",
                        "severity": "LOW",
                        "cve_id": "CVE-2024-0775",
                        "description": "Linux kernel ext4 use-after-free during online resize",
                        "cvss_score": 1.5,
                        "affected_product": "Ubuntu 22.04",
                        "asset": "storage-01.corp.local",
                    },
                ],
            },
            "COMPLIANCE": {
                "status": "completed",
                "artifacts": [
                    {
                        "artifact_type": "compliance_score",
                        "framework": "NIST CSF 2.0",
                        "score": 68.0,
                        "categories_assessed": 23,
                        "categories_passing": 15,
                    },
                    {
                        "artifact_type": "compliance_score",
                        "framework": "ISO 27001:2022",
                        "score": 72.0,
                        "categories_assessed": 14,
                        "categories_passing": 10,
                    },
                    {
                        "artifact_type": "compliance_score",
                        "framework": "CMMC Level 2",
                        "score": 77.5,
                        "categories_assessed": 110,
                        "categories_passing": 85,
                    },
                ],
            },
            "THREAT_INTEL": {
                "status": "completed",
                "artifacts": [
                    {
                        "artifact_type": "threat_actor",
                        "name": "APT41 (Double Dragon)",
                        "risk_level": "CRITICAL",
                        "origin": "China",
                        "ttps": [
                            "T1190 - Exploit Public-Facing Application",
                            "T1059.001 - PowerShell",
                            "T1078 - Valid Accounts",
                            "T1133 - External Remote Services",
                        ],
                        "targets": [
                            "Healthcare",
                            "Telecom",
                            "Technology",
                            "Government",
                        ],
                        "confidence": 0.87,
                        "ioc_count": 34,
                    },
                    {
                        "artifact_type": "threat_actor",
                        "name": "FIN7 (Carbanak)",
                        "risk_level": "HIGH",
                        "origin": "Eastern Europe",
                        "ttps": [
                            "T1566.001 - Spearphishing Attachment",
                            "T1059.005 - Visual Basic",
                            "T1071.001 - Web Protocols",
                            "T1486 - Data Encrypted for Impact",
                        ],
                        "targets": [
                            "Financial Services",
                            "Hospitality",
                            "Retail",
                        ],
                        "confidence": 0.79,
                        "ioc_count": 21,
                    },
                ],
            },
            "RISK_ANALYST": {
                "status": "completed",
                "artifacts": [
                    {
                        "artifact_type": "recommendation",
                        "severity": "CRITICAL",
                        "title": "Patch FortiOS and PAN-OS immediately",
                        "description": "CVE-2024-21762 and CVE-2024-3400 are actively exploited in the wild. Apply vendor patches within 24 hours or implement WAF-based virtual patching as an interim measure.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "CRITICAL",
                        "title": "Rotate VPN and remote-access credentials",
                        "description": "Ivanti Connect Secure and ConnectWise ScreenConnect vulnerabilities may have allowed credential harvesting. Force password resets for all remote-access accounts.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "HIGH",
                        "title": "Implement network segmentation for CI/CD",
                        "description": "Jenkins arbitrary file read (CVE-2024-23897) could expose secrets. Isolate CI/CD infrastructure behind dedicated firewall zones with least-privilege access.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "HIGH",
                        "title": "Enable MFA for all administrative interfaces",
                        "description": "Multiple authentication bypass vulnerabilities detected. Enforce multi-factor authentication on firewalls, VPN gateways, and management consoles.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "HIGH",
                        "title": "Upgrade NIST CSF compliance to 80%+",
                        "description": "Current NIST CSF 2.0 score of 68% leaves gaps in Detect and Respond categories. Prioritize deployment of SIEM correlation rules and incident response playbooks.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "MEDIUM",
                        "title": "Review and harden email gateway configuration",
                        "description": "Postfix SMTP smuggling and Outlook preview-pane RCE vulnerabilities indicate email infrastructure gaps. Implement DMARC enforcement and disable HTML preview for external messages.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "MEDIUM",
                        "title": "Conduct APT41 threat hunt",
                        "description": "87% confidence match for APT41 activity patterns. Execute targeted threat hunt focusing on T1190 (Exploit Public-Facing Application) across perimeter devices and review 90-day DNS logs for known C2 indicators.",
                    },
                    {
                        "artifact_type": "recommendation",
                        "severity": "LOW",
                        "title": "Schedule kernel and runtime library updates",
                        "description": "Multiple low-severity Linux kernel and library vulnerabilities identified. Schedule patching during next maintenance window to reduce attack surface.",
                    },
                ],
            },
        },
        "activity_log": [
            {
                "timestamp": "2026-02-15T14:23:01.100",
                "event_type": "state_change",
                "summary": "Pipeline 'Full Security Assessment' started",
            },
            {
                "timestamp": "2026-02-15T14:23:01.250",
                "event_type": "a2a_send",
                "summary": "ORCHESTRATOR -> RECON: Begin network reconnaissance and vulnerability scan",
            },
            {
                "timestamp": "2026-02-15T14:23:02.400",
                "event_type": "mcp_call",
                "summary": "RECON -> VulnScanner MCP: scan_network(targets='10.0.0.0/24')",
            },
            {
                "timestamp": "2026-02-15T14:23:03.100",
                "event_type": "mcp_response",
                "summary": "VulnScanner MCP -> RECON: 27 vulnerabilities identified across 15 hosts",
            },
            {
                "timestamp": "2026-02-15T14:23:03.200",
                "event_type": "a2a_send",
                "summary": "ORCHESTRATOR -> COMPLIANCE: Assess compliance posture against NIST, ISO, CMMC",
            },
            {
                "timestamp": "2026-02-15T14:23:03.800",
                "event_type": "mcp_call",
                "summary": "COMPLIANCE -> ComplianceDB MCP: evaluate_controls(frameworks=['NIST','ISO','CMMC'])",
            },
            {
                "timestamp": "2026-02-15T14:23:04.200",
                "event_type": "a2a_send",
                "summary": "ORCHESTRATOR -> THREAT_INTEL: Correlate findings with threat intelligence feeds",
            },
            {
                "timestamp": "2026-02-15T14:23:04.800",
                "event_type": "mcp_call",
                "summary": "THREAT_INTEL -> ThreatFeed MCP: query_actors(iocs=34, sector='technology')",
            },
            {
                "timestamp": "2026-02-15T14:23:05.300",
                "event_type": "a2a_send",
                "summary": "ORCHESTRATOR -> RISK_ANALYST: Synthesize all findings into risk assessment",
            },
            {
                "timestamp": "2026-02-15T14:23:05.900",
                "event_type": "a2a_receive",
                "summary": "RISK_ANALYST -> ORCHESTRATOR: Risk assessment complete (score=42, grade=B)",
            },
            {
                "timestamp": "2026-02-15T14:23:06.000",
                "event_type": "state_change",
                "summary": "Pipeline 'Full Security Assessment' completed successfully (4/4 steps, 5.2s)",
            },
        ],
    }


def _self_test() -> None:
    """Run built-in self-test: generate all report formats and validate."""
    import tempfile

    banner_line = "=" * 68
    print(banner_line)
    print("  SecureMesh Report Generators -- Self-Test")
    print("  Author: Akintade Akinokun")
    print(banner_line)
    print()

    sample = _build_sample_data()

    # Count expected vulnerabilities for validation
    vulns = _extract_vulnerabilities(sample)
    crit = sum(1 for v in vulns if v.get("severity") == "CRITICAL")
    high = sum(1 for v in vulns if v.get("severity") == "HIGH")
    med = sum(1 for v in vulns if v.get("severity") == "MEDIUM")
    low = sum(1 for v in vulns if v.get("severity") == "LOW")
    print(f"  Sample data loaded:")
    print(f"    Vulnerabilities : {len(vulns)} total ({crit} CRITICAL, {high} HIGH, {med} MEDIUM, {low} LOW)")
    print(f"    Risk score      : {sample['risk_score']} (grade {sample['risk_grade']})")
    print(f"    Activity events : {len(sample['activity_log'])}")
    print(f"    Agent results   : {', '.join(sample['agent_results'].keys())}")
    print()

    tmpdir = tempfile.mkdtemp(prefix="securemesh_reports_")
    results: Dict[str, str] = {}
    passed = 0
    failed = 0

    # --- Test 1: HTML Report ---
    test_name = "HTML Report Generation"
    print(f"  [TEST] {test_name}")
    try:
        gen = HTMLReportGenerator()
        path = gen.generate(sample, os.path.join(tmpdir, "test_report.html"))
        assert os.path.isfile(path), "HTML file not created"
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        assert "<!DOCTYPE html>" in content, "Missing DOCTYPE"
        assert "SecureMesh" in content, "Missing branding"
        assert "risk_score" in content or "Risk Score" in content, "Missing risk section"
        assert "CVE-2024-21762" in content, "Missing sample CVE"
        assert "APT41" in content, "Missing threat actor"
        size = os.path.getsize(path)
        results["html"] = path
        print(f"         PASS  ({size:,} bytes) -> {path}")
        passed += 1
    except Exception as exc:
        print(f"         FAIL  {exc}")
        failed += 1

    # --- Test 2: Markdown Report ---
    test_name = "Markdown Report Generation"
    print(f"  [TEST] {test_name}")
    try:
        gen = MarkdownReportGenerator()
        path = gen.generate(sample, os.path.join(tmpdir, "test_report.md"))
        assert os.path.isfile(path), "Markdown file not created"
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        assert "# SecureMesh" in content, "Missing header"
        assert "## Executive Summary" in content, "Missing executive summary"
        assert "## Risk Score" in content, "Missing risk section"
        assert "## Vulnerability Findings" in content, "Missing vuln section"
        assert "## Compliance Posture" in content, "Missing compliance section"
        assert "## Threat Intelligence" in content, "Missing threat section"
        assert "## Recommendations" in content, "Missing recommendations"
        assert "CVE-2024-21762" in content, "Missing sample CVE"
        size = os.path.getsize(path)
        results["markdown"] = path
        print(f"         PASS  ({size:,} bytes) -> {path}")
        passed += 1
    except Exception as exc:
        print(f"         FAIL  {exc}")
        failed += 1

    # --- Test 3: JSON Report ---
    test_name = "JSON Report Generation"
    print(f"  [TEST] {test_name}")
    try:
        gen = JSONReportGenerator()
        path = gen.generate(sample, os.path.join(tmpdir, "test_report.json"))
        assert os.path.isfile(path), "JSON file not created"
        with open(path, "r", encoding="utf-8") as f:
            parsed = json.load(f)
        assert "report_metadata" in parsed, "Missing report_metadata"
        assert "pipeline" in parsed, "Missing pipeline"
        assert "risk" in parsed, "Missing risk"
        assert "vulnerabilities" in parsed, "Missing vulnerabilities"
        assert parsed["vulnerabilities"]["total"] == len(vulns), "Vulnerability count mismatch"
        assert parsed["risk"]["score"] == 42.0, "Risk score mismatch"
        assert parsed["risk"]["grade"] == "B", "Risk grade mismatch"
        size = os.path.getsize(path)
        results["json"] = path
        print(f"         PASS  ({size:,} bytes) -> {path}")
        passed += 1
    except Exception as exc:
        print(f"         FAIL  {exc}")
        failed += 1

    # --- Test 4: ReportSuite (all formats) ---
    test_name = "ReportSuite (all formats)"
    print(f"  [TEST] {test_name}")
    try:
        suite_dir = os.path.join(tmpdir, "suite_output")
        suite = ReportSuite(output_dir=suite_dir)
        paths = suite.generate_all(sample)
        assert len(paths) == 3, "Expected 3 report paths"
        for fmt, path in paths.items():
            assert os.path.isfile(path), f"{fmt} file not created"
        suite_sizes = {}
        for fmt, path in paths.items():
            suite_sizes[fmt] = os.path.getsize(path)
        sizes_str = ", ".join(
            f"{fmt}={sz:,}B" for fmt, sz in suite_sizes.items()
        )
        print(f"         PASS  ({sizes_str})")
        print(f"         Output dir: {suite_dir}")
        passed += 1
    except Exception as exc:
        print(f"         FAIL  {exc}")
        failed += 1

    # --- Summary ---
    print()
    print(banner_line)
    total = passed + failed
    status = "ALL PASSED" if failed == 0 else f"{failed} FAILED"
    print(f"  Results: {passed}/{total} tests passed -- {status}")
    if results:
        print()
        print("  Generated files:")
        for fmt, path in results.items():
            size = os.path.getsize(path)
            print(f"    [{fmt.upper():>8}]  {size:>8,} bytes  {path}")
    print(banner_line)


if __name__ == "__main__":
    _self_test()
