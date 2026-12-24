"""Render an analysis as text, JSON or a standalone HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime

from .analysis import Analyzer, Finding

BAR = "=" * 66


def _fmt(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S") if moment else "-"


def render_text(analyzer: Analyzer, findings: list[Finding], top: int,
                show_malformed: bool, path: str) -> str:
    summary = analyzer.summary(top=top)
    lines = [
        BAR,
        " logsentry report",
        BAR,
        f"file             {path}",
        f"lines read       {summary['total_lines']}",
        f"parsed           {summary['parsed']}",
        f"successful       {summary['successful']}",
        f"failed           {summary['failed']}",
        f"success rate     {summary['success_rate']}%",
        f"malformed        {summary['malformed']}",
        f"unique users     {summary['unique_users']}",
        f"unique sources   {summary['unique_ips']}",
        f"time range       {_fmt(analyzer.first_event)} -> {_fmt(analyzer.last_event)}",
    ]

    if summary["by_source"]:
        sources = ", ".join(f"{name} ({count})" for name, count in summary["by_source"].items())
        lines.append(f"formats          {sources}")

    if summary["top_failed_ips"]:
        lines += ["", "top sources by failed logins"]
        for ip, count in summary["top_failed_ips"]:
            lines.append(f"  {ip:<18}{count:>6}")

    if summary["top_failed_users"]:
        lines += ["", "most targeted accounts"]
        for user, count in summary["top_failed_users"]:
            lines.append(f"  {user:<18}{count:>6}")

    lines += ["", BAR]
    if findings:
        lines.append(f" findings: {len(findings)}")
        lines.append(BAR)
        for finding in findings:
            lines.append(f"  [{finding.severity.upper():<6}] {finding.kind}  {finding.ip}")
            lines.append(f"           {finding.detail}")
            lines.append(
                f"           {_fmt(finding.first_seen)} -> {_fmt(finding.last_seen)}"
            )
    else:
        lines.append(" findings: none above the configured threshold")
        lines.append(BAR)

    if show_malformed and analyzer.malformed:
        lines += ["", "malformed lines"]
        for line_no, raw in analyzer.malformed:
            lines.append(f"  line {line_no}: {raw}")
        if analyzer.malformed_total > len(analyzer.malformed):
            lines.append(
                f"  ... {analyzer.malformed_total - len(analyzer.malformed)} more not shown"
            )

    return "\n".join(lines)


def render_json(analyzer: Analyzer, findings: list[Finding], top: int,
                show_malformed: bool, path: str) -> str:
    payload = {
        "tool": "logsentry",
        "file": path,
        "summary": analyzer.summary(top=top),
        "findings": [
            {
                "kind": f.kind,
                "severity": f.severity,
                "ip": f.ip,
                "count": f.count,
                "first_seen": _fmt(f.first_seen),
                "last_seen": _fmt(f.last_seen),
                "detail": f.detail,
            }
            for f in findings
        ],
    }
    if show_malformed:
        payload["malformed"] = [
            {"line": line_no, "raw": raw} for line_no, raw in analyzer.malformed
        ]
    return json.dumps(payload, indent=2)


_CSS = """
:root {
  --bg: #070708;
  --glass: rgba(20, 20, 23, 0.58);
  --glass-strong: rgba(16, 16, 19, 0.88);
  --border: rgba(255, 255, 255, 0.07);
  --border-hi: rgba(255, 255, 255, 0.14);
  --inner-light: inset 0 1px 0 0 rgba(255, 255, 255, 0.07);
  --text: #f4f4f5;
  --muted: #a1a1aa;
  --dim: #71717a;
  --crimson: #e11d48;
  --crimson-soft: rgba(225, 29, 72, 0.14);
  --crimson-bd: rgba(225, 29, 72, 0.28);
  --amber: #d97706;
  --amber-soft: rgba(217, 119, 6, 0.13);
  --amber-bd: rgba(217, 119, 6, 0.28);
  --emerald: #10b981;
  --emerald-soft: rgba(16, 185, 129, 0.12);
  --emerald-bd: rgba(16, 185, 129, 0.26);
  --sans: "Inter", system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  color-scheme: dark;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg); color: var(--text); font-family: var(--sans);
  min-height: 100vh; display: flex; overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}
.ambient { position: fixed; inset: 0; z-index: 0; overflow: hidden; pointer-events: none; }
.orb { position: absolute; border-radius: 50%; filter: blur(120px); opacity: .5; }
.orb-1 { width: 520px; height: 520px; background: #7f1d1d; top: -180px; left: 200px; }
.orb-2 { width: 460px; height: 460px; background: #78350f; bottom: -200px; right: -80px; opacity: .38; }
.orb-3 { width: 380px; height: 380px; background: #4c0519; top: 45%; left: -160px; opacity: .35; }

.sidebar {
  position: sticky; top: 0; height: 100vh; width: 232px; flex: 0 0 232px;
  background: var(--glass-strong); border-right: 1px solid var(--border);
  padding: 22px 14px; z-index: 2; backdrop-filter: blur(18px);
}
.brand { display: flex; align-items: center; gap: 10px; padding: 0 8px 22px; }
.brand-logo {
  width: 30px; height: 30px; border-radius: 9px; display: grid; place-items: center;
  background: linear-gradient(160deg, #e11d48, #9f1239);
  box-shadow: var(--inner-light), 0 4px 14px rgba(225, 29, 72, .35);
}
.brand span { font-weight: 600; letter-spacing: -.2px; font-size: 15px; }
.nav-label {
  font-size: 10px; letter-spacing: 1.4px; text-transform: uppercase;
  color: var(--dim); padding: 16px 10px 8px; font-weight: 600;
}
.nav-item {
  display: flex; align-items: center; justify-content: space-between;
  padding: 8px 10px; border-radius: 8px; color: var(--muted);
  font-size: 13px; text-decoration: none; border: 1px solid transparent;
}
.nav-item:hover { background: rgba(255,255,255,.04); color: var(--text); }
.nav-item.active {
  background: rgba(255,255,255,.06); color: var(--text);
  border-color: var(--border); box-shadow: var(--inner-light);
}
.badge {
  font-family: var(--mono); font-size: 10px; padding: 1px 6px; border-radius: 20px;
  background: var(--crimson-soft); color: #fb7185; border: 1px solid var(--crimson-bd);
}
.nav-meta {
  padding: 8px 10px; font-family: var(--mono); font-size: 11px;
  color: var(--dim); word-break: break-all;
}

main { flex: 1; padding: 22px 26px 60px; position: relative; z-index: 1; min-width: 0; }
.topbar {
  display: flex; align-items: flex-start; justify-content: space-between;
  gap: 16px; margin-bottom: 20px; flex-wrap: wrap;
}
h1 { font-size: 20px; font-weight: 600; letter-spacing: -.4px; }
.sub { color: var(--muted); font-size: 12.5px; margin-top: 5px; font-family: var(--mono); }
.chips { display: flex; gap: 8px; flex-wrap: wrap; }
.chip {
  font-size: 11.5px; color: var(--muted); padding: 5px 11px; border-radius: 7px;
  background: rgba(255,255,255,.03); border: 1px solid var(--border);
  font-family: var(--mono);
}

.card {
  background: var(--glass); border: 1px solid var(--border); border-radius: 13px;
  box-shadow: var(--inner-light); backdrop-filter: blur(12px);
}
.card-head {
  display: flex; align-items: center; justify-content: space-between;
  padding: 15px 18px 0; font-size: 13px; font-weight: 600;
}
.card-body { padding: 14px 18px 18px; }

.kpis {
  display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 14px;
}
.kpi { padding: 14px 16px; }
.kpi .n {
  font-family: var(--mono); font-size: 22px; font-weight: 600; letter-spacing: -.6px;
  display: block; line-height: 1.25;
}
.kpi .l {
  font-size: 10px; letter-spacing: 1.2px; text-transform: uppercase;
  color: var(--dim); font-weight: 600;
}
.kpi .s { font-size: 11px; color: var(--dim); margin-top: 2px; }

.posture { display: flex; align-items: center; gap: 22px; padding: 20px 22px; margin-bottom: 14px; }
.ring {
  width: 92px; height: 92px; border-radius: 50%; display: grid; place-items: center;
  flex: 0 0 92px; position: relative;
}
.ring .inner {
  width: 74px; height: 74px; border-radius: 50%; background: #0b0b0d;
  display: grid; place-items: center; text-align: center;
}
.ring .lvl { font-family: var(--mono); font-size: 13px; font-weight: 600; letter-spacing: .5px; }
.ring .cap { font-size: 9px; color: var(--dim); letter-spacing: 1px; text-transform: uppercase; }
.posture h2 { font-size: 15px; font-weight: 600; margin-bottom: 5px; }
.posture p { color: var(--muted); font-size: 12.5px; line-height: 1.55; }

section { margin-bottom: 14px; }
table { width: 100%; border-collapse: collapse; }
th, td {
  text-align: left; padding: 9px 18px; font-size: 12.5px;
  border-top: 1px solid var(--border); vertical-align: middle;
}
th {
  color: var(--dim); font-size: 10px; letter-spacing: 1.1px; text-transform: uppercase;
  font-weight: 600; border-top: none; padding-bottom: 8px;
}
tbody tr:hover { background: rgba(255,255,255,.022); }
td.mono, .mono { font-family: var(--mono); }
.pill {
  display: inline-block; font-size: 10px; font-weight: 700; letter-spacing: .8px;
  padding: 3px 9px; border-radius: 20px; text-transform: uppercase;
}
.pill.high { background: var(--crimson-soft); color: #fb7185; border: 1px solid var(--crimson-bd); }
.pill.medium { background: var(--amber-soft); color: #fbbf24; border: 1px solid var(--amber-bd); }
.pill.low, .pill.clean { background: var(--emerald-soft); color: #34d399; border: 1px solid var(--emerald-bd); }
code {
  font-family: var(--mono); font-size: 11.5px; background: rgba(255,255,255,.05);
  padding: 2px 7px; border-radius: 5px; white-space: nowrap; color: #e4e4e7;
}
.empty { padding: 26px 18px; text-align: center; color: var(--dim); font-size: 12.5px; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
footer { color: #3f3f46; font-size: 11px; margin-top: 26px; font-family: var(--mono); }
@media (max-width: 900px) {
  body { flex-direction: column; }
  .sidebar { position: relative; height: auto; width: auto; flex: none; }
  .kpis { grid-template-columns: repeat(2, 1fr); }
  .two { grid-template-columns: 1fr; }
  main { padding: 18px; }
}
"""


def _esc(value) -> str:
    return html.escape(str(value))


def _risk(findings: list[Finding]) -> tuple[str, str, str]:
    """Return (level, colour, one-line explanation) for the posture panel."""
    if not findings:
        return (
            "clean",
            "#10b981",
            "No source crossed the failure threshold inside the detection window.",
        )
    if any(f.severity == "high" for f in findings):
        return (
            "high",
            "#e11d48",
            "A source produced a burst of failures and then authenticated successfully.",
        )
    return (
        "medium",
        "#d97706",
        "A source crossed the failure threshold inside the detection window.",
    )


def render_html(analyzer: Analyzer, findings: list[Finding], top: int,
                show_malformed: bool, path: str) -> str:
    summary = analyzer.summary(top=top)

    kpis = [
        ("lines read", summary["total_lines"], f"{summary['malformed']} malformed"),
        ("parsed", summary["parsed"], f"{len(summary['by_source'])} format(s)"),
        ("successful", summary["successful"], f"{summary['success_rate']}% of parsed"),
        ("failed", summary["failed"], "failed logins"),
        ("unique users", summary["unique_users"], "accounts seen"),
        ("unique sources", summary["unique_ips"], "source addresses"),
    ]
    kpi_html = "".join(
        f'<div class="card kpi"><span class="n">{_esc(n)}</span>'
        f'<span class="l">{_esc(label)}</span><div class="s">{_esc(sub)}</div></div>'
        for label, n, sub in kpis
    )

    level, colour, explanation = _risk(findings)
    posture = (
        f'<div class="card posture">'
        f'<div class="ring" style="background:conic-gradient({colour} '
        f'{min(len(findings) * 50, 100)}%, rgba(255,255,255,.06) 0)">'
        f'<div class="inner"><span class="lvl" style="color:{colour}">{_esc(level.upper())}</span>'
        f'<span class="cap">risk</span></div></div>'
        f'<div><h2>{_esc(len(findings))} finding(s)</h2>'
        f'<p>{_esc(explanation)}</p></div></div>'
    )

    if findings:
        rows = "".join(
            f"<tr><td><span class='pill {_esc(f.severity)}'>{_esc(f.severity)}</span></td>"
            f"<td><code>{_esc(f.kind)}</code></td>"
            f"<td class='mono'>{_esc(f.ip)}</td>"
            f"<td class='mono'>{_esc(f.count)}</td>"
            f"<td class='mono'>{_esc(_fmt(f.first_seen))}</td>"
            f"<td class='mono'>{_esc(_fmt(f.last_seen))}</td>"
            f"<td>{_esc(f.detail)}</td></tr>"
            for f in findings
        )
        findings_html = (
            "<table><thead><tr><th>Severity</th><th>Finding</th><th>Source</th>"
            "<th>Count</th><th>First seen</th><th>Last seen</th><th>Detail</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>"
        )
    else:
        findings_html = '<p class="empty">No findings above the configured threshold.</p>'

    def counter_card(items, label: str, heading: str, anchor: str) -> str:
        if not items:
            body = '<p class="empty">No data.</p>'
        else:
            rows = "".join(
                f"<tr><td><code>{_esc(name)}</code></td>"
                f"<td class='mono'>{_esc(count)}</td></tr>"
                for name, count in items
            )
            body = (
                f"<table><thead><tr><th>{_esc(label)}</th><th>Failed logins</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>"
            )
        return (
            f'<div class="card" id="{anchor}"><div class="card-head">{_esc(heading)}</div>'
            f'{body}</div>'
        )

    malformed_html = ""
    if show_malformed and analyzer.malformed:
        rows = "".join(
            f"<tr><td class='mono'>{_esc(line_no)}</td>"
            f"<td><code>{_esc(raw)}</code></td></tr>"
            for line_no, raw in analyzer.malformed
        )
        malformed_html = (
            '<section class="card" id="malformed">'
            '<div class="card-head">Malformed lines'
            f'<span class="chip">{_esc(analyzer.malformed_total)}</span></div>'
            "<table><thead><tr><th>Line</th><th>Content</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></section>"
        )

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    nav_findings = (
        f'<span class="badge">{len(findings)}</span>' if findings else ""
    )
    nav_malformed = (
        '<a class="nav-item" href="#malformed">Malformed</a>' if malformed_html else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogSentry report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>{_CSS}</style></head>
<body>
<div class="ambient"><span class="orb orb-1"></span><span class="orb orb-2"></span><span class="orb orb-3"></span></div>

<aside class="sidebar">
  <div class="brand">
    <div class="brand-logo">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff"
           stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
    </div>
    <span>LogSentry</span>
  </div>
  <p class="nav-label">Report</p>
  <a class="nav-item active" href="#overview">Overview</a>
  <a class="nav-item" href="#findings">Findings {nav_findings}</a>
  <a class="nav-item" href="#sources">Top sources</a>
  <a class="nav-item" href="#accounts">Accounts</a>
  {nav_malformed}
  <p class="nav-label">Input</p>
  <div class="nav-meta">{_esc(path)}</div>
  <div class="nav-meta">{_esc(_fmt(analyzer.first_event))}<br>{_esc(_fmt(analyzer.last_event))}</div>
</aside>

<main>
  <div class="topbar" id="overview">
    <div>
      <h1>Authentication log report</h1>
      <p class="sub">{_esc(path)} &middot; {_esc(_fmt(analyzer.first_event))} to {_esc(_fmt(analyzer.last_event))}</p>
    </div>
    <div class="chips">
      <span class="chip">{_esc(summary['parsed'])} parsed</span>
      <span class="chip">{_esc(summary['malformed'])} malformed</span>
      <span class="chip">{_esc(len(findings))} findings</span>
    </div>
  </div>

  <section class="kpis">{kpi_html}</section>

  {posture}

  <section class="card" id="findings">
    <div class="card-head">Findings</div>
    {findings_html}
  </section>

  <section class="two">
    {counter_card(summary['top_failed_ips'], 'Source IP', 'Top sources by failed logins', 'sources')}
    {counter_card(summary['top_failed_users'], 'Account', 'Most targeted accounts', 'accounts')}
  </section>

  {malformed_html}

  <footer>logsentry &middot; generated {_esc(generated)} &middot; generated sample data only</footer>
</main>
</body></html>
"""
