"""Render an analysis as text, JSON or a standalone HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime

from .analysis import Analyzer, Finding

WIDTH = 74

KIND_LABELS = {
    "brute_force": "Burst from one source",
    "account_brute_force": "Repeated failures against one account",
    "password_spray": "Password spraying across accounts",
    "success_after_failures": "Success after repeated failures",
}


def _fmt(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S") if moment else "-"


def _clock(moment: datetime | None) -> str:
    return moment.strftime("%H:%M:%S") if moment else "-"


def _rule(title: str) -> str:
    return f"{title}\n" + "-" * len(title)


def _table(headers: list[str], rows: list[list[str]], align: str) -> str:
    """Draw a boxed table. `align` is one character per column: l or r."""
    widths = [len(head) for head in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def line(left: str, middle: str, right: str, fill: str = "-") -> str:
        return left + middle.join(fill * (width + 2) for width in widths) + right

    def cells(values: list[str]) -> str:
        parts = []
        for index, value in enumerate(values):
            if align[index] == "r":
                parts.append(" " + value.rjust(widths[index]) + " ")
            else:
                parts.append(" " + value.ljust(widths[index]) + " ")
        return "|" + "|".join(parts) + "|"

    out = [line("+", "+", "+"), cells(headers), line("+", "+", "+")]
    out.extend(cells(row) for row in rows)
    out.append(line("+", "+", "+"))
    return "\n".join(out)


def _share(count: int, total: int) -> str:
    if not total:
        return "0.0%"
    return f"{count / total * 100:.1f}%"


def render_text(analyzer: Analyzer, findings: list[Finding], top: int,
                show_malformed: bool, path: str) -> str:
    summary = analyzer.summary(top=top)
    total_failures = summary["failed"]

    lines = [
        "=" * WIDTH,
        " LogSentry · authentication log triage",
        f" week 2 · repeated failed logins · window {analyzer.window_minutes} min "
        f"/ threshold {analyzer.threshold}",
        "=" * WIDTH,
        f"  file           {path}",
        f"  events         {summary['total_lines']:,} lines · "
        f"{summary['parsed']:,} parsed · {summary['malformed']:,} malformed",
        f"  results        {summary['successful']:,} successful · "
        f"{summary['failed']:,} failed ({summary['success_rate']}% success)",
        f"  accounts       {summary['unique_users']} users · "
        f"{summary['unique_ips']} sources",
        f"  time span      {_fmt(analyzer.first_event)} → {_fmt(analyzer.last_event)}",
    ]

    if summary["by_source"]:
        formats = ", ".join(f"{name} ({count})" for name, count in summary["by_source"].items())
        lines.append(f"  formats        {formats}")

    if summary["top_failed_ips"]:
        rows = [
            [str(rank), ip, str(count), str(analyzer.successes_by_ip.get(ip, 0)),
             _share(count, total_failures)]
            for rank, (ip, count) in enumerate(summary["top_failed_ips"], start=1)
        ]
        lines += ["", _rule(f"top {len(rows)} sources by failed logins"),
                  _table(["#", "source", "failed", "successes", "share"], rows, "rlrrr")]

    if summary["top_failed_users"]:
        rows = [
            [str(rank), user, str(count), _share(count, total_failures)]
            for rank, (user, count) in enumerate(summary["top_failed_users"], start=1)
        ]
        lines += ["", _rule(f"top {len(rows)} accounts targeted"),
                  _table(["#", "account", "failed", "share"], rows, "rlrr")]

    lines += ["", _rule(f"findings · {len(findings)}")]
    if findings:
        for index, finding in enumerate(findings, start=1):
            label = KIND_LABELS.get(finding.kind, finding.kind)
            lines += [
                f"  {index}. [{finding.severity.upper()}] {label}",
                f"     {finding.detail}",
                f"     {_fmt(finding.first_seen)} → {_fmt(finding.last_seen)} "
                f"({_clock(finding.first_seen)}–{_clock(finding.last_seen)})",
                "",
            ]
        lines.pop()
    else:
        lines.append("  none above the configured threshold")

    if show_malformed and analyzer.malformed:
        lines += ["", _rule(f"malformed lines · {analyzer.malformed_total}")]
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
        "rule": {
            "window_minutes": analyzer.window_minutes,
            "threshold": analyzer.threshold,
            "spray_min_accounts": analyzer.spray_accounts,
        },
        "summary": analyzer.summary(top=top),
        "findings": [
            {
                "kind": f.kind,
                "severity": f.severity,
                "ip": f.ip,
                "user": f.user,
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


# ---------------------------------------------------------------------------
# HTML report
#
# Deliberately a different object from the week-1 dashboard: a light case file
# that reads like something an analyst hands over, not a console. One column,
# paper background, no sidebar, no external font, no JavaScript, so the file
# opens offline and prints.
# ---------------------------------------------------------------------------

_CSS = """
:root {
  --paper: #faf9f6;
  --ink: #1c1917;
  --ink-soft: #57534e;
  --rule: #e7e5e4;
  --rule-soft: #f0eee9;
  --high: #b91c1c;
  --high-bg: #fef2f2;
  --medium: #b45309;
  --medium-bg: #fffbeb;
  --accent: #1e3a8a;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  --serif: Georgia, "Iowan Old Style", "Times New Roman", serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--paper); color: var(--ink); }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 14px; line-height: 1.55; -webkit-font-smoothing: antialiased;
}
.sheet { max-width: 940px; margin: 0 auto; padding: 40px 36px 56px; }

.masthead { display: flex; align-items: flex-end; justify-content: space-between;
  gap: 24px; padding-bottom: 14px; border-bottom: 2px solid var(--ink); flex-wrap: wrap; }
.wordmark { font-family: var(--serif); font-size: 30px; letter-spacing: -.5px; }
.wordmark .mark { color: var(--accent); }
.masthead .meta { font-family: var(--mono); font-size: 11px; color: var(--ink-soft);
  text-align: right; line-height: 1.7; }

.lede { margin: 22px 0 6px; font-family: var(--serif); font-size: 19px; line-height: 1.45; }
.lede b { font-weight: 600; }

.strip { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0;
  margin: 22px 0 26px; border: 1px solid var(--rule); background: #fff; }
.cell { padding: 14px 16px; border-right: 1px solid var(--rule); }
.cell:last-child { border-right: none; }
.cell .n { font-family: var(--mono); font-size: 21px; font-weight: 600; display: block; line-height: 1.2; }
.cell .l { font-size: 10px; letter-spacing: 1.3px; text-transform: uppercase; color: var(--ink-soft); }
.cell .s { font-size: 11px; color: var(--ink-soft); }

.rulebox { display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap;
  padding: 11px 14px; background: #fff; border: 1px solid var(--rule);
  border-left: 3px solid var(--accent); margin-bottom: 28px; }
.rulebox .k { font-size: 10px; letter-spacing: 1.2px; text-transform: uppercase; color: var(--ink-soft); }
.rulebox .v { font-family: var(--mono); font-size: 12.5px; }

h2 { font-family: var(--serif); font-size: 17px; font-weight: 600; margin: 0 0 2px; }
.sub { color: var(--ink-soft); font-size: 12px; margin: 0 0 14px; }

.finding { background: #fff; border: 1px solid var(--rule); border-left-width: 3px;
  padding: 16px 18px; margin-bottom: 12px; }
.finding.high { border-left-color: var(--high); }
.finding.medium { border-left-color: var(--medium); }
.finding .head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.finding .kind { font-weight: 600; font-size: 14.5px; }
.tag { font-family: var(--mono); font-size: 9.5px; letter-spacing: 1px; text-transform: uppercase;
  padding: 2px 7px; border: 1px solid currentColor; }
.tag.high { color: var(--high); background: var(--high-bg); }
.tag.medium { color: var(--medium); background: var(--medium-bg); }
.finding .subject { font-family: var(--mono); font-size: 12.5px; color: var(--accent); }
.finding .detail { margin: 8px 0 0; }
.finding .when { font-family: var(--mono); font-size: 11px; color: var(--ink-soft); margin-top: 6px; }
.timeline { margin-top: 12px; }
.timeline .axis { display: flex; justify-content: space-between;
  font-family: var(--mono); font-size: 10px; color: var(--ink-soft); margin-top: 2px; }

table { width: 100%; border-collapse: collapse; background: #fff;
  border: 1px solid var(--rule); }
th, td { text-align: left; padding: 8px 14px; border-bottom: 1px solid var(--rule-soft); }
th { font-size: 10px; letter-spacing: 1.2px; text-transform: uppercase;
  color: var(--ink-soft); border-bottom: 1px solid var(--rule); font-weight: 600; }
tr:last-child td { border-bottom: none; }
td.mono, th.mono { font-family: var(--mono); }
td.num, th.num { text-align: right; font-family: var(--mono); }
.bar { height: 5px; background: var(--rule-soft); position: relative; min-width: 60px; }
.bar span { position: absolute; inset: 0 auto 0 0; background: var(--accent); opacity: .55; }

.two { display: grid; grid-template-columns: 1fr 1fr; gap: 22px; margin-top: 30px; }
.empty { background: #fff; border: 1px solid var(--rule); padding: 22px; text-align: center;
  color: var(--ink-soft); }

footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid var(--rule);
  font-family: var(--mono); font-size: 10.5px; color: var(--ink-soft);
  display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
@media (max-width: 720px) {
  .strip { grid-template-columns: repeat(2, 1fr); }
  .two { grid-template-columns: 1fr; }
  .sheet { padding: 26px 18px 40px; }
}
"""


def _esc(value) -> str:
    return html.escape(str(value))


def _verdict(findings: list[Finding]) -> tuple[str, str]:
    if not findings:
        return "clear", "No source or account crossed the threshold inside the window."
    if any(f.severity == "high" for f in findings):
        return "attention", (
            f"{len(findings)} pattern(s) crossed the rule, at least one by a wide "
            "margin. Read the burst, not the count."
        )
    return "watch", f"{len(findings)} pattern(s) crossed the rule inside the window."


def _timeline(finding: Finding) -> str:
    """A dot per failure, placed by time, so the burst is visible at a glance."""
    events = list(finding.events)
    width, height = 600.0, 26.0
    if not events:
        return ""
    span = (events[-1] - events[0]).total_seconds()
    dots = []
    for index, moment in enumerate(events):
        if span > 0:
            x = (moment - events[0]).total_seconds() / span * (width - 2) + 1
        else:
            x = width / 2
        dots.append(
            f'<rect x="{x:.2f}" y="7" width="3.2" height="12" rx="1.2" fill="#b91c1c" '
            f'fill-opacity="0.8"><title>{_esc(_fmt(moment))}</title></rect>'
        )
    return (
        f'<div class="timeline">'
        f'<svg viewBox="0 0 {width:.0f} {height:.0f}" preserveAspectRatio="none" '
        f'width="100%" height="{height:.0f}" role="img" aria-label="failure times">'
        f'<line x1="0" y1="{height / 2:.1f}" x2="{width:.0f}" y2="{height / 2:.1f}" '
        f'stroke="#e7e5e4" stroke-width="1"/>'
        + "".join(dots) +
        f'</svg>'
        f'<div class="axis"><span>{_esc(_clock(events[0]))}</span>'
        f'<span>{len(events)} failures</span>'
        f'<span>{_esc(_clock(events[-1]))}</span></div></div>'
    )


def render_html(analyzer: Analyzer, findings: list[Finding], top: int,
                show_malformed: bool, path: str) -> str:
    summary = analyzer.summary(top=top)
    verdict, verdict_text = _verdict(findings)
    total_failures = summary["failed"] or 1

    strip = "".join(
        f'<div class="cell"><span class="n">{_esc(value)}</span>'
        f'<span class="l">{_esc(label)}</span><div class="s">{_esc(sub)}</div></div>'
        for label, value, sub in [
            ("events parsed", f"{summary['parsed']:,}",
             f"{summary['malformed']:,} malformed"),
            ("failed logins", f"{summary['failed']:,}",
             f"{summary['success_rate']}% success rate"),
            ("sources / accounts", f"{summary['unique_ips']} / {summary['unique_users']}",
             "distinct addresses and names"),
            ("patterns flagged", f"{len(findings)}", verdict),
        ]
    )

    if findings:
        cards = []
        for finding in findings:
            subject = finding.user or finding.ip
            cards.append(
                f'<article class="finding {_esc(finding.severity)}">'
                f'<div class="head">'
                f'<span class="kind">{_esc(KIND_LABELS.get(finding.kind, finding.kind))}</span>'
                f'<span class="tag {_esc(finding.severity)}">{_esc(finding.severity)}</span>'
                f'<span class="subject">{_esc(subject)}</span>'
                f'<span class="subject">×{_esc(finding.count)}</span>'
                f'</div>'
                f'<p class="detail">{_esc(finding.detail)}</p>'
                f'<div class="when">{_esc(_fmt(finding.first_seen))} → '
                f'{_esc(_fmt(finding.last_seen))} · {_esc(finding.kind)}</div>'
                f'{_timeline(finding)}'
                f'</article>'
            )
        findings_html = "".join(cards)
    else:
        findings_html = (
            '<p class="empty">No source or account crossed the rule inside the window.</p>'
        )

    def table(items, label: str, count_label: str) -> str:
        if not items:
            return '<p class="empty">No data.</p>'
        rows = []
        for name, count in items:
            width = count / total_failures * 100
            rows.append(
                f'<tr><td class="mono">{_esc(name)}</td>'
                f'<td class="num">{_esc(count)}</td>'
                f'<td class="num">{_esc(_share(count, total_failures))}</td>'
                f'<td><div class="bar"><span style="width:{width:.1f}%"></span></div></td></tr>'
            )
        return (
            f'<table><thead><tr><th>{_esc(label)}</th><th class="num">{_esc(count_label)}</th>'
            f'<th class="num">share</th><th></th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>'
        )

    malformed_html = ""
    if show_malformed and analyzer.malformed:
        rows = "".join(
            f'<tr><td class="num">{_esc(line_no)}</td>'
            f'<td class="mono">{_esc(raw)}</td></tr>'
            for line_no, raw in analyzer.malformed
        )
        malformed_html = (
            '<section style="margin-top:30px"><h2>Malformed lines</h2>'
            f'<p class="sub">{analyzer.malformed_total} line(s) did not parse and are '
            'counted, not silently dropped.</p>'
            f'<table><thead><tr><th class="num">Line</th><th>Content</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></section>'
        )

    generated = datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogSentry · {_esc(path)}</title>
<style>{_CSS}</style></head>
<body><div class="sheet">

<header class="masthead">
  <div class="wordmark"><span class="mark">◆</span> LogSentry</div>
  <div class="meta">{_esc(path)}<br>{_esc(_fmt(analyzer.first_event))} → {_esc(_fmt(analyzer.last_event))}<br>generated {_esc(generated)}</div>
</header>

<p class="lede">Week 2 rule: count failed logins per source <b>and</b> per account inside a
sliding window, and flag anything above the threshold. This file shows what the
rule found in <b>{_esc(path)}</b>.</p>

<section class="strip">{strip}</section>

<div class="rulebox">
  <span class="k">rule</span>
  <span class="v">≥ {analyzer.threshold} failures / {analyzer.window_minutes} min</span>
  <span class="k">spray</span>
  <span class="v">≥ {analyzer.spray_accounts} accounts from one source / {analyzer.window_minutes} min</span>
  <span class="k">configured in</span>
  <span class="v">logsentry/analysis.py</span>
</div>

<section>
  <h2>What crossed the rule</h2>
  <p class="sub">{_esc(verdict_text)}</p>
  {findings_html}
</section>

<div class="two">
  <section>
    <h2>Top sources</h2>
    <p class="sub">Failed logins per address.</p>
    {table(summary['top_failed_ips'], 'source', 'failed')}
  </section>
  <section>
    <h2>Top accounts</h2>
    <p class="sub">Failed logins per account name.</p>
    {table(summary['top_failed_users'], 'account', 'failed')}
  </section>
</div>

{malformed_html}

<footer>
  <span>LogSentry · logsentry/analysis.py · window {analyzer.window_minutes} min, threshold {analyzer.threshold}</span>
  <span>generated sample data only · no real system was touched</span>
</footer>
</div></body></html>
"""
