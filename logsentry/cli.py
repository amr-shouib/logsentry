"""Command line interface for logsentry."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import timedelta

from . import __version__
from .analysis import DEFAULT_THRESHOLD, DEFAULT_WINDOW_MINUTES, Analyzer
from .parser import FORMATS, iter_entries
from .report import render_html, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="Parse an authentication log, summarise it and flag brute-force activity.",
        epilog="Example: python3 -m logsentry sample_auth.log --html logsentry-report.html",
    )
    parser.add_argument("path", nargs="?", default="sample_auth.log",
                        help="log file to read (default: sample_auth.log)")
    parser.add_argument("--format", choices=FORMATS, default="auto",
                        help="log format, or auto to detect per line (default: auto)")
    parser.add_argument("--year", type=int, default=None,
                        help="year for syslog-style timestamps, which carry none "
                             "(default: current year)")
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW_MINUTES,
                        metavar="MIN", help=f"detection window in minutes "
                                            f"(default: {DEFAULT_WINDOW_MINUTES}, set at "
                                            f"the top of logsentry/analysis.py)")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                        metavar="N", help=f"failures in the window before it counts "
                                          f"as a finding (default: {DEFAULT_THRESHOLD}, set "
                                          f"at the top of logsentry/analysis.py)")
    parser.add_argument("--top", type=int, default=5, metavar="N",
                        help="rows in the top-sources and top-accounts tables (default: 5)")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON instead of text")
    parser.add_argument("--html", metavar="PATH",
                        help="also write a standalone HTML report to PATH")
    parser.add_argument("--open", action="store_true",
                        help="open the HTML report in your browser when it is written "
                             "(implies --html logsentry-report.html if no path is given)")
    parser.add_argument("--show-malformed", action="store_true",
                        help="list the lines that could not be parsed")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit with status 2 when any finding is raised")
    parser.add_argument("--stats", action="store_true",
                        help="print read time and lines per second")
    parser.add_argument("--serve", action="store_true",
                        help="start the local web interface in your browser")
    parser.add_argument("--export", metavar="DIR",
                        help="write a static, server-free copy of the web app into DIR, "
                             "with the analysis precomputed by this engine")
    parser.add_argument("--port", type=int, default=8765,
                        help="port for --serve (default: 8765)")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window when serving")
    parser.add_argument("--version", action="version", version=f"logsentry {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.serve:
        from .server import serve

        return serve(port=args.port, open_browser=not args.no_browser)

    if args.export:
        from .static_export import export

        try:
            summary = export(args.export, args.path, top=args.top)
        except OSError as exc:
            print(f"logsentry: cannot write {args.export}: {exc}", file=sys.stderr)
            return 1
        print(f"static app written to {summary['directory']} "
              f"({summary['runs']} precomputed runs, {summary['bytes']:,} bytes)")
        return 0

    if args.window <= 0:
        print("logsentry: --window must be greater than zero", file=sys.stderr)
        return 2
    if args.threshold <= 0:
        print("logsentry: --threshold must be greater than zero", file=sys.stderr)
        return 2

    analyzer = Analyzer(window=timedelta(minutes=args.window), threshold=args.threshold)

    started = time.perf_counter()
    try:
        for line_no, raw, entry in iter_entries(args.path, args.format, args.year):
            analyzer.add_line(line_no, raw, entry)
    except FileNotFoundError:
        print(f"logsentry: no such file: {args.path}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"logsentry: cannot read {args.path}: {exc}", file=sys.stderr)
        return 1
    elapsed = time.perf_counter() - started

    findings = analyzer.detect()

    if args.open and not args.html:
        args.html = "logsentry-report.html"

    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as handle:
                handle.write(render_html(analyzer, findings, args.top,
                                         args.show_malformed, args.path))
        except OSError as exc:
            print(f"logsentry: cannot write {args.html}: {exc}", file=sys.stderr)
            return 1

    if args.json:
        print(render_json(analyzer, findings, args.top, args.show_malformed, args.path))
    else:
        print(render_text(analyzer, findings, args.top, args.show_malformed, args.path))
        if args.stats:
            rate = int(analyzer.total_lines / elapsed) if elapsed > 0 else 0
            print(f"\nread {analyzer.total_lines} lines in {elapsed:.3f}s ({rate:,} lines/s)")
        if args.html:
            print(f"html report written to {args.html}")
            if args.open:
                import webbrowser

                webbrowser.open(f"file://{args.html}")

    if args.fail_on_findings and findings:
        return 2
    return 0
