"""Local web interface for logsentry.

The browser is the front end; this module is the engine behind it. It serves the
static app out of ``web/`` and exposes one JSON endpoint that parses and analyses
a log. Everything stays on 127.0.0.1: the log is posted to your own machine and
nothing is sent anywhere else.
"""

from __future__ import annotations

import json
import mimetypes
import time
import webbrowser
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .analysis import DEFAULT_THRESHOLD, DEFAULT_WINDOW_MINUTES, Analyzer
from .parser import FORMATS, parse_lines

MAX_BODY_BYTES = 64 * 1024 * 1024
MAX_ENTRIES_RETURNED = 5000
WEB_ROOT = Path(__file__).resolve().parent.parent / "web"
SAMPLE_FILES = {
    "custom": "sample_auth.log",
    "sshd": "sample_sshd.log",
}
ROOT = Path(__file__).resolve().parent.parent


def analyse(text: str, fmt: str = "auto", window: int = DEFAULT_WINDOW_MINUTES,
            threshold: int = DEFAULT_THRESHOLD, top: int = 5,
            show_malformed: bool = False, year: int | None = None) -> dict:
    """Parse and analyse raw log text, returning a JSON-ready structure."""
    started = time.perf_counter()
    analyzer = Analyzer(window=timedelta(minutes=window), threshold=threshold)

    entries = []
    truncated = False
    for line_no, raw, entry in parse_lines(text.splitlines(), fmt, year):
        analyzer.add_line(line_no, raw, entry)
        if entry is not None:
            if len(entries) < MAX_ENTRIES_RETURNED:
                entries.append(
                    {
                        "line": entry.line_no,
                        "timestamp": entry.timestamp.isoformat(sep=" "),
                        "user": entry.user,
                        "ip": entry.ip,
                        "result": entry.result,
                        "source": entry.source,
                    }
                )
            else:
                truncated = True

    findings = analyzer.detect()
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

    sources = sorted(
        (
            [ip, analyzer.failures_by_ip.get(ip, 0), analyzer.successes_by_ip.get(ip, 0)]
            for ip in analyzer.ips
        ),
        key=lambda row: (-row[1], -row[2], row[0]),
    )
    accounts = sorted(
        (
            [
                user,
                analyzer.failures_by_user.get(user, 0),
                analyzer.successes_by_user.get(user, 0),
            ]
            for user in analyzer.users
        ),
        key=lambda row: (-row[1], -row[2], row[0]),
    )

    raw_summary = analyzer.summary(top=top)
    summary = {
        "totalLines": raw_summary["total_lines"],
        "parsed": raw_summary["parsed"],
        "successful": raw_summary["successful"],
        "failed": raw_summary["failed"],
        "successRate": raw_summary["success_rate"],
        "malformed": raw_summary["malformed"],
        "firstEvent": raw_summary["first_event"],
        "lastEvent": raw_summary["last_event"],
        "uniqueUsers": raw_summary["unique_users"],
        "uniqueIps": raw_summary["unique_ips"],
        "bySource": [list(pair) for pair in sorted(raw_summary["by_source"].items())],
        "topFailedIps": raw_summary["top_failed_ips"],
        "topFailedUsers": raw_summary["top_failed_users"],
    }

    payload = {
        "summary": summary,
        "findings": [
            {
                "kind": f.kind,
                "severity": f.severity,
                "ip": f.ip,
                "user": f.user,
                "count": f.count,
                "sources": f.sources,
                "firstSeen": f.first_seen.isoformat(sep=" "),
                "lastSeen": f.last_seen.isoformat(sep=" "),
                "detail": f.detail,
                "events": [moment.isoformat(sep=" ") for moment in f.events],
            }
            for f in findings
        ],
        "entries": entries,
        "entriesTruncated": truncated,
        "sources": sources,
        "accounts": accounts,
        "meta": {
            "format": fmt,
            "window": window,
            "threshold": threshold,
            "sprayAccounts": analyzer.spray_accounts,
            "top": top,
            "elapsedMs": elapsed_ms,
            "lines": analyzer.total_lines,
        },
    }

    if show_malformed:
        payload["malformed"] = [
            {"line": line_no, "raw": raw} for line_no, raw in analyzer.malformed
        ]

    return payload


class Handler(BaseHTTPRequestHandler):
    server_version = "LogSentry"

    def log_message(self, fmt, *args):  # keep the terminal quiet and readable
        return

    # -- helpers ---------------------------------------------------------

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path) -> None:
        if not path.is_file():
            self.send_error(404, "not found")
            return
        body = path.read_bytes()
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if path.suffix == ".js":
            ctype = "text/javascript"
        if path.suffix == ".css":
            ctype = "text/css"
        self.send_response(200)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _safe_web_path(self, url_path: str) -> Path | None:
        relative = url_path.lstrip("/") or "index.html"
        candidate = (WEB_ROOT / relative).resolve()
        try:
            candidate.relative_to(WEB_ROOT.resolve())
        except ValueError:
            return None
        return candidate

    # -- routes ----------------------------------------------------------

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/api/sample":
            name = (parse_qs(parsed.query).get("name") or ["custom"])[0]
            filename = SAMPLE_FILES.get(name, SAMPLE_FILES["custom"])
            sample = ROOT / filename
            if not sample.is_file():
                self._send_json({"error": f"sample file {filename} not found"}, 404)
                return
            body = sample.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/health":
            self._send_json({"ok": True, "formats": list(FORMATS)})
            return

        target = self._safe_web_path(parsed.path)
        if target is None:
            self.send_error(403, "forbidden")
            return
        if target.is_dir():
            target = target / "index.html"
        self._send_file(target)

    def do_POST(self):
        if urlparse(self.path).path != "/api/analyze":
            self.send_error(404, "not found")
            return

        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json({"error": "missing or oversized body"}, 413)
            return

        try:
            request = json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json({"error": "body must be JSON"}, 400)
            return

        text = request.get("text")
        if not isinstance(text, str) or not text.strip():
            self._send_json({"error": "no log text supplied"}, 400)
            return

        fmt = request.get("format", "auto")
        if fmt not in FORMATS:
            self._send_json({"error": f"unknown format: {fmt}"}, 400)
            return

        try:
            window = max(1, int(request.get("window", DEFAULT_WINDOW_MINUTES)))
            threshold = max(1, int(request.get("threshold", DEFAULT_THRESHOLD)))
            top = max(1, min(50, int(request.get("top", 5))))
            year = request.get("year")
            year = int(year) if year else None
        except (TypeError, ValueError):
            self._send_json({"error": "window, threshold and top must be numbers"}, 400)
            return

        self._send_json(
            analyse(
                text,
                fmt=fmt,
                window=window,
                threshold=threshold,
                top=top,
                show_malformed=bool(request.get("showMalformed")),
                year=year,
            )
        )


def serve(port: int = 8765, open_browser: bool = True, host: str = "127.0.0.1") -> int:
    if not WEB_ROOT.is_dir():
        print(f"logsentry: web interface not found at {WEB_ROOT}")
        return 1

    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    print(f"LogSentry is running at {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
    return 0
