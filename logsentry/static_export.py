"""Write a static, server-free copy of the web app.

The served app asks the Python engine for every number. A static copy cannot do
that, so the engine precomputes its answers for a small grid of rules and the
page picks the run that matches the rule in the header. Nothing in the numbers
changes: they come from the same `analyse()` the live server calls, they are
just computed at export time instead of on request.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from .server import analyse

WEB_ROOT = Path(__file__).resolve().parent.parent / "web"

# The rules the static page can show. Two values each is enough to demonstrate
# that the threshold and the window change the result.
THRESHOLDS = (5, 10)
WINDOWS = (2, 5)

EXTRA_SCRIPT = '<script src="static-data.js"></script>\n'


def export(directory: str | Path, log_path: str | Path, top: int = 5) -> dict:
    """Write the static app into `directory` and return a small summary."""
    target = Path(directory)
    if target.exists():
        shutil.rmtree(target)
    (target / "css").mkdir(parents=True)
    (target / "js").mkdir(parents=True)

    text = Path(log_path).read_text(encoding="utf-8")
    name = Path(log_path).name

    runs = []
    for window in WINDOWS:
        for threshold in THRESHOLDS:
            runs.append({
                "window": window,
                "threshold": threshold,
                "payload": analyse(
                    text,
                    fmt="auto",
                    window=window,
                    threshold=threshold,
                    top=top,
                    show_malformed=True,
                ),
            })

    bundle = {
        "file": name,
        "generated_by": "python3 -m logsentry --export",
        "default": {"window": WINDOWS[0], "threshold": THRESHOLDS[0]},
        "runs": runs,
    }

    (target / "static-data.js").write_text(
        "window.LOGSENTRY_STATIC = " + json.dumps(bundle, separators=(",", ":")) + ";\n",
        encoding="utf-8",
    )

    shutil.copy(WEB_ROOT / "css" / "styles.css", target / "css" / "styles.css")
    shutil.copy(WEB_ROOT / "js" / "app.js", target / "js" / "app.js")

    def stamp(path: Path) -> str:
        return hashlib.sha1(path.read_bytes()).hexdigest()[:8]

    html = (WEB_ROOT / "index.html").read_text(encoding="utf-8")
    html = html.replace('href="css/styles.css"',
                        f'href="css/styles.css?v={stamp(target / "css" / "styles.css")}"')
    html = html.replace('<script src="js/app.js"></script>',
                        f'<script src="static-data.js?v={stamp(target / "static-data.js")}"></script>\n'
                        f'<script src="js/app.js?v={stamp(target / "js" / "app.js")}"></script>')
    (target / "index.html").write_text(html, encoding="utf-8")
    (target / ".nojekyll").write_text("", encoding="utf-8")

    return {
        "directory": str(target),
        "file": name,
        "runs": len(runs),
        "bytes": sum(path.stat().st_size for path in target.rglob("*") if path.is_file()),
    }
