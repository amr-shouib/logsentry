#!/usr/bin/env python3
"""Entry point so the tool runs as `python3 logsentry.py <logfile>`.

The implementation lives in the `logsentry` package next to this file.
"""

from logsentry.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
