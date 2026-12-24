# LogSentry

Parse authentication logs, summarise them, and surface brute-force activity.

Week 1 project for the SkillMe cybersecurity internship. A raw log is worth
nothing to an analyst until it is structured, counted and summarised. This turns
one into that, and then tells you the part you would have had to spot by eye.

```
$ python3 -m logsentry sample_auth.log --html report.html

==================================================================
 logsentry report
==================================================================
file             sample_auth.log
lines read       226
parsed           220
successful       150
failed           70
success rate     68.2%
malformed        6
unique users     15
unique sources   56
time range       2026-12-20 00:00:23 -> 2026-12-20 23:57:30
formats          custom (220)

top sources by failed logins
  192.168.1.66          23
  192.168.1.19          10
  192.168.1.41           7

most targeted accounts
  admin                  9
  root                   8
  administrator          6

==================================================================
 findings: 2
==================================================================
  [HIGH  ] brute_force  192.168.1.66
           23 failed logins from 192.168.1.66 within 5 minutes, mostly against admin (9), root (8), administrator (6)
           2026-12-20 02:13:07 -> 2026-12-20 02:15:46
  [HIGH  ] success_after_failures  192.168.1.66
           23 failed logins from 192.168.1.66 in the 5 minutes before a successful login at 2026-12-20 02:15:56
           2026-12-20 02:13:07 -> 2026-12-20 02:15:56

html report written to report.html
```

## Ethics and legal note

Scanning, attacking or analysing systems you do not own, or do not have written
permission to test, is illegal. This project uses only generated sample data:
made-up usernames and private (RFC 1918) addresses from `192.168.1.0/24`. No real
system, network or person was involved.

## Quick start

```bash
python3 -m logsentry --serve                   # the web interface, in your browser
```

```bash
python3 -m logsentry sample_auth.log           # text report
python3 -m logsentry sample_sshd.log           # same, sshd format
python3 -m logsentry sample_auth.log --json    # machine-readable
python3 -m logsentry sample_auth.log --html report.html
python3 -m logsentry sample_auth.log --show-malformed --stats
```

`python3 logsentry.py ...` works too; it is a thin entry point for the package.

No dependencies. Python 3.10 or newer, standard library only.

## Two front ends, one engine

There is a command line tool and a web interface. The browser is the interface;
the Python engine does every piece of parsing and analysis for both, so the two
can never disagree about a number.

```bash
python3 -m logsentry --serve
```

That starts a local server on `127.0.0.1:8765`, opens your browser, and serves the
app. Drop a log file on the page, paste one with `Ctrl`+`V`, or load a sample. The
page posts the text to the engine running on your own machine, and draws what
comes back:

- **Overview**: the headline counts, the risk level, and the top sources and accounts
- **Findings**: every finding, with the window and threshold that produced it
- **Inspector**: every parsed event, filterable by user, IP or result, paged
- **Sources**: every distinct address with its failures, successes and share of the total
- **Malformed**: every line that did not parse, with its line number
- **Method**: the rules, in plain language

The window and threshold controls re-run the analysis live, so you can watch a
finding appear and disappear as you tighten them. `Export JSON` downloads the same
payload the page is showing. Recent analyses are kept in the browser's local
storage and can be reopened from the sidebar.

Nothing leaves the machine: the server binds to `127.0.0.1`, the log is posted to
your own process, parsed in memory, and never written to disk or sent anywhere.
The page has no analytics, no CDN and no build step.

## Supported formats

**custom**

```
2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=SUCCESS
```

**sshd**

```
Dec 20 02:13:08 web01 sshd[9000]: Failed password for invalid user admin from 192.168.1.66 port 51000 ssh2
Dec 20 02:19:41 web01 sshd[9050]: Accepted password for admin from 192.168.1.66 port 51234 ssh2
```

`--format auto` (the default) decides line by line, so a file that mixes formats,
or a directory of logs concatenated together, parses without being told which is
which. Syslog timestamps carry no year, so `--year` supplies one; it defaults to
the current year, which is the one assumption in the tool worth knowing about.

## Design decisions worth explaining

**The pattern validates, it does not merely match.** The obvious version of this
regex is `\d+` everywhere. That version accepts `2026-13-45 99:99:99` and
`192.168.1.300`, which are not log entries, they are corruption, and a parser
that accepts them produces a summary nobody should trust. Every field here is
bounded: month `01-12`, day `01-31`, hour `00-23`, minute and second `00-59`,
each IPv4 octet capped at 255. For sshd, an impossible date such as `Feb 31` is
rejected when the timestamp is built, not silently accepted.

**Malformed lines are counted, not dropped.** Silently skipping the lines you
cannot read is how a summary becomes a lie: the totals stop adding up to the file
and nobody notices. Every non-matching line is kept with its line number,
reported in the summary, and listed on request with `--show-malformed`.

**The file is streamed.** Entries are folded into counters as they are read and
never kept as a list, so a 10 GB log costs the same memory as a 10 KB one. That
is also why `--json` reports aggregates rather than every parsed line.

**Detection has to be precise, not loud.** The first version flagged any source
that had ever failed a lot and then logged in. On the sample data it flagged a
workstation that mistyped a password six times across eleven hours, which is not
a compromise, it is a Monday. The rule now requires the failures to fall inside
the window immediately before the success. Precision matters more than catching
everything: an analyst who is handed false positives stops reading the output.

**Errors exit non-zero.** A missing or unreadable file prints one line to stderr
and returns 1, so the tool behaves correctly inside a pipeline. `--fail-on-findings`
returns 2 when something is raised, for use in a cron job or a CI step.

## Detection

Two findings, both reported with the source, the count and the time span:

| Finding | Rule | Why it matters |
| --- | --- | --- |
| `brute_force` | at least `--threshold` failures from one source inside any `--window` minutes | the shape of a password-guessing attempt |
| `success_after_failures` | at least `--threshold` failures from one source in the window before a successful login | the shape of a password-guessing attempt that worked |

`--window` (default 5 minutes) and `--threshold` (default 5) are arguments rather
than constants because the right numbers depend on the environment: five failures
in five minutes is loud on a small office network and unremarkable on a shared
jump host.

What it deliberately does not do: decide that something is an attack. It reports
the pattern, the counts and the timing, and leaves the judgement to the analyst.

## The HTML report

`--html report.html` writes a single self-contained file: no build step, no CDN,
no JavaScript. It opens in any browser and works offline (the Inter and IBM Plex
Mono web fonts load when there is a connection and fall back to system fonts when
there is not).

The layout is a SOC-style dashboard: a sidebar with the report sections, a KPI row
of the headline numbers, a posture panel that states the risk level and why, a
findings table with severity pills, the two top-N tables side by side, and the
malformed lines when `--show-malformed` is passed. Every number in it comes from
the same analysis as the text report.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

59 tests, standard library only. They cover the patterns (valid lines parse;
impossible dates, octets above 255, unknown results, trailing fields and empty
users are each rejected; `Feb 31` is rejected), the formats (both parse, auto
detects per line, forcing a format ignores the other), the analysis (counts,
success rate, unique users and sources, time range, malformed retention), the
detection (burst inside a window, spread-out failures not flagged, the window
boundary, both severities, compromise only when failures cluster before the
success, findings sorted by count), the reports (text, JSON shape, HTML escaping
of untrusted content, well-formed document), the CLI (every exit code, both
output modes, the HTML file, the flag interactions) and the web engine (the JSON
contract the interface depends on, findings, thresholds, entry fields, malformed
handling and both formats).

The counts were also checked against the file by hand before the tests existed:
`grep -cE 'result=SUCCESS$'` gives 150 and the tool gives 150.

## Project layout

```
logsentry.py                 entry point: python3 logsentry.py <logfile>
logsentry/
    __init__.py
    __main__.py              python3 -m logsentry
    parser.py                format detection and line parsing
    analysis.py              streaming counters and detection
    report.py                text, JSON and HTML rendering
    cli.py                   argument parsing and exit codes
    server.py                the local web engine (--serve)
web/
    index.html               the interface
    css/styles.css           the design system
    js/app.js                talks to the engine, draws the views
docs/
    guide.html               a full walkthrough of every file, in Arabic
tests/
    test_parser.py
    test_analysis.py
    test_report.py
    test_cli.py
    test_server.py
sample_auth.log              226 generated lines, custom format
sample_sshd.log              75 generated lines, sshd format
```

## What the sample data shows

The generated logs are not random noise. Both contain a brute-force burst at
02:13 from `192.168.1.66` against `admin`, `root`, `administrator` and `oracle`,
ending in a single success: many failures from one source, aimed at privileged
account names, then a login that works. The tool surfaces it without being told
to look, and the two findings describe the same event from two angles, which is
exactly what a first-pass triage should hand to a human.

## What I would add next

- Group failures into time windows across multiple sources, to catch distributed
  guessing rather than only one host.
- GeoIP and known-bad-source enrichment.
- Parse more formats: Windows Security event logs, web server access logs.
- A `--watch` mode that follows a file and reports only new findings.
