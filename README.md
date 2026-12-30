# LogSentry

Parse authentication logs, summarise them, and surface brute-force activity.

Week 2 project for the SkillMe cybersecurity internship, built on the week 1
work in this same repository. Week 1 turned a raw log into counts and a summary.
Week 2 adds the rule that matters: count failed logins per source **and per
account inside a time window**, and flag anything above a threshold. That is the
core of a real brute-force detection rule, and it is what this repo now does.

```
$ python3 -m logsentry sample_auth.log
==========================================================================
 LogSentry · authentication log triage
 week 2 · repeated failed logins · window 2 min / threshold 5
==========================================================================
  file           sample_auth.log
  events         253 lines · 247 parsed · 6 malformed
  results        150 successful · 97 failed (60.7% success)
  accounts       17 users · 61 sources
  time span      2026-12-20 00:00:23 → 2026-12-21 21:41:09
  formats        custom (247)

top 5 sources by failed logins
------------------------------
+---+--------------+--------+-----------+-------+
| # | source       | failed | successes | share |
+---+--------------+--------+-----------+-------+
| 1 | 192.168.1.66 |     23 |         1 | 23.7% |
| 2 | 192.168.1.19 |     10 |         1 | 10.3% |
| 3 | 203.0.113.77 |     10 |         0 | 10.3% |
| 4 | 192.168.1.41 |      7 |         5 |  7.2% |
| 5 | 192.0.2.200  |      6 |         0 |  6.2% |
+---+--------------+--------+-----------+-------+

top 5 accounts targeted
-----------------------
+---+---------+--------+-------+
| # | account | failed | share |
+---+---------+--------+-------+
| 1 | admin   |     17 | 17.5% |
| 2 | sara    |      8 |  8.2% |
| 3 | root    |      8 |  8.2% |
| 4 | khaled  |      6 |  6.2% |
| 5 | salma   |      6 |  6.2% |
+---+---------+--------+-------+

findings · 6
------------
  1. [HIGH] Burst from one source
     18 failed logins from 192.168.1.66 within 2 minutes, mostly against admin (9), root (8), administrator (6)
     2026-12-20 02:13:50 → 2026-12-20 02:15:46 (02:13:50–02:15:46)

  2. [HIGH] Success after repeated failures
     16 failed logins from 192.168.1.66 in the 2 minutes before a successful login at 2026-12-20 02:15:56
     2026-12-20 02:14:02 → 2026-12-20 02:15:56 (02:14:02–02:15:56)

  3. [HIGH] Burst from one source
     10 failed logins from 203.0.113.77 within 2 minutes, mostly against admin (8), oracle (2)
     2026-12-21 02:14:03 → 2026-12-21 02:15:49 (02:14:03–02:15:49)

  4. [MEDIUM] Repeated failures against one account
     6 failed logins against account 'backup' within 2 minutes, from 2 sources
     2026-12-21 11:05:12 → 2026-12-21 11:06:35 (11:05:12–11:06:35)

  5. [MEDIUM] Burst from one source
     6 failed logins from 192.0.2.200 within 2 minutes, mostly against nour (1), youssef (1), salma (1)
     2026-12-21 21:40:02 → 2026-12-21 21:41:09 (21:40:02–21:41:09)

  6. [HIGH] Password spraying across accounts
     6 different accounts targeted from 192.0.2.200 in 2 minutes (6 attempts): hoda, khaled, mona, nour, salma, youssef
     2026-12-21 21:40:02 → 2026-12-21 21:41:09 (21:40:02–21:41:09)
```

## Ethics and legal note

Analysing, scanning or attacking systems you do not own, or do not have written
permission to test, is illegal. This project uses only generated sample data:
made-up usernames and documentation addresses from `192.168.1.0/24`,
`192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` (the three reserved for
documentation). No real system, network, log or person was involved, and the
tool never touches a live host: it reads a text file you hand it.

## Quick start

```bash
python3 -m logsentry sample_auth.log                 # text report
python3 -m logsentry sample_auth.log --html logsentry-report.html
python3 -m logsentry sample_auth.log --open          # write the report and open it
python3 -m logsentry sample_auth.log --json          # machine-readable
python3 -m logsentry sample_sshd.log                 # the same, sshd format
python3 -m logsentry --serve                         # the web interface
python3 -m pytest -q                                 # the tests
```

`python3 logsentry.py ...` works too; it is a thin entry point for the package.
No dependencies for the tool itself. Python 3.10 or newer, standard library
only. `pytest` is needed only to run the tests.

## The week 2 rule

Count failed logins inside a sliding window, per source and per account, and
flag anything above the threshold. The default is **five failures inside two
minutes**, which is the rule the brief asks for.

```python
# logsentry/analysis.py, at the top of the file
WINDOW_MINUTES = 2          # length of the sliding window, in minutes
FAILURE_THRESHOLD = 5       # failures inside the window before it is flagged
SPRAY_MIN_ACCOUNTS = 5      # distinct accounts one source must hit in the window
SPRAY_MIN_FAILURES = 5      # ...and the failures it must produce while doing it
```

That block is the one place to change them. The command line (`--window`,
`--threshold`) and the web interface's two controls default to the same values,
so a change there is felt everywhere the tool runs.

How the window works: the failure times for one source (or one account) are
sorted, a start index walks forward while the gap from the oldest event still
inside the window is larger than the window, and the busiest slice wins. Every
event is visited once, so the check is linear in the failures of that source
rather than quadratic, and it never loads the file into memory.

| Finding | Rule | Why it matters |
| --- | --- | --- |
| `brute_force` | at least `threshold` failures from one source inside any `window` | the shape of password guessing |
| `account_brute_force` | at least `threshold` failures against one account inside the window, across every source | guessing spread over several addresses still adds up |
| `password_spray` | one source failing against at least `SPRAY_MIN_ACCOUNTS` different accounts inside the window | one attempt per name, so no single account locks out |
| `success_after_failures` | at least `threshold` failures from one source in the window before a successful login | guessing that worked |

One deliberate duplication rule: when a single source hammers a single account,
that is already the `brute_force` finding, so the account finding is not repeated
beside it. The account finding is reported when more than one source took part,
which is the case a per-source rule cannot see. Precision matters more than
volume: an analyst handed the same event twice stops reading.

What it deliberately does not do: decide that something is an attack. It reports
the pattern, the counts and the timing, and leaves the judgement to the analyst.

## The web app

The week 2 deliverable is the served app. It is the same server as week 1, with
week 2's detection as a real screen and a new look: a dark glass console over a
deep gradient, translucent panels with real backdrop blur and hairline borders,
one violet accent, monospace figures in tabular alignment, and motion that
explains rather than decorates. Week 1's dark blue dashboard and the paper
report's stacked cards are both gone.

Motion, all of it short and easing out: finding rows rise in on a 55ms stagger,
the burst timelines draw their ticks in, the four headline numbers count up
once, the share bars grow, and a re-run fades the new result in. The evidence
tables never animate, nothing moves while you scan, and
`prefers-reduced-motion: reduce` turns all of it off. The theme toggle in the
header switches between the dark and the light variant, and both are built from
the same structure.

```bash
python3 -m logsentry --serve
```

That starts a local server on `127.0.0.1:8765` and opens your browser. It serves
one page; the browser is the interface and the Python engine does every piece of
parsing and analysis, so the two can never disagree about a number.

The rule is in the header, not buried in a config file: **≥ [5] failures / [2]
min**, both boxes editable. Change either and the whole report re-runs, so you
can watch a finding appear and disappear as you tighten them.

Screens:

- **Overview** — the headline counts, a one-line verdict, the first three
  findings as cards with their burst timelines, and the top five sources and
  accounts side by side.
- **Findings** — every finding as a card: severity, the rule that fired, the
  source or account, the count, and a dot-per-failure timeline showing how tight
  the burst was. *Show the events* opens the evidence underneath: the window
  used, the span in seconds, the failures per minute, how many accounts were hit,
  and the exact log lines with their timestamps, accounts and sources.
- **Sources** and **Accounts** — every address and every name seen, with failures,
  successes and share of the total, as bars.
- **Events** — every parsed line, filterable by account, source or result, paged.
- **Malformed** — every line that did not parse, with its line number.
- **Method** — the rules in plain language.

Drop a log file on the page, paste one with `Ctrl`+`V`, or load the sample. Recent
runs stay in the browser's local storage. Nothing leaves the machine: the server
binds to `127.0.0.1`, the log is parsed in memory and never written to disk or
sent anywhere. No analytics, no CDN, no build step.

For demos and screenshots the app takes deep links:
`/?sample=custom&view=findings&finding=0` loads the sample log and opens the
first finding's evidence.

## The HTML report

`--html logsentry-report.html` writes one self-contained file: inline CSS, inline
SVG, no JavaScript, no web fonts, no network request. It opens offline and prints.

It is the print-friendly export, deliberately light and flat: one column, a
summary strip, one card per finding with a severity tag and the same
dot-per-failure timeline, then the top sources and top accounts. The served app
is the product; this file is what you hand to someone or print. Every number in
it comes from the same analysis as the text report.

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

`--format auto` (the default) decides line by line, so a file that mixes formats
parses without being told which is which. Syslog timestamps carry no year, so
`--year` supplies one; it defaults to the current year, which is the one
assumption in the tool worth knowing about.

## Design decisions worth explaining

**The pattern validates, it does not merely match.** The obvious version of the
regex is `\d+` everywhere, and it accepts `2026-13-45 99:99:99` and
`192.168.1.300`, which are corruption rather than log entries. Every field is
bounded, and an impossible sshd date such as `Feb 31` is rejected when the
timestamp is built.

**Malformed lines are counted, not dropped.** Silently skipping what you cannot
read is how a summary becomes a lie. Every non-matching line is kept with its
line number and reported.

**The file is streamed.** Entries are folded into counters as they are read and
never kept as a list, so a large log costs the same memory as a small one.

**Detection has to be precise, not loud.** The first version of the compromise
rule flagged any source that had ever failed a lot and then logged in, and it
flagged a workstation that mistyped a password six times across eleven hours.
That is a Monday, not a compromise. The rule now requires the failures to fall
inside the window immediately before the success.

**Errors exit non-zero.** A missing or unreadable file prints one line to stderr
and returns 1. `--fail-on-findings` returns 2 when something is raised, for a
cron job or a CI step.

## Tests

```bash
python3 -m pytest -q
```

51 tests, no network, no fixtures beyond hand-written log lines. They cover:

- **the parser**: both formats parse; impossible dates, octets above 255,
  unknown results, trailing fields and empty users are each rejected
- **the flagged case**: five failures inside two minutes is flagged; ten is high
  severity; the shipped sample's planted burst is flagged
- **the not-flagged cases**: five failures spread over an hour, four inside the
  window, successes only, scattered failures that never reach five in the window,
  and one second past the window
- **the window itself**: a gap of exactly the window counts, a wider window
  catches what the default does not, a lower threshold catches fewer failures
- **per account**: guessing spread over two sources is flagged against the
  account; a single source's burst is reported once, not twice
- **password spraying**: many accounts from one source is flagged; repeated
  attempts on one account are not; a spray spread past the window is not
- **compromise**: success inside the window after failures is flagged; a success
  forty minutes later is not
- **the settings**: the module-level block exists, and the analyzer defaults to it
- **the reports**: text, JSON shape, HTML escaping of untrusted content, and a
  self-contained document with no external requests
- **the command line**: exit codes 0, 1 and 2, JSON output, the report file, and
  a threshold flag that changes the result

## Project layout

```
logsentry.py                 entry point: python3 logsentry.py <logfile>
logsentry/
    __init__.py
    __main__.py              python3 -m logsentry
    parser.py                format detection and line parsing
    analysis.py              counters, the sliding window and the four rules
    report.py                text, JSON and the HTML case file
    cli.py                   argument parsing and exit codes
    server.py                the local web engine (--serve)
web/
    index.html               the interface
    css/styles.css           the design system
    js/app.js                talks to the engine, draws the views
tests/
    conftest.py
    test_parser.py
    test_detection.py
    test_report.py
    test_cli.py
sample_auth.log              253 generated lines, custom format
sample_sshd.log              75 generated lines, sshd format
```

## What the sample data shows

The generated logs are not random noise, and week 2 added three more situations
to the week 1 file:

- `192.168.1.66` at 02:13 on day one: a burst against privileged names ending in
  a success. Carried over from week 1.
- `203.0.113.77` at 02:14 on day two: ten failures in two minutes against
  `admin` and `oracle`, no success. The planted burst the brief asks for.
- `198.51.100.42` at 09:00: five failures against `sara`, spread over an hour.
  It is in the file and it is never flagged, which is the point.
- `198.51.100.9` and `198.51.100.10` at 11:05: six failures against `backup`,
  three from each. Neither source reaches the threshold alone; the account does.
- `192.0.2.200` at 21:40: six different accounts, one attempt each, inside two
  minutes. Password spraying.

## What I would add next

- Group failures into time windows across multiple sources, to catch distributed
  guessing that stays under both the per-source and per-account threshold.
- GeoIP and known-bad-source enrichment.
- Parse more formats: Windows Security event logs, web server access logs.
- A `--watch` mode that follows a file and reports only new findings.
