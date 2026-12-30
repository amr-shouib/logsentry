"""Streaming aggregation and detection over parsed log entries.

Memory stays bounded by the number of distinct sources and accounts plus the
failures seen, not by the size of the file: entries are folded into counters as
they are read and never kept as a list.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parser import LogEntry

# ---------------------------------------------------------------------------
# Detection settings. This is the one place to change them.
#
# The rule the internship brief asks for is here: five failures inside two
# minutes from one source is a burst. The same window and the same threshold
# are applied to a single account, and the spray rule below uses them too, so
# there is exactly one number to tune per idea rather than one per function.
# ---------------------------------------------------------------------------

WINDOW_MINUTES = 2          # length of the sliding window, in minutes
FAILURE_THRESHOLD = 5       # failures inside the window before it is flagged
SPRAY_MIN_ACCOUNTS = 5      # distinct accounts one source must hit in the window
SPRAY_MIN_FAILURES = 5      # ...and the failures it must produce while doing it

# The command line and the web interface fall back to these, so a change above
# is felt everywhere the tool runs.
DEFAULT_WINDOW_MINUTES = WINDOW_MINUTES
DEFAULT_THRESHOLD = FAILURE_THRESHOLD

MAX_MALFORMED_KEPT = 500


@dataclass(frozen=True)
class Finding:
    """A pattern in the log worth an analyst's attention."""

    kind: str
    severity: str
    ip: str
    user: str | None
    count: int
    first_seen: datetime
    last_seen: datetime
    detail: str
    events: tuple = ()
    sources: int = 1


def densest_window(times: list[datetime], window: timedelta) -> tuple[list[datetime], int]:
    """Return the events in the busiest `window` slice, and how many there are.

    The list is sorted first, then a start index walks forward while the gap
    from the oldest event still inside the window is larger than the window
    itself. Every event is visited once, so this stays linear on the failures
    of one source rather than quadratic.
    """
    ordered = sorted(times)
    if not ordered:
        return [], 0

    best: list[datetime] = []
    start = 0
    for end, moment in enumerate(ordered):
        while moment - ordered[start] > window:
            start += 1
        span = ordered[start:end + 1]
        if len(span) > len(best):
            best = span
    return best, len(best)


@dataclass
class Analyzer:
    window: timedelta = timedelta(minutes=DEFAULT_WINDOW_MINUTES)
    threshold: int = DEFAULT_THRESHOLD
    spray_accounts: int = SPRAY_MIN_ACCOUNTS
    spray_failures: int = SPRAY_MIN_FAILURES

    total_lines: int = 0
    parsed: int = 0
    successes: int = 0
    failures: int = 0

    first_event: datetime | None = None
    last_event: datetime | None = None

    by_source: Counter = field(default_factory=Counter)
    failures_by_ip: Counter = field(default_factory=Counter)
    failures_by_user: Counter = field(default_factory=Counter)
    successes_by_ip: Counter = field(default_factory=Counter)
    successes_by_user: Counter = field(default_factory=Counter)
    users: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    malformed: list = field(default_factory=list)
    _malformed_total: int = 0

    _failure_times: dict = field(default_factory=lambda: defaultdict(list))
    _account_failure_times: dict = field(default_factory=lambda: defaultdict(list))
    _accounts_by_ip: dict = field(default_factory=lambda: defaultdict(list))
    _users_by_ip_failed: dict = field(default_factory=lambda: defaultdict(Counter))
    _first_success: dict = field(default_factory=dict)

    # -- ingestion ---------------------------------------------------------

    def add_line(self, line_no: int, raw: str, entry: LogEntry | None) -> None:
        self.total_lines += 1

        if entry is None:
            self._malformed_total += 1
            if len(self.malformed) < MAX_MALFORMED_KEPT:
                self.malformed.append((line_no, raw))
            return

        self.parsed += 1
        self.by_source[entry.source] += 1
        self.users.add(entry.user)
        self.ips.add(entry.ip)

        if self.first_event is None or entry.timestamp < self.first_event:
            self.first_event = entry.timestamp
        if self.last_event is None or entry.timestamp > self.last_event:
            self.last_event = entry.timestamp

        if entry.result == "SUCCESS":
            self.successes += 1
            self.successes_by_ip[entry.ip] += 1
            self.successes_by_user[entry.user] += 1
            self._first_success.setdefault(entry.ip, entry.timestamp)
        else:
            self.failures += 1
            self.failures_by_ip[entry.ip] += 1
            self.failures_by_user[entry.user] += 1
            self._failure_times[entry.ip].append(entry.timestamp)
            self._account_failure_times[entry.user].append(entry.timestamp)
            self._accounts_by_ip[entry.ip].append((entry.timestamp, entry.user))
            self._users_by_ip_failed[entry.ip][entry.user] += 1

    @property
    def malformed_total(self) -> int:
        return self._malformed_total

    @property
    def window_minutes(self) -> int:
        return int(self.window.total_seconds() // 60)

    # -- reporting ---------------------------------------------------------

    @property
    def success_rate(self) -> float:
        if not self.parsed:
            return 0.0
        return round(self.successes / self.parsed * 100, 1)

    def summary(self, top: int = 5) -> dict:
        return {
            "total_lines": self.total_lines,
            "parsed": self.parsed,
            "successful": self.successes,
            "failed": self.failures,
            "success_rate": self.success_rate,
            "malformed": self.malformed_total,
            "first_event": self.first_event.isoformat(sep=" ") if self.first_event else None,
            "last_event": self.last_event.isoformat(sep=" ") if self.last_event else None,
            "unique_users": len(self.users),
            "unique_ips": len(self.ips),
            "window_minutes": self.window_minutes,
            "threshold": self.threshold,
            "by_source": dict(self.by_source),
            "top_failed_ips": self.failures_by_ip.most_common(top),
            "top_failed_users": self.failures_by_user.most_common(top),
        }

    # -- detection ---------------------------------------------------------

    def detect(self) -> list[Finding]:
        bursts = self._detect_bursts()
        findings: list[Finding] = list(bursts)

        # An account that was guessed at from one source is already reported as
        # that source's burst, so repeating it as an account finding adds a row
        # and no information. It is kept when the guessing came from more than
        # one source, which is the case a per-source rule cannot see.
        flagged_ips = {finding.ip for finding in bursts}
        for finding in self._detect_account_bursts():
            if finding.sources == 1 and finding.ip in flagged_ips:
                continue
            findings.append(finding)

        findings.extend(self._detect_spray())
        findings.extend(self._detect_compromise())
        findings.sort(key=lambda f: (-f.count, f.first_seen))
        return findings

    def _detect_bursts(self) -> list[Finding]:
        """Many failures from one source inside the window."""
        findings = []
        for ip, times in self._failure_times.items():
            if len(times) < self.threshold:
                continue
            events, count = densest_window(times, self.window)
            if count < self.threshold:
                continue

            targets = self._users_by_ip_failed.get(ip, Counter())
            top_targets = ", ".join(
                f"{name} ({hits})" for name, hits in targets.most_common(3)
            )
            findings.append(
                Finding(
                    kind="brute_force",
                    severity="high" if count >= self.threshold * 2 else "medium",
                    ip=ip,
                    user=None,
                    count=count,
                    first_seen=events[0],
                    last_seen=events[-1],
                    detail=(
                        f"{count} failed logins from {ip} within "
                        f"{self.window_minutes} minutes"
                        + (f", mostly against {top_targets}" if top_targets else "")
                    ),
                    events=tuple(events),
                )
            )
        return findings

    def _detect_account_bursts(self) -> list[Finding]:
        """Many failures against one account inside the window, from any source.

        A source-by-source rule misses the case where the guessing is spread
        across several addresses. Counting per account catches it, and it is
        the second half of what the brief asks for: failures per IP *and* per
        user.
        """
        findings = []
        for user, times in self._account_failure_times.items():
            if len(times) < self.threshold:
                continue
            events, count = densest_window(times, self.window)
            if count < self.threshold:
                continue

            sources = Counter()
            inside = set(events)
            for ip, ip_times in self._failure_times.items():
                hits = sum(1 for moment in ip_times if moment in inside)
                if hits:
                    sources[ip] = hits
            busiest_ip = sources.most_common(1)[0][0] if sources else "-"
            spread = (
                f"from {len(sources)} sources"
                if len(sources) > 1
                else f"from {busiest_ip}"
            )
            findings.append(
                Finding(
                    kind="account_brute_force",
                    severity="high" if count >= self.threshold * 2 else "medium",
                    ip=busiest_ip,
                    user=user,
                    count=count,
                    first_seen=events[0],
                    last_seen=events[-1],
                    detail=(
                        f"{count} failed logins against account '{user}' within "
                        f"{self.window_minutes} minutes, {spread}"
                    ),
                    events=tuple(events),
                    sources=len(sources) or 1,
                )
            )
        return findings

    def _detect_spray(self) -> list[Finding]:
        """One source failing against many different accounts inside the window.

        This is password spraying: the guesser keeps one attempt per account so
        no single account trips a lockout, and only the number of distinct
        names it touches gives it away.
        """
        findings = []
        for ip, pairs in self._accounts_by_ip.items():
            if len(pairs) < self.spray_failures:
                continue
            pairs = sorted(pairs, key=lambda pair: pair[0])
            best_names: list[str] = []
            best_pairs: list[tuple] = []
            start = 0
            for end, (moment, _name) in enumerate(pairs):
                while moment - pairs[start][0] > self.window:
                    start += 1
                span = pairs[start:end + 1]
                names = {name for _moment, name in span}
                if len(names) > len(best_names):
                    best_names, best_pairs = sorted(names), span
            if len(best_names) < self.spray_accounts:
                continue
            findings.append(
                Finding(
                    kind="password_spray",
                    severity="high",
                    ip=ip,
                    user=None,
                    count=len(best_names),
                    first_seen=best_pairs[0][0],
                    last_seen=best_pairs[-1][0],
                    detail=(
                        f"{len(best_names)} different accounts targeted from {ip} in "
                        f"{self.window_minutes} minutes ({len(best_pairs)} attempts): "
                        + ", ".join(best_names[:6])
                        + (" ..." if len(best_names) > 6 else "")
                    ),
                    events=tuple(moment for moment, _name in best_pairs),
                )
            )
        return findings

    def _detect_compromise(self) -> list[Finding]:
        """A source that failed repeatedly and then authenticated successfully.

        The failures must sit inside the window immediately before the success.
        Cumulative failures over a whole day are background noise, not a
        compromise: an ordinary workstation mistypes a password all day.
        """
        findings = []
        for ip, first_success in self._first_success.items():
            cutoff = first_success - self.window
            prior = [
                moment
                for moment in self._failure_times.get(ip, [])
                if cutoff <= moment <= first_success
            ]
            if len(prior) < self.threshold:
                continue
            findings.append(
                Finding(
                    kind="success_after_failures",
                    severity="high",
                    ip=ip,
                    user=None,
                    count=len(prior),
                    first_seen=min(prior),
                    last_seen=first_success,
                    detail=(
                        f"{len(prior)} failed logins from {ip} in the "
                        f"{self.window_minutes} minutes before a successful login "
                        f"at {first_success.isoformat(sep=' ')}"
                    ),
                    events=tuple(sorted(prior)),
                )
            )
        return findings
