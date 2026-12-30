/* LogSentry front end.
 *
 * The browser never parses anything: every number comes from the local Python
 * engine through /api/analyze. This file only draws what comes back.
 */
(function () {
  "use strict";

  var state = {
    data: null,
    text: "",
    name: "",
    view: "overview",
    page: 0,
    pageSize: 40,
    search: "",
    resultFilter: "all",
    open: null,
    deepOpen: null,
    freezeAt: null
  };

  var VIEW_TITLES = {
    overview: "Overview",
    findings: "Findings",
    sources: "Sources",
    accounts: "Accounts",
    inspector: "Events",
    malformed: "Malformed lines",
    method: "Method"
  };

  var VIEW_EYEBROWS = {
    overview: "report",
    findings: "what crossed the rule",
    sources: "every address seen",
    accounts: "every account seen",
    inspector: "parsed events",
    malformed: "lines that did not parse",
    method: "how it works"
  };

  var KIND_LABELS = {
    brute_force: "Burst from one source",
    account_brute_force: "Repeated failures against one account",
    password_spray: "Password spraying across accounts",
    success_after_failures: "Success after repeated failures"
  };

  var MOTION = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* A static export carries its answers with it; a served app asks the engine. */
  var STATIC = window.LOGSENTRY_STATIC || null;

  function staticRun(windowMinutes, threshold) {
    if (!STATIC) return null;
    var best = null;
    var bestCost = Infinity;
    STATIC.runs.forEach(function (run) {
      var cost = Math.abs(run.threshold - threshold) * 10 + Math.abs(run.window - windowMinutes);
      if (cost < bestCost) { bestCost = cost; best = run; }
    });
    return best;
  }

  function $(id) { return document.getElementById(id); }

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function fmt(iso) {
    if (!iso) return "-";
    return String(iso).replace("T", " ").slice(0, 19);
  }

  function clock(iso) {
    if (!iso) return "-";
    return String(iso).replace("T", " ").slice(11, 19);
  }

  function num(n) {
    return Number(n).toLocaleString("en-US");
  }

  function share(count, total) {
    if (!total) return "0.0%";
    return (Math.round((count / total) * 1000) / 10).toFixed(1) + "%";
  }

  function secondsBetween(a, b) {
    var start = new Date(String(a).replace(" ", "T"));
    var end = new Date(String(b).replace(" ", "T"));
    var diff = (end - start) / 1000;
    return isNaN(diff) ? 0 : Math.max(0, diff);
  }

  var toastTimer = null;
  function toast(message, isError) {
    var node = $("toast");
    node.textContent = message;
    node.className = "toast" + (isError ? " err" : "");
    node.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.hidden = true; }, 3400);
  }

  /* ---------------- motion helpers ---------------- */

  function countUp(node) {
    var target = Number(node.dataset.count);
    if (!isFinite(target)) return;
    if (!MOTION) { node.textContent = num(target); return; }
    var started = null;
    var duration = 520;
    var settled = false;

    function settle() {
      if (settled) return;
      settled = true;
      node.textContent = num(target);
    }

    function step(now) {
      if (settled) return;
      if (started === null) started = now;
      var progress = Math.min(1, (now - started) / duration);
      var eased = 1 - Math.pow(1 - progress, 3);
      node.textContent = num(Math.round(target * eased));
      if (progress < 1) window.requestAnimationFrame(step);
      else settle();
    }

    node.textContent = "0";
    window.requestAnimationFrame(step);
    /* the value is never left wrong: if frames are throttled, settle it */
    window.setTimeout(settle, 700);
  }

  function startCounters(root) {
    if (!root) return;
    Array.prototype.forEach.call(root.querySelectorAll("[data-count]"), countUp);
  }

  function freezeAnimations(ms) {
    if (!document.getAnimations) return;
    document.getAnimations().forEach(function (animation) {
      try {
        animation.pause();
        animation.currentTime = ms;
      } catch (error) { /* an animation that cannot be frozen is left running */ }
    });
  }

  /* ---------------- analysis request ---------------- */

  function requestAnalysis(text, name) {
    if (STATIC) {
      var wanted = staticRun(Number($("windowInput").value) || 2,
                             Number($("thresholdInput").value) || 5);
      if (!wanted) return Promise.resolve();
      state.data = wanted.payload;
      state.text = "";
      state.name = STATIC.file;
      state.page = 0;
      state.search = "";
      state.resultFilter = "all";
      state.open = state.deepOpen === null ? null : state.deepOpen;
      state.deepOpen = null;
      $("windowInput").value = wanted.window;
      $("thresholdInput").value = wanted.threshold;
      renderAll();
      toast("Static export · rule " + wanted.threshold + " / " + wanted.window +
            " min · " + wanted.payload.findings.length + " finding(s)");
      if (state.freezeAt !== null) {
        setTimeout(function () { freezeAnimations(state.freezeAt); }, 60);
      }
      return Promise.resolve();
    }

    var body = {
      text: text,
      format: $("formatSel").value,
      window: Number($("windowInput").value) || 2,
      threshold: Number($("thresholdInput").value) || 5,
      top: 5,
      showMalformed: true
    };

    $("viewSub").textContent = "analysing…";

    return fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    })
      .then(function (response) {
        return response.json().then(function (payload) {
          if (!response.ok) throw new Error(payload.error || "analysis failed");
          return payload;
        });
      })
      .then(function (payload) {
        state.data = payload;
        state.text = text;
        state.name = name || "pasted log";
        state.page = 0;
        state.search = "";
        state.resultFilter = "all";
        state.open = state.deepOpen === null ? null : state.deepOpen;
        state.deepOpen = null;
        renderAll();
        saveHistory(state.name, text, payload);
        toast("Analysed " + num(payload.summary.totalLines) + " lines in " +
              payload.meta.elapsedMs + " ms · " + payload.findings.length + " finding(s)");
        if (state.freezeAt !== null) {
          setTimeout(function () { freezeAnimations(state.freezeAt); }, 60);
        }
      })
      .catch(function (error) {
        $("viewSub").textContent = "analysis failed: " + error.message;
        toast(error.message, true);
      });
  }

  /* ---------------- history ---------------- */

  var HISTORY_KEY = "logsentry.history.v2";
  var MAX_HISTORY = 6;
  var MAX_STORED_TEXT = 200000;

  function readHistory() {
    try {
      var raw = localStorage.getItem(HISTORY_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch (error) {
      return [];
    }
  }

  function writeHistory(items) {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(items));
    } catch (error) { /* history is a convenience, never required */ }
  }

  function saveHistory(name, text, payload) {
    var items = readHistory().filter(function (item) { return item.name !== name; });
    items.unshift({
      id: String(Date.now()),
      name: name,
      at: new Date().toISOString(),
      parsed: payload.summary.parsed,
      findings: payload.findings.length,
      text: text.length <= MAX_STORED_TEXT ? text : null
    });
    writeHistory(items.slice(0, MAX_HISTORY));
    renderHistory();
  }

  function renderHistory() {
    var list = $("historyList");
    var items = readHistory();
    if (!items.length) {
      list.innerHTML = "";
      list.hidden = true;
      return;
    }
    list.hidden = false;
    list.innerHTML = '<span class="history-label">recent</span>' + items.map(function (item) {
      return '<button class="history-item" data-history="' + esc(item.id) + '">' +
        "<b>" + esc(item.name) + "</b><em>" + num(item.parsed) + " · " + item.findings + "f</em>" +
        "</button>";
    }).join("");
  }

  function loadHistory(id) {
    var item = readHistory().filter(function (entry) { return entry.id === id; })[0];
    if (!item) return;
    if (!item.text) {
      toast("That log was too large to keep. Open the file again.", true);
      return;
    }
    requestAnalysis(item.text, item.name);
  }

  /* ---------------- shared pieces ---------------- */

  function verdict(findings) {
    if (!findings.length) {
      return { word: "clear", cls: "clear",
               text: "No source or account crossed the rule inside the window." };
    }
    if (findings.some(function (f) { return f.severity === "high"; })) {
      return { word: "attention", cls: "attention",
               text: findings.length + " pattern(s) crossed the rule, at least one by a wide margin." };
    }
    return { word: "watch", cls: "",
             text: findings.length + " pattern(s) crossed the rule inside the window." };
  }

  function statCell(label, value, sub, accent, index) {
    return '<div class="stat reveal' + (accent ? " accent" : "") + '" style="--i:' + index + '">' +
      '<span class="n" data-count="' + esc(value) + '">0</span>' +
      '<span class="l">' + esc(label) + "</span>" +
      '<div class="s">' + esc(sub) + "</div></div>";
  }

  function timeline(finding) {
    var events = (finding.events || []).slice();
    if (!events.length) events = [finding.firstSeen, finding.lastSeen];
    var start = new Date(String(events[0]).replace(" ", "T"));
    var end = new Date(String(events[events.length - 1]).replace(" ", "T"));
    var span = (end - start) / 1000;
    var marks = events.map(function (moment, index) {
      var at = new Date(String(moment).replace(" ", "T"));
      var x = span > 0 ? ((at - start) / 1000 / span) * 588 + 6 : 300;
      return '<rect class="dot" x="' + x.toFixed(1) + '" y="8" width="3.4" height="14" rx="1.6" ' +
        'fill="currentColor" style="--d:' + index + '"><title>' + esc(fmt(moment)) + "</title></rect>";
    }).join("");
    return '<div class="timeline" style="color:var(--accent-bright)">' +
      '<svg viewBox="0 0 600 30" preserveAspectRatio="none" role="img" aria-label="failure times">' +
        '<line x1="0" y1="15" x2="600" y2="15" stroke="currentColor" stroke-opacity=".18" stroke-width="1"/>' +
        marks +
      "</svg>" +
      '<div class="axis"><span>' + esc(clock(events[0])) + "</span>" +
        "<span>" + events.length + " failures</span>" +
        "<span>" + esc(clock(events[events.length - 1])) + "</span></div></div>";
  }

  function eventsFor(finding) {
    var entries = state.data.entries || [];
    var from = String(finding.firstSeen).replace("T", " ");
    var to = String(finding.lastSeen).replace("T", " ");
    return entries.filter(function (entry) {
      if (entry.result !== "FAILED") return false;
      var at = String(entry.timestamp).replace("T", " ");
      if (at < from || at > to) return false;
      if (finding.user) return entry.user === finding.user;
      return entry.ip === finding.ip;
    });
  }

  function evidenceBlock(finding) {
    var rows = eventsFor(finding);
    var span = secondsBetween(finding.firstSeen, finding.lastSeen);
    var accounts = {};
    rows.forEach(function (entry) { accounts[entry.user] = true; });
    var rate = span > 0 ? (rows.length / (span / 60)) : rows.length;

    var cells = [
      ["window", state.data.meta.window + " min"],
      ["span", span + " s"],
      ["failures", String(rows.length)],
      ["rate", (Math.round(rate * 10) / 10) + " / min"],
      ["accounts", String(Object.keys(accounts).length)],
      ["source", finding.ip || "-"],
      ["account", finding.user || "many"],
      ["rule", finding.kind]
    ].map(function (pair) {
      return '<div><div class="k">' + esc(pair[0]) + "</div>" +
        '<div class="v">' + esc(pair[1]) + "</div></div>";
    }).join("");

    var table = rows.length
      ? "<table><thead><tr><th>Time</th><th>Account</th><th>Source</th><th>Result</th></tr></thead><tbody>" +
        rows.slice(0, 40).map(function (entry) {
          return '<tr><td class="mono">' + esc(fmt(entry.timestamp)) + "</td>" +
            "<td><code>" + esc(entry.user) + "</code></td>" +
            '<td class="mono">' + esc(entry.ip) + "</td>" +
            '<td><span class="pill failed">FAILED</span></td></tr>';
        }).join("") + "</tbody></table>"
      : '<p class="empty-state">No matching events.</p>';

    return '<div class="evidence" style="grid-column:1/-1">' +
      '<div class="grid">' + cells + "</div>" +
      '<div style="margin-top:12px">' + table + "</div></div>";
  }

  function findingCard(finding, index) {
    var label = KIND_LABELS[finding.kind] || finding.kind;
    var subject = finding.user || finding.ip || "-";
    var open = state.open === index;
    return '<article class="finding ' + esc(finding.severity) + ' reveal" style="--i:' + index + '">' +
      "<div>" +
        '<div class="head">' +
          '<span class="kind">' + esc(label) + "</span>" +
          '<span class="tag ' + esc(finding.severity) + '">' + esc(finding.severity) + "</span>" +
          '<span class="subject">' + esc(subject) + "</span>" +
          '<span class="count">×' + esc(finding.count) + "</span>" +
        "</div>" +
        '<p class="detail">' + esc(finding.detail) + "</p>" +
        '<p class="when">' + esc(fmt(finding.firstSeen)) + " → " + esc(fmt(finding.lastSeen)) +
          " · " + esc(finding.kind) + "</p>" +
        '<button class="more" data-finding="' + index + '">' +
          (open ? "Hide the events" : "Show the events") + "</button>" +
      "</div>" +
      '<div class="side">' + timeline(finding) + "</div>" +
      (open ? evidenceBlock(finding) : "") +
      "</article>";
  }

  function findingsList(findings, limit) {
    if (!findings.length) {
      return '<p class="empty-state">Nothing crossed the rule. Lower the threshold or widen ' +
        "the window to see more.</p>";
    }
    var slice = limit ? findings.slice(0, limit) : findings;
    return slice.map(function (finding, index) { return findingCard(finding, index); }).join("");
  }

  function countTable(rows, label, empty) {
    if (!rows || !rows.length) return '<p class="empty-state">' + esc(empty) + "</p>";
    var total = rows.reduce(function (sum, row) { return sum + row[1]; }, 0) || 1;
    var body = rows.map(function (row) {
      var width = Math.min(100, (row[1] / total) * 100);
      return "<tr><td><code>" + esc(row[0]) + "</code></td>" +
        '<td class="num">' + row[1] + "</td>" +
        (row.length > 2 ? '<td class="num">' + row[2] + "</td>" : "") +
        '<td class="num">' + share(row[1], total) + "</td>" +
        '<td style="width:90px"><div class="bar"><span style="width:' + width.toFixed(1) + '%"></span></div></td>' +
        "</tr>";
    }).join("");
    return "<table><thead><tr><th>" + esc(label) + '</th><th class="num">failed</th>' +
      (rows[0].length > 2 ? '<th class="num">ok</th>' : "") +
      '<th class="num">share</th><th></th></tr></thead><tbody>' + body + "</tbody></table>";
  }

  /* ---------------- views ---------------- */

  function renderOverview() {
    var d = state.data;
    var s = d.summary;
    var v = verdict(d.findings);

    var stats =
      statCell("events parsed", s.parsed, s.malformed + " malformed", false, 0) +
      statCell("failed logins", s.failed, s.successRate + "% success rate", false, 1) +
      statCell("sources", s.uniqueIps, "distinct addresses", false, 2) +
      statCell("accounts", s.uniqueUsers, "distinct names", false, 3);

    $("view-overview").innerHTML =
      '<div class="board">' +
        '<div class="column">' +
          '<section class="panel glass reveal" style="--i:0">' +
            '<div class="panel-head"><h2>Incident queue</h2>' +
              '<span class="hint">' + esc(state.name) + "</span></div>" +
            '<div class="queue">' + findingsList(d.findings, 3) + "</div>" +
          "</section>" +
          '<section class="panel glass reveal" style="--i:2">' +
            '<div class="panel-head"><h2>Top accounts</h2>' +
              '<span class="hint">failed logins per name</span></div>' +
            countTable(d.accounts.slice(0, 5), "account", "No failures recorded.") +
          "</section>" +
        "</div>" +
        '<div class="column">' +
          '<section class="panel glass reveal" style="--i:1">' +
            '<div class="panel-head"><h2>This run</h2>' +
              '<span class="rule-chip">≥ ' + d.meta.threshold + " / " + d.meta.window + " min</span></div>" +
            '<div class="stats">' + stats + "</div>" +
            '<div class="verdict ' + esc(v.cls) + '" style="margin-top:12px">' +
              '<span class="dot"></span>' +
              '<div><div class="word">' + esc(v.word) + " · " + d.findings.length +
                " finding" + (d.findings.length === 1 ? "" : "s") + "</div>" +
                "<p>" + esc(v.text) + "</p></div>" +
            "</div>" +
          "</section>" +
          '<section class="panel glass reveal" style="--i:3">' +
            '<div class="panel-head"><h2>Top sources</h2>' +
              '<span class="hint">failed logins per address</span></div>' +
            countTable(d.sources.slice(0, 5), "source", "No failures recorded.") +
          "</section>" +
        "</div>" +
      "</div>";
  }

  function renderFindings() {
    var d = state.data;
    $("view-findings").innerHTML =
      '<div class="board">' +
        '<div class="column">' +
          '<section class="panel glass reveal" style="--i:0">' +
            '<div class="panel-head"><h2>Every pattern that crossed the rule</h2>' +
              '<span class="rule-chip">≥ ' + d.meta.threshold + " failures / " + d.meta.window +
              " min</span></div>" +
            '<div class="queue">' + findingsList(d.findings) + "</div>" +
          "</section>" +
        "</div>" +
        '<div class="column">' +
          '<section class="panel glass reveal" style="--i:1">' +
            '<div class="panel-head"><h2>What these mean</h2></div>' +
            '<div class="method">' +
              "<p><code>brute_force</code> counts the most failures any single source produced inside the " +
              "window. It is the shape of password guessing, not proof of it.</p>" +
              "<p><code>account_brute_force</code> counts failures per account instead of per source, so " +
              "guessing spread across several addresses still adds up. It is reported when more than one " +
              "source took part; a single source hammering one account is already the burst.</p>" +
              "<p><code>password_spray</code> fires when one source fails against many different accounts " +
              "inside the window: one attempt per name so no account locks out.</p>" +
              "<p><code>success_after_failures</code> fires when a source failed repeatedly and then logged " +
              "in successfully, counting only the failures inside the window before the success.</p>" +
            "</div>" +
          "</section>" +
        "</div>" +
      "</div>";
  }

  function renderSources() {
    var rows = state.data.sources;
    $("view-sources").innerHTML =
      '<section class="panel glass reveal" style="--i:0">' +
        '<div class="panel-head"><h2>All sources</h2>' +
          '<span class="hint">' + num(rows.length) + " distinct addresses</span></div>" +
        (rows.length ? countTable(rows, "source", "") :
          '<p class="empty-state">No sources parsed.</p>') +
      "</section>";
  }

  function renderAccounts() {
    var rows = state.data.accounts;
    $("view-accounts").innerHTML =
      '<section class="panel glass reveal" style="--i:0">' +
        '<div class="panel-head"><h2>All accounts</h2>' +
          '<span class="hint">' + num(rows.length) + " distinct names</span></div>" +
        (rows.length ? countTable(rows, "account", "") :
          '<p class="empty-state">No accounts parsed.</p>') +
      "</section>";
  }

  function filteredEntries() {
    var entries = state.data.entries;
    var needle = state.search.trim().toLowerCase();
    return entries.filter(function (entry) {
      if (state.resultFilter !== "all" && entry.result !== state.resultFilter) return false;
      if (!needle) return true;
      return (entry.user + " " + entry.ip + " " + entry.result + " " + entry.timestamp)
        .toLowerCase().indexOf(needle) !== -1;
    });
  }

  function renderInspector() {
    var rows = filteredEntries();
    var pages = Math.max(1, Math.ceil(rows.length / state.pageSize));
    if (state.page >= pages) state.page = pages - 1;
    var start = state.page * state.pageSize;
    var slice = rows.slice(start, start + state.pageSize);

    var body = slice.length
      ? "<table><thead><tr><th>Line</th><th>Timestamp</th><th>Account</th><th>Source</th>" +
        "<th>Result</th><th>Format</th></tr></thead><tbody>" +
        slice.map(function (entry) {
          return '<tr><td class="mono">' + entry.line + "</td>" +
            '<td class="mono">' + esc(fmt(entry.timestamp)) + "</td>" +
            "<td><code>" + esc(entry.user) + "</code></td>" +
            '<td class="mono">' + esc(entry.ip) + "</td>" +
            '<td><span class="pill ' + (entry.result === "SUCCESS" ? "success" : "failed") + '">' +
              esc(entry.result) + "</span></td>" +
            '<td class="mono">' + esc(entry.source) + "</td></tr>";
        }).join("") + "</tbody></table>"
      : '<p class="empty-state">No events match this filter.</p>';

    $("view-inspector").innerHTML =
      '<section class="panel glass reveal" style="--i:0">' +
        '<div class="panel-head"><h2>Parsed events</h2>' +
          '<span class="hint">' + num(rows.length) + " of " + num(state.data.entries.length) +
          " shown</span></div>" +
        '<div class="toolbar">' +
          '<input class="search" id="inspSearch" placeholder="filter by account, source, result…" value="' +
            esc(state.search) + '">' +
          '<div class="seg" id="inspSeg">' +
            '<button data-result="all" class="' + (state.resultFilter === "all" ? "on" : "") + '">all</button>' +
            '<button data-result="SUCCESS" class="' + (state.resultFilter === "SUCCESS" ? "on" : "") + '">success</button>' +
            '<button data-result="FAILED" class="' + (state.resultFilter === "FAILED" ? "on" : "") + '">failed</button>' +
          "</div></div>" +
        body +
        '<div class="pager"><span>page ' + (state.page + 1) + " / " + pages + "</span>" +
          '<span><button id="prevPage"' + (state.page === 0 ? " disabled" : "") + ">prev</button> " +
          '<button id="nextPage"' + (state.page >= pages - 1 ? " disabled" : "") + ">next</button></span></div>" +
      "</section>";

    var search = $("inspSearch");
    search.addEventListener("input", function () {
      state.search = search.value;
      state.page = 0;
      renderInspector();
      var again = $("inspSearch");
      again.focus();
      again.setSelectionRange(again.value.length, again.value.length);
    });

    $("inspSeg").addEventListener("click", function (event) {
      var target = event.target.closest("button[data-result]");
      if (!target) return;
      state.resultFilter = target.dataset.result;
      state.page = 0;
      renderInspector();
    });

    $("prevPage").addEventListener("click", function () {
      state.page = Math.max(0, state.page - 1);
      renderInspector();
    });
    $("nextPage").addEventListener("click", function () {
      state.page = state.page + 1;
      renderInspector();
    });
  }

  function renderMalformed() {
    var rows = state.data.malformed || [];
    var body = rows.length
      ? "<table><thead><tr><th>Line</th><th>Content</th></tr></thead><tbody>" +
        rows.map(function (row) {
          return '<tr><td class="mono">' + row.line + "</td><td><code>" + esc(row.raw) + "</code></td></tr>";
        }).join("") + "</tbody></table>"
      : '<p class="empty-state">Every line parsed cleanly.</p>';

    $("view-malformed").innerHTML =
      '<section class="panel glass reveal" style="--i:0">' +
        '<div class="panel-head"><h2>Lines that did not parse</h2>' +
          '<span class="hint">' + num(state.data.summary.malformed) + " total</span></div>" + body +
      "</section>" +
      '<section class="panel glass reveal" style="--i:1">' +
        '<div class="panel-head"><h2>Why they are kept</h2></div>' +
        '<div class="method"><p>Silently dropping the lines you cannot read is how a summary becomes a ' +
        "lie: the totals stop adding up to the file and nobody notices. Every non-matching line is kept " +
        "with its line number and reported here.</p></div>" +
      "</section>";
  }

  var METHOD =
    '<div class="board"><div class="column">' +
    '<section class="panel glass reveal" style="--i:0">' +
      '<div class="panel-head"><h2>Method</h2></div><div class="method">' +
      "<h3>One engine, one set of rules</h3>" +
      "<p>The browser never parses the log itself. It posts the text to the Python engine running on " +
      "your machine, and the same code that powers the command line produces every number here.</p>" +
      "<h3>Detection</h3>" +
      "<ul><li><code>brute_force</code>: at least <em>threshold</em> failures from one source inside any " +
      "<em>window</em> of minutes.</li>" +
      "<li><code>account_brute_force</code>: at least <em>threshold</em> failures against one account " +
      "inside the window, counted across every source.</li>" +
      "<li><code>password_spray</code>: one source failing against at least five different accounts " +
      "inside the window.</li>" +
      "<li><code>success_after_failures</code>: at least <em>threshold</em> failures from one source in " +
      "the window immediately before a successful login.</li></ul>" +
      "<p>The defaults are five failures inside two minutes, set in one place at the top of " +
      "<code>logsentry/analysis.py</code>. The two fields in the header re-run the analysis with whatever " +
      "you type, so a finding appears and disappears as you tighten them.</p>" +
      "<h3>Validation, not just matching</h3>" +
      "<p>Every field of every line is bounded: month 01-12, day 01-31, hour 00-23, minute and second " +
      "00-59, each IPv4 octet capped at 255, and an impossible sshd date such as <code>Feb 31</code> is " +
      "rejected when the timestamp is built.</p>" +
      "<h3>Privacy</h3>" +
      "<p>The server binds to 127.0.0.1 and serves this one page. Your log is posted to your own machine, " +
      "parsed in memory and never written to disk or sent anywhere.</p>" +
      "</div></section></div></div>";

  function renderMethod() {
    $("view-method").innerHTML = METHOD;
  }

  function renderAll() {
    var hasData = !!state.data;
    $("dropzone").hidden = hasData;
    $("btnExport").disabled = !hasData;

    if (!hasData) {
      ["overview", "findings", "sources", "accounts", "inspector", "malformed"].forEach(function (name) {
        $("view-" + name).hidden = true;
      });
      $("view-method").hidden = state.view !== "method";
      $("viewSub").textContent = "No log loaded yet";
      return;
    }

    var s = state.data.summary;
    $("viewSub").textContent = state.name + " · " + num(s.parsed) + " parsed · " +
      fmt(s.firstEvent) + " → " + fmt(s.lastEvent);

    renderOverview();
    renderFindings();
    renderSources();
    renderAccounts();
    renderInspector();
    renderMalformed();
    renderMethod();

    var badge = $("navFindings");
    badge.textContent = state.data.findings.length;
    badge.hidden = state.data.findings.length === 0;
    var mal = $("navMalformed");
    mal.textContent = s.malformed;
    mal.hidden = s.malformed === 0;

    setView(state.view);
  }

  function setView(name) {
    if (!VIEW_TITLES[name]) name = "overview";
    state.view = name;
    $("viewTitle").textContent = VIEW_TITLES[name];
    $("viewEyebrow").textContent = VIEW_EYEBROWS[name] || "report";

    Object.keys(VIEW_TITLES).forEach(function (view) {
      var node = $("view-" + view);
      if (!node) return;
      node.hidden = view !== name || (view !== "method" && !state.data);
      node.classList.remove("enter");
    });

    $("dropzone").hidden = !!state.data || name !== "overview";

    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (item) {
      item.classList.toggle("active", item.dataset.view === name);
    });

    var active = $("view-" + name);
    if (active && !active.hidden) {
      /* restart the entrance animation on a view change, once */
      void active.offsetWidth;
      active.classList.add("enter");
      startCounters(active);
    }
  }

  /* ---------------- input handling ---------------- */

  function readFile(file) {
    if (!file) return;
    if (file.size > 64 * 1024 * 1024) {
      toast("That file is over 64 MB.", true);
      return;
    }
    var reader = new FileReader();
    reader.onload = function () { requestAnalysis(String(reader.result), file.name); };
    reader.onerror = function () { toast("Could not read that file.", true); };
    reader.readAsText(file);
  }

  function loadSample(which) {
    if (STATIC) { requestAnalysis(null, STATIC.file); return; }
    fetch("/api/sample?name=" + encodeURIComponent(which))
      .then(function (response) { return response.text(); })
      .then(function (text) {
        $("formatSel").value = "auto";
        requestAnalysis(text, "sample_" + which + ".log");
      })
      .catch(function () { toast("Sample not available.", true); });
  }

  function exportJson() {
    if (!state.data) return;
    var blob = new Blob([JSON.stringify(state.data, null, 2)], { type: "application/json" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = "logsentry-report.json";
    link.click();
    URL.revokeObjectURL(url);
    toast("Report exported");
  }

  /* ---------------- theme ---------------- */

  function currentTheme() {
    var explicit = document.documentElement.getAttribute("data-theme");
    if (explicit) return explicit;
    return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }

  function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("logsentry.theme", theme); } catch (error) { /* ignore */ }
  }

  /* ---------------- wiring ---------------- */

  document.querySelectorAll(".tab").forEach(function (item) {
    item.addEventListener("click", function () { setView(item.dataset.view); });
  });

  $("historyList").addEventListener("click", function (event) {
    var button = event.target.closest("[data-history]");
    if (button) loadHistory(button.dataset.history);
  });

  $("btnOpen").addEventListener("click", function () { $("fileInput").click(); });
  $("btnOpen2").addEventListener("click", function () { $("fileInput").click(); });
  $("fileInput").addEventListener("change", function (event) {
    readFile(event.target.files[0]);
    event.target.value = "";
  });

  $("btnSample").addEventListener("click", function () { loadSample("custom"); });
  $("btnSample2").addEventListener("click", function () { loadSample("custom"); });
  $("btnExport").addEventListener("click", exportJson);
  if (STATIC) {
    ["btnOpen", "btnOpen2"].forEach(function (id) { $(id).hidden = true; });
    $("formatSel").hidden = true;
    document.addEventListener("dragover", function (event) { event.preventDefault(); });
    document.addEventListener("drop", function (event) { event.preventDefault(); });
  }
  $("themeToggle").addEventListener("click", function () {
    setTheme(currentTheme() === "dark" ? "light" : "dark");
  });

  ["formatSel", "windowInput", "thresholdInput"].forEach(function (id) {
    $(id).addEventListener("change", function () {
      if (state.text) requestAnalysis(state.text, state.name);
    });
  });

  var dz = $("dropzone");
  ["dragenter", "dragover"].forEach(function (name) {
    dz.addEventListener(name, function (event) {
      event.preventDefault();
      dz.classList.add("drag");
    });
  });
  ["dragleave", "drop"].forEach(function (name) {
    dz.addEventListener(name, function (event) {
      event.preventDefault();
      dz.classList.remove("drag");
    });
  });
  dz.addEventListener("drop", function (event) {
    var file = event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) readFile(file);
  });

  document.addEventListener("paste", function (event) {
    if (STATIC || state.data) return;
    var text = (event.clipboardData || window.clipboardData).getData("text");
    if (text && text.trim().length > 20) {
      event.preventDefault();
      requestAnalysis(text, "pasted log");
    }
  });

  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-finding]");
    if (!button) return;
    var index = Number(button.dataset.finding);
    state.open = state.open === index ? null : index;
    if (state.view === "findings") {
      renderFindings();
      startCounters($("view-findings"));
    } else {
      renderOverview();
      startCounters($("view-overview"));
      setView("findings");
    }
  });

  renderHistory();
  renderMethod();
  setView("overview");

  /* Deep links, handy for demos and screenshots:
   *   /?sample=custom&view=findings&finding=0&threshold=10&freeze=260 */
  var params = new URLSearchParams(window.location.search);
  var sampleParam = params.get("sample");
  var viewParam = params.get("view");
  var findingParam = params.get("finding");
  var freezeParam = params.get("freeze");

  if (params.get("window")) $("windowInput").value = params.get("window");
  if (params.get("threshold")) $("thresholdInput").value = params.get("threshold");
  if (viewParam && VIEW_TITLES[viewParam]) setView(viewParam);
  if (findingParam !== null && findingParam !== "") {
    state.open = Number(findingParam);
    state.deepOpen = Number(findingParam);
  }
  if (params.get("theme")) setTheme(params.get("theme"));
  if (params.get("calm") !== null) document.documentElement.classList.add("no-motion");
  if (freezeParam !== null) {
    /* freeze the real animations at a chosen moment, for a still frame */
    state.freezeAt = Number(freezeParam) || 0;
  }
  if (STATIC) requestAnalysis(null, STATIC.file);
  else if (sampleParam) loadSample(sampleParam === "sshd" ? "sshd" : "custom");
})();
