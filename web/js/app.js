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
    open: null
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

  /* ---------------- analysis request ---------------- */

  function requestAnalysis(text, name) {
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
        state.open = state.deepOpen === null || state.deepOpen === undefined ? null : state.deepOpen;
        state.deepOpen = null;
        renderAll();
        saveHistory(state.name, text, payload);
        toast("Analysed " + num(payload.summary.totalLines) + " lines in " +
              payload.meta.elapsedMs + " ms · " + payload.findings.length + " finding(s)");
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
    } catch (error) {
      /* history is a convenience, never required */
    }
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
      list.innerHTML = '<p class="empty">Nothing analysed yet.</p>';
      return;
    }
    list.innerHTML = items.map(function (item) {
      return '<button class="history-item" data-history="' + esc(item.id) + '">' +
        "<b>" + esc(item.name) + "</b>" +
        "<em>" + num(item.parsed) + " lines · " + item.findings + " findings</em>" +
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
      return { word: "clear",
               text: "No source or account crossed the rule inside the window." };
    }
    if (findings.some(function (f) { return f.severity === "high"; })) {
      return { word: "attention",
               text: findings.length + " pattern(s) crossed the rule, at least one by a wide margin. " +
                     "Read the burst, not the count." };
    }
    return { word: "watch",
             text: findings.length + " pattern(s) crossed the rule inside the window." };
  }

  function strip(summary, findings) {
    var cells = [
      ["events parsed", num(summary.parsed), summary.malformed + " malformed"],
      ["failed logins", num(summary.failed), summary.successRate + "% success rate"],
      ["sources / accounts", summary.uniqueIps + " / " + summary.uniqueUsers,
       "distinct addresses and names"],
      ["patterns flagged", String(findings.length), verdict(findings).word]
    ];
    return '<div class="strip">' + cells.map(function (cell) {
      return '<div class="cell"><span class="n">' + esc(cell[1]) + "</span>" +
        '<span class="l">' + esc(cell[0]) + "</span>" +
        '<div class="s">' + esc(cell[2]) + "</div></div>";
    }).join("") + "</div>";
  }

  function banner(findings) {
    var v = verdict(findings);
    return '<div class="banner"><span class="verdict">' + esc(v.word) + "</span>" +
      "<p>" + esc(v.text) + "</p></div>";
  }

  function timeline(finding) {
    var events = (finding.events || []).slice();
    if (!events.length) events = [finding.firstSeen, finding.lastSeen];
    var start = new Date(String(events[0]).replace(" ", "T"));
    var end = new Date(String(events[events.length - 1]).replace(" ", "T"));
    var span = (end - start) / 1000;
    var marks = events.map(function (moment) {
      var at = new Date(String(moment).replace(" ", "T"));
      var x = span > 0 ? ((at - start) / 1000 / span) * 588 + 6 : 300;
      return '<rect x="' + x.toFixed(1) + '" y="7" width="3.4" height="12" rx="1.2" ' +
        'fill="#b91c1c" fill-opacity="0.78"><title>' + esc(fmt(moment)) + "</title></rect>";
    }).join("");
    return '<div class="timeline">' +
      '<svg viewBox="0 0 600 26" preserveAspectRatio="none" role="img" aria-label="failure times">' +
        '<line x1="0" y1="13" x2="600" y2="13" stroke="#e3e1da" stroke-width="1"/>' + marks +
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

  function detailBlock(finding) {
    var rows = eventsFor(finding);
    var span = secondsBetween(finding.firstSeen, finding.lastSeen);
    var accounts = {};
    rows.forEach(function (entry) { accounts[entry.user] = true; });
    var rate = span > 0 ? (rows.length / (span / 60)) : rows.length;

    var grid = [
      ["window", finding.window || (state.data.meta.window + " min")],
      ["span", span + " s"],
      ["failures", String(rows.length)],
      ["rate", (Math.round(rate * 10) / 10) + " / min"],
      ["accounts hit", String(Object.keys(accounts).length)],
      ["source", finding.ip || "-"],
      ["account", finding.user || "many"],
      ["kind", finding.kind]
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

    return '<div class="detail-grid">' + grid + "</div>" +
      '<div style="margin-top:12px">' + table + "</div>";
  }

  function findingCard(finding, index) {
    var label = KIND_LABELS[finding.kind] || finding.kind;
    var subject = finding.user || finding.ip || "-";
    var open = state.open === index;
    return '<article class="finding ' + esc(finding.severity) + '">' +
      '<div class="head">' +
        '<span class="kind">' + esc(label) + "</span>" +
        '<span class="tag ' + esc(finding.severity) + '">' + esc(finding.severity) + "</span>" +
        '<span class="subject">' + esc(subject) + "</span>" +
        '<span class="count">×' + esc(finding.count) + "</span>" +
      "</div>" +
      '<p class="detail">' + esc(finding.detail) + "</p>" +
      '<div class="when">' + esc(fmt(finding.firstSeen)) + " → " + esc(fmt(finding.lastSeen)) +
        " · " + esc(finding.kind) + "</div>" +
      '<div class="body">' + timeline(finding) + "</div>" +
      '<button class="more" data-finding="' + index + '">' +
        (open ? "Hide the events" : "Show the events") + "</button>" +
      (open ? '<div class="body">' + detailBlock(finding) + "</div>" : "") +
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
        '<td style="width:120px"><div class="bar"><span style="width:' + width.toFixed(1) + '%"></span></div></td>' +
        "</tr>";
    }).join("");
    return "<table><thead><tr><th>" + esc(label) + "</th><th class=\"num\">failed</th>" +
      (rows[0].length > 2 ? '<th class="num">successful</th>' : "") +
      '<th class="num">share</th><th></th></tr></thead><tbody>' + body + "</tbody></table>";
  }

  /* ---------------- views ---------------- */

  function renderOverview() {
    var d = state.data;
    $("view-overview").innerHTML =
      strip(d.summary, d.findings) +
      banner(d.findings) +
      '<div class="card"><div class="card-head">What crossed the rule' +
        '<span class="hint">' + esc(state.name) + "</span></div>" +
        '<div class="card-body" style="padding-top:12px">' + findingsList(d.findings, 3) + "</div></div>" +
      '<div class="two">' +
        '<div class="card"><div class="card-head">Top sources' +
          '<span class="hint">failed logins per address</span></div>' +
          countTable(d.sources.slice(0, 5), "source", "No failures recorded.") + "</div>" +
        '<div class="card"><div class="card-head">Top accounts' +
          '<span class="hint">failed logins per name</span></div>' +
          countTable(d.accounts.slice(0, 5), "account", "No failures recorded.") + "</div>" +
      "</div>";
  }

  function renderFindings() {
    var d = state.data;
    $("view-findings").innerHTML =
      '<div class="card"><div class="card-head">Findings' +
        '<span class="hint">≥ ' + d.meta.threshold + " failures / " + d.meta.window + " min</span></div>" +
        '<div class="card-body" style="padding-top:12px">' + findingsList(d.findings) + "</div></div>" +
      '<div class="card"><div class="card-head">What these mean</div><div class="method">' +
        "<p><code>brute_force</code> counts the most failures any single source produced inside the window. " +
        "It is the shape of password guessing, not proof of it.</p>" +
        "<p><code>account_brute_force</code> counts failures per account instead of per source, so guessing " +
        "spread across several addresses still adds up. It is reported when more than one source took part; " +
        "a single source hammering one account is already the burst above.</p>" +
        "<p><code>password_spray</code> fires when one source fails against many different accounts inside the " +
        "window: one attempt per name so no account locks out, which only the number of distinct names gives away.</p>" +
        "<p><code>success_after_failures</code> fires when a source failed repeatedly and then logged in " +
        "successfully, counting only the failures inside the window immediately before the success.</p>" +
        "</div></div>";
  }

  function renderSources() {
    var rows = state.data.sources;
    $("view-sources").innerHTML =
      '<div class="card"><div class="card-head">All sources<span class="hint">' +
        num(rows.length) + " distinct addresses</span></div>" +
        (rows.length ? countTable(rows, "source", "") :
          '<p class="empty-state">No sources parsed.</p>') + "</div>";
  }

  function renderAccounts() {
    var rows = state.data.accounts;
    $("view-accounts").innerHTML =
      '<div class="card"><div class="card-head">All accounts<span class="hint">' +
        num(rows.length) + " distinct names</span></div>" +
        (rows.length ? countTable(rows, "account", "") :
          '<p class="empty-state">No accounts parsed.</p>') + "</div>";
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
      '<div class="card"><div class="card-head">Parsed events<span class="hint">' +
        num(rows.length) + " of " + num(state.data.entries.length) + " shown</span></div>" +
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
      "</div>";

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
      '<div class="card"><div class="card-head">Lines that did not parse<span class="hint">' +
        num(state.data.summary.malformed) + " total</span></div>" + body + "</div>" +
      '<div class="card"><div class="card-head">Why they are kept</div><div class="method">' +
        "<p>Silently dropping the lines you cannot read is how a summary becomes a lie: the totals stop " +
        "adding up to the file and nobody notices. Every non-matching line is kept with its line number " +
        "and reported here.</p></div></div>";
  }

  var METHOD = '<div class="card"><div class="card-head">Method</div><div class="method">' +
    "<h3>One engine, one set of rules</h3>" +
    "<p>The browser never parses the log itself. It posts the text to the Python engine running on your " +
    "machine, and the same code that powers the command line produces every number here.</p>" +
    "<h3>Detection</h3>" +
    "<ul><li><code>brute_force</code>: at least <em>threshold</em> failures from one source inside any " +
    "<em>window</em> of minutes.</li>" +
    "<li><code>account_brute_force</code>: at least <em>threshold</em> failures against one account inside " +
    "the window, counted across every source.</li>" +
    "<li><code>password_spray</code>: one source failing against at least five different accounts inside " +
    "the window.</li>" +
    "<li><code>success_after_failures</code>: at least <em>threshold</em> failures from one source in the " +
    "window immediately before a successful login.</li></ul>" +
    "<p>The defaults are five failures inside two minutes, set in one place at the top of " +
    "<code>logsentry/analysis.py</code>. The two boxes in the header re-run the analysis with whatever you " +
    "type, so you can watch a finding appear and disappear as you tighten them.</p>" +
    "<h3>Validation, not just matching</h3>" +
    "<p>Every field of every line is bounded: month 01-12, day 01-31, hour 00-23, minute and second 00-59, " +
    "each IPv4 octet capped at 255, and an impossible sshd date such as <code>Feb 31</code> is rejected when " +
    "the timestamp is built. A parser that accepts corruption produces a summary nobody should trust.</p>" +
    "<h3>Formats</h3>" +
    "<p><code>custom</code>: <code>2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=SUCCESS</code></p>" +
    "<p><code>sshd</code>: <code>Dec 20 02:13:08 web01 sshd[9000]: Failed password for invalid user admin " +
    "from 192.168.1.66 port 51000 ssh2</code></p>" +
    "<h3>Privacy</h3>" +
    "<p>The server binds to 127.0.0.1 and serves this one page. Your log is posted to your own machine, " +
    "parsed in memory and never written to disk or sent anywhere. Recent runs stay in this browser's local " +
    "storage and never leave it.</p></div></div>";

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
    });

    $("dropzone").hidden = !!state.data || name !== "overview";

    Array.prototype.forEach.call(document.querySelectorAll(".nav-item"), function (item) {
      item.classList.toggle("active", item.dataset.view === name);
    });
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

  /* ---------------- wiring ---------------- */

  document.querySelectorAll(".nav-item").forEach(function (item) {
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
    if (state.data) return;
    var text = (event.clipboardData || window.clipboardData).getData("text");
    if (text && text.trim().length > 20) {
      event.preventDefault();
      requestAnalysis(text, "pasted log");
    }
  });

  /* opening one finding's evidence */
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-finding]");
    if (!button) return;
    var index = Number(button.dataset.finding);
    state.open = state.open === index ? null : index;
    renderFindings();
    if (state.view !== "findings" && state.open !== null) setView("findings");
  });

  renderHistory();
  renderMethod();
  setView("overview");

  /* Deep links, handy for demos and screenshots:
   *   /?sample=custom&view=findings&finding=0 */
  var params = new URLSearchParams(window.location.search);
  var sampleParam = params.get("sample");
  var viewParam = params.get("view");
  var findingParam = params.get("finding");
  if (params.get("window")) $("windowInput").value = params.get("window");
  if (params.get("threshold")) $("thresholdInput").value = params.get("threshold");
  if (viewParam && VIEW_TITLES[viewParam]) setView(viewParam);
  if (findingParam !== null && findingParam !== "") {
    state.open = Number(findingParam);
    state.deepOpen = Number(findingParam);
  }
  if (sampleParam) loadSample(sampleParam === "sshd" ? "sshd" : "custom");
})();
