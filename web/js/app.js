/* LogSentry front end. All parsing and analysis happens in the local Python
 * engine; this file only asks it for results and draws them. */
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
    resultFilter: "all"
  };

  var VIEW_TITLES = {
    overview: "Overview",
    findings: "Findings",
    inspector: "Inspector",
    sources: "Sources",
    malformed: "Malformed lines",
    method: "Method"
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

  function num(n) {
    return Number(n).toLocaleString("en-US");
  }

  var toastTimer = null;
  function toast(message, isError) {
    var node = $("toast");
    node.textContent = message;
    node.className = "toast" + (isError ? " err" : "");
    node.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.hidden = true; }, 3200);
  }

  /* ---------------- analysis request ---------------- */

  function requestAnalysis(text, name) {
    var body = {
      text: text,
      format: $("formatSel").value,
      window: Number($("windowInput").value) || 5,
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
        renderAll();
        saveHistory(state.name, text, payload);
        toast("Analysed " + num(payload.summary.totalLines) + " lines in " + payload.meta.elapsedMs + " ms");
      })
      .catch(function (error) {
        $("viewSub").textContent = "analysis failed: " + error.message;
        toast(error.message, true);
      });
  }

  /* ---------------- history ---------------- */

  var HISTORY_KEY = "logsentry.history.v1";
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
      /* storage full or blocked: history is a convenience, never required */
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

  /* ---------------- views ---------------- */

  function riskOf(findings) {
    if (!findings.length) {
      return { level: "clean", colour: "#10b981",
               text: "No source crossed the failure threshold inside the detection window." };
    }
    if (findings.some(function (f) { return f.severity === "high"; })) {
      return { level: "high", colour: "#e11d48",
               text: "A source produced a burst of failures and then authenticated successfully." };
    }
    return { level: "medium", colour: "#d97706",
             text: "A source crossed the failure threshold inside the detection window." };
  }

  function postureCard(findings) {
    var risk = riskOf(findings);
    var fill = Math.min(findings.length * 50, 100);
    return '<div class="card posture">' +
      '<div class="ring" style="background:conic-gradient(' + risk.colour + " " + fill +
        '%, rgba(255,255,255,.06) 0)">' +
        '<div class="inner"><span class="lvl" style="color:' + risk.colour + '">' +
          esc(risk.level.toUpperCase()) + '</span><span class="cap">risk</span></div>' +
      "</div>" +
      "<div><h2>" + findings.length + " finding" + (findings.length === 1 ? "" : "s") + "</h2>" +
      "<p>" + esc(risk.text) + "</p></div></div>";
  }

  function findingsTable(findings) {
    if (!findings.length) {
      return '<p class="empty-state">No findings above the configured threshold.</p>';
    }
    var rows = findings.map(function (f) {
      return "<tr>" +
        '<td><span class="pill ' + esc(f.severity) + '">' + esc(f.severity) + "</span></td>" +
        "<td><code>" + esc(f.kind) + "</code></td>" +
        '<td class="mono">' + esc(f.ip) + "</td>" +
        '<td class="mono">' + esc(f.count) + "</td>" +
        '<td class="mono">' + esc(fmt(f.firstSeen)) + "</td>" +
        '<td class="mono">' + esc(fmt(f.lastSeen)) + "</td>" +
        "<td>" + esc(f.detail) + "</td></tr>";
    }).join("");
    return "<table><thead><tr><th>Severity</th><th>Finding</th><th>Source</th>" +
      "<th>Count</th><th>First seen</th><th>Last seen</th><th>Detail</th></tr></thead>" +
      "<tbody>" + rows + "</tbody></table>";
  }

  function counterTable(rows, label, empty) {
    if (!rows.length) return '<p class="empty-state">' + esc(empty) + "</p>";
    var body = rows.map(function (row) {
      return "<tr><td><code>" + esc(row[0]) + "</code></td>" +
        '<td class="mono">' + esc(row[1]) + "</td></tr>";
    }).join("");
    return "<table><thead><tr><th>" + esc(label) + "</th><th>Failed logins</th>" +
      "</tr></thead><tbody>" + body + "</tbody></table>";
  }

  function renderOverview() {
    var d = state.data;
    var s = d.summary;
    var formats = s.bySource.map(function (pair) { return pair[0]; }).join(", ") || "none";

    var kpis = [
      ["lines read", num(s.totalLines), s.malformed + " malformed"],
      ["parsed", num(s.parsed), formats],
      ["successful", num(s.successful), s.successRate + "% of parsed"],
      ["failed", num(s.failed), "failed logins"],
      ["unique users", num(s.uniqueUsers), "accounts seen"],
      ["unique sources", num(s.uniqueIps), "source addresses"]
    ].map(function (k) {
      return '<div class="card kpi"><span class="n">' + k[1] + "</span>" +
        '<span class="l">' + esc(k[0]) + '</span><div class="s">' + esc(k[2]) + "</div></div>";
    }).join("");

    $("view-overview").innerHTML =
      '<div class="kpis">' + kpis + "</div>" +
      postureCard(d.findings) +
      '<div class="card"><div class="card-head">Findings<span class="hint">' +
        esc(state.name) + "</span></div>" + findingsTable(d.findings.slice(0, 4)) + "</div>" +
      '<div class="two">' +
        '<div class="card"><div class="card-head">Top sources by failed logins</div>' +
          counterTable(s.topFailedIps, "Source IP", "No failures recorded.") + "</div>" +
        '<div class="card"><div class="card-head">Most targeted accounts</div>' +
          counterTable(s.topFailedUsers, "Account", "No failures recorded.") + "</div>" +
      "</div>";
  }

  function renderFindings() {
    var d = state.data;
    var body = d.findings.length
      ? findingsTable(d.findings)
      : '<p class="empty-state">Nothing crossed the threshold. Lower the threshold or widen the window to see more.</p>';

    $("view-findings").innerHTML =
      '<div class="card"><div class="card-head">Findings<span class="hint">window ' +
        d.meta.window + " min · threshold " + d.meta.threshold + "</span></div>" +
        body + "</div>" +
      '<div class="card"><div class="card-head">What these mean</div>' +
        '<div class="method">' +
        "<p><code>brute_force</code> counts the most failures any single source produced inside the window. " +
        "It is the shape of password guessing, not proof of it.</p>" +
        "<p><code>success_after_failures</code> fires when a source failed repeatedly and then logged in successfully. " +
        "It only counts failures inside the window immediately before the success, because a workstation that " +
        "mistypes a password all day is not a compromise.</p>" +
        "<p><code>account_brute_force</code> counts failures per account instead of per source, so guessing that is " +
        "spread across several addresses still adds up. It is only reported when more than one source took part; a " +
        "single source hammering one account is already the burst above.</p>" +
        "<p><code>password_spray</code> fires when one source fails against many different accounts inside the window: " +
        "one attempt per name so no account locks out, which only the number of distinct names gives away.</p>" +
        "</div></div>";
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
      ? "<table><thead><tr><th>Line</th><th>Timestamp</th><th>User</th><th>Source IP</th>" +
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
      '<div class="card">' +
        '<div class="card-head">Parsed events<span class="hint">' + num(rows.length) +
          " of " + num(state.data.entries.length) + " shown</span></div>" +
        '<div class="toolbar">' +
          '<input class="search" id="inspSearch" placeholder="filter by user, ip, result…" value="' + esc(state.search) + '">' +
          '<div class="seg" id="inspSeg">' +
            '<button data-result="all" class="' + (state.resultFilter === "all" ? "on" : "") + '">all</button>' +
            '<button data-result="SUCCESS" class="' + (state.resultFilter === "SUCCESS" ? "on" : "") + '">success</button>' +
            '<button data-result="FAILED" class="' + (state.resultFilter === "FAILED" ? "on" : "") + '">failed</button>' +
          "</div>" +
        "</div>" +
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

  function renderSources() {
    var rows = state.data.sources;
    var body = rows.length
      ? "<table><thead><tr><th>Source IP</th><th>Failed</th><th>Successful</th><th>Share of failures</th></tr></thead><tbody>" +
        rows.map(function (row) {
          var share = state.data.summary.failed
            ? Math.round((row[1] / state.data.summary.failed) * 1000) / 10
            : 0;
          return "<tr><td><code>" + esc(row[0]) + "</code></td>" +
            '<td class="mono">' + row[1] + "</td>" +
            '<td class="mono">' + row[2] + "</td>" +
            '<td class="mono">' + share + "%</td></tr>";
        }).join("") + "</tbody></table>"
      : '<p class="empty-state">No sources parsed.</p>';

    $("view-sources").innerHTML =
      '<div class="card"><div class="card-head">All sources<span class="hint">' +
        num(rows.length) + " distinct addresses</span></div>" + body + "</div>";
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
    "machine, and the same code that powers the command line produces every number you see here. There is " +
    "no second implementation to drift out of sync.</p>" +
    "<h3>Validation, not just matching</h3>" +
    "<p>The obvious regex uses <code>\\d+</code> everywhere, and it accepts <code>2026-13-45 99:99:99</code> " +
    "and <code>192.168.1.300</code>. Those are not log entries, they are corruption, and a parser that accepts " +
    "them produces a summary nobody should trust. Every field is bounded: month 01-12, day 01-31, hour 00-23, " +
    "minute and second 00-59, each IPv4 octet capped at 255. For sshd, an impossible date such as " +
    "<code>Feb 31</code> is rejected when the timestamp is built.</p>" +
    "<h3>Formats</h3>" +
    "<p><code>custom</code>: <code>2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=SUCCESS</code></p>" +
    "<p><code>sshd</code>: <code>Dec 20 02:13:08 web01 sshd[9000]: Failed password for invalid user admin " +
    "from 192.168.1.66 port 51000 ssh2</code></p>" +
    "<p>Detection runs per line, so a file that mixes both parses without being told what is in it. Syslog " +
    "timestamps carry no year; the engine supplies the current year.</p>" +
    "<h3>Detection</h3>" +
    "<ul><li><code>brute_force</code>: at least <em>threshold</em> failures from one source inside any " +
    "<em>window</em> of minutes.</li>" +
    "<li><code>success_after_failures</code>: at least <em>threshold</em> failures from one source in the " +
    "window immediately before a successful login.</li>" +
    "<li><code>account_brute_force</code>: at least <em>threshold</em> failures against one account inside the " +
    "window, counted across every source.</li>" +
    "<li><code>password_spray</code>: one source failing against at least five different accounts inside the " +
    "window.</li></ul>" +
    "<p>The defaults are five failures inside two minutes, set in one place at the top of " +
    "<code>logsentry/analysis.py</code> and overridable with <code>--window</code> and <code>--threshold</code>. " +
    "The right numbers depend on the environment: five failures in two minutes is loud on a small office " +
    "network and unremarkable on a shared jump host.</p>" +
    "<h3>Privacy</h3>" +
    "<p>The server binds to 127.0.0.1 and serves one page. Your log is posted to your own machine, parsed in " +
    "memory and never written to disk or sent anywhere. History is kept in this browser's local storage and " +
    "never leaves it.</p></div></div>";

  function renderMethod() {
    $("view-method").innerHTML = METHOD;
  }

  function renderAll() {
    var hasData = !!state.data;
    $("dropzone").hidden = hasData;
    $("btnExport").disabled = !hasData;

    if (!hasData) {
      ["overview", "findings", "inspector", "sources", "malformed"].forEach(function (name) {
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
    renderInspector();
    renderSources();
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
    state.view = name;
    $("viewTitle").textContent = VIEW_TITLES[name] || "Overview";

    var order = ["overview", "findings", "inspector", "sources", "malformed", "method"];
    order.forEach(function (view) {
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
    reader.onload = function () {
      requestAnalysis(String(reader.result), file.name);
    };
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

  renderHistory();
  renderMethod();
  setView("overview");

  /* Deep links, handy for demos and screenshots: ?sample=custom&view=findings */
  var params = new URLSearchParams(window.location.search);
  var sampleParam = params.get("sample");
  var viewParam = params.get("view");
  if (viewParam && VIEW_TITLES[viewParam]) setView(viewParam);
  if (sampleParam) loadSample(sampleParam === "sshd" ? "sshd" : "custom");
})();
