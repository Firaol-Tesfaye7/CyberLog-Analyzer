"use strict";
// All log data is inserted as text, never as HTML.
const view = document.getElementById("view"), statusLine = document.getElementById("status");
let charts = [], lexLog = "";

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.flat().filter(c => c !== null && c !== undefined));
  return node;
}
function say(text, bad = false) { statusLine.textContent = text; statusLine.className = bad ? "bad" : ""; }

async function api(url, method = "GET", data) {
  const options = {method, headers: {"X-CyberLog": "1"}};
  if (data instanceof FormData) options.body = data;
  else if (data) { options.body = JSON.stringify(data); options.headers["Content-Type"] = "application/json"; }
  const response = await fetch(url, options);
  const result = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || `Request failed (${response.status})`);
  return result;
}
const button = (label, action, className = "") => {
  const node = el("button", {textContent: label, className, type: "button"});
  node.onclick = async () => {
    node.disabled = true; say("Working…");
    try { say(""); await action(); } catch (e) { say(e.message, true); } finally { node.disabled = false; }
  };
  return node;
};
const select = (label, values) => el("select", {ariaLabel: label},
  el("option", {value: "", textContent: label}), values.map(v => el("option", {value: v, textContent: v})));

function table(columns, items, actions) {
  if (!items.length) return el("p", {textContent: "Nothing to show yet."});
  const head = el("tr", {}, columns.map(c => el("th", {textContent: c.replaceAll("_", " ")})), actions ? el("th") : null);
  const rows = items.map(item => el("tr", {},
    columns.map(c => el("td", {textContent: item[c] ?? "", className: c === "severity" ? item[c] : ""})),
    actions ? el("td", {}, actions(item)) : null));
  return el("div", {className: "scroll"}, el("table", {}, el("thead", {}, head), el("tbody", {}, rows)));
}

// A filter bar plus a paginated table.
function listing(url, columns, fields, actions) {
  const box = el("div"), bar = el("div", {className: "row"});
  let page = 1;
  const load = async () => {
    const query = new URLSearchParams({page});
    for (const [name, input] of Object.entries(fields)) if (input.value) query.set(name, input.value);
    const data = await api(`${url}?${query}`);
    const pages = Math.max(1, Math.ceil(data.total / data.per_page));
    const move = step => () => { page = Math.min(pages, Math.max(1, page + step)); return load(); };
    box.replaceChildren(table(columns, data.items, actions && (item => actions(item, load))),
      el("div", {className: "row"}, button("Previous", move(-1)), `Page ${page} of ${pages}, ${data.total} records`, button("Next", move(1))));
  };
  if (Object.keys(fields).length) bar.append(...Object.values(fields), button("Apply filters", () => { page = 1; return load(); }));
  return {node: el("div", {}, bar, box), load};
}
const text = (label, type = "text") => el("input", {type, placeholder: label, ariaLabel: label, title: label});

function chart(title, data, type = "bar") {
  const box = el("div", {}, el("h2", {textContent: title}));
  const entries = Object.entries(data);
  if (!entries.length) box.append(el("p", {textContent: "No data yet."}));
  else if (window.Chart) {
    const canvas = el("canvas", {ariaLabel: title, role: "img"});
    box.append(canvas);
    charts.push(new Chart(canvas, {type, data: {labels: entries.map(e => e[0]),
      datasets: [{label: title, data: entries.map(e => e[1]), backgroundColor: "#38c6e8", borderColor: "#38c6e8"}]},
      options: {plugins: {legend: {display: false}}, scales: {y: {beginAtZero: true, ticks: {precision: 0}}}}}));
  } else box.append(table(["name", "count"], entries.map(([name, count]) => ({name, count}))));
  return box;
}

function show(title, ...nodes) {
  const box = el("div", {}, ...nodes);
  view.replaceChildren(el("h1", {textContent: title}), box);
  return box;
}

const views = {
  async dashboard() {
    const d = await api("/api/dashboard");
    const hours = Object.fromEntries(Object.entries(d.events_by_hour).sort());
    const stat = (label, value) => el("div", {}, el("b", {textContent: value}), label);
    show("Dashboard",
      el("div", {className: "stats"}, stat("log files", d.log_files), stat("log entries", d.entries), stat("tokens", d.tokens),
        stat("potential threats", d.alerts), ...["critical", "high", "medium", "low"].map(s => stat(s, d.alerts_by_severity[s] || 0))));
    view.append(el("div", {className: "charts"}, chart("Alerts by severity", d.alerts_by_severity),
      chart("Events over time (UTC hour)", hours, "line"), chart("Event categories", d.events_by_type),
      chart("Top source IPs", d.top_ips), chart("Detections by rule", d.alerts_by_rule)),
      el("h2", {textContent: "Recent incidents"}), table(["id", "priority", "status", "created_at"], d.recent_incidents));
  },
  async logs() {
    const files = el("input", {type: "file", multiple: true, accept: ".log,.txt", ariaLabel: "Log files"});
    const list = listing("/api/logs", ["id", "name", "size", "created_at"], {}, (item, reload) => [
      button("Analyze", async () => {
        const job = await api(`/api/logs/${item.id}/analyze`, "POST");
        say(job.newly_analyzed ? "Analysis completed." : "Already analyzed.");
      }),
      button("History", async () => {
        const detail = await api(`/api/logs/${item.id}`);
        say(detail.jobs.map(j => `${j.created_at}: ${j.status}`).join("; ") || "Not analyzed yet.");
      }),
      button("Delete", async () => {
        if (!confirm(`Delete ${item.name} and all its results and incidents?`)) return;
        await api(`/api/logs/${item.id}`, "DELETE"); say("Deleted."); await reload();
      }, "danger")]);
    show("Log management", el("div", {className: "row"}, files, button("Upload", async () => {
      if (!files.files.length) throw new Error("Choose at least one file.");
      const form = new FormData();
      for (const file of files.files) form.append("files", file);
      const result = await api("/api/logs/upload", "POST", form);
      files.value = ""; await list.load();
      say(result.files.map(f => `${f.name}: ${f.error || (f.duplicate ? "already uploaded" : "uploaded")}`).join("; "));
    })), list.node);
    await list.load();
  },
  async lexer() {
    const id = text("Log file ID", "number"); id.value = lexLog;
    const original = el("pre", {textContent: "Enter a log file ID (see Logs) and load an analyzed file."}), out = el("div");
    show("Lexical analyzer",
      el("p", {textContent: "Flex compiles the patterns in lexer.l into a state machine. It reads the log left to right, takes the longest matching lexeme (the earlier rule wins a tie) and reports its type, line and column."}),
      el("div", {className: "row"}, id, button("Load", async () => {
        if (!id.value) throw new Error("Enter a log file ID.");
        lexLog = id.value;
        const events = await api(`/api/events?log_id=${lexLog}&per_page=200`);
        original.textContent = [...events.items].sort((a, b) => a.line - b.line).map(e => `${e.line}: ${e.raw}`).join("\n")
          + (events.total > 200 ? "\n(first 200 entries)" : "");
        const list = listing(`/api/logs/${lexLog}/tokens`, ["seq", "type", "lexeme", "line", "column"],
          {q: text("Search lexemes"), type: select("All token types", "TIMESTAMP IPV4 SEVERITY HTTP_METHOD REQUEST_PATH PROTOCOL HTTP_STATUS URL PORT USER_ID EVENT KEY QUOTED_STRING NUMBER WORD PUNCTUATION UNKNOWN".split(" "))});
        out.replaceChildren(list.node);
        await list.load();
      })), el("h2", {textContent: "Original lines"}), original, el("h2", {textContent: "Tokens (UNKNOWN marks lexical errors)"}), out);
  },
  async events() {
    const detail = el("pre", {textContent: "Select Inspect to see a full event."});
    const list = listing("/api/events", ["timestamp", "event_type", "severity", "source_ip", "status", "log_format", "line"],
      {from: text("From date", "date"), to: text("To date", "date"), severity: select("All severities", "DEBUG INFO NOTICE WARN WARNING ERROR CRITICAL FATAL".split(" ")),
       event_type: text("Event type"), source_ip: text("Source IP"), status: text("HTTP status"),
       log_format: select("All formats", ["auth", "access", "application", "structured", "unknown"]), log_id: text("Log file ID", "number")},
      item => button("Inspect", () => { detail.textContent = JSON.stringify(item, null, 2); detail.scrollIntoView(); }));
    show("Event explorer", list.node, detail);
    await list.load();
  },
  async alerts() {
    const detail = el("div"), preferred = (await api("/api/settings")).default_alert_severity;
    const severity = select("All severities", ["critical", "high", "medium", "low"]);
    severity.value = ["", "low", "medium", "high", "critical"][preferred] || "";
    const list = listing("/api/alerts", ["severity", "rule_id", "source_ip", "first_seen", "last_seen", "count"],
      {severity, source_ip: text("Source IP")},
      item => button("Review", async () => {
        const a = await api(`/api/alerts/${item.id}`);
        detail.replaceChildren(el("h2", {textContent: a.rule_name}), el("p", {textContent: `${a.description}. ${a.conditions}.`}),
          el("p", {textContent: `Investigate: ${a.steps}`}),
          el("pre", {textContent: JSON.parse(a.evidence).map(([line, raw]) => `${line}: ${raw}`).join("\n")}),
          a.incidents.length ? el("p", {textContent: `Incident #${a.incidents[0].id} exists.`})
            : button("Create incident", async () => { await api("/api/incidents", "POST", {alert_id: a.id}); say("Incident created."); detail.replaceChildren(); }));
      }));
    show("Potential threats", el("p", {textContent: "These are indicators to investigate, not proof of an attack."}), list.node, detail);
    await list.load();
  },
  async reports() {
    show("Reports", el("p", {textContent: "Built from the saved analysis results."}),
      el("div", {className: "row"}, ["csv", "txt", "pdf"].map(kind =>
        el("a", {href: `/api/reports?format=${kind}`, textContent: `Download ${kind.toUpperCase()}`, download: ""}))));
  },
  async ips() {
    const data = await api("/api/ip-analysis");
    show("IP analysis", table(["ip", "events", "successful_logins", "failed_logins", "http_requests", "alerts", "first_seen", "last_seen"], data.items,
      item => button("Events", async () => {
        const found = await api(`/api/events?source_ip=${encodeURIComponent(item.ip)}&per_page=200`);
        say(`${found.total} events for ${item.ip}`);
        view.append(table(["timestamp", "event_type", "raw"], found.items));
      })));
  },
  async incidents() {
    const detail = el("div"), statuses = ["Open", "Investigating", "Resolved", "Closed"], priorities = ["low", "medium", "high", "critical"];
    async function open(id) {
      const item = await api(`/api/incidents/${id}`);
      const state = select("Status", statuses), priority = select("Priority", priorities), note = el("textarea", {ariaLabel: "Investigation note", maxLength: 5000});
      state.value = item.status; priority.value = item.priority;
      detail.replaceChildren(el("h2", {textContent: `Incident #${id} (alert #${item.alert_id})`}),
        el("div", {className: "row"}, state, priority, button("Save changes", async () => {
          await api(`/api/incidents/${id}`, "PATCH", {status: state.value || item.status, priority: priority.value || item.priority});
          await open(id); await list.load(); say("Saved.");
        })),
        table(["created_at", "text"], item.notes),
        el("div", {className: "row"}, note, button("Add note", async () => { await api(`/api/incidents/${id}/notes`, "POST", {text: note.value}); await open(id); })));
    }
    const list = listing("/api/incidents", ["id", "alert_id", "priority", "status", "updated_at"],
      {status: select("All statuses", statuses)}, item => button("Open", () => open(item.id)));
    show("Incidents", list.node, detail);
    await list.load();
  },
  async settings() {
    const values = await api("/api/settings"), inputs = {};
    const rows = Object.entries(values).map(([key, value]) => {
      inputs[key] = el("input", {type: "number", value});
      return el("label", {className: "row"}, el("span", {textContent: key}), inputs[key]);
    });
    show("Settings", el("p", {textContent: "Changes apply to files analyzed afterwards. R1 to R8 are the detection rules. Default alert severity: 0 all, 1 low, 2 medium, 3 high, 4 critical."}), rows,
      button("Save settings", async () => {
        await api("/api/settings", "PATCH", Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, Number(i.value)])));
        say("Settings saved.");
      }));
  },
};

async function route() {
  const name = location.hash.slice(1) in views ? location.hash.slice(1) : "dashboard";
  charts.forEach(c => c.destroy()); charts = [];
  document.querySelectorAll("nav a").forEach(a => a.hash === `#${name}` ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  view.replaceChildren(); say("Loading…");
  try { await views[name](); say(""); } catch (e) { say(e.message, true); }
}
addEventListener("hashchange", route);
route();
