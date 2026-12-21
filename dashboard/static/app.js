"use strict";
/* Mini SIEM — SOC console frontend. Vanilla JS + Chart.js. */

const REFRESH_SECS = 15;
const PAGE_SIZE = 50;
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

const $ = (id) => document.getElementById(id);
const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

async function api(p, opts) {
  const r = await fetch(p, opts);
  if (r.status === 401) { location.href = "/login"; throw new Error("signed out"); }
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw new Error(d.detail || `${p} ${r.status}`);
  }
  return r.json();
}
const post = (p, body) => api(p, { method: "POST",
  headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });

let state = { view: "overview", range: "1h", sev: "", incSev: "", eventsPage: 0, user: "" };
let volumeChart, sevChart, countdown = REFRESH_SECS;
let current = null;   // { kind: "alerts"|"incidents", id }

/* ---------------------------------------------------------------- helpers */
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function shortTime(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function dur(s) {
  if (s == null) return "–";
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}
function sevRank(a) { return SEV_ORDER[a.severity] ?? 9; }
function bySevThenRecent(a, b) { return sevRank(a) - sevRank(b) || (b.last_seen > a.last_seen ? 1 : -1); }
function identOf(a) {
  const bits = [];
  if (a.source?.ip) bits.push(a.source.ip);
  if (a.user?.name) bits.push(a.user.name);
  if (a.host?.name) bits.push(a.host.name);
  return bits.join(" · ") || "–";
}
function techUrl(id) { return `https://attack.mitre.org/techniques/${String(id).replace(".", "/")}/`; }
function techChips(a) {
  const ids = a.threat?.technique?.id || [], names = a.threat?.technique?.name || [];
  return ids.map((id, i) => `<a class="tchip" href="${techUrl(id)}" target="_blank" rel="noopener noreferrer"
    title="${esc(names[i] || "")}">${esc(id)}</a>`).join("") || "–";
}
function chain(tactics) {
  if (!tactics?.length) return '<span class="muted">–</span>';
  return `<span class="chain">${tactics.map((t) => `<span class="step">${esc(t)}</span>`).join('<span class="arrow">→</span>')}</span>`;
}
function owner(x) { return x.assignee ? `<span class="owner">${esc(x.assignee)}</span>` : '<span class="muted">—</span>'; }

/* --------------------------------------------------------------- overview */
async function loadOverview() {
  const d = await api(`/api/overview?range=${state.range}`);
  $("kpiAlerts").textContent = d.totals.open_alerts.toLocaleString();
  $("kpiIncidents").textContent = d.totals.open_incidents.toLocaleString();
  $("kpiEvents").textContent = d.totals.events.toLocaleString();
  $("kpiFail").textContent = d.totals.login_failure.toLocaleString();
  $("kpiSucc").textContent = d.totals.login_success.toLocaleString();
  $("kpiCritPill").textContent = `${d.alerts_by_severity.critical || 0} crit`;
  $("volMeta").textContent = `${d.range} · ${d.interval} buckets`;
  const setBadge = (id, n) => { $(id).textContent = n; $(id).classList.toggle("show", n > 0); };
  setBadge("navAlertCount", d.totals.open_alerts);
  setBadge("navIncCount", d.totals.open_incidents);

  renderVolume(d.volume);
  renderSeverity(d.alerts_by_severity);
  renderBarList("topIps", d.top_source_ips);
  renderBarList("topUsers", d.top_users);
}

async function loadMetrics() {
  const range = state.range === "15m" || state.range === "1h" ? "24h" : state.range;
  const m = await api(`/api/metrics?range=${range}`);
  $("mMttd").textContent = dur(m.mttd_s);
  $("mMtta").textContent = dur(m.mtta_s);
  $("mMttr").textContent = dur(m.mttr_s);
  $("mStale").textContent = m.unacked_over_1h;
  $("mStale").classList.toggle("danger", m.unacked_over_1h > 0);
  const who = m.closed_by.slice(0, 3).map((x) => `${x.key} ${x.count}`).join(", ");
  $("perfMeta").textContent = `last ${m.range} · ${m.alerts} alerts · ${m.closed} closed${who ? " · closed by " + who : ""}`;
}

async function loadIncidentKpi() {
  const d = await api(`/api/incidents?status=open&size=200`);
  const crit = d.incidents.filter((i) => i.severity === "critical").length;
  $("kpiIncCrit").textContent = `${crit} crit`;
}

function renderVolume(buckets) {
  const labels = buckets.map((b) => shortTime(b.t));
  const ds = (key, v, stack) => ({ label: key, data: buckets.map((b) => b[key]),
    backgroundColor: cssVar(v), stack, borderWidth: 0, borderRadius: 2 });
  const datasets = [ds("failure", "--danger", "v"), ds("success", "--ok", "v"), ds("other", "--border-2", "v")];
  if (volumeChart) { volumeChart.data.labels = labels; volumeChart.data.datasets = datasets; volumeChart.update(); return; }
  volumeChart = new Chart($("volumeChart"), { type: "bar", data: { labels, datasets }, options: {
    responsive: true, maintainAspectRatio: false, animation: false,
    plugins: { legend: { labels: { color: cssVar("--text-2"), boxWidth: 10, font: { size: 11 } } } },
    scales: { x: { stacked: true, grid: { display: false }, ticks: { color: cssVar("--muted"), maxRotation: 0, autoSkip: true, font: { size: 10 } } },
              y: { stacked: true, beginAtZero: true, grid: { color: cssVar("--border") }, ticks: { color: cssVar("--muted"), precision: 0, font: { size: 10 } } } },
  } });
}

function renderSeverity(bySev) {
  const labels = Object.keys(bySev), data = labels.map((k) => bySev[k]);
  const colors = labels.map((k) => cssVar("--" + (k === "critical" ? "crit" : k)));
  if (sevChart) { sevChart.data.labels = labels; sevChart.data.datasets[0].data = data; sevChart.data.datasets[0].backgroundColor = colors; sevChart.update(); return; }
  sevChart = new Chart($("sevChart"), { type: "doughnut",
    data: { labels, datasets: [{ data, backgroundColor: colors, borderWidth: 2, borderColor: cssVar("--panel") }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: "66%", animation: false,
      plugins: { legend: { position: "right", labels: { color: cssVar("--text-2"), boxWidth: 10, font: { size: 11 } } } } } });
}

function renderBarList(id, items) {
  const el = $(id);
  if (!items.length) { el.innerHTML = '<div class="empty">No data in range</div>'; return; }
  const max = Math.max(...items.map((i) => i.count));
  el.innerHTML = items.map((i) => `<div class="barrow">
    <span class="k" title="${esc(i.key)}">${esc(i.key)}</span>
    <span class="track"><span class="fill" style="width:${(i.count / max * 100).toFixed(1)}%"></span></span>
    <span class="n">${i.count}</span></div>`).join("");
}

/* ----------------------------------------------------------------- alerts */
function qrow(a) {
  const sev = a.severity || "low";
  const intel = a.threat?.intel?.matched ? '<span class="intel-dot" title="Source IP is on a threat-intel blocklist">●</span>' : "";
  return `<div class="qrow" data-kind="alerts" data-id="${esc(a._id)}">
    <span><span class="pill sev-${sev}">${sev}</span></span>
    <span class="rule-id">${esc(a.rule?.id || "")}</span>
    <span class="det" title="${esc(a.description || "")}">${esc(a.rule?.name || a.description || "")}</span>
    <span class="src" title="${esc(identOf(a))}">${intel}${esc(identOf(a))}</span>
    <span class="cnt">${a.event_count ?? "–"}</span>
    <span><span class="spill ${esc(a.status || "new")}">${esc(a.status || "new")}</span></span>
    <span class="own">${owner(a)}</span>
    <span class="ts">${shortTime(a.last_seen)}</span></div>`;
}
function wireRows(el) {
  el.querySelectorAll("[data-kind][data-id]").forEach((n) =>
    n.addEventListener("click", () => openInvestigation(n.dataset.kind, n.dataset.id)));
}

async function loadAlertsQueue() {
  const d = await api(`/api/alerts?status=${$("alertStatus").value}&severity=${state.sev}&size=300`);
  const rows = d.alerts.sort(bySevThenRecent);
  $("alertsCount").textContent = `${rows.length} alert${rows.length !== 1 ? "s" : ""}`;
  const el = $("alertsQueue");
  el.innerHTML = rows.length ? rows.map(qrow).join("") : '<div class="empty">No alerts match</div>';
  wireRows(el);
}

async function loadOverviewAlerts() {
  const d = await api(`/api/alerts?status=open&size=50`);
  const rows = d.alerts.sort(bySevThenRecent).slice(0, 8);
  const el = $("overviewAlerts");
  el.innerHTML = rows.length ? rows.map(qrow).join("") : '<div class="empty">No open alerts</div>';
  wireRows(el);
}

/* -------------------------------------------------------------- incidents */
function irow(i) {
  const sev = i.severity || "low";
  const ents = [...(i.entities?.ips || []), ...(i.entities?.users || []).map((u) => "user " + u)].join(" · ");
  return `<div class="irow" data-kind="incidents" data-id="${esc(i._id)}">
    <div class="irow-top">
      <span class="pill sev-${sev}">${sev}</span>
      <span class="ititle">${esc(i.title)}</span>
      <span class="spill ${esc(i.status || "new")}">${esc(i.status || "new")}</span>
    </div>
    <div class="irow-chain">${chain(i.tactics)}</div>
    <div class="irow-meta">
      <span><b>${i.alert_count || 0}</b> alerts · ${esc((i.rule_ids || []).join(", "))}</span>
      <span title="Entities">${esc(ents)}</span>
      <span>owner ${owner(i)}</span>
      <span>${shortTime(i.first_seen)} → ${shortTime(i.last_seen)}</span>
    </div></div>`;
}

async function loadIncidents() {
  const d = await api(`/api/incidents?status=${$("incStatus").value}&severity=${state.incSev}&size=200`);
  const rows = d.incidents.sort(bySevThenRecent);
  $("incCount").textContent = `${rows.length} incident${rows.length !== 1 ? "s" : ""}`;
  const el = $("incQueue");
  el.innerHTML = rows.length ? rows.map(irow).join("") : '<div class="empty">No incidents match</div>';
  wireRows(el);
}

/* ----------------------------------------------------------------- ATT&CK */
async function loadMitre() {
  const range = state.range === "15m" || state.range === "1h" ? "7d" : state.range;
  const d = await api(`/api/mitre?range=${range}`);
  $("mitreMeta").textContent = `${d.rules.length} rules · ${d.technique_count} techniques · ${d.covered_tactics}/${d.tactics.length} tactics · alerts in last ${d.range}`;
  const max = Math.max(1, ...d.tactics.flatMap((c) => c.techniques.map((t) => t.alerts)));
  $("matrix").innerHTML = d.tactics.map((c) => `
    <div class="tactic ${c.techniques.length ? "" : "empty-tactic"}">
      <div class="tactic-head"><span>${esc(c.name)}</span><span class="muted">${esc(c.id)}</span></div>
      ${c.techniques.map((t) => {
        const heat = t.alerts ? 0.25 + 0.75 * (t.alerts / max) : 0;
        return `<a class="tech ${t.alerts ? "hot" : ""}" style="--heat:${heat.toFixed(2)}" href="${techUrl(t.id)}"
            target="_blank" rel="noopener noreferrer" title="${esc(t.name)} · rules ${esc(t.rules.join(", "))}">
          <span class="tech-id">${esc(t.id)}</span>
          <span class="tech-name">${esc(t.name)}</span>
          <span class="tech-foot"><span>${esc(t.rules.join(" "))}</span><b>${t.alerts}</b></span></a>`;
      }).join("") || '<div class="tech none">no rule yet</div>'}
    </div>`).join("");
}

/* --------------------------------------------------------- investigation */
function grid(rows) {
  return `<dl class="inv-grid">${rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>`;
}

function eventTimeline(related) {
  return related.slice(0, 60).map((e) => {
    const oc = e["event.outcome"] || "";
    const detail = e["process.command_line"] || e["url.path"] || e.message || "";
    const meta = [
      e["source.ip"] && `from ${e["source.ip"]}${e["source.port"] ? ":" + e["source.port"] : ""}`,
      e["process.tty"] && `tty ${e["process.tty"]}`,
      e["process.pid"] != null && `pid ${e["process.pid"]}`,
      e["process.exit_code"] != null && `exit ${e["process.exit_code"]}`,
      e["process.working_directory"] && `cwd ${e["process.working_directory"]}`,
    ].filter(Boolean).join(" · ");
    return `<div class="tl-item ${oc === "failure" ? "fail" : oc === "success" ? "ok" : ""}">
      <div class="tl-time">${shortTime(e["@timestamp"])} · ${esc(e["event.action"] || "")} ${oc ? "· " + esc(oc) : ""}</div>
      <div class="tl-detail">${esc(detail)}</div>
      ${meta ? `<div class="tl-time">${esc(meta)}</div>` : ""}</div>`;
  }).join("");
}

function renderTriage(doc) {
  $("invNotes").innerHTML = (doc.notes || []).map((n) => `<div class="note">
      <div class="note-head"><b>${esc(n.by)}</b><span class="muted">${shortTime(n.at)}</span></div>
      <div class="note-text">${esc(n.text)}</div></div>`).join("") || '<div class="muted">No notes yet.</div>';
  $("invHistory").innerHTML = (doc.history || []).slice().reverse().map((h) =>
    `<div class="hist"><span class="muted">${shortTime(h.at)}</span> <b>${esc(h.by)}</b> ${esc(h.action)}</div>`).join("")
    || '<div class="muted">No history.</div>';
  $("assignMe").disabled = doc.assignee === state.user;
  $("unassign").disabled = !doc.assignee;
}

async function openInvestigation(kind, id) {
  current = { kind, id };
  $("noteMsg").textContent = "";
  if (kind === "incidents") return openIncident(id);
  const d = await api(`/api/alerts/${encodeURIComponent(id)}`);
  const a = d.alert, sev = a.severity || "low";
  $("invKind").textContent = "Alert";
  $("invSev").className = `pill sev-${sev}`; $("invSev").textContent = sev;
  $("invTitle").textContent = a.description || a.rule?.name || "Alert";
  $("invRule").textContent = `${a.rule?.id || ""} — ${a.rule?.name || ""}`;

  const geo = a.source?.geo;
  const intel = a.threat?.intel;
  const rows = [
    ["Status", `<span class="spill ${esc(a.status || "new")}">${esc(a.status || "new")}</span>`],
    ["Owner", owner(a)],
    ["Severity", `<span class="pill sev-${sev}">${sev}</span>`],
    ["ATT&CK", `<span class="tchips">${techChips(a)}</span>`],
    ["Tactic", esc((a.threat?.tactic?.name || []).join(", ") || "–")],
    ["Events", a.event_count ?? "–"],
    ["Source IP", esc(a.source?.ip || "–")],
    ["Country", esc(geo ? (geo.country_name || "") + (geo.country_iso_code ? ` (${geo.country_iso_code})` : "") : "–")],
    ["Threat intel", intel?.matched ? `<span class="intel-hit">listed: ${esc((intel.source || []).join("; "))}</span>` : '<span class="muted">not listed</span>'],
    ["User", esc(a.user?.name || "–")],
    ["Group", esc(a.group?.name || "–")],
    ["Host", esc(a.host?.name || "–")],
    ["First seen", shortTime(a.first_seen)],
    ["Last seen", shortTime(a.last_seen)],
    ["Detected", a.created_at ? `${shortTime(a.created_at)} <span class="muted">(${dur((new Date(a.created_at) - new Date(a.first_seen)) / 1000)} after first event)</span>` : "–"],
    ["Alert ID", esc(id)],
  ];
  const tl = eventTimeline(d.related);
  $("invBody").innerHTML = grid(rows) +
    `<div class="inv-sub">Related events (${d.related.length})</div>
     <div class="timeline">${tl || '<div class="muted">none</div>'}</div>`;
  renderTriage(a);
  $("investigate").classList.remove("hidden");
}

async function openIncident(id) {
  const d = await api(`/api/incidents/${encodeURIComponent(id)}`);
  const i = d.incident, sev = i.severity || "low";
  $("invKind").textContent = "Incident";
  $("invSev").className = `pill sev-${sev}`; $("invSev").textContent = sev;
  $("invTitle").textContent = i.title;
  $("invRule").textContent = `${i.alert_count} correlated alerts · rules ${(i.rule_ids || []).join(", ")}`;
  const e = i.entities || {};
  const rows = [
    ["Status", `<span class="spill ${esc(i.status || "new")}">${esc(i.status || "new")}</span>`],
    ["Owner", owner(i)],
    ["Kill chain", chain(i.tactics)],
    ["Techniques", (i.techniques || []).map((t) => `<a class="tchip" href="${techUrl(t)}" target="_blank" rel="noopener noreferrer">${esc(t)}</a>`).join("") || "–"],
    ["Source IPs", esc((e.ips || []).join(", ") || "–")],
    ["Users", esc((e.users || []).join(", ") || "–")],
    ["Hosts", esc((e.hosts || []).join(", ") || "–")],
    ["Countries", esc((e.countries || []).join(", ") || "–")],
    ["Threat intel", (i.intel_sources || []).length ? `<span class="intel-hit">${esc(i.intel_sources.join("; "))}</span>` : '<span class="muted">no matches</span>'],
    ["First seen", shortTime(i.first_seen)],
    ["Last seen", shortTime(i.last_seen)],
    ["Incident ID", esc(id)],
  ];
  const steps = d.alerts.map((a) => `<div class="tl-item step-alert" data-kind="alerts" data-id="${esc(a._id)}">
      <div class="tl-time">${shortTime(a.first_seen)} · ${esc((a.threat?.tactic?.name || []).join(", ") || "—")}</div>
      <div class="tl-detail"><span class="pill sev-${a.severity}">${a.severity}</span> <b>${esc(a.rule?.id)}</b> ${esc(a.description || a.rule?.name)}</div>
    </div>`).join("");
  $("invBody").innerHTML = grid(rows) +
    `<div class="inv-sub">Attack timeline (${d.alerts.length} alerts, click one to open it)</div>
     <div class="timeline">${steps || '<div class="muted">none</div>'}</div>`;
  wireRows($("invBody"));
  renderTriage(i);
  $("investigate").classList.remove("hidden");
}

async function afterTriage(close) {
  if (close) $("investigate").classList.add("hidden");
  else await openInvestigation(current.kind, current.id);
  refreshView();
}
async function setStatus(status) {
  await post(`/api/${current.kind}/${encodeURIComponent(current.id)}/status?status=${status}`);
  afterTriage(true);
}
async function assign(who) {
  await post(`/api/${current.kind}/${encodeURIComponent(current.id)}/assign?assignee=${encodeURIComponent(who)}`);
  afterTriage(false);
}
async function addNote() {
  const text = $("noteText").value.trim();
  if (!text) { $("noteMsg").textContent = "Write something first."; return; }
  $("addNote").disabled = true;
  try {
    await post(`/api/${current.kind}/${encodeURIComponent(current.id)}/notes`, { text });
    $("noteText").value = "";
    $("noteMsg").textContent = "Note added.";
    await openInvestigation(current.kind, current.id);
  } catch (e) {
    $("noteMsg").textContent = e.message;
  } finally {
    $("addNote").disabled = false;
  }
}

/* ----------------------------------------------------------------- events */
async function loadEvents() {
  const p = new URLSearchParams({ range: state.range,
    source_ip: $("fSourceIp").value.trim(), user: $("fUser").value.trim(),
    host: $("fHost").value, action: $("fAction").value, outcome: $("fOutcome").value,
    q: $("fText").value.trim(), from: state.eventsPage * PAGE_SIZE, size: PAGE_SIZE });
  const d = await api(`/api/events?${p}`);
  const tb = document.querySelector("#eventsTable tbody");
  tb.innerHTML = d.events.map((e) => `<tr class="out-${esc(e["event.outcome"] || "")}">
    <td>${shortTime(e["@timestamp"])}</td><td>${esc(e["host.name"] || "")}</td>
    <td>${esc(e["event.source"] || "")}</td><td>${esc(e["event.action"] || "")}</td>
    <td class="oc">${esc(e["event.outcome"] || "")}</td><td>${esc(e["user.name"] || "")}</td>
    <td>${esc(e["source.ip"] || "")}</td>
    <td class="msg" title="${esc(e.message || "")}">${esc(e.message || "")}</td></tr>`).join("")
    || '<tr><td colspan="8" class="empty">No events</td></tr>';
  const shown = state.eventsPage * PAGE_SIZE;
  $("pageInfo").textContent = `${d.total ? shown + 1 : 0}–${shown + d.events.length} of ${d.total.toLocaleString()}`;
  $("prevPage").disabled = state.eventsPage === 0;
  $("nextPage").disabled = shown + d.events.length >= d.total;
}
async function loadFilters() {
  const f = await api("/api/filters");
  const fill = (id, label, vals) => { $(id).innerHTML = `<option value="">${label}</option>` + vals.map((v) => `<option>${esc(v)}</option>`).join(""); };
  fill("fHost", "host", f.hosts); fill("fAction", "action", f.actions); fill("fOutcome", "outcome", f.outcomes);
}

/* ------------------------------------------------------- views + refresh */
const TITLES = { overview: "Overview", incidents: "Incidents", alerts: "Alerts", mitre: "MITRE ATT&CK", events: "Events" };
function showView(v) {
  state.view = v;
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === v));
  document.querySelectorAll(".view").forEach((s) => s.classList.add("hidden"));
  $("view-" + v).classList.remove("hidden");
  $("pageTitle").textContent = TITLES[v];
  try { localStorage.setItem("view", v); } catch (e) {}
  refreshView();
}
function refreshView() {
  loadOverview().catch(console.error);          // KPIs + nav badges always fresh
  if (state.view === "overview") {
    loadOverviewAlerts().catch(console.error);
    loadMetrics().catch(console.error);
    loadIncidentKpi().catch(console.error);
  }
  if (state.view === "incidents") loadIncidents().catch(console.error);
  if (state.view === "alerts") loadAlertsQueue().catch(console.error);
  if (state.view === "mitre") loadMitre().catch(console.error);
  if (state.view === "events") loadEvents().catch(console.error);
}

setInterval(() => {
  if (!$("autorefresh").checked) { $("countdown").textContent = ""; return; }
  countdown -= 1;
  if (countdown <= 0) { refreshView(); countdown = REFRESH_SECS; }
  $("countdown").textContent = `${countdown}s`;
}, 1000);

function toggleTheme() {
  const root = document.documentElement;
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  try { localStorage.setItem("theme", next); } catch (e) {}
  if (volumeChart) { volumeChart.destroy(); volumeChart = null; }
  if (sevChart) { sevChart.destroy(); sevChart = null; }
  loadOverview().catch(console.error);
}

function segFilter(id, key, reload) {
  $(id).addEventListener("click", (e) => {
    const b = e.target.closest("[data-sev]"); if (!b) return;
    state[key] = b.dataset.sev;
    $(id).querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    reload();
  });
}

function wire() {
  document.querySelectorAll(".nav-item").forEach((n) => n.addEventListener("click", () => showView(n.dataset.view)));
  document.querySelectorAll("[data-link]").forEach((n) => n.addEventListener("click", () => showView(n.dataset.link)));
  $("rangeSeg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-range]"); if (!b) return;
    state.range = b.dataset.range; state.eventsPage = 0;
    $("rangeSeg").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    refreshView();
  });
  segFilter("sevFilter", "sev", loadAlertsQueue);
  segFilter("incSevFilter", "incSev", loadIncidents);
  $("alertStatus").addEventListener("change", loadAlertsQueue);
  $("incStatus").addEventListener("change", loadIncidents);
  $("refreshNow").addEventListener("click", () => { countdown = REFRESH_SECS; refreshView(); });
  $("themeToggle").addEventListener("click", toggleTheme);
  $("logoutBtn").addEventListener("click", async () => { await post("/api/logout").catch(() => {}); location.href = "/login"; });
  $("invClose").addEventListener("click", () => $("investigate").classList.add("hidden"));
  $("investigate").addEventListener("click", (e) => { if (e.target.id === "investigate") $("investigate").classList.add("hidden"); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("investigate").classList.add("hidden"); });
  document.querySelectorAll(".inv-actions [data-status]").forEach((b) => b.addEventListener("click", () => setStatus(b.dataset.status)));
  $("assignMe").addEventListener("click", () => assign("me"));
  $("unassign").addEventListener("click", () => assign(""));
  $("addNote").addEventListener("click", addNote);
  $("applyFilters").addEventListener("click", () => { state.eventsPage = 0; loadEvents(); });
  $("fText").addEventListener("keydown", (e) => { if (e.key === "Enter") { state.eventsPage = 0; loadEvents(); } });
  $("clearFilters").addEventListener("click", () => {
    ["fSourceIp", "fUser", "fText"].forEach((i) => ($(i).value = ""));
    ["fHost", "fAction", "fOutcome"].forEach((i) => ($(i).value = ""));
    state.eventsPage = 0; loadEvents();
  });
  $("prevPage").addEventListener("click", () => { if (state.eventsPage > 0) { state.eventsPage--; loadEvents(); } });
  $("nextPage").addEventListener("click", () => { state.eventsPage++; loadEvents(); });
}

(async function init() {
  try { const t = localStorage.getItem("theme"); if (t) document.documentElement.setAttribute("data-theme", t); } catch (e) {}
  wire();
  try {
    const me = await api("/api/me");
    state.user = me.user;
    $("userName").textContent = me.user;
    $("userAvatar").textContent = (me.user || "?").slice(0, 1).toUpperCase();
  } catch (e) { return; }
  loadFilters().catch(console.error);
  let start = "overview";
  try { start = localStorage.getItem("view") || "overview"; } catch (e) {}
  showView(TITLES[start] ? start : "overview");
})();
