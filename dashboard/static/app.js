"use strict";
/* Mini SIEM — SOC console frontend. Vanilla JS + Chart.js. */

const REFRESH_SECS = 15;
const PAGE_SIZE = 50;
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

const $ = (id) => document.getElementById(id);
const api = (p) => fetch(p).then((r) => { if (!r.ok) throw new Error(p + " " + r.status); return r.json(); });
const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

let state = { view: "overview", range: "1h", sev: "", eventsPage: 0 };
let volumeChart, sevChart, countdown = REFRESH_SECS;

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
function sevRank(a) { return SEV_ORDER[a.severity] ?? 9; }
function identOf(a) {
  const bits = [];
  if (a.source?.ip) bits.push(a.source.ip);
  if (a.user?.name) bits.push(a.user.name);
  if (a.host?.name) bits.push(a.host.name);
  return bits.join(" · ") || "–";
}

/* --------------------------------------------------------------- overview */
async function loadOverview() {
  const d = await api(`/api/overview?range=${state.range}`);
  $("kpiAlerts").textContent = d.totals.open_alerts.toLocaleString();
  $("kpiEvents").textContent = d.totals.events.toLocaleString();
  $("kpiFail").textContent = d.totals.login_failure.toLocaleString();
  $("kpiSucc").textContent = d.totals.login_success.toLocaleString();
  const crit = d.alerts_by_severity.critical || 0;
  $("kpiCritPill").textContent = `${crit} crit`;
  $("volMeta").textContent = `${d.range} · ${d.interval} buckets`;
  const openTotal = d.totals.open_alerts;
  $("navAlertCount").textContent = openTotal;
  $("navAlertCount").classList.toggle("show", openTotal > 0);

  renderVolume(d.volume);
  renderSeverity(d.alerts_by_severity);
  renderBarList("topIps", d.top_source_ips);
  renderBarList("topUsers", d.top_users);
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
  const colors = labels.map((k) => cssVar("--" + (k === "critical" ? "crit" : k === "high" ? "high" : k === "medium" ? "medium" : "low")));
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
  return `<div class="qrow" data-id="${a._id}">
    <span><span class="pill sev-${sev}">${sev}</span></span>
    <span class="rule-id">${esc(a.rule?.id || "")}</span>
    <span class="det" title="${esc(a.description || "")}">${esc(a.rule?.name || a.description || "")}</span>
    <span class="src" title="${esc(identOf(a))}">${esc(identOf(a))}</span>
    <span class="cnt">${a.event_count ?? "–"}</span>
    <span><span class="spill ${a.status || "new"}">${esc(a.status || "new")}</span></span>
    <span class="ts">${shortTime(a.last_seen)}</span></div>`;
}
function wireRows(el) {
  el.querySelectorAll(".qrow").forEach((n) => n.addEventListener("click", () => openInvestigation(n.dataset.id)));
}

async function loadAlertsQueue() {
  const d = await api(`/api/alerts?status=${$("alertStatus").value}&severity=${state.sev}&size=200`);
  const rows = d.alerts.sort((a, b) => sevRank(a) - sevRank(b) || (b.last_seen > a.last_seen ? 1 : -1));
  $("alertsCount").textContent = `${rows.length} alert${rows.length !== 1 ? "s" : ""}`;
  const el = $("alertsQueue");
  el.innerHTML = rows.length ? rows.map(qrow).join("") : '<div class="empty">No alerts match</div>';
  wireRows(el);
}

async function loadOverviewAlerts() {
  const d = await api(`/api/alerts?status=open&size=50`);
  const rows = d.alerts.sort((a, b) => sevRank(a) - sevRank(b) || (b.last_seen > a.last_seen ? 1 : -1)).slice(0, 8);
  const el = $("overviewAlerts");
  el.innerHTML = rows.length ? rows.map(qrow).join("") : '<div class="empty">No open alerts</div>';
  wireRows(el);
}

/* --------------------------------------------------------- investigation */
async function openInvestigation(id) {
  const d = await api(`/api/alerts/${id}`);
  const a = d.alert, sev = a.severity || "low";
  $("invSev").className = `pill sev-${sev}`; $("invSev").textContent = sev;
  $("invTitle").textContent = a.description || a.rule?.name || "Alert";
  $("invRule").textContent = `${a.rule?.id || ""} — ${a.rule?.name || ""}`;
  $("investigate").dataset.id = id;

  const rows = [
    ["Status", `<span class="spill ${a.status || "new"}">${esc(a.status || "new")}</span>`],
    ["Severity", `<span class="pill sev-${sev}">${sev}</span>`],
    ["Events", a.event_count ?? "–"],
    ["Source IP", esc(a.source?.ip || "–")],
    ["User", esc(a.user?.name || "–")],
    ["Group", esc(a.group?.name || "–")],
    ["Host", esc(a.host?.name || "–")],
    ["First seen", shortTime(a.first_seen)],
    ["Last seen", shortTime(a.last_seen)],
    ["Alert ID", esc(id)],
  ];
  const tl = d.related.slice(0, 60).map((e) => {
    const oc = e["event.outcome"] || "";
    const detail = e["process.command_line"] || e["url.path"] || e.message || "";
    return `<div class="tl-item ${oc === "failure" ? "fail" : oc === "success" ? "ok" : ""}">
      <div class="tl-time">${shortTime(e["@timestamp"])} · ${esc(e["event.action"] || "")} ${oc ? "· " + esc(oc) : ""}</div>
      <div class="tl-detail">${esc(detail)}</div></div>`;
  }).join("");

  $("invBody").innerHTML = `
    <dl class="inv-grid">${rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>
    <div class="inv-sub">Related events (${d.related.length})</div>
    <div class="timeline">${tl || '<div class="muted">none</div>'}</div>`;
  $("investigate").classList.remove("hidden");
}

async function setStatus(status) {
  const id = $("investigate").dataset.id;
  await fetch(`/api/alerts/${id}/status?status=${status}`, { method: "POST" });
  $("investigate").classList.add("hidden");
  loadAlertsQueue(); loadOverview(); loadOverviewAlerts();
}

/* ----------------------------------------------------------------- events */
async function loadEvents() {
  const p = new URLSearchParams({ range: state.range,
    source_ip: $("fSourceIp").value.trim(), user: $("fUser").value.trim(),
    host: $("fHost").value, action: $("fAction").value, outcome: $("fOutcome").value,
    q: $("fText").value.trim(), from: state.eventsPage * PAGE_SIZE, size: PAGE_SIZE });
  const d = await api(`/api/events?${p}`);
  const tb = document.querySelector("#eventsTable tbody");
  tb.innerHTML = d.events.map((e) => `<tr class="out-${e["event.outcome"] || ""}">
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
const TITLES = { overview: "Overview", alerts: "Alerts", events: "Events" };
function showView(v) {
  state.view = v;
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === v));
  document.querySelectorAll(".view").forEach((s) => s.classList.add("hidden"));
  $("view-" + v).classList.remove("hidden");
  $("pageTitle").textContent = TITLES[v];
  refreshView();
}
function refreshView() {
  loadOverview().catch(console.error);          // KPIs + nav badge always fresh
  if (state.view === "overview") loadOverviewAlerts().catch(console.error);
  if (state.view === "alerts") loadAlertsQueue().catch(console.error);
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

function wire() {
  document.querySelectorAll(".nav-item").forEach((n) => n.addEventListener("click", () => showView(n.dataset.view)));
  document.querySelectorAll("[data-link]").forEach((n) => n.addEventListener("click", () => showView(n.dataset.link)));
  $("rangeSeg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-range]"); if (!b) return;
    state.range = b.dataset.range; state.eventsPage = 0;
    $("rangeSeg").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    refreshView();
  });
  $("sevFilter").addEventListener("click", (e) => {
    const b = e.target.closest("[data-sev]"); if (!b) return;
    state.sev = b.dataset.sev;
    $("sevFilter").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    loadAlertsQueue();
  });
  $("alertStatus").addEventListener("change", loadAlertsQueue);
  $("refreshNow").addEventListener("click", () => { countdown = REFRESH_SECS; refreshView(); });
  $("themeToggle").addEventListener("click", toggleTheme);
  $("invClose").addEventListener("click", () => $("investigate").classList.add("hidden"));
  $("investigate").addEventListener("click", (e) => { if (e.target.id === "investigate") $("investigate").classList.add("hidden"); });
  document.querySelectorAll(".inv-actions .act").forEach((b) => b.addEventListener("click", () => setStatus(b.dataset.status)));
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

(function init() {
  try { const t = localStorage.getItem("theme"); if (t) document.documentElement.setAttribute("data-theme", t); } catch (e) {}
  wire();
  loadFilters().catch(console.error);
  showView("overview");
})();
