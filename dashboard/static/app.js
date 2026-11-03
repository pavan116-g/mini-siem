"use strict";
/* Mini SIEM dashboard frontend (Stage 7). Vanilla JS + Chart.js. */

const REFRESH_SECS = 15;
const $ = (id) => document.getElementById(id);
const api = (path) => fetch(path).then((r) => {
  if (!r.ok) throw new Error(path + " -> " + r.status);
  return r.json();
});

// severity colour taken from the CSS variable, so themes stay consistent
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const SEV_VARS = { critical: "--crit", high: "--high", medium: "--medium", low: "--low" };

let volumeChart, sevChart;
let eventsPage = 0;
const PAGE_SIZE = 50;

// ---------------------------------------------------------------------------
// overview: stat cards + charts + top lists
// ---------------------------------------------------------------------------
async function loadOverview() {
  const range = $("range").value;
  const d = await api(`/api/overview?range=${range}`);

  $("statEvents").textContent = d.totals.events.toLocaleString();
  $("statFail").textContent = d.totals.login_failure.toLocaleString();
  $("statSucc").textContent = d.totals.login_success.toLocaleString();
  $("statAlerts").textContent = d.totals.open_alerts.toLocaleString();
  $("volMeta").textContent = `· ${d.range} buckets of ${d.interval}`;

  renderVolume(d.volume);
  renderSeverity(d.alerts_by_severity);
  renderBarList("topIps", d.top_source_ips);
  renderBarList("topUsers", d.top_users);
}

function renderVolume(buckets) {
  const labels = buckets.map((b) => shortTime(b.t));
  const mk = (key, varName) => ({
    label: key,
    data: buckets.map((b) => b[key]),
    backgroundColor: cssVar(varName),
    stack: "v",
    borderWidth: 0,
  });
  const datasets = [
    mk("failure", "--danger"),
    mk("success", "--ok"),
    { label: "other", data: buckets.map((b) => b.other), backgroundColor: cssVar("--border"), stack: "v", borderWidth: 0 },
  ];
  if (volumeChart) {
    volumeChart.data.labels = labels;
    volumeChart.data.datasets = datasets;
    volumeChart.update();
    return;
  }
  volumeChart = new Chart($("volumeChart"), {
    type: "bar",
    data: { labels, datasets },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { labels: { color: cssVar("--muted"), boxWidth: 12 } } },
      scales: {
        x: { stacked: true, ticks: { color: cssVar("--muted"), maxRotation: 0, autoSkip: true },
             grid: { display: false } },
        y: { stacked: true, beginAtZero: true, ticks: { color: cssVar("--muted"), precision: 0 },
             grid: { color: cssVar("--border") } },
      },
    },
  });
}

function renderSeverity(bySev) {
  const labels = Object.keys(bySev);
  const data = labels.map((k) => bySev[k]);
  const colors = labels.map((k) => cssVar(SEV_VARS[k]));
  if (sevChart) {
    sevChart.data.labels = labels;
    sevChart.data.datasets[0].data = data;
    sevChart.data.datasets[0].backgroundColor = colors;
    sevChart.update();
    return;
  }
  sevChart = new Chart($("sevChart"), {
    type: "doughnut",
    data: { labels, datasets: [{ data, backgroundColor: colors, borderWidth: 0 }] },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: "62%",
      plugins: { legend: { position: "right", labels: { color: cssVar("--muted"), boxWidth: 12 } } },
    },
  });
}

function renderBarList(id, items) {
  const el = $(id);
  if (!items.length) { el.innerHTML = '<div class="empty">No data in range</div>'; return; }
  const max = Math.max(...items.map((i) => i.count));
  el.innerHTML = items.map((i) => `
    <div class="barrow">
      <span class="k" title="${esc(i.key)}">${esc(i.key)}</span>
      <span class="track"><span class="fill" style="width:${(i.count / max * 100).toFixed(1)}%"></span></span>
      <span class="n">${i.count}</span>
    </div>`).join("");
}

// ---------------------------------------------------------------------------
// alerts list + detail drawer
// ---------------------------------------------------------------------------
async function loadAlerts() {
  const status = $("alertStatus").value;
  const severity = $("alertSeverity").value;
  const d = await api(`/api/alerts?status=${status}&severity=${severity}&size=100`);
  const el = $("alertsList");
  if (!d.alerts.length) { el.innerHTML = '<div class="empty">No alerts</div>'; return; }
  el.innerHTML = d.alerts.map((a) => {
    const sev = a.severity || "low";
    return `<div class="alert sev-${sev}" data-id="${a._id}">
      <span class="badge sev-${sev}">${sev}</span>
      <span>
        <div class="desc">${esc(a.description || a.rule?.name || "")}</div>
        <div class="meta">${esc(a.rule?.id || "")} · count ${a.event_count ?? "–"} · last ${shortTime(a.last_seen)}</div>
      </span>
      <span class="status">${esc(a.status || "")}</span>
    </div>`;
  }).join("");
  el.querySelectorAll(".alert").forEach((n) =>
    n.addEventListener("click", () => openAlert(n.dataset.id)));
}

async function openAlert(id) {
  const d = await api(`/api/alerts/${id}`);
  const a = d.alert, sev = a.severity || "low";
  const rows = [
    ["Rule", `${esc(a.rule?.id || "")} — ${esc(a.rule?.name || "")}`],
    ["Severity", `<span class="badge sev-${sev}">${sev}</span>`],
    ["Status", esc(a.status || "")],
    ["Events", a.event_count ?? "–"],
    ["Source IP", esc(a.source?.ip || "–")],
    ["User", esc(a.user?.name || "–")],
    ["Group", esc(a.group?.name || "–")],
    ["Host", esc(a.host?.name || "–")],
    ["First seen", shortTime(a.first_seen)],
    ["Last seen", shortTime(a.last_seen)],
  ];
  $("drawerContent").innerHTML = `
    <h2>${esc(a.description || a.rule?.name || "Alert")}</h2>
    <div class="actions">
      <button class="ack" data-status="acknowledged">Acknowledge</button>
      <button class="close" data-status="closed">Close</button>
      <button class="ghost" data-status="new">Reopen</button>
    </div>
    <dl class="kv">${rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>
    <h3>Related events (${d.related.length})</h3>
    <div class="tablewrap"><table><thead><tr>
      <th>Time</th><th>Action</th><th>Outcome</th><th>User</th><th>Source IP</th><th>Detail</th>
    </tr></thead><tbody>
      ${d.related.map((e) => {
        const detail = e["process.command_line"] || e["url.path"] || e.message || "";
        return `<tr class="out-${e["event.outcome"] || ""}">
        <td>${shortTime(e["@timestamp"])}</td>
        <td>${esc(e["event.action"] || "")}</td>
        <td class="oc">${esc(e["event.outcome"] || "")}</td>
        <td>${esc(e["user.name"] || "")}</td>
        <td>${esc(e["source.ip"] || "")}</td>
        <td class="msg" title="${esc(detail)}">${esc(detail)}</td></tr>`;
      }).join("")}
    </tbody></table></div>`;
  $("drawerContent").querySelectorAll(".actions button").forEach((b) =>
    b.addEventListener("click", () => setStatus(id, b.dataset.status)));
  $("drawer").classList.remove("hidden");
}

async function setStatus(id, status) {
  await fetch(`/api/alerts/${id}/status?status=${status}`, { method: "POST" });
  $("drawer").classList.add("hidden");
  loadAlerts();
  loadOverview();
}

// ---------------------------------------------------------------------------
// events table
// ---------------------------------------------------------------------------
async function loadEvents() {
  const p = new URLSearchParams({
    range: $("range").value,
    source_ip: $("fSourceIp").value.trim(),
    user: $("fUser").value.trim(),
    host: $("fHost").value,
    action: $("fAction").value,
    outcome: $("fOutcome").value,
    q: $("fText").value.trim(),
    from: eventsPage * PAGE_SIZE,
    size: PAGE_SIZE,
  });
  const d = await api(`/api/events?${p}`);
  const tbody = document.querySelector("#eventsTable tbody");
  tbody.innerHTML = d.events.map((e) => `
    <tr class="out-${e["event.outcome"] || ""}">
      <td>${shortTime(e["@timestamp"])}</td>
      <td>${esc(e["host.name"] || "")}</td>
      <td>${esc(e["event.source"] || "")}</td>
      <td>${esc(e["event.action"] || "")}</td>
      <td class="oc">${esc(e["event.outcome"] || "")}</td>
      <td>${esc(e["user.name"] || "")}</td>
      <td>${esc(e["source.ip"] || "")}</td>
      <td class="msg" title="${esc(e.message || "")}">${esc(e.message || "")}</td>
    </tr>`).join("") || '<tr><td colspan="8" class="empty">No events</td></tr>';

  const shown = eventsPage * PAGE_SIZE;
  $("pageInfo").textContent = `${d.total ? shown + 1 : 0}–${shown + d.events.length} of ${d.total.toLocaleString()}`;
  $("prevPage").disabled = eventsPage === 0;
  $("nextPage").disabled = shown + d.events.length >= d.total;
}

async function loadFilters() {
  const f = await api("/api/filters");
  fillSelect("fHost", "host", f.hosts);
  fillSelect("fAction", "action", f.actions);
  fillSelect("fOutcome", "outcome", f.outcomes);
}
function fillSelect(id, label, values) {
  const el = $(id);
  el.innerHTML = `<option value="">${label}</option>` +
    values.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join("");
}

// ---------------------------------------------------------------------------
// helpers, refresh loop, wiring
// ---------------------------------------------------------------------------
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function shortTime(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleString(undefined, { month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function refreshAll() {
  loadOverview().catch(console.error);
  loadAlerts().catch(console.error);
  loadEvents().catch(console.error);
}

let countdown = REFRESH_SECS;
setInterval(() => {
  if (!$("autorefresh").checked) { $("countdown").textContent = ""; return; }
  countdown -= 1;
  if (countdown <= 0) { refreshAll(); countdown = REFRESH_SECS; }
  $("countdown").textContent = `(${countdown}s)`;
}, 1000);

function wire() {
  $("range").addEventListener("change", () => { eventsPage = 0; refreshAll(); });
  $("refreshNow").addEventListener("click", () => { countdown = REFRESH_SECS; refreshAll(); });
  $("alertStatus").addEventListener("change", loadAlerts);
  $("alertSeverity").addEventListener("change", loadAlerts);
  $("applyFilters").addEventListener("click", () => { eventsPage = 0; loadEvents(); });
  $("clearFilters").addEventListener("click", () => {
    ["fSourceIp", "fUser", "fText"].forEach((i) => ($(i).value = ""));
    ["fHost", "fAction", "fOutcome"].forEach((i) => ($(i).value = ""));
    eventsPage = 0; loadEvents();
  });
  $("fText").addEventListener("keydown", (e) => { if (e.key === "Enter") { eventsPage = 0; loadEvents(); } });
  $("prevPage").addEventListener("click", () => { if (eventsPage > 0) { eventsPage--; loadEvents(); } });
  $("nextPage").addEventListener("click", () => { eventsPage++; loadEvents(); });
  $("cardAlerts").addEventListener("click", () =>
    $("alertsSection").scrollIntoView({ behavior: "smooth" }));
  $("drawerClose").addEventListener("click", () => $("drawer").classList.add("hidden"));
  $("drawer").addEventListener("click", (e) => { if (e.target.id === "drawer") $("drawer").classList.add("hidden"); });
  $("themeToggle").addEventListener("click", toggleTheme);
}

function toggleTheme() {
  const root = document.documentElement;
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  try { localStorage.setItem("theme", next); } catch (e) { /* ignore */ }
  // rebuild charts so they pick up the new theme colours
  if (volumeChart) { volumeChart.destroy(); volumeChart = null; }
  if (sevChart) { sevChart.destroy(); sevChart = null; }
  loadOverview().catch(console.error);
}

(function init() {
  try {
    const saved = localStorage.getItem("theme");
    if (saved) document.documentElement.setAttribute("data-theme", saved);
  } catch (e) { /* ignore */ }
  wire();
  loadFilters().catch(console.error);
  refreshAll();
})();
