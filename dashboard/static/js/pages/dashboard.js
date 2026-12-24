// Dashboard: KPI row with sparklines, live panel, customizable widget grid
// (pie / bar / table per widget, saved in localStorage), weekday x hour heatmap.
import { api } from "../api.js";
import { $, $$, esc, age, duration } from "../util.js";
import { sparkline, donut, hbars, vbars, table } from "../charts.js";
import { mapSvg, mountLive } from "../livepanel.js";

const STORE = "minisiem.dashboard.v1";
const RANGE_SUB = { "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days" };
const VS = { "24h": "vs yesterday", "7d": "vs last week", "30d": "vs previous 30 days" };
const SEV_COLORS = { critical: "#F0506E", high: "#F59E42", medium: "#E5C44A", low: "#5AA5F5" };
const RES_COLORS = { "True positive": "#F0506E", "False positive": "#8B8F98", "Benign": "#3FCF8E" };
const RES_LABEL = { true_positive: "True positive", false_positive: "False positive", benign: "Benign" };
const WIDGETS = {
  severity: { title: "Tickets by severity", type: "pie" },
  per_day: { title: "Tickets per day", type: "bar" },
  risk: { title: "Top risk objects", type: "bar" },
  resolution: { title: "How tickets were closed", type: "pie" },
  rule: { title: "Tickets by rule", type: "bar" },
  device: { title: "Tickets by device", type: "bar" },
};
const DEFAULT_LAYOUT = { order: ["severity", "per_day", "risk", "resolution"], types: {} };

let range = "7d", customizing = false, layout = loadLayout(), stats = null, cleanupLive = null;

function loadLayout() {
  try {
    const l = JSON.parse(localStorage.getItem(STORE));
    if (l && Array.isArray(l.order) && l.order.every((k) => WIDGETS[k])) return { order: l.order, types: l.types || {} };
  } catch {}
  return structuredClone(DEFAULT_LAYOUT);
}
function saveLayout() { try { localStorage.setItem(STORE, JSON.stringify(layout)); } catch {} }

/* ------------------------------------------------------------------ data */
function widgetData(id) {
  const s = stats;
  const sorted = (obj) => Object.entries(obj || {}).sort((a, b) => b[1] - a[1]);
  switch (id) {
    case "severity": return { entries: ["critical", "high", "medium", "low"].filter((k) => s.by_severity[k]).map((k) => [k, s.by_severity[k]]), colors: SEV_COLORS };
    case "resolution": return { entries: sorted(s.by_resolution).map(([k, v]) => [RES_LABEL[k] || k, v]), colors: RES_COLORS };
    case "risk": return { entries: s.top_risk_objects.slice(0, 6).map((o) => [o.key, o.count]) };
    case "rule": return { entries: sorted(s.by_rule).slice(0, 6) };
    case "device": return { entries: sorted(s.by_device).slice(0, 6) };
    case "per_day": {
      const fmt = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kolkata", ...(s.bucket === "hour" ? { hour: "2-digit", hour12: false } : { day: "2-digit", month: "short" }) });
      return { entries: s.labels.map((l, i) => [fmt.format(new Date(l)), s.per_bucket[i]]), series: true };
    }
  }
}

function renderWidget(id) {
  const w = WIDGETS[id], type = layout.types[id] || w.type, d = widgetData(id);
  let body = null;
  if (type === "pie") body = donut(d.entries.filter(([, v]) => v), d.colors, w.title);
  else if (type === "bar") body = d.series ? vbars(d.entries.map(([k]) => k), d.entries.map(([, v]) => v), w.title) : hbars(d.entries, d.colors, w.title);
  else body = table(d.entries.filter(([, v]) => v || !d.series), w.title);
  const icon = { pie: '<circle cx="12" cy="12" r="8"/><path d="M12 4v8l6 5"/>', bar: '<path d="M5 20V10M12 20V4M19 20v-7"/>', table: '<path d="M4 6h16M4 12h16M4 18h16"/>' };
  const toggles = ["pie", "bar", "table"].map((t) => `<button type="button" data-type="${t}" aria-pressed="${type === t}" aria-label="Show ${esc(w.title)} as ${t}">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">${icon[t]}</svg></button>`).join("");
  return `<section class="card widget" data-w="${id}" ${customizing ? 'draggable="true"' : ""} aria-label="${esc(w.title)}">
    <div class="w-head"><h2>${esc(w.title)}</h2>
      <div class="w-tools"><div class="wseg" role="group" aria-label="Chart type">${toggles}</div>
      ${customizing ? `<button type="button" class="icon-toggle w-remove" data-remove="${id}" aria-label="Remove ${esc(w.title)}">×</button>` : ""}</div></div>
    <div class="w-body">${body || `<p class="muted w-empty">No tickets in this range.</p>`}</div></section>`;
}

function renderGrid() {
  const hidden = Object.keys(WIDGETS).filter((k) => !layout.order.includes(k));
  const add = customizing ? `<section class="add-tile"><h2>+ Add widget</h2>${hidden.length
    ? hidden.map((k) => `<button type="button" class="btn sm" data-add="${k}">${esc(WIDGETS[k].title)}</button>`).join("")
    : '<p class="faint">All widgets are on the dashboard.</p>'}</section>` : "";
  const grid = $("#widgets");
  grid.classList.toggle("customizing", customizing);
  grid.innerHTML = layout.order.map(renderWidget).join("") + add;
}

/* ---------------------------------------------------------------- KPIs */
function delta(v, goodWhenUp, vs, unit = "") {
  if (v == null || v === 0) return `<span class="kpi-delta flat" title="no change ${vs}">no change</span>`;
  const up = v > 0, good = up === goodWhenUp;
  const txt = unit === "s" ? `${up ? "+" : "−"}${duration(Math.abs(v))}` : `${up ? "+" : "−"}${Math.abs(v)}`;
  return `<span class="kpi-delta ${good ? "good" : "warn"}" title="${txt} ${vs}">${txt} ${vs}</span>`;
}

function kpis() {
  const k = stats.kpis, vs = VS[range], sp = stats.spark || {};
  // label on top; value, delta and sparkline share one bottom-aligned row
  const card = (label, value, sub, series, name) => `<div class="card kpi">
      <div class="kpi-label" title="${esc(label)}">${label}</div>
      <div class="kpi-row"><span class="kpi-value num">${value}</span>${sub}${
        (series || []).some((v) => v != null) ? sparkline(series, name) : ""}</div></div>`;   // no data: no sparkline, room for the note
  const tta = k.median_tta.value == null
    ? ["—", `<span class="kpi-delta flat">nothing acknowledged in ${range}</span>`]
    : [duration(k.median_tta.value), delta(k.median_tta.change, false, vs, "s")];
  return card("Open tickets", k.open.value, delta(k.open.change, false, vs), sp.open || k.open.series, "Open tickets") +
    card("New · not acknowledged", k.unacked.value,
      `<span class="kpi-delta ${k.unacked.oldest_at ? "warn" : "flat"}">${k.unacked.oldest_at ? `oldest ${age(k.unacked.oldest_at)}` : "nothing waiting"}</span>`,
      sp.unacked || k.unacked.series, "Unacknowledged") +
    card(`Closed · ${range}`, k.closed.value, delta(k.closed.change, true, vs), sp.closed || k.closed.series, "Closed") +
    card("Median time to acknowledge", tta[0], tta[1], sp.median_tta || k.median_tta.series, "Median time to acknowledge");
}

/* ------------------------------------------------------------- heatmap */
function heatmap() {
  const h = stats.heatmap, max = Math.max(0, ...h.flat());
  const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const pad = (n) => String(n).padStart(2, "0");
  const cells = h.map((row, d) => `<div class="hm-day">${days[d]}</div>` + row.map((v, hr) =>
    `<div class="hm-cell" style="--a:${max ? (0.08 + 0.82 * v / max).toFixed(2) : 0}" title="${days[d]} ${pad(hr)}:00 · ${v} ticket${v === 1 ? "" : "s"}"></div>`).join("")).join("");
  const hours = `<div></div>` + Array.from({ length: 24 }, (_, i) => `<div class="hm-hour">${i % 3 === 0 ? pad(i) : ""}</div>`).join("");
  const b = stats.busiest_window;
  const caption = b ? `Most arrive between ${pad(b.start)}:00 and ${pad(b.end)}:00 (IST).` : "No tickets in this range yet.";
  const total = h.flat().reduce((a, v) => a + v, 0);
  return `<div class="w-head"><h2>When attacks happen</h2><span class="muted">${caption}</span></div>
    <div><div class="heatmap" role="img" aria-label="Tickets by weekday and hour, IST. ${total} tickets. ${esc(caption)}">${cells}${hours}</div></div>`;
}

/* -------------------------------------------------------------- page */
async function loadStats() {
  stats = await api(`/api/stats?range=${range}`);
  $("#dashSub").textContent = `${RANGE_SUB[range]} · lab-vm`;
  $("#kpis").innerHTML = kpis();
  renderGrid();
  $("#heat").innerHTML = heatmap();
}

function wire(main) {
  $$("#rangeSeg [data-range]").forEach((b) => b.addEventListener("click", () => {
    range = b.dataset.range;
    $$("#rangeSeg [data-range]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    loadStats();
  }));
  $("#customize").addEventListener("click", (e) => {
    customizing = !customizing;
    e.currentTarget.textContent = customizing ? "Done" : "Customize";
    e.currentTarget.setAttribute("aria-pressed", String(customizing));
    renderGrid();
  });
  const grid = $("#widgets");
  grid.addEventListener("click", (e) => {
    const t = e.target.closest("[data-type]"), rm = e.target.closest("[data-remove]"), add = e.target.closest("[data-add]");
    if (t) { layout.types[t.closest("[data-w]").dataset.w] = t.dataset.type; saveLayout(); renderGrid(); }
    else if (rm) { layout.order = layout.order.filter((k) => k !== rm.dataset.remove); saveLayout(); renderGrid(); }
    else if (add) { layout.order.push(add.dataset.add); saveLayout(); renderGrid(); }
  });
  let dragging = null;   // drag to reorder (customize mode only)
  grid.addEventListener("dragstart", (e) => { dragging = e.target.closest("[data-w]")?.dataset.w; e.dataTransfer.effectAllowed = "move"; });
  grid.addEventListener("dragover", (e) => { if (dragging) e.preventDefault(); });
  grid.addEventListener("drop", (e) => {
    e.preventDefault();
    const over = e.target.closest("[data-w]")?.dataset.w;
    if (!dragging || !over || over === dragging) return;
    const o = layout.order.filter((k) => k !== dragging);
    o.splice(o.indexOf(over), 0, dragging);
    layout.order = o; dragging = null; saveLayout(); renderGrid();
  });
}

export async function dashboardPage(main) {
  customizing = false;
  main.innerHTML = `<div class="page">
  <div class="page-head"><div><h1>Dashboard</h1><p id="dashSub">${RANGE_SUB[range]} · lab-vm</p></div>
    <div class="head-tools"><div class="seg" id="rangeSeg" role="group" aria-label="Time range">
      ${["24h", "7d", "30d"].map((r) => `<button type="button" data-range="${r}" aria-pressed="${r === range}">${r}</button>`).join("")}</div>
      <button type="button" class="btn" id="customize" aria-pressed="false">Customize</button></div></div>
  <div class="kpis" id="kpis">${Array.from({ length: 4 }, () => '<div class="card kpi"><div class="skeleton" style="height:12px;width:60%"></div><div class="skeleton" style="height:28px;width:45%;margin-top:9px"></div></div>').join("")}</div>
  <div class="live-row">
    <section class="card live-card" aria-label="Lab network, live">
      <div class="live-head">
        <span class="live-tag idle" id="liveTag"><span class="live-dot" aria-hidden="true"></span>IDLE</span>
        <h2>Lab network</h2><span class="live-rate" id="liveRate"><b class="num">–</b> events/min</span></div>
      ${mapSvg()}
      <div class="rate-strip"><canvas id="rateChart" role="img" aria-label="Events per second over the last 60 seconds; red dots mark new tickets"></canvas>
        <span class="rate-label">events / s · last 60 s</span><span class="rate-quiet" id="rateQuiet">quiet</span></div>
    </section>
    <section class="card live-card" aria-label="Event stream">
      <div class="live-head"><h2>Event stream</h2><span class="muted live-sub">newest first</span>
        <button type="button" class="chip-btn" id="pauseStream" aria-pressed="false">Pause</button></div>
      <div class="stream-wrap"><ul class="stream" id="stream" aria-live="off"><li class="muted" id="streamEmpty">Waiting for events…</li></ul></div>
    </section>
  </div>
  <div class="widgets" id="widgets"><div class="card skeleton" style="height:240px"></div><div class="card skeleton" style="height:240px"></div></div>
  <section class="card heat" id="heat"></section></div>`;
  wire(main);
  cleanupLive = mountLive();
  try { await loadStats(); } catch (e) { $("#widgets").innerHTML = `<div class="card empty-state"><h2>Could not load stats</h2><p class="muted">${esc(e.message)}</p></div>`; }
  const timer = setInterval(() => loadStats().catch(() => {}), 60000);
  return () => { clearInterval(timer); cleanupLive?.(); };
}
