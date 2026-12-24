// Tickets page: severity strip, Open / Closed / All tabs, search, keyboard
// (J/K move, Enter open, A acknowledge, / search). Reloads on live updates.
import { api, post } from "../api.js";
import { $, $$, esc, age, duration, sevDot, SEV_LABEL } from "../util.js";
import { onLive } from "../live.js";

const SEVS = ["critical", "high", "medium", "low"];
const RES = { true_positive: ["True positive", "res-tp"], false_positive: ["False positive", "res-fp"], benign: ["Benign", "res-benign"] };

let state, unsub, ageTimer, keyHandler;

function riskLabel(t) {
  const ro = t.risk_objects || [];
  const main = ro.find((o) => o.type === "ip") || ro.find((o) => o.type === "user");
  const host = t.host || ro.find((o) => o.type === "device")?.value;
  return [main?.value, host].filter(Boolean).join(" · ") || "–";
}

function hashFor(view, extra = {}) {
  const p = new URLSearchParams({ ...(view !== "open" ? { view } : {}), ...extra });
  for (const [k, v] of [...p]) if (!v) p.delete(k);
  const s = p.toString();
  return `#/tickets${s ? "?" + s : ""}`;
}

/* ---------------------------------------------------------------- render */
function headHtml(c) {
  const sev = c.open_by_severity || {};
  const total = SEVS.reduce((n, s) => n + (sev[s] || 0), 0);
  const strip = total
    ? SEVS.filter((s) => sev[s]).map((s) => `<span class="sev-${s}" style="flex:${sev[s]}"></span>`).join("")
    : `<span class="strip-empty"></span>`;
  const words = SEVS.filter((s) => sev[s]).map((s) => `${sev[s]} ${s}`).join(" · ") || "No open tickets";
  const oldest = c.oldest_unacked_at ? `Oldest unacknowledged: <b>${age(c.oldest_unacked_at)}</b>` : "Nothing waiting for acknowledgement";
  return `
    <div class="page-head"><div><h1>Tickets</h1>
      <p>Every alert opens a ticket. <span class="num">${c.new}</span> new · <span class="num">${c.in_progress}</span> in progress.</p></div></div>
    <div class="sevstrip" role="img" aria-label="Open tickets by severity: ${esc(words)}">${strip}</div>
    <div class="sevstrip-legend"><span>${esc(words)}</span><span class="muted">${oldest}</span></div>`;
}

function toolbarHtml(c) {
  const tab = (v, label, n) => `<a role="tab" href="${hashFor(v, { q: state.q })}" aria-selected="${state.view === v}"
      class="vtab">${label} <span class="num">${n}</span></a>`;
  const filters = [];
  if (state.risk) filters.push(["risk", `Risk object: ${state.risk}`]);
  if (state.technique) filters.push(["technique", `Technique: ${state.technique}`]);
  return `<div class="tickets-bar">
      <div class="vtabs" role="tablist" aria-label="Ticket views">${tab("open", "Open", c.open)}${tab("closed", "Closed", c.closed)}${tab("all", "All", c.all)}</div>
      <div class="bar-right">
        ${filters.map(([k, label]) => `<span class="filter-chip mono">${esc(label)}<button type="button" data-clear="${k}" aria-label="Remove filter ${esc(label)}">×</button></span>`).join("")}
        <label class="search"><span class="sr-only">Search tickets</span>
          <input type="search" id="tq" placeholder="Search IP, host, user, rule…" value="${esc(state.q)}" autocomplete="off"><kbd>/</kbd></label>
      </div></div>`;
}

function statusCell(t) {
  if (t.status === "new") return `<span class="status"><span class="pulse-dot" aria-hidden="true"></span>New</span>`;
  if (t.status === "in_progress") return `<span class="status muted">In progress</span>`;
  return `<span class="status faint">Closed</span>`;
}

function actionCell(t) {
  if (t.status === "new") return `<button type="button" class="btn sm" data-ack="${esc(t.id)}">Acknowledge <span class="kbd">A</span></button>`;
  if (t.status === "in_progress") return `<span class="assignee"><span class="mini-avatar" aria-hidden="true">${esc((t.assignee || "?").slice(0, 1).toUpperCase())}</span>${esc(t.assignee || "unassigned")}</span>`;
  const r = RES[t.resolution];
  return r ? `<span class="res ${r[1]}">${r[0]}</span>` : "";
}

function rowHtml(t, i) {
  const sig = `<span class="sig">${esc(t.rule_name)}</span><span class="faint mono sig-id">${esc(t.rule_id)}</span>`;
  const common = `<td class="c-dot">${sevDot(t.severity)}</td>
    <td class="c-id"><a class="mono" href="#/tickets/${encodeURIComponent(t.id)}">${esc(t.id)}</a></td>
    <td class="c-sig">${sig}</td><td class="c-risk mono">${esc(riskLabel(t))}</td>`;
  if (state.view === "closed") {
    const r = RES[t.resolution] || ["–", ""];
    // imported alerts were closed by the migration, not a person: no time to close
    const ttc = !t.migrated && t.closed_at && t.created_at ? (new Date(t.closed_at) - new Date(t.created_at)) / 1000 : null;
    return `<tr data-i="${i}" data-id="${esc(t.id)}">${common}<td><span class="res ${r[1]}">${r[0]}</span></td>
      <td class="num muted"${t.migrated ? ' title="Imported from an old alert; closed by the migration"' : ""}>${ttc == null ? "—" : duration(ttc)}</td><td class="muted">${esc(t.closed_by || "–")}</td></tr>`;
  }
  return `<tr data-i="${i}" data-id="${esc(t.id)}">${common}<td>${statusCell(t)}</td><td>${actionCell(t)}</td>
    <td class="num muted c-age" data-age="${esc(t.created_at)}">${age(t.created_at)}</td></tr>`;
}

function tableHtml(rows) {
  if (!rows.length) {
    if (state.view === "open" && !state.q && !state.risk && !state.technique) {
      return `<div class="empty-state"><svg viewBox="0 0 48 48" aria-hidden="true"><circle cx="24" cy="24" r="20" fill="none" stroke="currentColor" stroke-width="2"/><path d="m15 24.5 6 6 12-13" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <h2>All clear. Nothing needs you.</h2><p class="muted">New tickets appear here the moment a rule fires.</p></div>`;
    }
    return `<div class="empty-state"><h2>No tickets match</h2><p class="muted">Try another search or clear the filters.</p></div>`;
  }
  const head = state.view === "closed"
    ? `<th class="c-dot"><span class="sr-only">Severity</span></th><th>ID</th><th>Signature</th><th>Risk object</th><th>Resolution</th><th>Time to close</th><th>Closed by</th>`
    : `<th class="c-dot"><span class="sr-only">Severity</span></th><th>ID</th><th>Signature</th><th>Risk object</th><th>Status</th><th>Action</th><th>Age</th>`;
  return `<table class="ttable"><thead><tr>${head}</tr></thead><tbody>${rows.map(rowHtml).join("")}</tbody></table>`;
}

function skeleton() {
  return `<div class="page-head"><div><h1>Tickets</h1><p class="muted">Loading…</p></div></div>
    <div class="card">${Array.from({ length: 6 }, () => `<div class="skel-row"><span class="skeleton" style="width:8px;height:8px;border-radius:50%"></span><span class="skeleton" style="width:70px"></span><span class="skeleton" style="flex:1"></span><span class="skeleton" style="width:160px"></span><span class="skeleton" style="width:60px"></span></div>`).join("")}</div>`;
}

/* ------------------------------------------------------------- behaviour */
function select(i, scroll = true) {
  const rows = $$(".ttable tbody tr");
  if (!rows.length) return;
  state.sel = Math.max(0, Math.min(i, rows.length - 1));
  rows.forEach((r, k) => r.classList.toggle("selected", k === state.sel));
  if (scroll) rows[state.sel].scrollIntoView({ block: "nearest" });
}

async function acknowledge(id, btn) {
  if (btn) { btn.disabled = true; btn.textContent = "Acknowledging…"; }
  try { await post(`/api/tickets/${encodeURIComponent(id)}/ack`); }
  catch (e) { if (btn) { btn.disabled = false; btn.textContent = "Retry"; } console.error(e); return; }
  await load(false);
}

async function load(showSkeleton = true) {
  const main = $("#main");
  if (showSkeleton && !state.rows) main.innerHTML = skeleton();
  const qs = new URLSearchParams({ status: state.view, q: state.q, risk: state.risk, technique: state.technique });
  const d = await api(`/api/tickets?${qs}`);
  state.rows = d.tickets;
  state.counts = d.counts;
  const focusedSearch = document.activeElement?.id === "tq";
  const caret = focusedSearch ? document.activeElement.selectionStart : null;
  main.innerHTML = headHtml(d.counts) + toolbarHtml(d.counts) + `<div class="card table-card">${tableHtml(d.tickets)}</div>`;
  if (focusedSearch) { const q = $("#tq"); q.focus(); q.setSelectionRange(caret, caret); }
  wire();
  select(state.sel ?? 0, false);
}

function wire() {
  const q = $("#tq");
  let t;
  q.addEventListener("input", () => {
    clearTimeout(t);
    t = setTimeout(() => {
      state.q = q.value.trim();
      history.replaceState(null, "", hashFor(state.view, { q: state.q, risk: state.risk, technique: state.technique }));
      state.sel = 0;
      load(false);
    }, 200);
  });
  q.addEventListener("keydown", (e) => { if (e.key === "Escape") { q.blur(); } });
  $$("[data-clear]").forEach((b) => b.addEventListener("click", () => {
    state[b.dataset.clear] = "";
    location.hash = hashFor(state.view, { q: state.q, risk: state.risk, technique: state.technique });
  }));
  const tbody = $(".ttable tbody");
  if (!tbody) return;
  tbody.addEventListener("click", (e) => {
    const ack = e.target.closest("[data-ack]");
    if (ack) { e.stopPropagation(); acknowledge(ack.dataset.ack, ack); return; }
    if (e.target.closest("a")) return;          // the ID link navigates itself
    const tr = e.target.closest("tr[data-id]");
    if (tr) location.hash = `#/tickets/${encodeURIComponent(tr.dataset.id)}`;
  });
}

function onKey(e) {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (!$("#palette").hidden) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName);
  if (e.key === "/" && !typing) { e.preventDefault(); $("#tq")?.focus(); return; }
  if (typing) return;
  const rows = state.rows || [];
  if (e.key === "j" || e.key === "J") { e.preventDefault(); select((state.sel ?? -1) + 1); }
  else if (e.key === "k" || e.key === "K") { e.preventDefault(); select((state.sel ?? 1) - 1); }
  else if (e.key === "Enter" && rows[state.sel]) { e.preventDefault(); location.hash = `#/tickets/${encodeURIComponent(rows[state.sel].id)}`; }
  else if ((e.key === "a" || e.key === "A") && rows[state.sel]?.status === "new") {
    e.preventDefault();
    acknowledge(rows[state.sel].id, $(`[data-ack="${CSS.escape(rows[state.sel].id)}"]`));
  }
}

export async function ticketsPage(main, route) {
  const p = route.params || {};
  state = { view: ["open", "closed", "all"].includes(p.view) ? p.view : "open", q: p.q || "", risk: p.risk || "",
            technique: p.technique || "", sel: 0, rows: null, lastOpen: null };
  await load(true);
  keyHandler = onKey;
  document.addEventListener("keydown", keyHandler);
  ageTimer = setInterval(() => $$("[data-age]").forEach((c) => (c.textContent = age(c.dataset.age))), 30000);
  unsub = onLive((d) => {               // reload when tickets appear or close elsewhere
    if (!d) return;
    if (d.new_tickets?.length || (state.lastOpen !== null && d.open_count !== state.lastOpen)) load(false);
    state.lastOpen = d.open_count;
  });
  return () => { document.removeEventListener("keydown", keyHandler); clearInterval(ageTimer); unsub?.(); };
}
