// Ticket detail: risk ring, status control + close dialog, summary, signature,
// attack path (SVG), evidence (expandable), risk objects, assignee, activity + notes.
import { api, post } from "../api.js";
import { $, $$, esc, istDateTime, istTime, duration, sevDot, SEV_LABEL } from "../util.js";
import { onLive } from "../live.js";

const RES = { true_positive: ["True positive", "res-tp"], false_positive: ["False positive", "res-fp"], benign: ["Benign", "res-benign"] };
const SSH_RULES = new Set(["R001", "R002", "R006", "R007"]);
const TYPE_LABEL = { ip: "IP address", device: "Device", user: "User", url: "URL", process: "Process" };
let state, keyHandler, unsub;

/* ----------------------------------------------------------------- parts */
function ring(score) {
  const r = 23, c = 2 * Math.PI * r, frac = Math.max(0, Math.min(100, score)) / 100;
  return `<svg class="ring" width="54" height="54" viewBox="0 0 54 54" role="img" aria-label="Risk score ${score} out of 100">
    <circle cx="27" cy="27" r="${r}" fill="none" stroke="var(--border)" stroke-width="4"/>
    <circle cx="27" cy="27" r="${r}" fill="none" stroke="var(--crit)" stroke-width="4" stroke-linecap="round"
      stroke-dasharray="${(c * frac).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 27 27)"/>
    <text x="27" y="31.5" text-anchor="middle" class="ring-num">${score}</text></svg>`;
}

const obj = (t, type) => (t.risk_objects || []).filter((o) => o.type === type).map((o) => o.value);

function pathNodes(t, related) {
  const ip = obj(t, "ip")[0], host = t.host || obj(t, "device")[0], users = obj(t, "user");
  const user = users.includes("root") ? "root" : users[0];
  const ev = t.evidence?.lines || [];
  const fails = ev.filter((l) => l.outcome === "failure").length + (t.rule_id === "R002" || t.rule_id === "R001" ? t.evidence?.more || 0 : 0);
  const ok = ev.some((l) => l.outcome === "success");
  const nodes = [];
  if (ip) nodes.push({ text: `Attacker ${ip}`, kind: "bad" });
  let action;
  if (SSH_RULES.has(t.rule_id)) action = fails ? `SSH · port 22 (${fails} fails${ok ? " → success" : ""})` : "SSH · port 22";
  else if (t.rule_id === "R003") action = `Port scan · ${t.event_count} probes`;
  else if (t.rule_id === "R008") action = `HTTP · ${obj(t, "url")[0] || "sensitive path"}`;
  else if (t.rule_id === "R009") action = "Shell · download | sh";
  else if (t.rule_id === "R010") action = "Blocklisted source";
  else action = t.rule_name;
  nodes.push({ text: action, kind: "step" });
  if (host) nodes.push({ text: user ? `${host} as ${user}` : host, kind: "step" });
  const priv = related.filter((r) => (r.rule_id === "R004" || r.rule_id === "R005")
    && (r.risk_objects || []).some((o) => o.type === "device" && o.value === host));
  if (priv.length) {
    const who = [...new Set(priv.flatMap((r) => (r.risk_objects || []).filter((o) => o.type === "user").map((o) => o.value)))];
    nodes.push({ text: `sudo + ${who[0] || "new user"}`, kind: "warn" });
  }
  return nodes;
}

function attackPath(t, related) {
  const nodes = pathNodes(t, related);
  const pad = 14, gap = 46, h = 40, y = 10, charW = 7.8;   // JetBrains Mono 12.5px ≈ 7.5px/char
  let x = 2;
  const boxes = nodes.map((n) => { const w = Math.round(n.text.length * charW + pad * 2); const b = { ...n, x, w }; x += w + gap; return b; });
  const width = x - gap + 2;
  const fill = { bad: "rgba(240,80,110,.12)", warn: "rgba(245,158,66,.12)", step: "var(--raised)" };
  const stroke = { bad: "var(--crit)", warn: "var(--amber)", step: "var(--border)" };
  const label = nodes.map((n) => n.text).join(", then ");
  const lines = boxes.slice(1).map((b, i) => {
    const a = boxes[i];
    return `<line class="march" x1="${a.x + a.w}" y1="${y + h / 2}" x2="${b.x - 6}" y2="${y + h / 2}" stroke="var(--crit)" stroke-width="1.6" stroke-dasharray="5 5"/>
      <path d="M${b.x - 9},${y + h / 2 - 4} L${b.x - 3},${y + h / 2} L${b.x - 9},${y + h / 2 + 4}" fill="none" stroke="var(--crit)" stroke-width="1.6"/>`;
  }).join("");
  const rects = boxes.map((b) => `<rect x="${b.x}" y="${y}" width="${b.w}" height="${h}" rx="9" fill="${fill[b.kind]}" stroke="${stroke[b.kind]}"/>
      <text x="${b.x + b.w / 2}" y="${y + h / 2 + 4.5}" text-anchor="middle" class="path-text">${esc(b.text)}</text>`).join("");
  return `<div class="path-wrap"><svg width="${width}" height="${h + 20}" viewBox="0 0 ${width} ${h + 20}" role="img" aria-label="Attack path: ${esc(label)}">${lines}${rects}</svg></div>`;
}

function evidenceHtml(t, expanded) {
  const ev = t.evidence || { lines: [], more: 0 };
  const line = (l) => `<div class="ev-line ${l.outcome === "success" ? "ev-ok" : ""}"><span class="ev-ts">${istTime(l.ts)}</span><span class="ev-msg">${esc(l.line)}</span></div>`;
  if (expanded) {
    const rest = expanded.total > expanded.lines.length ? `<div class="ev-more muted">Showing the first ${expanded.lines.length} of ${expanded.total} lines.</div>` : "";
    return expanded.lines.map(line).join("") + rest;
  }
  const head = ev.lines.slice(0, 3), tail = ev.lines.slice(3);
  let more = "";
  if (ev.more > 0) {
    const span = head.length && tail.length ? (new Date(tail[0].ts) - new Date(head[head.length - 1].ts)) / 1000 : null;
    const kind = head.every((l) => l.outcome === "failure") ? "failed attempts" : "events";
    more = `<button type="button" class="ev-expand" id="evExpand" aria-expanded="false">… ${ev.more} more ${kind}${span ? ` in ${duration(span)}` : ""}</button>`;
  }
  return head.map(line).join("") + more + tail.map(line).join("") || `<div class="muted">No raw lines stored.</div>`;
}

function objContext(o, counts) {
  const n = counts[o.value];
  if (o.type === "ip") return n != null ? `in ${n} open ticket${n === 1 ? "" : "s"}` : "";
  if (o.type === "device") return o.value === "lab-vm" ? "Ubuntu · lab" : o.value === "pop-os" ? "Pop!_OS · host" : "device";
  if (o.type === "user") return o.value === "root" ? "privileged" : (n != null ? `${n} open ticket${n === 1 ? "" : "s"}` : "");
  if (o.type === "url") return "requested";
  if (o.type === "process") return "command";
  return "";
}

/* ---------------------------------------------------------------- render */
function render() {
  const { t, related, counts, expanded } = state;
  const closed = t.status === "closed";
  const seg = (v, label) => `<button type="button" data-status="${v}" aria-pressed="${t.status === v}">${label}</button>`;
  const res = RES[t.resolution];
  const mitre = (t.mitre || []).map((m) => `<span class="chip"><span class="mono">${esc(m.id)}</span> ${esc(m.name)}</span>`).join(" ") || '<span class="muted">Indicator match (no technique)</span>';
  const evCount = `${t.event_count} · <span class="mono">${istTime(t.first_seen)} → ${istTime(t.last_seen)}</span>`;
  const relatedHtml = related.length ? `<div class="related muted">Related: ${related.slice(0, 8).map((r) =>
    `<a class="mono" href="#/tickets/${encodeURIComponent(r.id)}">${esc(r.id)}</a> <span class="faint">${esc(r.rule_id)}</span>`).join(" · ")}</div>` : "";
  const activity = (t.activity || []).map((a) => `<li><span class="mono act-time">${istTime(a.time)}</span>
      <span><b>${esc(a.who)}</b> ${esc(a.text)}</span></li>`).join("");
  $("#main").innerHTML = `
  <a class="back" href="#/tickets${closed ? "?view=closed" : ""}">← Tickets</a>
  <div class="detail">
    <div class="detail-main">
      <div class="meta">${sevDot(t.severity)}<b>${esc(SEV_LABEL[t.severity] || t.severity)}</b>
        <span class="mono">${esc(t.id)}</span><span class="faint">·</span><span class="muted">opened ${istDateTime(t.created_at)}</span>
        ${closed && res ? `<span class="faint">·</span><span class="res ${res[1]}">Closed as ${res[0]}</span>` : ""}</div>
      <div class="title-row">
        ${ring(t.risk_score ?? 0)}
        <div class="title-text"><h1>${esc(t.rule_name)}</h1>
          <p class="muted">Risk score <b class="num">${t.risk_score ?? 0}</b> · ${esc(t.risk_reason || "")}</p></div>
        <div class="title-actions">
          <div class="seg" role="group" aria-label="Ticket status">${seg("new", "New")}${seg("in_progress", "In progress")}${seg("closed", "Closed")}</div>
          ${closed ? "" : `<button type="button" class="btn primary" id="closeBtn">Close ticket <span class="kbd">C</span></button>`}
        </div>
      </div>
      <section class="card section"><h2 class="sec-title">Summary</h2><p class="summary">${esc(t.summary)}</p></section>
      <section class="card section"><h2 class="sec-title">Signature</h2>
        <dl class="kv">
          <dt>Rule</dt><dd><span class="mono">${esc(t.rule_id)}</span> · ${esc(t.rule_name)}</dd>
          <dt>Logic</dt><dd>${esc(t.rule_logic)}</dd>
          <dt>MITRE ATT&amp;CK</dt><dd>${mitre}</dd>
          <dt>Data source</dt><dd class="mono">${esc(t.data_source || "–")}</dd>
          <dt>Events</dt><dd>${evCount}</dd>
        </dl></section>
      <section class="card section"><h2 class="sec-title">Attack path</h2>${attackPath(t, related)}${relatedHtml}</section>
      <section class="card section"><h2 class="sec-title">Evidence</h2><div class="evidence" id="evidence">${evidenceHtml(t, expanded)}</div></section>
    </div>
    <aside class="detail-side">
      <section class="card section"><h2 class="sec-title">Risk objects</h2>
        <ul class="objs">${(t.risk_objects || []).map((o) => `<li><a class="obj" href="#/tickets?view=all&risk=${encodeURIComponent(o.value)}" aria-label="All tickets with ${esc(o.value)}">
          <span class="obj-type">${esc(TYPE_LABEL[o.type] || o.type)}</span><span class="obj-val mono">${esc(o.value)}</span>
          <span class="obj-ctx">${esc(objContext(o, counts))}</span></a></li>`).join("")}</ul></section>
      <section class="card section"><h2 class="sec-title">Assignee</h2>
        ${t.assignee ? `<div class="assignee"><span class="mini-avatar" aria-hidden="true">${esc(t.assignee.slice(0, 1).toUpperCase())}</span>${esc(t.assignee)}</div>`
          : `<div class="row-between"><span class="muted">Unassigned</span>${closed ? "" : `<button type="button" class="btn sm" id="ackBtn">Acknowledge <span class="kbd">A</span></button>`}</div>`}
      </section>
      <section class="card section"><h2 class="sec-title">Activity</h2>
        <ol class="activity">${activity}</ol>
        <label for="noteText" class="sr-only">Add a note</label>
        <textarea id="noteText" rows="3" placeholder="Add a note…"></textarea>
        <div class="row-between note-row"><span class="faint" id="noteMsg">Ctrl+Enter to save</span><button type="button" class="btn sm" id="noteBtn">Add note</button></div>
      </section>
    </aside>
  </div>
  <dialog id="closeDlg" aria-labelledby="closeTitle">
    <form method="dialog" id="closeForm">
      <h2 id="closeTitle">Close ${esc(t.id)}</h2>
      <fieldset><legend>Resolution <span class="faint">(required)</span></legend>
        <label><input type="radio" name="resolution" value="true_positive" required> <span class="res res-tp">True positive</span> <span class="faint">real attack</span></label>
        <label><input type="radio" name="resolution" value="false_positive"> <span class="res res-fp">False positive</span> <span class="faint">rule fired wrongly</span></label>
        <label><input type="radio" name="resolution" value="benign"> <span class="res res-benign">Benign</span> <span class="faint">real but harmless</span></label>
      </fieldset>
      <label for="closeNote">Note</label>
      <textarea id="closeNote" rows="3" placeholder="What you found, what you did…"></textarea>
      <p class="dlg-err" id="closeErr" role="alert" hidden></p>
      <div class="dlg-actions"><button type="button" class="btn ghost" id="closeCancel">Cancel</button>
        <button type="submit" class="btn primary">Close ticket</button></div>
    </form>
  </dialog>`;
  wire();
}

/* ------------------------------------------------------------- behaviour */
async function reload() {
  const d = await api(`/api/tickets/${encodeURIComponent(state.id)}`);
  state.t = d.ticket;
  state.related = d.related;
  const values = (d.ticket.risk_objects || []).filter((o) => o.type === "ip" || o.type === "user").map((o) => o.value);
  const counts = {};
  await Promise.all(values.map(async (v) => {
    try { counts[v] = (await api(`/api/risk-objects/${encodeURIComponent(v)}/tickets`)).open; } catch {}
  }));
  state.counts = counts;
  const keepNote = $("#noteText")?.value;
  render();
  if (keepNote) $("#noteText").value = keepNote;
}

const act = async (fn) => { try { await fn(); await reload(); } catch (e) { alertInline(e.message); } };
function alertInline(msg) { const m = $("#noteMsg"); if (m) { m.textContent = msg; m.classList.add("err"); } }

function openClose() {
  const dlg = $("#closeDlg");
  if (!dlg || state.t.status === "closed") return;
  dlg.showModal();
  dlg.querySelector('input[name="resolution"]').focus();
}

function wire() {
  const id = encodeURIComponent(state.id);
  $$(".seg [data-status]").forEach((b) => b.addEventListener("click", () => {
    const s = b.dataset.status;
    if (s === state.t.status) return;
    if (s === "closed") return openClose();
    act(() => post(`/api/tickets/${id}/status`, { status: s }));
  }));
  $("#closeBtn")?.addEventListener("click", openClose);
  $("#ackBtn")?.addEventListener("click", () => act(() => post(`/api/tickets/${id}/ack`)));
  $("#evExpand")?.addEventListener("click", async (e) => {
    e.target.textContent = "Loading…";
    try { state.expanded = await api(`/api/tickets/${id}/evidence`); $("#evidence").innerHTML = evidenceHtml(state.t, state.expanded); }
    catch (err) { e.target.textContent = "Could not load more lines"; }
  });
  const saveNote = () => {
    const text = $("#noteText").value.trim();
    if (!text) { $("#noteMsg").textContent = "Write something first"; return; }
    act(async () => { await post(`/api/tickets/${id}/notes`, { text }); $("#noteText").value = ""; });
  };
  $("#noteBtn").addEventListener("click", saveNote);
  $("#noteText").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); saveNote(); } });
  const dlg = $("#closeDlg");
  $("#closeCancel").addEventListener("click", () => dlg.close());
  $("#closeForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = new FormData(e.target).get("resolution");
    if (!res) { const er = $("#closeErr"); er.textContent = "Choose a resolution."; er.hidden = false; return; }
    try {
      await post(`/api/tickets/${id}/close`, { resolution: res, note: $("#closeNote").value.trim() });
      dlg.close();
      await reload();
    } catch (err) { const er = $("#closeErr"); er.textContent = err.message; er.hidden = false; }
  });
}

function onKey(e) {
  if (e.ctrlKey || e.metaKey || e.altKey || !$("#palette").hidden || $("#closeDlg")?.open) return;
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName)) return;
  if (e.key === "c" || e.key === "C") { e.preventDefault(); openClose(); }
  else if ((e.key === "a" || e.key === "A") && state.t.status === "new") { e.preventDefault(); act(() => post(`/api/tickets/${encodeURIComponent(state.id)}/ack`)); }
  else if (e.key === "Escape") { location.hash = "#/tickets"; }
}

export async function ticketPage(main, route) {
  state = { id: route.id, expanded: null };
  main.innerHTML = `<div class="skeleton" style="height:22px;width:120px;margin-bottom:24px"></div><div class="skeleton" style="height:54px;width:60%;margin-bottom:20px"></div><div class="skeleton" style="height:220px"></div>`;
  try { await reload(); } catch (e) {
    main.innerHTML = `<a class="back" href="#/tickets">← Tickets</a><div class="card empty-state"><h2>${esc(route.id)} not found</h2><p class="muted">${esc(e.message)}</p></div>`;
    return () => {};
  }
  keyHandler = onKey;
  document.addEventListener("keydown", keyHandler);
  let tick = 0;
  unsub = onLive(() => {   // refresh every ~10 s unless the analyst is typing or closing
    const busy = /^(INPUT|TEXTAREA)$/.test(document.activeElement?.tagName) || $("#closeDlg")?.open;
    if (++tick % 5 === 0 && state.t.status !== "closed" && !busy) reload().catch(() => {});
  });
  return () => { document.removeEventListener("keydown", keyHandler); unsub?.(); };
}
