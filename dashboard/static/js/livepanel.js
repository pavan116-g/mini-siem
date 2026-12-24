// Dashboard live panel, driven by /api/live:
//  - lab network map: fixed 150 px SVG (viewBox 640 x 150), SMIL packets along the links.
//    With an attacker: Attacker -> lab-vm -> Fluent Bit -> OpenSearch.
//    Without one the chain starts at lab-vm on the left edge.
//  - events/sec strip for the last 60 s (canvas + requestAnimationFrame), 92 px tall
//  - raw event stream (newest first, max 50 rows, pause chip)
import { $, esc, istTime, reducedMotion } from "./util.js";
import { onLive, recentEvents, rateHistory } from "./live.js";

const WINDOW_MS = 60000, MAX_LINES = 50;

/* ------------------------------------------------------------------ map */
// x = node centre. Boxes are 40 px rounded squares centred on y = 75.
const LAYOUTS = {
  attack: {
    nodes: { vm: 290, fb: 450, os: 590 },
    paths: {
      att: "M94 75 C160 36 214 36 270 75",       // attacker -> lab-vm (requests)
      rep: "M270 75 C214 114 160 114 94 75",     // lab-vm -> attacker (replies)
      fb: "M310 75 C350 104 390 104 430 75",     // lab-vm -> Fluent Bit (logs)
      os: "M470 75 L570 75",                     // Fluent Bit -> OpenSearch
    },
  },
  idle: {
    nodes: { vm: 50, fb: 320, os: 590 },
    paths: {
      fb: "M70 75 C150 108 220 108 300 75",
      os: "M340 75 C420 42 490 42 570 75",
    },
  },
};

function box(x, tag, name, sub, cls = "") {
  return `<g class="node ${cls}">
    <rect x="${x - 20}" y="55" width="40" height="40" rx="10" class="node-box"/>
    <text x="${x}" y="79" text-anchor="middle" class="node-tag">${tag}</text>
    <text x="${x}" y="122" text-anchor="middle" class="node-label">${name}</text>
    <text x="${x}" y="137" text-anchor="middle" class="node-sub">${sub}</text></g>`;
}

function mapInner(mode, attacker) {
  const L = LAYOUTS[mode], n = L.nodes;
  const links = Object.entries(L.paths).map(([k, d]) => `<path id="p-${k}" d="${d}" class="link link-${k}"/>`).join("");
  const att = mode === "attack" ? `<g class="node">
      <circle cx="70" cy="75" r="34" fill="url(#mapGlow)" class="glow"/>
      <circle cx="70" cy="75" r="22" class="att-circle"/>
      <text x="70" y="80" text-anchor="middle" class="att-mark">!</text>
      <text x="70" y="122" text-anchor="middle" class="node-label">Attacker</text>
      <text x="70" y="137" text-anchor="middle" class="node-sub mono">${esc(attacker)}</text></g>` : "";
  return `<defs><radialGradient id="mapGlow"><stop offset="0" stop-color="#F0506E" stop-opacity=".45"/>
      <stop offset="1" stop-color="#F0506E" stop-opacity="0"/></radialGradient></defs>
    <g fill="none">${links}</g><g class="packets" id="packets"></g>${att}
    ${box(n.vm, "VM", "lab-vm", "Ubuntu · lab", mode === "attack" ? "target" : "")}
    ${box(n.fb, "FB", "Fluent Bit", "collect + parse")}
    ${box(n.os, "OS", "OpenSearch", "store + detect", "store")}`;
}

export function mapSvg() {
  return `<svg class="netmap" id="netmap" width="100%" height="150" viewBox="0 0 640 150" role="img" aria-labelledby="mapTitle">
    <title id="mapTitle">Lab network: lab-vm logs flow to Fluent Bit and OpenSearch</title>${mapInner("idle")}</svg>`;
}

function packets(path, n, dur, cls) {
  let out = "";
  for (let i = 0; i < n; i++) {
    out += `<circle r="${cls === "pk-att" ? 3.5 : 3}" class="${cls}"><animateMotion dur="${dur}s" begin="${((dur / n) * i).toFixed(2)}s" repeatCount="indefinite"><mpath href="#${path}"/></animateMotion></circle>`;
  }
  return out;
}

let lastKey = null;
function updateMap(d) {
  const svg = $("#netmap");
  if (!svg) return;
  const mode = d.attacker ? "attack" : "idle";
  const eps = d.events_per_sec || 0;
  const level = eps === 0 ? 0 : eps < 0.2 ? 1 : eps < 1 ? 2 : eps < 4 ? 3 : 4;   // more events -> more, faster packets
  const key = `${mode}|${d.attacker || ""}|${level}`;
  if (key === lastKey) return;
  lastKey = key;
  svg.innerHTML = `<title id="mapTitle">${mode === "attack"
    ? `Lab network: traffic from ${esc(d.attacker)} to lab-vm, logs flowing to Fluent Bit and OpenSearch`
    : "Lab network: lab-vm logs flow to Fluent Bit and OpenSearch"}</title>${mapInner(mode, d.attacker)}`;
  if (!level) return;                                   // idle: links only, nothing moving
  const dur = [0, 3.2, 2.4, 1.7, 1.1][level];
  let html = packets("p-fb", level, dur, "pk-log") + packets("p-os", level, dur, "pk-log");
  if (mode === "attack") html += packets("p-att", level + 1, dur * 0.8, "pk-att") + packets("p-rep", level, dur, "pk-rep");
  $("#packets").innerHTML = html;
}

/* --------------------------------------------------------- rate chart */
let points = [], raf = null, canvas, ctx, ro;

function draw() {
  if (!canvas) return;
  const w = canvas.clientWidth, h = canvas.clientHeight, dpr = devicePixelRatio || 1;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
  }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const now = reducedMotion() ? (points.at(-1)?.t ?? Date.now()) : Date.now();   // reduced motion: no scrolling
  const vis = points.filter((p) => p.t >= now - WINDOW_MS - 3000);
  const quiet = !vis.some((p) => p.v > 0);
  $("#rateQuiet")?.toggleAttribute("hidden", !quiet);
  const max = Math.max(...vis.map((p) => p.v), 0.1) * 1.15;
  const base = h - 1.5;
  const X = (t) => w - ((now - t) / WINDOW_MS) * w, Y = (v) => base - (v / max) * (h - 22);
  ctx.lineWidth = 1.8; ctx.strokeStyle = "#4C8DFF"; ctx.lineJoin = "round"; ctx.lineCap = "round";
  if (quiet || vis.length < 2) {                         // nothing moving: flat line on the floor
    ctx.beginPath(); ctx.moveTo(0, base); ctx.lineTo(w, base); ctx.stroke();
  } else {
    const line = new Path2D();
    vis.forEach((p, i) => (i ? line.lineTo(X(p.t), Y(p.v)) : line.moveTo(X(p.t), Y(p.v))));
    const area = new Path2D(line);
    area.lineTo(X(vis.at(-1).t), h); area.lineTo(X(vis[0].t), h); area.closePath();
    ctx.fillStyle = "rgba(76,141,255,.12)"; ctx.fill(area);
    ctx.stroke(line);
    vis.filter((p) => p.ticket).forEach((p) => {       // red dot: a new ticket arrived at this moment
      ctx.beginPath(); ctx.arc(X(p.t), Y(p.v), 4, 0, Math.PI * 2); ctx.fillStyle = "#F0506E"; ctx.fill();
    });
  }
  if (!reducedMotion() && !document.hidden) raf = requestAnimationFrame(draw);
  else raf = null;
}

function kick() { if (!raf) raf = requestAnimationFrame(draw); }

/* -------------------------------------------------------- event stream */
let paused = false;

function streamLine(e) {
  const src = String(e["event.source"] || e["host.name"] || "log").toLowerCase();
  const msg = (e.message || "").replace(/^\S+\s+\S+\s+[^:]+:\s*/, "");     // drop "timestamp host prog:" prefix
  const li = document.createElement("li");
  li.className = "sline";
  // a rule hit replaces the source with the rule ID, coloured by severity
  const tag = e.rule
    ? `<span class="s-src mono sevtext-${esc(e.severity)}" title="${esc(src)} · matches open ticket rule ${esc(e.rule)}">${esc(e.rule)}</span>`
    : `<span class="s-src mono" title="${esc(src)}">${esc(src)}</span>`;
  li.innerHTML = `<span class="s-time mono">${istTime(e["@timestamp"])}</span>${tag}<span class="s-msg" title="${esc(msg)}">${esc(msg)}</span>`;
  return li;
}

function pushEvents(events) {
  const list = $("#stream");
  if (!list || paused || !events?.length) return;
  [...events].reverse().forEach((e) => list.prepend(streamLine(e)));     // newest ends up on top
  while (list.children.length > MAX_LINES) list.lastElementChild.remove();
  $("#streamEmpty")?.remove();
}

/* ------------------------------------------------------------ header */
function updateHeader(d) {
  const tag = $("#liveTag"), n = Number(d.events_per_min) || 0;
  tag.classList.toggle("idle", n === 0);
  tag.lastChild.textContent = n === 0 ? "IDLE" : "LIVE";
  $("#liveRate").innerHTML = `<b class="num">${n}</b> events/min`;
}

/* ------------------------------------------------------------ mount */
export function mountLive() {
  canvas = $("#rateChart");
  ctx = canvas.getContext("2d");
  ro = new ResizeObserver(() => kick()); ro.observe(canvas);
  $("#pauseStream").addEventListener("click", (e) => {
    paused = !paused;
    e.currentTarget.setAttribute("aria-pressed", String(paused));
    e.currentTarget.textContent = paused ? "Resume" : "Pause";
  });
  const onVis = () => { if (!document.hidden) kick(); };
  document.addEventListener("visibilitychange", onVis);
  lastKey = null;
  points = rateHistory();                      // start from the shared history, not an empty chart
  let replay = true;                           // onLive replays the latest snapshot at once: its
  const unsub = onLive((d) => {                // events are already in recentEvents()
    if (!d) return;
    updateHeader(d);
    if (!replay) {
      points.push({ t: Date.now(), v: d.events_per_sec, ticket: (d.new_tickets || []).length > 0 });
      pushEvents(d.recent_events);
    }
    points = points.filter((p) => p.t >= Date.now() - WINDOW_MS - 5000);
    updateMap(d);
    kick();
  });
  replay = false;
  pushEvents(recentEvents());
  kick();
  return () => { unsub(); ro.disconnect(); document.removeEventListener("visibilitychange", onVis); if (raf) cancelAnimationFrame(raf); raf = null; canvas = null; };
}
