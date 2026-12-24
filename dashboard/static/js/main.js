// App shell: hash router, top nav, avatar menu, live pipeline status, Ctrl K.
import { api, post } from "./api.js";
import { $, $$, esc, age } from "./util.js";
import { startLive, onLive } from "./live.js";
import { initPalette, openPalette } from "./palette.js";
import { dashboardPage } from "./pages/dashboard.js";
import { ticketsPage } from "./pages/tickets.js";
import { ticketPage } from "./pages/ticket.js";
import { attackPage } from "./pages/attack.js";

// Pipeline health = age of the newest event in logs-* from any source (cron included).
const LAG_SECONDS = 5 * 60;     // amber "Pipeline lagging"
const DOWN_SECONDS = 15 * 60;   // red "Pipeline down"

const ROUTES = {
  dashboard: dashboardPage,
  tickets: ticketsPage,
  ticket: ticketPage,
  attack: attackPage,
};
const TITLES = { dashboard: "Dashboard", tickets: "Tickets", attack: "ATT&CK" };
let cleanup = null;

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "") || "dashboard";
  const [path, query = ""] = raw.split("?");
  const parts = path.split("/").filter(Boolean);
  const params = Object.fromEntries(new URLSearchParams(query));
  if (parts[0] === "tickets" && parts[1]) {
    return { name: "ticket", tab: "tickets", id: decodeURIComponent(parts[1]), params };
  }
  const name = ROUTES[parts[0]] ? parts[0] : "dashboard";
  return { name, tab: name, params };
}

async function route() {
  const r = parseHash();
  $$(".tab").forEach((t) => (t.dataset.route === r.tab
    ? t.setAttribute("aria-current", "page") : t.removeAttribute("aria-current")));
  if (typeof cleanup === "function") { try { cleanup(); } catch (e) { console.error(e); } }
  cleanup = await ROUTES[r.name]($("#main"), r);
  document.title = `${r.name === "ticket" ? r.id : TITLES[r.name]} · minisiem`;
}

export function setBadge(n) {
  const b = $("#navOpen");
  b.textContent = n ?? "–";
  b.classList.toggle("hot", n > 0);
  b.setAttribute("aria-label", `${n ?? 0} open tickets`);
}

function initPipeline() {
  onLive((d) => {
    const dot = $("#pipeDot"), text = $("#pipeText"), box = $("#pipeline");
    if (!d) { dot.className = "dot lag"; text.textContent = "Reconnecting…"; box.title = "Live feed disconnected"; return; }
    const idle = d.last_event_at ? (Date.now() - new Date(d.last_event_at).getTime()) / 1000 : Infinity;
    box.title = d.last_event_at ? `last event ${age(d.last_event_at)} ago` : "no events yet";
    if (idle > DOWN_SECONDS) {
      dot.className = "dot down";
      text.textContent = "Pipeline down";
    } else if (idle > LAG_SECONDS) {
      dot.className = "dot lag";
      text.textContent = "Pipeline lagging";
    } else {
      dot.className = "dot ok";
      text.innerHTML = `Pipeline OK · <b>${Number(d.events_per_min)}</b>/min`;
    }
    box.setAttribute("aria-label", `${text.textContent}, ${box.title}`);
    setBadge(d.open_count);
  });
}

// "New ticket" toast for every ticket the live feed reports, on any page.
function toast(t) {
  const box = $("#toasts");
  const ip = (t.risk_objects || []).find((o) => o.type === "ip")?.value || t.host || "";
  const el = document.createElement("div");
  el.className = "toast";
  el.innerHTML = `<span class="toast-dot" aria-hidden="true"></span>
    <span class="toast-title">New ticket · <span class="mono">${esc(t.id)}</span></span>
    <a href="#/tickets/${encodeURIComponent(t.id)}">Open</a>
    <span class="toast-sub">${esc(t.rule_name)}${ip ? ` · <span class="mono">${esc(ip)}</span>` : ""} · just now</span>`;
  box.prepend(el);
  while (box.children.length > 3) box.lastElementChild.remove();
  const leave = () => { el.classList.add("leaving"); setTimeout(() => el.remove(), 260); };
  el.querySelector("a").addEventListener("click", leave);
  setTimeout(leave, 8000);
}

function initToasts() {
  onLive((d) => { (d?.new_tickets || []).slice(0, 3).forEach(toast); });
}

function initAvatar(user) {
  const btn = $("#avatarBtn"), menu = $("#avatarMenu");
  btn.textContent = (user || "A").slice(0, 1).toUpperCase();
  $("#whoName").textContent = user || "analyst";
  const toggle = (open) => {
    menu.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
    if (open) $("#logoutBtn").focus();
  };
  btn.addEventListener("click", () => toggle(menu.hidden));
  document.addEventListener("click", (e) => {
    if (!menu.hidden && !menu.contains(e.target) && e.target !== btn) toggle(false);
  });
  menu.addEventListener("keydown", (e) => { if (e.key === "Escape") { toggle(false); btn.focus(); } });
  $("#logoutBtn").addEventListener("click", async () => {
    await post("/api/logout").catch(() => {});
    location.href = "/login";
  });
}

function initKeys() {
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
  });
  $("#jumpBtn").addEventListener("click", openPalette);
}

// pause CSS animations while the tab is hidden
document.addEventListener("visibilitychange", () =>
  document.documentElement.classList.toggle("tab-hidden", document.hidden));

(async function boot() {
  let me;
  try { me = await api("/api/me"); } catch { return; }
  initAvatar(me.user);
  initPalette();
  initKeys();
  initPipeline();
  initToasts();
  api("/api/tickets?status=open").then((d) => setBadge(d.counts.open)).catch(() => {});
  startLive();
  window.addEventListener("hashchange", route);
  route();
})();
