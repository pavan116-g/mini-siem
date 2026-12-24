// Ctrl K "Jump to anything": pages plus tickets matched by ID, IP, host,
// user or rule (server-side search). Enter opens the selected result.
import { api } from "./api.js";
import { $, esc, sevDot } from "./util.js";

const PAGES = [
  { label: "Dashboard", href: "#/dashboard" },
  { label: "Tickets · open", href: "#/tickets" },
  { label: "Tickets · closed", href: "#/tickets?view=closed" },
  { label: "MITRE ATT&CK", href: "#/attack" },
];
let items = [], sel = 0, timer = null, opener = null, seq = 0;

function render(q) {
  const list = $("#paletteList");
  if (!items.length) {
    list.innerHTML = `<li class="palette-empty" role="option" aria-disabled="true">No tickets match “${esc(q)}”.</li>`;
    return;
  }
  let html = "", group = null;
  items.forEach((it, i) => {
    if (it.group !== group) { group = it.group; html += `<li class="palette-group" role="presentation">${esc(group)}</li>`; }
    html += `<li role="option" id="pal-${i}" data-i="${i}" aria-selected="${i === sel}">` +
      (it.id ? `${sevDot(it.severity)}<span class="p-id">${esc(it.id)}</span>` : "") +
      `<span class="p-main">${esc(it.label)}</span><span class="p-side">${esc(it.side || "")}</span></li>`;
  });
  list.innerHTML = html;
  $("#paletteInput").setAttribute("aria-activedescendant", `pal-${sel}`);
  list.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" });
}

async function search(q) {
  const mine = ++seq;
  const ql = q.trim().toLowerCase();
  const pages = PAGES.filter((p) => !ql || p.label.toLowerCase().includes(ql)).map((p) => ({ ...p, group: "Go to" }));
  let tickets = [];
  if (ql) {
    try {
      const d = await api(`/api/tickets?status=all&q=${encodeURIComponent(q.trim())}`);
      tickets = d.tickets.slice(0, 12).map((t) => ({
        group: "Tickets", id: t.id, severity: t.severity, label: t.rule_name,
        side: (t.risk_objects || []).find((o) => o.type === "ip")?.value || t.host || "",
        href: `#/tickets/${t.id}`,
      }));
    } catch (e) { console.error(e); }
  }
  if (mine !== seq) return;   // a newer keystroke already answered
  items = [...tickets, ...pages];
  sel = 0;
  render(q);
}

function go(i) {
  const it = items[i];
  if (!it) return;
  closePalette();
  location.hash = it.href;
}

export function openPalette() {
  opener = document.activeElement;
  $("#palette").hidden = false;
  const input = $("#paletteInput");
  input.value = "";
  search("");
  input.focus();
}

export function closePalette() {
  $("#palette").hidden = true;
  opener?.focus?.();
}

export function initPalette() {
  const input = $("#paletteInput");
  input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => search(input.value), 140); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(sel + 1, items.length - 1); render(input.value); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(sel - 1, 0); render(input.value); }
    else if (e.key === "Enter") { e.preventDefault(); go(sel); }
    else if (e.key === "Escape") { e.preventDefault(); closePalette(); }
    else if (e.key === "Tab") { e.preventDefault(); }          // keep focus inside the dialog
  });
  $("#paletteList").addEventListener("click", (e) => {
    const li = e.target.closest("[data-i]");
    if (li) go(Number(li.dataset.i));
  });
  $("#palette").addEventListener("mousedown", (e) => { if (e.target.id === "palette") closePalette(); });
}
