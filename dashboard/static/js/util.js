// Shared helpers: escaping, IST time formatting, relative ages.
export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const IST = "Asia/Kolkata";
const fmt = (opts) => new Intl.DateTimeFormat("en-GB", { timeZone: IST, ...opts });
const fDateTime = fmt({ day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
const fTime = fmt({ hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

export const istDateTime = (iso) => (iso ? fDateTime.format(new Date(iso)) : "–");   // 06 Nov, 23:42
export const istTime = (iso) => (iso ? fTime.format(new Date(iso)) : "–");           // 23:42:07

export function age(iso, now = Date.now()) {          // "2m", "3h", "4d"
  if (!iso) return "–";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

export function duration(seconds) {                   // "1m 12s", "3h 4m"
  if (seconds == null) return "–";
  const s = Math.max(0, Math.round(Math.abs(seconds)));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

export const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
export const sevDot = (sev) => `<span class="dot sev-${esc(sev)}" aria-label="${esc(SEV_LABEL[sev] || sev)} severity" role="img"></span>`;
export const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
