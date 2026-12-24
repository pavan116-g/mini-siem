// Small SVG charts for the dashboard: sparkline, donut, bars, table.
// Every chart is an <svg role="img"> with an aria-label describing the data.
import { esc } from "./util.js";

// 70 x 26 sparkline: up to 7 points (one per day), 2 px accent stroke, round caps.
// Smoothed with a monotone cubic, so it never overshoots or draws a fake peak.
// Gaps (null) carry the previous value forward; all-empty draws a faint flat line.
export function sparkline(series, label) {
  const W = 70, H = 26, PAD = 3;
  let prev = null;
  const vals = series.slice(-7).map((v) => (v == null ? prev : (prev = Number(v))));
  const first = vals.find((v) => v != null);
  const ys0 = vals.map((v) => (v == null ? first : v));
  if (first == null || ys0.length < 2) {
    return `<svg class="spark" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}: no data">
      <path d="M${PAD} ${H - 6}H${W - PAD}" stroke="var(--border)" stroke-width="2" stroke-linecap="round"/></svg>`;
  }
  const max = Math.max(...ys0), min = Math.min(...ys0), span = max - min;
  const pts = ys0.map((v, i) => [PAD + (i * (W - 2 * PAD)) / (ys0.length - 1),
    span ? H - 6 - ((v - min) / span) * (H - 6 - PAD - 2) : H - 6]);
  const d = monotonePath(pts);
  return `<svg class="spark" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img"
    aria-label="${esc(label)}, last 7 days: ${esc(series.slice(-7).map((v) => (v == null ? "none" : Math.round(v))).join(", "))}">
    <path d="${d}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

function monotonePath(p) {                      // Fritsch-Carlson monotone cubic -> SVG path
  const n = p.length, dx = [], m = [], t = [];
  for (let i = 0; i < n - 1; i++) { dx[i] = p[i + 1][0] - p[i][0]; m[i] = (p[i + 1][1] - p[i][1]) / dx[i]; }
  t[0] = m[0]; t[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2;
  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
    const a = t[i] / m[i], b = t[i + 1] / m[i], h = a * a + b * b;
    if (h > 9) { const k = 3 / Math.sqrt(h); t[i] = k * a * m[i]; t[i + 1] = k * b * m[i]; }
  }
  const f = (x) => x.toFixed(1);
  let d = `M${f(p[0][0])} ${f(p[0][1])}`;
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    d += ` C${f(p[i][0] + h)} ${f(p[i][1] + t[i] * h)} ${f(p[i + 1][0] - h)} ${f(p[i + 1][1] - t[i + 1] * h)} ${f(p[i + 1][0])} ${f(p[i + 1][1])}`;
  }
  return d;
}

const ACCENTS = ["#4C8DFF", "#7AAAFF", "#2F6FE0", "#A6C6FF", "#1E4FB0", "#C9DCFF", "#5F646E", "#8B8F98"];

export function donut(entries, colors = {}, label = "") {
  const total = entries.reduce((s, [, v]) => s + v, 0);
  if (!total) return null;
  const r = 52, c = 2 * Math.PI * r;
  let off = 0;
  const arcs = entries.map(([k, v], i) => {
    const len = (v / total) * c;
    const col = colors[k] || ACCENTS[i % ACCENTS.length];
    const a = `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${col}" stroke-width="16"
      stroke-dasharray="${Math.max(0, len - 2).toFixed(2)} ${c.toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 70 70)"/>`;
    off += len;
    return a;
  }).join("");
  const desc = entries.map(([k, v]) => `${k} ${v}`).join(", ");
  const legend = entries.map(([k, v], i) => `<li><span class="lg-dot" style="background:${colors[k] || ACCENTS[i % ACCENTS.length]}"></span>
      <span class="lg-k">${esc(k)}</span><span class="lg-v num">${v}</span></li>`).join("");
  return `<div class="donut-wrap"><svg width="140" height="140" viewBox="0 0 140 140" role="img" aria-label="${esc(label)}: ${esc(desc)}">
      <circle cx="70" cy="70" r="${r}" fill="none" stroke="var(--raised)" stroke-width="16"/>${arcs}
      <text x="70" y="68" text-anchor="middle" class="donut-total">${total}</text>
      <text x="70" y="86" text-anchor="middle" class="donut-sub">total</text></svg>
    <ul class="legend">${legend}</ul></div>`;
}

export function hbars(entries, colors = {}, label = "") {
  if (!entries.length) return null;
  const max = Math.max(...entries.map(([, v]) => v)) || 1;
  return `<ul class="hbars" role="img" aria-label="${esc(label)}: ${esc(entries.map(([k, v]) => `${k} ${v}`).join(", "))}">${entries.map(([k, v], i) =>
    `<li><span class="hb-k mono" title="${esc(k)}">${esc(k)}</span>
      <span class="hb-track"><span class="hb-fill" style="width:${(v / max * 100).toFixed(1)}%;background:${colors[k] || "var(--accent)"}"></span></span>
      <span class="hb-v num">${v}</span></li>`).join("")}</ul>`;
}

export function vbars(labels, values, label = "") {
  if (!values.some((v) => v)) return null;
  const W = 600, H = 170, top = 16, base = 146, n = values.length, w = W / n, max = Math.max(...values) || 1;
  const bars = values.map((v, i) => {
    const h = (v / max) * (base - top);
    const x = i * w + w * 0.2, bw = w * 0.6;
    return `<rect x="${x.toFixed(1)}" y="${(base - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${h.toFixed(1)}" rx="2" fill="var(--accent)"/>` +
      (v ? `<text x="${(i * w + w / 2).toFixed(1)}" y="${(base - h - 4).toFixed(1)}" text-anchor="middle" class="vb-val">${v}</text>` : "");
  }).join("");
  const every = Math.ceil(n / 8);
  const ticks = labels.map((l, i) => (i % every === 0
    ? `<text x="${(i * w + w / 2).toFixed(1)}" y="${H - 4}" text-anchor="middle" class="vb-lbl">${esc(l)}</text>` : "")).join("");
  return `<svg class="vbars" viewBox="0 0 ${W} ${H}" role="img"
    aria-label="${esc(label)}: ${esc(labels.map((l, i) => `${l} ${values[i]}`).join(", "))}">
    <line x1="0" y1="${base}" x2="${W}" y2="${base}" stroke="var(--border)"/>${bars}${ticks}</svg>`;
}

export function table(entries, label = "") {
  if (!entries.length) return null;
  return `<table class="wtable" aria-label="${esc(label)}"><tbody>${entries.map(([k, v]) =>
    `<tr><td class="mono">${esc(k)}</td><td class="num">${v}</td></tr>`).join("")}</tbody></table>`;
}
