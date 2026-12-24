// MITRE ATT&CK coverage: one row per tactic (kill-chain order), technique chips
// tinted by ticket count, uncovered tactics faded, indicator-match rules below.
import { api } from "../api.js";
import { $, $$, esc } from "../util.js";

const RANGE_TEXT = { "7d": "the last 7 days", "30d": "the last 30 days", all: "all time" };
let range = "30d";

function coverageRing(covered, total) {
  const r = 22, c = 2 * Math.PI * r, frac = total ? covered / total : 0;
  return `<svg width="56" height="56" viewBox="0 0 56 56" role="img" aria-label="${covered} of ${total} tactics covered">
    <circle cx="28" cy="28" r="${r}" fill="none" stroke="var(--border)" stroke-width="4"/>
    <circle cx="28" cy="28" r="${r}" fill="none" stroke="var(--accent)" stroke-width="4" stroke-linecap="round"
      stroke-dasharray="${(c * frac).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 28 28)"/>
    <text x="28" y="32" text-anchor="middle" class="ring-num" style="font-size:12.5px">${covered}/${total}</text></svg>`;
}

function chip(t) {
  const alpha = Math.min(0.4, 0.08 + 0.07 * t.count).toFixed(2);
  return `<a class="tchip" href="#/tickets?view=all&technique=${encodeURIComponent(t.id)}" style="--a:${alpha}"
      aria-label="${esc(t.id)} ${esc(t.name)}, rules ${esc(t.rules.join(" "))}, ${t.count} tickets">
    <span class="mono">${esc(t.id)}</span><span class="t-name">${esc(t.name)}</span>
    <span class="t-rules mono">${esc(t.rules.join(" "))}</span><span class="t-count num">${t.count}</span></a>`;
}

function render(d) {
  const seg = ["7d", "30d", "all"].map((r) => `<button type="button" data-range="${r}" aria-pressed="${range === r}">${r === "all" ? "All" : r}</button>`).join("");
  const rows = d.tactics.map((t) => `
    <li class="tactic ${t.techniques.length ? "" : "uncovered"}">
      <div class="tactic-name"><span>${esc(t.name)}</span><span class="mono faint">${esc(t.id)}</span></div>
      <div class="tactic-techs">${t.techniques.length ? t.techniques.map(chip).join("") : '<span class="faint">No rule yet</span>'}</div>
    </li>`).join("");
  const ind = d.indicators.length ? `
    <section class="card section indicators"><h2 class="sec-title">Indicator matches</h2>
      <p class="muted">Rules that match known-bad data (like a threat-intel blocklist) rather than an attacker technique.</p>
      <ul class="ind-list">${d.indicators.map((r) => `<li><span class="mono">${esc(r.id)}</span><span>${esc(r.name)}</span>
        <a class="num" href="#/tickets?view=all&q=${encodeURIComponent(r.id)}">${r.count} ticket${r.count === 1 ? "" : "s"}</a></li>`).join("")}</ul>
    </section>` : "";
  $("#main").innerHTML = `
    <div class="page-head attack-head">
      <div class="attack-title">${coverageRing(d.covered, d.total)}
        <div><h1>MITRE ATT&amp;CK</h1>
        <p>${d.covered} of ${d.total} tactics covered by ${d.rule_count} rules. Numbers are tickets in ${RANGE_TEXT[d.range]}.</p></div></div>
      <div class="seg" role="group" aria-label="Time range">${seg}</div>
    </div>
    <ol class="card tactics">${rows}</ol>${ind}`;
  $$(".seg [data-range]").forEach((b) => b.addEventListener("click", () => { range = b.dataset.range; load(); }));
}

async function load() {
  render(await api(`/api/attack?range=${range}`));
}

export async function attackPage(main) {
  main.innerHTML = `<div class="skeleton" style="height:56px;width:50%;margin-bottom:24px"></div><div class="skeleton" style="height:480px"></div>`;
  try { await load(); } catch (e) { main.innerHTML = `<div class="card empty-state"><h2>Could not load ATT&amp;CK coverage</h2><p class="muted">${esc(e.message)}</p></div>`; }
}
