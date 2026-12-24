// One shared Server-Sent Events connection to /api/live. Pages subscribe with
// onLive(fn); the shell uses it for the pipeline indicator and the nav badge.
const subs = new Set();
let last = null;
let source = null;

export function onLive(fn) {
  subs.add(fn);
  if (last) fn(last);
  return () => subs.delete(fn);
}
export const lastLive = () => last;

// Shared history, kept across page changes so the dashboard starts full:
// the last 50 events (newest first) and the last ~70 s of events/sec samples.
const recent = [], rates = [];
export const recentEvents = () => recent.slice();
export const rateHistory = () => rates.slice();
function remember(d) {
  recent.unshift(...[...(d.recent_events || [])]);
  recent.length = Math.min(recent.length, 50);
  rates.push({ t: Date.now(), v: d.events_per_sec, ticket: (d.new_tickets || []).length > 0 });
  while (rates.length && rates[0].t < Date.now() - 70000) rates.shift();
}

export function startLive() {
  if (source) return;
  source = new EventSource("/api/live");
  source.onmessage = (e) => {
    try { last = JSON.parse(e.data); } catch { return; }
    remember(last);
    subs.forEach((fn) => { try { fn(last); } catch (err) { console.error(err); } });
  };
  // EventSource reconnects by itself; a 401 (signed out) ends up here too
  source.onerror = () => subs.forEach((fn) => { try { fn(null); } catch {} });
}
