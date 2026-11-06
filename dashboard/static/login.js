"use strict";
/* Sign-in form for the SOC console (no inline script: the CSP forbids it). */
(function () {
  try { const t = localStorage.getItem("theme"); if (t) document.documentElement.setAttribute("data-theme", t); } catch (e) {}
  const form = document.getElementById("loginForm");
  const err = document.getElementById("loginError");
  const btn = document.getElementById("loginBtn");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.hidden = true;
    btn.disabled = true; btn.textContent = "Signing in…";
    try {
      const r = await fetch("/api/login", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: form.username.value, password: form.password.value }),
      });
      if (r.ok) { location.href = "/"; return; }
      const d = await r.json().catch(() => ({}));
      err.textContent = d.detail || `Sign-in failed (${r.status}).`;
      err.hidden = false;
      form.password.value = ""; form.password.focus();
    } catch (x) {
      err.textContent = "Can't reach the server. Is the dashboard container running?";
      err.hidden = false;
    } finally {
      btn.disabled = false; btn.textContent = "Sign in";
    }
  });
})();
