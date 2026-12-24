"""Analyst sign-in for the dashboard.

Analysts log in with their OpenSearch account (OpenSearch security plugin is the
single user store). The password is checked once, against OpenSearch's
`_plugins/_security/authinfo`, and never stored; a signed, HttpOnly session
cookie identifies the analyst afterwards. Only users holding the `soc_analyst`
(or `all_access`) role may sign in.

Also here:
  - brute-force lockout: 5 failed logins per username or client IP -> 5 min block
  - security headers on every response (CSP, no framing, nosniff, no referrer)
  - every API route and page requires a session, except the login page itself
"""
from __future__ import annotations

import logging
import os
import pathlib
import time

import requests
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from .osclient import CA, URL

log = logging.getLogger("dashboard.auth")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-5s %(name)s %(message)s")

SECRET = os.environ.get("DASHBOARD_SESSION_SECRET", "")
ALLOWED_ROLES = {"soc_analyst", "all_access"}
SESSION_HOURS = 8
MAX_FAILS, LOCK_SECS = 5, 300
PUBLIC = {"/login", "/api/login", "/api/health"}

_fails: dict[str, list[float]] = {}   # key -> timestamps of recent failures

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'")


def current_user(request: Request) -> str:
    return request.session.get("user") or "unknown"


def _locked(key: str) -> bool:
    now = time.time()
    recent = [t for t in _fails.get(key, []) if now - t < LOCK_SECS]
    _fails[key] = recent
    return len(recent) >= MAX_FAILS


def _fail(*keys: str) -> None:
    for k in keys:
        _fails.setdefault(k, []).append(time.time())


def _check_opensearch(username: str, password: str) -> dict | None:
    """Return OpenSearch authinfo for valid credentials, else None."""
    try:
        r = requests.get(f"{URL}/_plugins/_security/authinfo", auth=(username, password),
                         verify=CA or True, timeout=10)
    except requests.RequestException as e:
        log.error("login check failed, OpenSearch unreachable: %s", e)
        raise HTTPException(status_code=503, detail="OpenSearch is unreachable")
    return r.json() if r.status_code == 200 else None


def install(app: FastAPI, static_dir: pathlib.Path) -> None:
    if len(SECRET) < 32:
        raise RuntimeError("DASHBOARD_SESSION_SECRET must be set (32+ chars); run scripts/setup-security.sh")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if not (path in PUBLIC or path.startswith("/static/")) and not request.session.get("user"):
            if path.startswith("/api/"):
                resp = JSONResponse({"detail": "sign in required"}, status_code=401)
            else:
                resp = RedirectResponse("/login", status_code=303)
        else:
            resp = await call_next(request)
        if path.startswith("/static/") and not path.startswith("/static/fonts/"):
            # JS is split into ES modules (no ?v= tags on imports): always revalidate (cheap 304s)
            resp.headers["Cache-Control"] = "no-cache"
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    # Added after `guard`, so it runs first and request.session is ready inside guard.
    app.add_middleware(SessionMiddleware, secret_key=SECRET, session_cookie="siem_session",
                       max_age=SESSION_HOURS * 3600, same_site="strict", https_only=False)

    @app.get("/login")
    def login_page(request: Request):
        if request.session.get("user"):
            return RedirectResponse("/", status_code=303)
        return FileResponse(static_dir / "login.html", headers={"Cache-Control": "no-cache"})

    @app.post("/api/login")
    def login(request: Request, payload: dict = Body(...)):
        username = str(payload.get("username", "")).strip()[:64]
        password = str(payload.get("password", ""))[:256]
        client = request.client.host if request.client else "?"
        ukey, ikey = "u:" + username.lower(), "ip:" + client
        if _locked(ukey) or _locked(ikey):
            log.warning("login blocked (locked out): user=%s ip=%s", username, client)
            raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 5 minutes.")
        if not username or not password:
            raise HTTPException(status_code=400, detail="Enter a username and password.")
        info = _check_opensearch(username, password)
        if not info:
            _fail(ukey, ikey)
            log.warning("login failed: user=%s ip=%s", username, client)
            time.sleep(0.5)  # slow down guessing
            raise HTTPException(status_code=401, detail="Wrong username or password.")
        roles = set(info.get("roles") or [])
        if not roles & ALLOWED_ROLES:
            log.warning("login denied (no soc_analyst role): user=%s ip=%s", username, client)
            raise HTTPException(status_code=403, detail="This account is not a SOC analyst.")
        _fails.pop(ukey, None)
        request.session.clear()
        request.session["user"] = info.get("user_name") or username
        log.info("login ok: user=%s ip=%s", username, client)
        return {"ok": True, "user": request.session["user"]}

    @app.post("/api/logout")
    def logout(request: Request):
        log.info("logout: user=%s", request.session.get("user"))
        request.session.clear()
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=static_dir), name="static")
