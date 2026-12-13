"""Psilocyber NETWORKER — tiny proxy + usage-metering service (Flask, stdlib upstream).

Compatible with the Psilocyber Portable client (src/js/portable.js):

  proxy: <base>/psilocyber/m/<PROXY_TOKEN>/<base64url(origin)><path>[?query]
  usage: <base>/psilocyber/m/<USAGE_TOKEN>
         -> {"bytes","limit","remaining","percentage","all_time",
             "logged_in","week_start","fast_mode"}

Metering mirrors src/lib/users.lua: weekly bytes reset on Monday 00:00
(local time), keyed by the `sid` cookie (guest bucket when absent),
1 GiB/week by default. In-memory only: counters reset on restart.
"""

import base64
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

PROXY_TOKEN = os.environ.get("PROXY_TOKEN", "")          # empty = accept any (dev only is fine, tokens are the gate)
USAGE_TOKEN = os.environ.get("USAGE_TOKEN", "")
LIMIT = int(os.environ.get("WEEKLY_LIMIT_BYTES", str(1024 ** 3)))  # 1 GiB

# sid -> {"bytes": int, "all_time": int, "week_start": int}
_store = {}
_lock = threading.Lock()

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}
STRIP_RESP = HOP_BY_HOP | {
    "x-frame-options",          # would block iframing
    "content-security-policy",  # dropped entirely; we frame-allow nothing back
    "content-length",           # we stream; length is re-derived by Flask/chunked
}


def monday_start(ts=None):
    """Epoch of Monday 00:00 local time of the week containing ts (users.lua)."""
    dt = datetime.fromtimestamp(ts or time.time())
    midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    return int(midnight.timestamp()) - midnight.weekday() * 86400


def _get_usage(sid):
    """Return (record, week_start), resetting weekly bytes on week rollover."""
    ws = monday_start()
    with _lock:
        rec = _store.setdefault(sid, {"bytes": 0, "all_time": 0, "week_start": ws})
        if rec["week_start"] < ws:
            rec["bytes"] = 0
            rec["week_start"] = ws
        return dict(rec), ws


def _add_bytes(sid, n):
    if n <= 0:
        return
    ws = monday_start()
    with _lock:
        rec = _store.setdefault(sid, {"bytes": 0, "all_time": 0, "week_start": ws})
        if rec["week_start"] < ws:
            rec["bytes"] = 0
            rec["week_start"] = ws
        rec["bytes"] += n
        rec["all_time"] += n


def _sid():
    return request.cookies.get("sid") or "guest"


def _usage_payload():
    sid = _sid()
    rec, ws = _get_usage(sid)
    used = rec["bytes"]
    return {
        "bytes": used,
        "limit": LIMIT,
        "remaining": max(0, LIMIT - used),
        "percentage": round(used / LIMIT * 1000) / 10 if LIMIT else 0,
        "all_time": rec["all_time"],
        "logged_in": False,
        "week_start": ws,
        "fast_mode": False,
    }


def _cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = request.headers.get(
        "Access-Control-Request-Headers", "*")
    resp.headers["Access-Control-Max-Age"] = "86400"
    return resp


def _token_ok(expected):
    return not expected or secrets.compare_digest(request.view_args["token"], expected)


def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


def b64url_encode(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.route("/psilocyber/m/<token>", methods=["GET", "OPTIONS"], defaults={"usage": True})
def usage(token, usage=None):
    if request.method == "OPTIONS":
        return _cors(Response(status=204))
    if USAGE_TOKEN and not secrets.compare_digest(token, USAGE_TOKEN):
        return _cors(jsonify(error="not found")), 404
    return _cors(jsonify(**_usage_payload()))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # surface the redirect to the client (rewritten below)


def _rewrite_location(loc, origin):
    """Map an upstream redirect target back into the proxy namespace."""
    try:
        absolute = urllib.parse.urljoin(origin + "/", loc)
        p = urllib.parse.urlparse(absolute)
        if p.scheme not in ("http", "https") or p.username or p.password:
            return loc
        new_origin = urllib.parse.urlunparse((p.scheme, p.netloc, "", "", "", ""))
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        return f"/psilocyber/m/{PROXY_TOKEN}/{b64url_encode(new_origin)}{path}"
    except Exception:
        return loc


@app.route("/psilocyber/m/<token>/<b64origin>/<path:subpath>",
           methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
@app.route("/psilocyber/m/<token>/<b64origin>",
           methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
@app.route("/psilocyber/m/<token>/<b64origin>/",
           methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def proxy(token, b64origin, subpath=""):
    if PROXY_TOKEN and not secrets.compare_digest(token, PROXY_TOKEN):
        return jsonify(error="not found"), 404
    if request.method == "OPTIONS" and not request.headers.get("Access-Control-Request-Method"):
        return _cors(Response(status=204))

    try:
        origin = b64url_decode(b64origin).rstrip("/")
    except Exception:
        return jsonify(error="bad origin"), 400
    p = urllib.parse.urlparse(origin)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password or p.path not in ("", "/"):
        return jsonify(error="bad origin"), 400

    sid = request.cookies.get("sid") or secrets.token_hex(16)
    new_sid = "sid" not in request.cookies
    if _usage_payload()["remaining"] == 0:
        return _cors(jsonify(error="bandwidth limit reached", **_usage_payload())), 429

    target = origin + "/" + subpath
    if request.query_string:
        target += "?" + request.query_string.decode("utf-8", "surrogateescape")

    headers = {k: v for k, v in request.headers.items()
               if k.lower() not in HOP_BY_HOP | {"host", "content-length"}}
    body = request.get_data() if request.method not in ("GET", "HEAD") else None
    req = urllib.request.Request(target, data=body, headers=headers, method=request.method)
    opener = urllib.request.build_opener(_NoRedirect)

    try:
        upstream = opener.open(req, timeout=60)
    except urllib.error.HTTPError as e:   # 4xx/5xx and (with NoRedirect) 3xx
        upstream = e
    except Exception as e:
        return jsonify(error=f"upstream error: {e}"), 502

    status = upstream.status if hasattr(upstream, "status") else upstream.getcode()
    resp_headers = []
    for k, v in upstream.headers.items():
        lk = k.lower()
        if lk in STRIP_RESP:
            continue
        if lk == "location":
            v = _rewrite_location(v, origin)
        resp_headers.append((k, v))

    def gen():
        try:
            while True:
                chunk = upstream.read(8192)
                if not chunk:
                    break
                _add_bytes(sid, len(chunk))
                yield chunk
        finally:
            upstream.close()

    resp = Response(gen(), status=status, headers=resp_headers)
    resp.headers["Content-Security-Policy"] = "frame-ancestors *"
    _cors(resp)
    if new_sid:
        resp.set_cookie("sid", sid, path="/", max_age=30 * 86400,
                        samesite="Lax", httponly=True)
    return resp


@app.errorhandler(404)
def not_found(_):
    return jsonify(error="not found"), 404


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "8000")))
