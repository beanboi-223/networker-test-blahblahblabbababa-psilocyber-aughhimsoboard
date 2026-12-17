"""Psilocyber NETWORKER — tiny proxy + usage-metering service (Flask, stdlib upstream).

Compatible with the Psilocyber Portable client (src/js/portable.js):

  proxy: <base>/psilocyber/m/<PROXY_TOKEN>/<base64url(origin)><path>[?query]
  usage: <base>/psilocyber/m/<USAGE_TOKEN>
         -> {"bytes","limit","remaining","percentage","all_time",
             "logged_in","week_start","fast_mode"}

Metering mirrors src/lib/users.lua: weekly bytes reset on Monday 00:00
(local time), 1 GiB/week by default.

Metering keyed on the client (IP + User-Agent fingerprint) because the
Portable polls usage with `credentials: 'omit'` and loads proxied pages in a
cross-site iframe where cookies are dropped. No accounts here, so clients
sharing an IP *and* User-Agent share a weekly quota.

Network boundary: only http(s) on ports 80/443/8080/8443 to public addresses
(alternate IP spellings are canonicalized, then DNS results are checked).
Caller cookies, Authorization, Origin, Referer and internal headers are never
forwarded upstream. Unmappable redirects fail closed.

Persistence: set the BUCKET_URL secret and metering survives restarts:
  s3://bucket/prefix          AWS S3 (AWS_* secrets; BUCKET_ENDPOINT for
                              R2/MinIO/etc.)
  gs://bucket/prefix          Google Cloud Storage (GOOGLE_ACCESS_TOKEN secret)
  hf://buckets/ns/bucket/...  Hugging Face Bucket (HFAK... AWS_* secrets)
  file:///path                local dir, for testing/self-hosting
Without BUCKET_URL the store is in-memory only.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

# Deployed-code fingerprint: hashes the FILE CONTENTS so a redeploy changes it
# (hashing __file__ itself just hashes the path, which is constant on Render).
import hashlib as _hashlib
with open(__file__, "rb") as _f:
    BUILD_FINGERPRINT = _hashlib.sha256(_f.read()).hexdigest()[:12]

PROXY_TOKEN = os.environ.get("PROXY_TOKEN", "")          # empty = accept any (dev only is fine, tokens are the gate)
USAGE_TOKEN = os.environ.get("USAGE_TOKEN", "")
LIMIT = int(os.environ.get("WEEKLY_LIMIT_BYTES", str(1024 ** 3)))  # 1 GiB

# --- Network boundary -------------------------------------------------------
# Only ordinary web ports, and never an address in a private/reserved range.
# This is deliberately stricter than "block 127.0.0.1": decimal/octal/hex
# literals, IPv6 loopback/ULA/link-local and the cloud metadata address all
# resolve to something we must not let a proxy URL reach.
ALLOWED_PORTS = {80, 443, 8080, 8443}
_BLOCKED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
))
# Headers a browser may legitimately send to an upstream site. Crucially this
# excludes Cookie, Authorization, Origin, Referer and all internal X-P-*/X-Q-*
# headers: the caller's app credentials must never be relayed to an arbitrary
# host just because the URL is proxied.
FORWARD_REQ_HEADERS = frozenset({
    "accept", "accept-language", "cache-control",  # NO accept-encoding:
                                                   # we must decode before rewriting
    "content-type", "if-match", "if-modified-since", "if-none-match",
    "if-range", "if-unmodified-since", "pragma", "range",
    "user-agent", "x-requested-with", "dnt",
})


def _ip_blocked(value):
    try:
        ip = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return False
    return any(ip in net for net in _BLOCKED_NETS)


def _host_blocked(host):
    """Catch alternate numeric host forms as well as plain literals."""
    h = host.strip("[]").lower().rstrip(".")
    if not h or h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        if _ip_blocked(h):
            return True
    except Exception:
        pass
    # ipaddress rejects decimal/octal/hex spellings, but resolvers accept them.
    try:
        if h.isdigit() and _ip_blocked(str(ipaddress.IPv4Address(int(h)))):
            return True
        if h.startswith("0x") and "." not in h and \
                _ip_blocked(str(ipaddress.IPv4Address(int(h, 16)))):
            return True
        if len(h) > 1 and h[0] == "0" and all(c in "01234567" for c in h) and \
                _ip_blocked(str(ipaddress.IPv4Address(int(h, 8)))):
            return True
        if h.count(".") == 3:
            nums = []
            for part in h.split("."):
                if part.startswith("0x"):
                    nums.append(int(part, 16))
                elif len(part) > 1 and part.startswith("0"):
                    nums.append(int(part, 8))
                else:
                    nums.append(int(part, 10))
            if all(0 <= n <= 255 for n in nums) and \
                    _ip_blocked(".".join(str(n) for n in nums)):
                return True
    except (ValueError, ipaddress.AddressValueError):
        pass
    return False


def _check_target(p):
    """Return an error string if this parsed URL must not be fetched."""
    if p.username or p.password:
        return "userinfo is not allowed in a proxy URL"
    if _host_blocked(p.hostname or ""):
        return "private or local address is blocked"
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        return "invalid port"
    if port not in ALLOWED_PORTS:
        return "port is not allowed"
    try:
        infos = socket.getaddrinfo(p.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None  # let urllib produce the normal 502 upstream error
    for info in infos:
        if _ip_blocked(info[4][0]):
            return "host resolves to a private or local address"
    return None

# client key (see client_key) -> {"bytes": int, "all_time": int, "week_start": int}
_store = {}
_lock = threading.Lock()

# --- Bucket persistence (optional, via the BUCKET_URL secret) ----------------
# BUCKET_URL = s3://bucket/prefix | https://host/bucket/prefix | file:///path
# AWS_* env vars supply SigV4 credentials for S3-compatible stores.
BUCKET_URL = os.environ.get("BUCKET_URL", "").strip()
BUCKET_KEY = "metering.json"
_save_lock = threading.Lock()
_dirty = False
_saving = False
_stop_writer = threading.Event()
SAVE_MIN_INTERVAL = 2.0  # seconds; also flushed on shutdown via atexit


def _bucket_parts():
    """(bucket, prefix) for s3://bucket/prefix and https://host/bucket/prefix."""
    p = urllib.parse.urlparse(BUCKET_URL)
    if p.scheme == "s3":
        return p.netloc, p.path.strip("/")
    if p.scheme in ("http", "https"):
        seg = p.path.strip("/").split("/", 1)
        return seg[0], (seg[1] if len(seg) > 1 else "")
    return None, ""


def _gcs_parts():
    """(bucket, prefix) for gs://bucket/prefix (JSON API + bearer token)."""
    p = urllib.parse.urlparse(BUCKET_URL)
    return p.netloc, p.path.strip("/")


def _hf_parts():
    """(namespace, bucket, prefix) for hf://buckets/<ns>/<bucket>/<prefix>."""
    p = urllib.parse.urlparse(BUCKET_URL)
    seg = p.path.strip("/").split("/")
    # host is "buckets"; path = "<ns>/<bucket>/<prefix...>"
    ns = seg[0] if seg and seg[0] else ""
    bucket = seg[1] if len(seg) > 1 else ""
    return ns, bucket, "/".join(seg[2:])


def _sigv4(method, url, body=b"", region=None):
    """Minimal AWS SigV4 signing for bucket GET/PUT (stdlib only)."""
    from datetime import datetime as _dt
    region = region or os.environ.get("AWS_REGION", "us-east-1")
    ak, sk = os.environ.get("AWS_ACCESS_KEY_ID", ""), os.environ.get("AWS_SECRET_ACCESS_KEY", "")
    u = urllib.parse.urlparse(url)
    now = _dt.now(timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {"host": u.netloc, "x-amz-content-sha256": payload_hash, "x-amz-date": amzdate}
    if os.environ.get("AWS_SESSION_TOKEN"):
        headers["x-amz-security-token"] = os.environ["AWS_SESSION_TOKEN"]
    signed = ";".join(sorted(headers))
    canon_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in sorted(headers))
    canon = "\n".join([method, u.path, u.query, canon_headers, signed, payload_hash])
    scope = f"{datestamp}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(canon.encode()).hexdigest()])

    def _h(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    k = _h(("AWS4" + sk).encode(), datestamp)
    k = _h(k, region); k = _h(k, "s3"); k = _h(k, "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
                                 f"SignedHeaders={signed}, Signature={sig}")
    return headers


def _s3_url(endpoint, bucket, prefix):
    key = f"{prefix}/{BUCKET_KEY}" if prefix else BUCKET_KEY
    return f"{endpoint.rstrip('/')}/{bucket}/{urllib.parse.quote(key)}"


def _bucket_backend():
    """Resolve BUCKET_URL to (kind, get_fn, put_fn) — kind for logging only."""
    p = urllib.parse.urlparse(BUCKET_URL)
    if p.scheme == "file":
        return "file"
    if p.scheme in ("gs", "gcs"):
        return "gcs"
    if p.scheme == "hf":
        return "hf"
    return "s3"


def _bucket_get():
    if not BUCKET_URL:
        return None
    kind = _bucket_backend()
    if kind == "file":
        path = urllib.request.url2pathname(urllib.parse.urlparse(BUCKET_URL).path)
        try:
            with open(os.path.join(path, BUCKET_KEY), "rb") as f:
                return f.read()
        except FileNotFoundError:
            return None
    if kind == "gcs":
        bucket, prefix = _gcs_parts()
        key = f"{prefix}/{BUCKET_KEY}" if prefix else BUCKET_KEY
        url = ("https://storage.googleapis.com/download/storage/v1/b/"
               f"{bucket}/o/{urllib.parse.quote(key, safe='')}?alt=media")
        req = urllib.request.Request(url, method="GET", headers={
            "Authorization": f"Bearer {os.environ.get('GOOGLE_ACCESS_TOKEN', '')}"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise
    if kind == "hf":
        ns, bucket, prefix = _hf_parts()
        url = _s3_url(f"https://{ns}.s3.hf.co", bucket, prefix)
        req = urllib.request.Request(url, headers=_sigv4("GET", url, region="us-east-1"), method="GET")
    else:  # s3 / https endpoint
        bucket, prefix = _bucket_parts()
        endpoint = os.environ.get("BUCKET_ENDPOINT", "https://s3.amazonaws.com")
        url = _s3_url(endpoint, bucket, prefix)
        req = urllib.request.Request(url, headers=_sigv4("GET", url), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code in (400, 403, 404):
            return None
        raise


def _bucket_put(data):
    kind = _bucket_backend()
    if kind == "file":
        path = urllib.request.url2pathname(urllib.parse.urlparse(BUCKET_URL).path)
        os.makedirs(path, exist_ok=True)
        tmp = os.path.join(path, BUCKET_KEY + ".tmp")
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, os.path.join(path, BUCKET_KEY))
        return
    if kind == "gcs":
        bucket, prefix = _gcs_parts()
        key = f"{prefix}/{BUCKET_KEY}" if prefix else BUCKET_KEY
        url = ("https://storage.googleapis.com/upload/storage/v1/b/"
               f"{bucket}/o?uploadType=media&name={urllib.parse.quote(key, safe='')}")
        req = urllib.request.Request(url, data=data, method="POST", headers={
            "Authorization": f"Bearer {os.environ.get('GOOGLE_ACCESS_TOKEN', '')}",
            "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
        return
    if kind == "hf":
        ns, bucket, prefix = _hf_parts()
        url = _s3_url(f"https://{ns}.s3.hf.co", bucket, prefix)
        headers = _sigv4("PUT", url, data, region="us-east-1")
    else:
        bucket, prefix = _bucket_parts()
        endpoint = os.environ.get("BUCKET_ENDPOINT", "https://s3.amazonaws.com")
        url = _s3_url(endpoint, bucket, prefix)
        headers = _sigv4("PUT", url, data)
    headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="PUT")
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()


def _flush_once():
    """Snapshot the store and write it to the bucket. Runs in the writer thread."""
    global _dirty, _saving
    if not BUCKET_URL or not _dirty:
        return
    with _save_lock:
        if _saving or not _dirty:
            return
        with _lock:
            snapshot = json.dumps(_store).encode()
            _dirty = False  # anything added during the write re-sets this
        _saving = True
    try:
        _bucket_put(snapshot)
    except Exception as e:  # keep serving; the dirty flag is retried next tick
        _dirty = True
        app.logger.warning("metering persist failed: %s", e)
    finally:
        _saving = False


def _writer_loop():
    """Flush dirty counters every SAVE_MIN_INTERVAL, and once more on shutdown."""
    while not _stop_writer.wait(SAVE_MIN_INTERVAL):
        _flush_once()
    _flush_once()


def _load_store():
    if not BUCKET_URL:
        return
    try:
        raw = _bucket_get()
        if raw:
            data = json.loads(raw)
            if isinstance(data, dict):
                _store.update(data)
                app.logger.info("metering loaded %d bucket(s) from %s", len(data), BUCKET_URL)
    except Exception as e:
        app.logger.warning("metering load failed (starting empty): %s", e)


_load_store()
_writer_thread = None
if BUCKET_URL:
    # One writer thread instead of a thread per save: counters hit the bucket
    # within ~2s of the last metered body without stalling any response.
    _writer_thread = threading.Thread(
        target=_writer_loop, name="metering-writer", daemon=True)
    _writer_thread.start()


def _flush_on_exit():
    _stop_writer.set()
    if _writer_thread is not None:
        _writer_thread.join(timeout=20)  # the writer does one final flush


import atexit
atexit.register(_flush_on_exit)

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}
STRIP_RESP = HOP_BY_HOP | {
    "x-frame-options",          # would block iframing
    "content-security-policy",  # dropped entirely; we frame-allow nothing back
    "content-security-policy-report-only",  # upstream sites' Report-Only CSPs
                                        # (YouTube/Wikipedia) log noisy
                                        # violations for proxied URLs
    "content-length",           # we stream; length is re-derived by Flask/chunked
    # We rewrite HTML/CSS bodies, so upstream representation validators and
    # cache hints no longer describe what we send. Forwarding them causes
    # browsers/CDNs to serve stale, unrewritten copies (the Wikipedia 404s).
    "content-encoding", "etag", "age", "expires", "cache-control", "vary",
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
        rec.setdefault("bytes", 0)
        rec.setdefault("all_time", 0)
        if rec.get("week_start", ws) < ws:
            rec["bytes"] = 0
            rec["week_start"] = ws
        return dict(rec), ws


def _add_bytes(sid, n):
    global _dirty
    if n is None or n <= 0:
        return
    ws = monday_start()
    with _lock:
        rec = _store.setdefault(sid, {"bytes": 0, "all_time": 0, "week_start": ws})
        rec.setdefault("bytes", 0)
        rec.setdefault("all_time", 0)
        if rec.get("week_start", ws) < ws:
            rec["bytes"] = 0
            rec["week_start"] = ws
        rec["bytes"] += n
        rec["all_time"] += n
        _dirty = True
    # The background writer flushes dirty counters within SAVE_MIN_INTERVAL.


def _client_ip():
    """Best-effort client IP behind Cloudflare / Render / any reverse proxy."""
    cf = request.headers.get("CF-Connecting-IP")
    if cf:
        return cf.strip()
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or ""


def client_key():
    """Stable per-client metering key: sha256(ip | user-agent).

    Must not depend on cookies: the Portable client fetches usage with
    `credentials: 'omit'` and runs proxied pages in a third-party iframe where
    SameSite cookies are dropped. IP + UA is present on both request types.
    """
    seed = _client_ip() + "|" + request.headers.get("User-Agent", "")
    return "u:" + hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:32]


def _usage_payload(sid=None):
    sid = sid or client_key()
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


def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


def b64url_encode(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


_HTML_URL_ATTR = re.compile(
    rb'(?P<k>\b(?:src|href|action|formaction|poster|data)\s*=\s*)'
    rb'(?P<q>["\'])(?P<v>(?:https?://|/)[^"\']+)(?P=q)',
    re.IGNORECASE,
)


def _proxy_ref(value, origin, token):
    """Map an absolute or root-relative URL in HTML back into the proxy namespace."""
    try:
        prefix = f"/psilocyber/m/{token}/{b64url_encode(origin)}"
        if value.startswith(prefix):
            return value  # already proxied
        if value.startswith("//"):
            u = urllib.parse.urlparse("https:" + value)
            if u.scheme not in ("http", "https"):
                return value
            new_origin = urllib.parse.urlunparse((u.scheme, u.netloc, "", "", "", ""))
            path = u.path or "/"
        elif value.startswith("/"):
            new_origin = origin
            path = value
        else:
            u = urllib.parse.urlparse(value)
            if u.scheme not in ("http", "https"):
                return value
            # Third-party absolute URLs would create a fresh proxy target.
            if u.scheme + "://" + u.netloc != origin:
                return value
            new_origin = origin
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
            if u.fragment:
                path += "#" + u.fragment
        return f"/psilocyber/m/{token}/{b64url_encode(new_origin)}{path}"
    except Exception:
        return value


def rewrite_html_urls(body, origin, token):
    """Rewrite same-origin absolute refs in proxied HTML to proxy paths.

    This keeps nested frames/assets (e.g. TikTok's embed iframes) mediated by
    the backend instead of making direct connections from the browser.
    """
    def sub(m):
        k, q, v = m.group("k"), m.group("q"), m.group("v")
        try:
            new = _proxy_ref(v.decode("utf-8", "replace"), origin, token)
        except Exception:
            return m.group(0)
        return k + q + new.encode("utf-8") + q
    return _HTML_URL_ATTR.sub(sub, body)


_CSS_URL = re.compile(
    rb'(?P<k>(?:\burl\(\s*|@import\s+))(?P<q>["\']?)(?P<v>(?:https?://|/)[^"\')]+)(?P=q)',
    re.IGNORECASE,
)


def rewrite_css_urls(body, origin, token):
    """Rewrite absolute/root-relative url() and @import refs in proxied CSS.

    CSS URL resolution happens in the browser's style engine, so the JS shim
    cannot intercept it. Wikipedia's ResourceLoader stylesheets use
    url(/static/...) and import /w/load.php?... — without this they resolve
    against the proxy host and 404.
    """
    def sub(m):
        k, q, v = m.group("k"), m.group("q"), m.group("v")
        try:
            new = _proxy_ref(v.decode("utf-8", "replace"), origin, token)
        except Exception:
            return m.group(0)
        return k + q + new.encode("utf-8") + q
    return _CSS_URL.sub(sub, body)


_SHIM_TEMPLATE = r"""<script>
(function(){
  var cfg = window.__PSILO_PROXY__ = {
    prefix: %(prefix)s, upstream: %(upstream)s, b64: %(b64)s
  };
  function b64url(s){
    var bytes = new TextEncoder().encode(s), bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  function proxify(raw){
    if (!raw) return raw;
    var u = String(raw);
    if (u.charAt(0) === '#' || /^(?:data|blob|javascript|mailto|tel):/i.test(u)) return u;
    if (u.indexOf(cfg.prefix) === 0) return u;   // already proxied
    try {
      var p = new URL(u, cfg.upstream);
      if (!/^https?:$/i.test(p.protocol)) return u;
      // Use THIS url's origin (not the page's origin) so cross-origin assets
      // are proxied to the right upstream host.
      return cfg.prefix + '/' + b64url(p.origin) + p.pathname + p.search + p.hash;
    } catch(e) { return u; }
  }
  // Real URLs generated by page scripts at runtime (ResourceLoader, etc.).
  var URL_ATTR = /^(?:src|href|action|formaction|poster|data|srcset)$/i;
  var setAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(n, v){
    if (URL_ATTR.test(n)) v = proxify(v);
    return setAttr.call(this, n, v);
  };
  // Direct property assignment: el.src = '/w/load.php?...' bypasses
  // setAttribute entirely, and is how MediaWiki's loader works.
  [['HTMLScriptElement','src'],['HTMLLinkElement','href'],
   ['HTMLImageElement','src'],['HTMLIFrameElement','src'],
   ['HTMLFormElement','action'],['HTMLAnchorElement','href'],
   ['HTMLElement','srcset']].forEach(function(pair){
    var proto = window[pair[0]] && window[pair[0]].prototype;
    if (!proto) return;
    var d = Object.getOwnPropertyDescriptor(proto, pair[1]);
    if (!d || !d.set) return;
    Object.defineProperty(proto, pair[1], {
      configurable: true, enumerable: d.enumerable,
      get: d.get,
      set: function(v){ return d.set.call(this, proxify(v)); }
    });
  });
  // innerHTML / document.write markup: rewrite URL attributes in the string.
  var write0 = document.write.bind(document);
  document.write = function(html){ return write0(proxifyMarkup(String(html))); };
  function proxifyMarkup(html){
    return html.replace(/\b(src|href|action|formaction|poster|data)\s*=\s*(["'])(.*?)\2/gi,
      function(m, k, q, v){ return k + '=' + q + proxify(v) + q; });
  }
  var ih = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  if (ih && ih.set) {
    Object.defineProperty(Element.prototype, 'innerHTML', {
      configurable: true, enumerable: ih.enumerable, get: ih.get,
      set: function(v){ return ih.set.call(this, proxifyMarkup(String(v))); }
    });
  }
  var fetch0 = window.fetch;
  window.fetch = function(input, init){
    if (typeof input === 'string') input = proxify(input);
    else if (input && typeof input.url === 'string') input = proxify(input.url);
    return fetch0.call(this, input, init);
  };
  var open0 = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(m, u){
    arguments[1] = proxify(u);
    return open0.apply(this, arguments);
  };
  var ps = history.pushState, rs = history.replaceState;
  history.pushState = function(s, t, u){ if (u) arguments[2] = proxify(u); return ps.apply(history, arguments); };
  history.replaceState = function(s, t, u){ if (u) arguments[2] = proxify(u); return rs.apply(history, arguments); };
  window.__psiloProxify = proxify;
})();
</script>"""


def inject_shim(body, origin, token):
    """Inject a small runtime URL-rewriting shim into proxied HTML.

    The server-side rewrite only covers static markup; sites like Wikipedia
    generate resource URLs in JavaScript at runtime (/w/load.php?...), which
    otherwise escape the proxy and 404 on the proxy host.
    """
    prefix = f"/psilocyber/m/{token}"
    shim = (_SHIM_TEMPLATE % {
        "prefix": json.dumps(prefix),
        "upstream": json.dumps(origin),
        "b64": json.dumps(b64url_encode(origin)),
    }).encode("utf-8")
    lower = body.lower()
    for marker in (b"<head", b"<html", b"<!doctype"):
        pos = lower.find(marker)
        if pos >= 0:
            end = body.find(b">", pos)
            if end >= 0:
                return body[:end + 1] + shim + body[end + 1:]
    return shim + body


@app.get("/health")
def health():
    resp = jsonify(status="ok", build=BUILD_FINGERPRINT)
    resp.headers["X-Psilocyber-Build"] = BUILD_FINGERPRINT
    return resp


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


def _rewrite_location(loc, origin, token):
    """Map an upstream redirect target back into the proxy namespace.

    Fail closed: an unmappable Location must never be echoed to the browser,
    or a malicious upstream can send the client to an arbitrary origin.
    """
    try:
        absolute = urllib.parse.urljoin(origin + "/", loc)
        p = urllib.parse.urlparse(absolute)
        if p.scheme not in ("http", "https") or p.username or p.password:
            return "/"
        if _check_target(p):
            return "/"
        new_origin = urllib.parse.urlunparse((p.scheme, p.netloc, "", "", "", ""))
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        return f"/psilocyber/m/{token}/{b64url_encode(new_origin)}{path}"
    except Exception:
        return "/"


@app.route("/psilocyber/m/<token>/<b64origin>/<path:subpath>",
           methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
@app.route("/psilocyber/m/<token>/<b64origin>",
           methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
@app.route("/psilocyber/m/<token>/<b64origin>/",
           methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def proxy(token, b64origin, subpath=""):
    if PROXY_TOKEN and not secrets.compare_digest(token, PROXY_TOKEN):
        return _cors(jsonify(error="not found")), 404
    if request.method == "OPTIONS":
        # Answer preflights (and plain OPTIONS) here: forwarding them upstream
        # let origins reply 405, which fails the browser's CORS preflight and
        # blocked cross-origin fetches through the proxy.
        return _cors(Response(status=204))

    try:
        origin = b64url_decode(b64origin).rstrip("/")
    except Exception:
        return _cors(jsonify(error="bad origin")), 400
    p = urllib.parse.urlparse(origin)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password or p.path not in ("", "/"):
        return _cors(jsonify(error="bad origin")), 400
    blocked = _check_target(p)
    if blocked:
        return _cors(jsonify(error=blocked)), 403

    # Same key the usage endpoint computes, so quota reads and writes agree.
    sid = client_key()
    usage = _usage_payload(sid)
    if usage["remaining"] <= 0:
        return _cors(jsonify(error="bandwidth limit reached", **usage)), 429

    target = origin + "/" + subpath
    if request.query_string:
        target += "?" + request.query_string.decode("utf-8", "surrogateescape")

    headers = {k: v for k, v in request.headers.items()
               if k.lower() in FORWARD_REQ_HEADERS}
    # Ask the upstream for plain text: rewriting compressed bytes is what made
    # the injected shim land outside the gzip member and break every site.
    headers["Accept-Encoding"] = "identity"
    body = request.get_data() if request.method not in ("GET", "HEAD") else None
    req = urllib.request.Request(target, data=body, headers=headers, method=request.method)
    opener = urllib.request.build_opener(_NoRedirect)

    try:
        upstream = opener.open(req, timeout=60)
    except urllib.error.HTTPError as e:   # 4xx/5xx and (with NoRedirect) 3xx
        upstream = e
    except Exception as e:
        return _cors(jsonify(error=f"upstream error: {e}")), 502

    status = upstream.status if hasattr(upstream, "status") else upstream.getcode()
    resp_headers = []
    for k, v in upstream.headers.items():
        lk = k.lower()
        if lk in STRIP_RESP:
            continue
        if lk == "location":
            v = _rewrite_location(v, origin, token)
        resp_headers.append((k, v))

    is_html = (upstream.headers.get("Content-Type") or "").lower().startswith("text/html")
    is_css = (upstream.headers.get("Content-Type") or "").lower().startswith("text/css")

    def gen():
        total = 0
        buf = [] if (is_html or is_css) else None
        try:
            while True:
                chunk = upstream.read(8192)
                if not chunk:
                    break
                total += len(chunk)
                if is_html or is_css:
                    buf.append(chunk)
                else:
                    yield chunk
            if is_html or is_css:
                body = b"".join(buf)
                if is_html:
                    body = rewrite_html_urls(body, origin, token)
                    body = inject_shim(body, origin, token)
                else:
                    body = rewrite_css_urls(body, origin, token)
                total = len(body)
                yield body
        finally:
            upstream.close()
            # Count once per response (index count, not cumulative), after the
            # body is done, so a long stream does not thrash the store lock.
            _add_bytes(sid, total)

    resp = Response(gen(), status=status, headers=resp_headers)
    resp.headers["Content-Security-Policy"] = "frame-ancestors *"
    resp.headers["X-Psilocyber-Build"] = BUILD_FINGERPRINT
    return _cors(resp)


@app.errorhandler(404)
def not_found(_):
    return _cors(jsonify(error="not found")), 404


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "8000")))
