"""The registration auditor's LLM, served from the Dark Factory model gateway.

The proxy's auditor speaks Ollama (POST /api/generate, GET /api/tags). The lab
has no open Ollama: model calls go through df-llm-proxy with a client
certificate (mTLS) and a live task lease (X-Df-Lease), as the harness agent
`mcp-auditor`. This shim holds that lease and translates. Without a lease it
answers 503, the auditor reports llm_unavailable, and with
REQUIRE_LLM_AUDIT=true registration fails closed.

Lease and certificate keepers follow deutsch-taeglich's leases.py. Nothing here
logs a token or a prompt.
"""
from __future__ import annotations

import json
import os
import signal
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

GATEWAY = os.environ.get("SHIM_GATEWAY_URL", "https://10.77.30.10").rstrip("/")
AGENT = os.environ.get("SHIM_AGENT", "mcp-auditor")
MODEL = os.environ.get("SHIM_MODEL", "qwen38-nvfp4")
MAX_TOKENS = int(os.environ.get("SHIM_MAX_TOKENS", "1024"))
PKI = Path(os.environ.get("SHIM_PKI_DIR", "/pki"))          # ca.pem cert.pem key.pem (installed)
STATE = Path(os.environ.get("SHIM_STATE_DIR", "/state"))    # renewed cert, writable
MAX_BODY = 256 * 1024
HEARTBEAT_S, RETRY_S, MAX_MISSES = 20, 15, 3
DEAD_LEASE = ("terminal", "revoked", "expired", "superseded", "not active",
              "unknown lease", "stale", "not the lease")

_lock = threading.Lock()
_lease = ""   # current X-Df-Lease token; "" when none is held


def _cert() -> str:
    """The renewed certificate unless re-provisioning installed a newer one."""
    installed, renewed = PKI / "cert.pem", STATE / "cert.pem"
    try:
        if renewed.stat().st_mtime > installed.stat().st_mtime:
            return str(renewed)
    except OSError:
        pass
    return str(installed)


def _ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(PKI / "ca.pem"))
    ctx.check_hostname = False   # identity is a SPIFFE URI SAN; the chain is still verified
    ctx.load_cert_chain(_cert(), str(PKI / "key.pem"))
    return ctx


def _post(path: str, body: dict, lease: str = "", timeout: float = 20) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if lease:
        headers["X-Df-Lease"] = lease
    req = urllib.request.Request(GATEWAY + path, data=json.dumps(body).encode(),
                                 headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=_ctx()))
    try:
        with opener.open(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        text = exc.read(2000).decode("utf-8", "replace")
        try:
            text = str(json.loads(text).get("error") or text)
        except (ValueError, AttributeError):
            pass
        raise RuntimeError(f"HTTP {exc.code} {text[:200]}") from None
    doc = json.loads(raw) if raw else {}
    return status, doc if isinstance(doc, dict) else {}


def _fields(doc: dict) -> tuple[str, str, int]:
    claims, lease = doc.get("claims"), doc.get("lease")
    if not isinstance(claims, dict) or not isinstance(lease, str):
        return "", "", 0
    return lease, str(claims.get("jti") or ""), int(claims.get("exp") or 0)


def _set_lease(token: str) -> None:
    global _lease
    with _lock:
        _lease = token


def _hold(instance: str) -> None:
    status, doc = _post(f"/v1/agents/{urllib.parse.quote(AGENT, safe='')}/claim",
                        {"instance_id": instance})
    if status == 204:
        print("[lease] nothing to claim: no standing task for this agent", flush=True)
        return
    lease, jti, exp = _fields(doc)
    if not lease or not jti:
        return
    _set_lease(lease)
    print(f"[lease] claimed {jti[:12]}", flush=True)
    misses = 0
    while True:
        time.sleep(HEARTBEAT_S if misses == 0 else RETRY_S)
        try:
            _post(f"/v1/leases/{urllib.parse.quote(jti, safe='')}/heartbeat", {}, lease)
        except (OSError, RuntimeError, ValueError) as exc:
            misses += 1
            if any(w in str(exc) for w in DEAD_LEASE) or misses >= MAX_MISSES:
                print(f"[lease] heartbeat failed ({type(exc).__name__}); claiming again", flush=True)
                return
            continue
        misses = 0
        if exp - int(time.time()) < 240:
            _, renewed = _post("/v1/leases/renew", {}, lease)
            lease, jti, exp = _fields(renewed)
            if not lease or not jti:
                return
            _set_lease(lease)


def _keep_lease() -> None:
    instance = f"{AGENT}-{uuid.uuid4().hex}"
    while True:
        try:
            _hold(instance)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[lease] {type(exc).__name__}: {str(exc)[:200]}", flush=True)
        _set_lease("")
        time.sleep(RETRY_S)


def _keep_cert() -> None:
    """Renew at half the lifetime through POST /v1/identity/renew (same key)."""
    renewed, dates = STATE / "cert.pem", STATE / "cert.json"
    time.sleep(30)
    while True:
        wait = 3600
        try:
            d = json.loads(dates.read_text()) if _cert() == str(renewed) else {}
            due = not d or time.time() >= d["not_before"] + (d["not_after"] - d["not_before"]) / 2
        except (OSError, ValueError, KeyError):
            due = True
        if due:
            try:
                _, doc = _post("/v1/identity/renew", {})
                pem, nb, na = doc.get("cert"), doc.get("not_before"), doc.get("not_after")
                if not isinstance(pem, str) or not isinstance(nb, int) or not isinstance(na, int):
                    raise RuntimeError("no certificate in the renewal answer")
                cand = STATE / "cert.candidate"
                cand.write_text(pem)
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(str(cand), str(PKI / "key.pem"))
                cand.replace(renewed)
                dates.write_text(json.dumps({"not_before": nb, "not_after": na}))
                print(f"[cert] renewed until {time.strftime('%Y-%m-%d', time.gmtime(na))}", flush=True)
            except (OSError, RuntimeError, ValueError, ssl.SSLError) as exc:
                print(f"[cert] renewal failed: {type(exc).__name__}: {str(exc)[:200]}", flush=True)
                wait = 600
        time.sleep(wait)


def _json_object(text: str) -> str:
    """The first balanced JSON object in the model output (models wrap it in prose or fences)."""
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            c = text[i]
            if in_str:
                esc, in_str = (False, in_str) if esc else (c == "\\", c != '"')
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        json.loads(text[start:i + 1])
                        return text[start:i + 1]
                    except ValueError:
                        break
        start = text.find("{", start + 1)
    raise ValueError("model returned no JSON object")


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, doc: dict) -> None:
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/api/tags":
            if _lease:
                self._send(200, {"models": [{"name": MODEL, "model": MODEL}]})
            else:
                self._send(503, {"error": "no task lease"})
        elif self.path == "/healthz":
            self._send(200, {"ok": True, "lease": bool(_lease)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/api/generate":
            return self._send(404, {"error": "not found"})
        lease = _lease
        if not lease:
            return self._send(503, {"error": "no task lease"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send(413, {"error": "too large"})
            req = json.loads(self.rfile.read(n))
            prompt = req["prompt"]
            want_json = req.get("format") == "json"
            messages = [{"role": "user", "content": prompt}]
            if want_json:
                messages.insert(0, {"role": "system", "content": "Answer with one JSON object only."})
            _, doc = _post("/v1/chat/completions",
                           {"model": MODEL, "messages": messages, "temperature": 0,
                            "max_tokens": MAX_TOKENS, "stream": False}, lease, timeout=170)
            text = doc["choices"][0]["message"]["content"]
            if want_json:
                text = _json_object(text)
        except (KeyError, IndexError, TypeError, ValueError, OSError, RuntimeError) as exc:
            print(f"[generate] failed: {type(exc).__name__}: {str(exc)[:200]}", flush=True)
            return self._send(502, {"error": type(exc).__name__})
        self._send(200, {"model": MODEL, "response": text, "done": True})

    def log_message(self, *_: object) -> None:   # no request lines: paths only, but keep it quiet
        pass


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))   # PID 1 ignores it by default
    threading.Thread(target=_keep_lease, daemon=True).start()
    threading.Thread(target=_keep_cert, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 11434), Handler).serve_forever()
