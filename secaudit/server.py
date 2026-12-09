"""Panel gráfico local.

Seguridad del propio panel:
* Escucha sólo en 127.0.0.1 (nunca en la red).
* Token aleatorio de 256 bits por sesión: la URL lo lleva una sola vez; luego viaja en cookie HttpOnly
  SameSite=Strict y en la cabecera X-SA-Token de cada llamada a la API.
* Comprobación de la cabecera Host (anti DNS-rebinding) y de Origin en peticiones POST (anti CSRF).
* Sin servir archivos del disco, sin ejecutar comandos arbitrarios: sólo opciones validadas del escaneo.
* CSP estricta, sin marcos, sin caché, sin referrer.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import engine, report, store
from .modules import network, web

MAX_BODY = 16_384


class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = False
        self.done = False
        self.error = ""
        self.log: list[str] = []
        self.report: dict | None = None

    def snapshot(self) -> dict:
        with self.lock:
            return {"running": self.running, "done": self.done, "error": self.error, "log": list(self.log[-400:])}


def options_from(body: dict) -> engine.Options:
    """Valida y convierte la petición del panel en opciones de escaneo (lista blanca de campos)."""
    def text(k: str, n: int = 300) -> str:
        v = body.get(k, "")
        if not isinstance(v, str) or len(v) > n:
            raise ValueError(f"Campo inválido: {k}")
        return v.strip()

    o = engine.Options(system=body.get("system") is True, network=body.get("network") is True,
                       android=body.get("android") is True, offline=body.get("offline") is True)
    if text("web"):
        o.web = web.normalize(text("web"))
    if text("code", 1000):
        p = Path(text("code", 1000)).expanduser()
        if not p.is_dir():
            raise ValueError("La carpeta del proyecto no existe")
        o.code = str(p.resolve())
    if text("scan"):
        o.scan = network.validate_host(text("scan"))
        if text("ports"):
            o.ports = network.parse_ports(text("ports"))
            if len(o.ports) > 10000:
                raise ValueError("Máximo 10 000 puertos por escaneo")
    return o


def make_handler(token: str, port_ref: list[int], state: State):
    class H(BaseHTTPRequestHandler):
        server_version = "SecAudit"
        sys_version = ""

        def log_message(self, *a):  # silencioso
            pass

        # -------------------------------------------------- utilidades
        def _hdrs(self, ctype: str, extra: dict | None = None) -> None:
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            for k, v in (extra or {}).items():
                self.send_header(k, v)

        def _json(self, code: int, obj) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self._hdrs("application/json; charset=utf-8", {"Content-Length": str(len(data))})
            self.end_headers()
            self.wfile.write(data)

        def _host_ok(self) -> bool:
            port = port_ref[0]
            return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _authed(self) -> bool:
            sent = self.headers.get("X-SA-Token", "")
            return bool(sent) and hmac.compare_digest(sent, token)

        def _cookie_ok(self) -> bool:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return "sa" in c and hmac.compare_digest(c["sa"].value, token)

        # -------------------------------------------------- GET
        def do_GET(self) -> None:
            if not self._host_ok():
                return self._json(421, {"error": "Host no permitido"})
            u = urlparse(self.path)
            if u.path == "/":
                q = parse_qs(u.query).get("t", [""])[0]
                if q and hmac.compare_digest(q, token):
                    # Cambia el token de la URL por una cookie y limpia la barra de direcciones.
                    self.send_response(303)
                    self._hdrs("text/plain", {"Location": "/app",
                                              "Set-Cookie": f"sa={token}; HttpOnly; SameSite=Strict; Path=/"})
                    self.end_headers()
                    return
                return self._json(403, {"error": "Abre la dirección completa que muestra SecAudit al iniciar"})
            if u.path == "/app":
                if not self._cookie_ok():
                    return self._json(403, {"error": "Sesión no válida: abre la dirección que muestra SecAudit"})
                page = report.render(state.report, live=True, token=token).encode("utf-8")
                csp = next(l for l in page.decode().splitlines() if "Content-Security-Policy" in l)
                csp = csp.split('content="', 1)[1].rsplit('"', 1)[0] + "; frame-ancestors 'none'"
                self.send_response(200)
                self._hdrs("text/html; charset=utf-8", {"Content-Length": str(len(page)), "Content-Security-Policy": csp})
                self.end_headers()
                self.wfile.write(page)
                return
            if u.path.startswith("/api/"):
                if not self._authed():
                    return self._json(403, {"error": "Token inválido"})
                if u.path == "/api/status":
                    return self._json(200, state.snapshot())
                if u.path == "/api/report":
                    return self._json(200, {"report": state.report})
            self._json(404, {"error": "No encontrado"})

        # -------------------------------------------------- POST
        def do_POST(self) -> None:
            if not self._host_ok():
                return self._json(421, {"error": "Host no permitido"})
            origin = self.headers.get("Origin")
            if origin and origin not in (f"http://127.0.0.1:{port_ref[0]}", f"http://localhost:{port_ref[0]}"):
                return self._json(403, {"error": "Origen no permitido"})
            if not self._authed():
                return self._json(403, {"error": "Token inválido"})
            if urlparse(self.path).path != "/api/scan":
                return self._json(404, {"error": "No encontrado"})
            if "application/json" not in self.headers.get("Content-Type", ""):
                return self._json(415, {"error": "Se espera JSON"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 0 < n <= MAX_BODY:
                    raise ValueError("Petición demasiado grande")
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict):
                    raise ValueError("Formato inválido")
                opts = options_from(body)
            except (ValueError, json.JSONDecodeError) as e:
                return self._json(400, {"error": str(e)})
            with state.lock:
                if state.running:
                    return self._json(409, {"error": "Ya hay un escaneo en curso"})
                state.running, state.done, state.error, state.log = True, False, "", []

            def work() -> None:
                def progress(msg: str) -> None:
                    with state.lock:
                        state.log.append(msg)
                try:
                    r = engine.scan(opts, progress)
                    rep = r.to_dict()
                    with state.lock:
                        state.report = rep
                except Exception as e:  # noqa: BLE001
                    with state.lock:
                        state.error = f"{type(e).__name__}: {e}"
                        state.log.append(f"✗ {state.error}")
                finally:
                    with state.lock:
                        state.running, state.done = False, True

            threading.Thread(target=work, daemon=True).start()
            self._json(202, {"ok": True})

    return H


def serve(port: int = 0, open_browser: bool = True) -> None:
    token = secrets.token_urlsafe(32)
    state = State()
    last = store.load_all(limit=1)
    if last:
        state.report = last[-1]
        state.report.setdefault("history", [{"started": h["started"], "score": h["score"], "counts": h["counts"]}
                                            for h in store.load_all(last[-1]["target"])])
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(token, port_ref, state))
    port_ref[0] = httpd.server_address[1]
    url = f"http://127.0.0.1:{port_ref[0]}/?t={token}"
    print(f"\n  SecAudit por .lucxifvr_ — panel en {url}\n  (sólo accesible desde este equipo · Ctrl+C para salir)\n", flush=True)
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrando SecAudit.")
    finally:
        httpd.server_close()
