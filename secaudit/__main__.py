"""CLI de SecAudit.

Sin argumentos abre el panel gráfico en el navegador.

Ejemplos:
  python -m secaudit                                   # panel gráfico
  python -m secaudit system                            # cumplimiento del SO local
  python -m secaudit network --scan 192.168.1.10 --ports 1-1024
  python -m secaudit web https://ejemplo.com
  python -m secaudit android
  python -m secaudit code ./proyecto --sarif r.sarif --fail-on HIGH
  python -m secaudit all --web ejemplo.com --code . --html informe.html --fix-script arreglar.ps1
"""
from __future__ import annotations

import argparse
import io
import sys

from . import __version__, engine, report
from .core import SEVERITIES
from .modules import network


def _utf8() -> None:
    # Las consolas de Windows con cp1252 no pueden imprimir ✓ → ⚠: forzar UTF-8 evita UnicodeEncodeError.
    for name in ("stdout", "stderr"):
        s = getattr(sys, name)
        if isinstance(s, io.TextIOWrapper) and (s.encoding or "").lower() not in ("utf-8", "utf8"):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="secaudit", description="Auditoría de seguridad unificada: sistema, red, web, Android y código.")
    ap.add_argument("--version", action="version", version=f"SecAudit {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    g = sub.add_parser("gui", help="Panel gráfico en el navegador (por defecto)")
    g.add_argument("--port", type=int, default=0, help="Puerto local (por defecto, uno libre al azar)")
    g.add_argument("--no-browser", action="store_true", help="No abrir el navegador automáticamente")

    def out(p):
        p.add_argument("--html", help="Guardar informe HTML interactivo")
        p.add_argument("--json", help="Guardar informe JSON")
        p.add_argument("--sarif", help="Guardar SARIF 2.1.0 (GitHub Code Scanning)")
        p.add_argument("--fix-script", help="Guardar script de remediación revisable (.ps1 / .sh)")
        p.add_argument("--ignore", help="Archivo de excepciones (por defecto .secaudit-ignore.json)")
        p.add_argument("--no-history", action="store_true", help="No guardar este escaneo en el historial")
        p.add_argument("--all-results", action="store_true", help="Mostrar también controles correctos e informativos")
        p.add_argument("--fail-on", choices=SEVERITIES[:4], help="Salir con código 1 si hay hallazgos de esta severidad o mayor (CI/CD)")
        return p

    out(sub.add_parser("system", help="Cumplimiento del sistema operativo local"))
    p = out(sub.add_parser("network", help="Puertos en escucha y escaneo TCP"))
    p.add_argument("--scan", help="Host a escanear (sólo equipos propios o autorizados)")
    p.add_argument("--ports", help="Ej: 22,80,443 o 1-1024")
    p = out(sub.add_parser("web", help="Postura web pasiva"))
    p.add_argument("url")
    p = out(sub.add_parser("android", help="Dispositivo Android vía ADB (sin root)"))
    p.add_argument("--serial")
    p = out(sub.add_parser("code", help="SAST, secretos, dependencias (OSV) y permisos"))
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--offline", action="store_true", help="No consultar OSV.dev")
    p = out(sub.add_parser("all", help="Varios módulos a la vez"))
    p.add_argument("--web", help="URL a auditar")
    p.add_argument("--code", help="Ruta de proyecto")
    p.add_argument("--scan", help="Host a escanear")
    p.add_argument("--ports")
    p.add_argument("--android", action="store_true", help="Incluir dispositivo Android")
    p.add_argument("--serial")
    p.add_argument("--offline", action="store_true")
    return ap


def options(a: argparse.Namespace) -> engine.Options:
    c = a.cmd
    o = engine.Options(history=not a.no_history, ignore=a.ignore, offline=getattr(a, "offline", False),
                       serial=getattr(a, "serial", None))
    o.system = c in ("system", "all")
    o.network = c in ("network", "all")
    o.scan = getattr(a, "scan", None)
    o.ports = network.parse_ports(a.ports) if getattr(a, "ports", None) else None
    o.web = a.url if c == "web" else (a.web if c == "all" else None)
    o.code = a.path if c == "code" else (a.code if c == "all" else None)
    o.android = c == "android" or (c == "all" and a.android)
    return o


def main(argv: list[str] | None = None) -> int:
    _utf8()
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.cmd in (None, "gui"):
        from .server import serve
        serve(port=getattr(a, "port", 0), open_browser=not getattr(a, "no_browser", False))
        return 0
    try:
        o = options(a)
    except ValueError as e:
        ap.error(str(e))
    r = engine.scan(o, lambda m: print(m, file=sys.stderr))
    report.console(r, a.all_results)
    for flag, fn in ((a.json, report.to_json), (a.html, report.to_html), (a.sarif, report.to_sarif)):
        if flag:
            fn(r, flag)
            print(f"Guardado: {flag}")
    if a.fix_script:
        files = report.fix_script(r, a.fix_script)
        print("Script de remediación: " + (", ".join(files) if files else "no hay arreglos automatizables"))
    if a.fail_on:
        lim = SEVERITIES.index(a.fail_on)
        if any(SEVERITIES.index(f.severity) <= lim for f in r.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
