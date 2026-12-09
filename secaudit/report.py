# secaudit: ignore-file
"""Salidas: consola, JSON, HTML interactivo (misma interfaz que el panel), SARIF y scripts de remediación."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from . import __version__
from .core import SEVERITIES, Report

ANSI = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[90m", "PASS": "\033[32m"}
UI = Path(__file__).with_name("ui.html")


# ------------------------------------------------------------------ consola
def console(r: Report, show_pass: bool = False) -> None:
    color = sys.stdout.isatty()
    d = r.to_dict()
    z = "\033[0m" if color else ""
    print(f"\n== SecAudit {__version__} por .lucxifvr_ — {d['target']} — {d['host']} ==")
    for f in d["findings"]:
        if f["severity"] in ("PASS", "INFO") and not show_pass:
            continue
        c = ANSI[f["severity"]] if color else ""
        new = " [NUEVO]" if f["id"] in d.get("diff", {}).get("new", []) else ""
        print(f"{c}[{f['severity']:<8}]{z} {f['module']:<8} {f['check']}: {f['detail']}{new}")
        if f["remediation"]:
            print(f"{'':20}↳ {f['remediation']}")
    for p in d.get("attack_paths", []):
        c = ANSI[p["severity"]] if color else ""
        print(f"\n{c}⚠ RUTA DE ATAQUE: {p['title']}{z}\n   " + " → ".join(s["check"] for s in p["steps"]) + f" ⇒ {p['impact']}\n   Romper la cadena: {p['break']}")
    cnt = "  ".join(f"{k}:{v}" for k, v in d["counts"].items())
    diff = d.get("diff") or {}
    trend = f"  ({'+' if diff['delta'] >= 0 else ''}{diff['delta']} vs. anterior; {len(diff['new'])} nuevos, {len(diff['resolved'])} resueltos)" if diff.get("delta") is not None else ""
    print(f"\nPuntuación: {d['score']}/100 (grado {d['grade']}){trend}\n{cnt}")
    if d["suppressed"]:
        print(f"{len(d['suppressed'])} hallazgos ocultos por excepciones aceptadas")
    for e in d["errors"]:
        print(f"! {e}")


# ------------------------------------------------------------------ JSON
def to_json(r: Report, path: str) -> None:
    Path(path).write_text(json.dumps(r.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")


# ------------------------------------------------------------------ HTML
def _embed(obj) -> str:
    # Escapa "<" para que ningún dato (p. ej. "</script>") pueda cerrar el bloque JSON.
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _script_hash(page: str) -> str:
    m = re.search(r"<script>(.*?)</script>", page, re.S)
    return "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode() + "'"


def render(report: dict | None, live: bool = False, token: str = "") -> str:
    tpl = UI.read_text(encoding="utf-8")
    page = tpl.replace("__DATA__", _embed({"live": live, "version": __version__, "report": report}), 1)
    connect = "'self'" if live else "'none'"
    csp = (f"default-src 'none'; script-src {_script_hash(page)}; style-src 'unsafe-inline'; img-src data:; "
           f"connect-src {connect}; base-uri 'none'; form-action 'none'")
    return page.replace("__CSP__", csp, 1).replace("__TOKEN__", token, 1).replace("__LOGO__", _logo(), 1)


def _logo() -> str:
    p = UI.with_name("logo.png")
    return "data:image/png;base64," + base64.b64encode(p.read_bytes()).decode() if p.is_file() else ""


def to_html(r: Report, path: str) -> None:
    Path(path).write_text(render(r.to_dict()), encoding="utf-8")


# ------------------------------------------------------------------ SARIF 2.1.0 (GitHub Code Scanning, Azure DevOps…)
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "none"}


def to_sarif(r: Report, path: str) -> None:
    rules, results = {}, []
    for f in r.sorted_findings():
        if not f.failing:
            continue
        rid = re.sub(r"[^A-Za-z0-9]+", "-", f"{f.module}-{f.check}").strip("-").lower()[:80]
        rules.setdefault(rid, {"id": rid, "name": f.check, "shortDescription": {"text": f.check},
                               "help": {"text": f.remediation or f.check},
                               "properties": {"tags": f.tags, "security-severity": {"CRITICAL": "9.5", "HIGH": "7.5", "MEDIUM": "5.0", "LOW": "2.0"}[f.severity]}})
        res = {"ruleId": rid, "level": SARIF_LEVEL[f.severity], "message": {"text": f"{f.check}: {f.detail}"},
               "partialFingerprints": {"secauditId": f.id}}
        m = re.match(r"^(.+?):(\d+)$", f.detail)
        if f.module == "code" and m:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": m.group(1).replace("\\", "/")},
                                                      "region": {"startLine": int(m.group(2))}}}]
        results.append(res)
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "SecAudit", "version": __version__, "organization": ".lucxifvr_",
                                           "informationUri": "https://github.com/lucxifvr-dev/secaudit",
                                           "rules": list(rules.values())}}, "results": results}]}
    Path(path).write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")


def fix_script(r: Report, path: str) -> list[str]:
    scripts = r.extra.get("fix_scripts") or {}
    written = []
    p = Path(path)
    for plat, text in scripts.items():
        out = p if len(scripts) == 1 else p.with_name(f"{p.stem}-{plat}{p.suffix}")
        out.write_text(text, encoding="utf-8-sig" if plat == "windows" else "utf-8", newline="")
        written.append(str(out))
    return written


__all__ = ["console", "to_json", "to_html", "to_sarif", "fix_script", "render", "SEVERITIES"]
