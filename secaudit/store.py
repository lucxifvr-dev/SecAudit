"""Historial de escaneos, comparación entre ejecuciones y lista de excepciones aceptadas."""
from __future__ import annotations

import json
import os
import re
from datetime import date
from pathlib import Path

from .core import Finding, Report


def home() -> Path:
    base = Path(os.environ.get("SECAUDIT_HOME") or Path.home() / ".secaudit")
    (base / "history").mkdir(parents=True, exist_ok=True)
    return base


# ------------------------------------------------------------------ historial
def _key(target: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-")[:60] or "scan"


def save(report: Report) -> Path:
    d = report.to_dict()
    d.pop("history", None)   # evita que cada archivo contenga todo el historial anterior
    name = f"{d['started'].replace(':', '')[:15]}_{_key(report.target)}.json"
    p = home() / "history" / name
    p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
    try:
        p.chmod(0o600)
    except OSError:
        pass
    return p


def load_all(target: str | None = None, limit: int = 30) -> list[dict]:
    out = []
    for p in sorted((home() / "history").glob("*.json"), reverse=True):
        if target and not p.stem.endswith("_" + _key(target)):
            continue
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
        if len(out) >= limit:
            break
    return list(reversed(out))


def diff(prev: dict | None, current: Report) -> dict:
    """Compara dos escaneos por id de hallazgo (sólo hallazgos que fallan)."""
    if not prev:
        return {"previous": None, "new": [], "resolved": [], "delta": None}
    old = {f["id"]: f for f in prev.get("findings", []) if f["severity"] not in ("PASS", "INFO")}
    now = {f.id: f for f in current.findings if f.failing}
    modules_now = {f.module for f in current.findings}
    return {
        "previous": prev.get("started"),
        "new": sorted(set(now) - set(old)),
        # sólo se considera "resuelto" si el módulo se volvió a ejecutar
        "resolved": [{"id": i, "module": f["module"], "check": f["check"], "severity": f["severity"]}
                     for i, f in old.items() if i not in now and f["module"] in modules_now],
        "delta": current.score() - prev.get("score", 0),
    }


# ------------------------------------------------------------------ excepciones
def load_ignore(path: str | None) -> list[dict]:
    """Formato .secaudit-ignore.json:
    [{"id": "ab12cd34ef56", "reason": "Falso positivo", "expires": "2027-01-01"},
     {"check": "Escucha 8080.*", "reason": "Servidor de desarrollo"}]"""
    candidates = [Path(path)] if path else [Path.cwd() / ".secaudit-ignore.json", home() / "ignore.json"]
    for p in candidates:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise ValueError(f"{p}: se esperaba una lista")
            return data
    return []


def _valid_rules(rules: list, report: Report) -> list[dict]:
    """Descarta (con aviso) reglas mal formadas en vez de abortar todo el escaneo."""
    today, out = date.today(), []
    for i, r in enumerate(rules):
        try:
            if not isinstance(r, dict) or not (r.get("id") or r.get("check")):
                raise ValueError("falta 'id' o 'check'")
            exp = r.get("expires")
            if exp and date.fromisoformat(str(exp)) < today:
                continue   # una excepción vencida vuelve a mostrar el hallazgo
            rx = re.compile(r["check"]) if r.get("check") else None
            out.append({**r, "_rx": rx})
        except (ValueError, re.error, TypeError) as e:
            report.errors.append(f"Excepción #{i + 1} ignorada: {e}")
    return out


def apply_ignore(report: Report, rules: list[dict]) -> None:
    rules = _valid_rules(rules, report)
    keep: list[Finding] = []
    for f in report.findings:
        hit = None
        for r in rules:
            if r.get("id") == f.id or (r["_rx"] and r["_rx"].fullmatch(f.check)):
                hit = r
                break
        if hit and f.failing:
            report.suppressed.append({**f.to_dict(), "reason": hit.get("reason", ""), "expires": hit.get("expires")})
        else:
            keep.append(f)
    report.findings = keep
