"""Núcleo de SecAudit: hallazgos, severidades, informe y utilidades comunes."""
from __future__ import annotations

import hashlib
import platform
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"]
WEIGHTS = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2, "INFO": 0, "PASS": 0}
_LOC = re.compile(r"(:\d+)$")


@dataclass
class Finding:
    module: str
    check: str
    severity: str
    detail: str
    remediation: str = ""
    evidence: str = ""
    fix: str = ""                      # comando automatizable (se revisa antes de ejecutar)
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Severidad inválida: {self.severity}")

    @property
    def id(self) -> str:
        """Huella estable: mismo problema en el mismo lugar ⇒ mismo id entre escaneos.
        Se ignoran números de línea para que editar el archivo no cambie el id."""
        loc = _LOC.sub("", self.detail) if self.module == "code" else ""
        key = f"{self.module}|{self.check}|{loc}"
        return hashlib.sha256(key.encode()).hexdigest()[:12]

    @property
    def failing(self) -> bool:
        return self.severity not in ("PASS", "INFO")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        return d


@dataclass
class Report:
    target: str
    started: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    host: str = field(default_factory=lambda: f"{platform.node()} ({platform.system()} {platform.release()})")
    os: str = field(default_factory=lambda: platform.system().lower())
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration: float = 0.0
    extra: dict = field(default_factory=dict)   # rutas de ataque, cumplimiento, diff, historial, scripts

    def add(self, *findings: Finding) -> None:
        self.findings.extend(findings)

    def score(self) -> int:
        penalty = sum(WEIGHTS[f.severity] for f in self.findings)
        return round(100 * 100 / (100 + penalty))

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITIES.index(f.severity), f.module, f.check))

    def to_dict(self) -> dict:
        from . import __version__
        return {
            "tool": "SecAudit", "version": __version__, "author": ".lucxifvr_",
            "target": self.target, "started": self.started, "host": self.host, "os": self.os,
            "duration": round(self.duration, 1), "score": self.score(), "grade": grade(self.score()),
            "counts": self.counts(), "errors": self.errors, "suppressed": self.suppressed,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            **self.extra,
        }


def grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def run(cmd: list[str], timeout: int = 30) -> tuple[int, str]:
    """Ejecuta un comando local sin shell y devuelve (código, salida). Nunca lanza excepción."""
    if not shutil.which(cmd[0]):
        return 127, f"{cmd[0]} no encontrado"
    try:
        kw = {}
        if platform.system() == "Windows":
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW: sin ventanas emergentes en el panel
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError) as e:
        return 1, str(e)


def os_name() -> str:
    return platform.system().lower()  # windows | linux | darwin


def sh_quote(s: str) -> str:
    """Comillas seguras para bash/sh (los nombres de archivo vienen del equipo analizado)."""
    return "'" + s.replace("'", "'\\''") + "'"


def ps_quote(s: str) -> str:
    """Comillas simples de PowerShell: no expanden $() ni variables."""
    return "'" + s.replace("'", "''").replace("’", "’’").replace("‘", "‘‘") + "'"


def mask(secret: str) -> str:
    """Enmascara un secreto conservando sólo 4 caracteres para identificarlo."""
    s = secret.strip()
    return s[:4] + "…" + "*" * 6 if len(s) > 8 else "*" * 8
