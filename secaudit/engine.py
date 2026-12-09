"""Motor de escaneo: ejecuta los módulos en paralelo y enriquece el informe."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

from . import intel, store
from .core import Report
from .modules import android, code, network, system, web


@dataclass
class Options:
    system: bool = False
    network: bool = False
    scan: str | None = None
    ports: list[int] | None = None
    web: str | None = None
    code: str | None = None
    android: bool = False
    serial: str | None = None
    offline: bool = False
    history: bool = True
    ignore: str | None = None

    def target(self) -> str:
        parts = [("sistema" if self.system else None), ("red" if self.network and not self.scan else None),
                 self.scan, self.web, self.code, ("android" if self.android else None)]
        return ", ".join(p for p in parts if p) or "vacío"


def jobs(o: Options) -> list[tuple[str, Callable, tuple]]:
    j: list[tuple[str, Callable, tuple]] = []
    if o.system:
        j.append(("Sistema operativo", system.audit, ()))
    if o.network:
        j.append(("Puertos locales", network.listening, ()))
    if o.scan:
        j.append((f"Escaneo de {o.scan}", network.scan, (o.scan, o.ports)))
    if o.web:
        j.append((f"Sitio {o.web}", web.audit, (o.web,)))
    if o.android:
        j.append(("Android", android.audit, (o.serial,)))
    if o.code:
        j.append(("Código y secretos", code.sast, (o.code,)))
        j.append(("Permisos de archivos", code.permissions, (o.code,)))
        if not o.offline:
            j.append(("Dependencias (OSV.dev)", code.dependencies, (o.code,)))
    return j


def scan(o: Options, progress: Callable[[str], None] = lambda m: None) -> Report:
    t0 = time.monotonic()
    r = Report(target=o.target())
    todo = jobs(o)
    if not todo:
        r.errors.append("No se eligió ningún módulo")
        return r
    with ThreadPoolExecutor(max_workers=len(todo)) as ex:
        fut = {ex.submit(fn, *args): name for name, fn, args in todo}
        for name in fut.values():
            progress(f"▶ {name}")
        for f in as_completed(fut):
            name = fut[f]
            try:
                res = f.result()
                r.add(*res)
                progress(f"✓ {name}: {sum(1 for x in res if x.failing)} problemas")
            except Exception as e:  # noqa: BLE001 — un módulo roto no debe tumbar la auditoría
                r.errors.append(f"{name}: {type(e).__name__}: {e}")
                progress(f"✗ {name}: {e}")

    store.apply_ignore(r, store.load_ignore(o.ignore))
    prev = store.load_all(r.target, limit=1) if o.history else []
    intel.enrich(r)
    r.extra["diff"] = store.diff(prev[-1] if prev else None, r)
    r.duration = time.monotonic() - t0
    if o.history:
        store.save(r)
        r.extra["history"] = [{"started": h["started"], "score": h["score"], "counts": h["counts"]}
                              for h in store.load_all(r.target)]
    progress(f"■ Terminado en {r.duration:.1f}s — puntuación {r.score()}/100")
    return r
