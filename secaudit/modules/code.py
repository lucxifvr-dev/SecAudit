# secaudit: ignore-file
"""Análisis estático (SAST ligero), secretos, dependencias vulnerables (OSV) y permisos de archivos."""
from __future__ import annotations

import json
import os
import re
import stat
import urllib.request
from pathlib import Path

from ..core import Finding, mask, os_name, ps_quote, run, sh_quote

M = "code"
# Todos, Usuarios y Usuarios autenticados por SID: funciona en Windows en cualquier idioma.
_BROAD = "/remove:g *S-1-1-0 *S-1-5-32-545 *S-1-5-11"
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".tox", "vendor"}
EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".kt", ".go", ".rb", ".cs", ".c", ".cpp", ".sh",
        ".yml", ".yaml", ".json", ".env", ".xml", ".properties", ".ini", ".cfg", ".tf", ".sql", ".swift", ".dart"}

SECRETS = [
    ("Clave AWS", r"AKIA[0-9A-Z]{16}", "CRITICAL"),
    ("Clave privada", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "CRITICAL"),
    ("Token GitHub", r"gh[pousr]_[A-Za-z0-9]{36,}", "CRITICAL"),
    ("Token Slack", r"xox[baprs]-[A-Za-z0-9-]{10,}", "HIGH"),
    ("Clave Google API", r"AIza[0-9A-Za-z_\-]{35}", "HIGH"),
    ("Clave Stripe live", r"sk_live_[0-9a-zA-Z]{24,}", "CRITICAL"),
    ("JWT", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "MEDIUM"),
    ("Contraseña en código", r"(?i)(password|passwd|pwd|secret|api_?key|token)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]", "HIGH"),
]
PATTERNS = [
    ("eval/exec dinámico", r"\b(eval|exec)\s*\(", "MEDIUM", "Evitar eval/exec con datos externos"),
    ("Comando con shell=True", r"shell\s*=\s*True", "HIGH", "Pasar lista de argumentos sin shell"),
    ("os.system/popen", r"\bos\.(system|popen)\s*\(", "MEDIUM", "Usar subprocess con lista de argumentos"),
    ("Deserialización insegura", r"\bpickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|unserialize\(", "HIGH", "Usar formatos seguros (json, yaml.safe_load)"),
    ("SQL concatenado", r"(?i)(execute|query)\s*\(\s*[\"'].*(select|insert|update|delete).*[\"']\s*(\+|%|\.format|f\")", "HIGH", "Usar consultas parametrizadas"),
    ("SQL con f-string", r"(?i)(execute|query)\s*\(\s*f[\"'].*(select|insert|update|delete)", "HIGH", "Usar consultas parametrizadas"),
    ("TLS sin verificación", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE", "HIGH", "Verificar certificados"),
    ("Hash débil", r"\b(md5|sha1)\s*\(|MessageDigest\.getInstance\(\"(MD5|SHA-1)\"\)", "LOW", "Usar SHA-256+ / bcrypt / argon2"),
    ("innerHTML/XSS", r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(", "MEDIUM", "Escapar/sanitizar o usar textContent"),
    ("Debug en producción", r"(?i)DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True", "MEDIUM", "Desactivar debug en producción"),
    ("Aleatoriedad insegura", r"\bMath\.random\(\)|\brandom\.(random|randint)\(", "LOW", "Para secretos usar secrets/crypto.randomBytes"),
    ("Android: app debuggable", r"android:debuggable\s*=\s*\"true\"", "HIGH", "Quitar android:debuggable"),
    ("Android: tráfico en claro", r"android:usesCleartextTraffic\s*=\s*\"true\"", "MEDIUM", "Usar network_security_config sólo HTTPS"),
    ("Android: backup permitido", r"android:allowBackup\s*=\s*\"true\"", "LOW", "android:allowBackup=\"false\""),
    ("Android: componente exportado", r"android:exported\s*=\s*\"true\"", "INFO", "Proteger con permisos los componentes exportados"),
    ("Contenedor privilegiado", r"privileged\s*:\s*true|--privileged", "HIGH", "Evitar contenedores privilegiados"),
    ("Docker como root", r"^USER\s+root\s*$", "MEDIUM", "Usar un USER sin privilegios"),
    ("Imagen sin versión fija", r"^FROM\s+\S+:latest\b|^FROM\s+[^:@\s]+\s*$", "LOW", "Fijar la imagen por versión o digest"),
    ("Descarga y ejecución directa", r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh\b", "MEDIUM", "Descargar, verificar hash y luego ejecutar"),
    ("Permisos 777", r"chmod\s+(-R\s+)?0?777\b", "MEDIUM", "Usar los permisos mínimos necesarios"),
    ("CI: pull_request_target", r"^\s*pull_request_target\s*:", "HIGH", "No ejecutar código de PRs externos con secretos"),
    ("CI: inyección en workflow", r"run:.*\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit)", "HIGH", "Pasar el valor por una variable env: en vez de interpolarlo"),
    ("Infraestructura abierta a Internet", r"0\.0\.0\.0/0", "MEDIUM", "Restringir los rangos de origen"),
    ("Bucket público", r"acl\s*=\s*\"public-read(-write)?\"|BlockPublicAcls\s*:\s*false", "HIGH", "Bloquear acceso público al bucket"),
    ("Cifrado en modo ECB", r"AES/ECB|MODE_ECB|aes-\d+-ecb", "MEDIUM", "Usar AES-GCM"),
    ("Redirección abierta", r"redirect\(\s*request\.(args|GET|query)", "MEDIUM", "Validar el destino contra una lista permitida"),
    ("Ruta construida con entrada", r"open\(\s*request\.|sendFile\(\s*req\.(query|params)", "HIGH", "Normalizar y validar rutas (path traversal)"),
]
MAX_PER_CHECK = 40


def _files(root: Path):
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in files:
            p = Path(dp) / n
            if n.endswith((".min.js", ".map", "-lock.json", ".lock")):
                continue
            if p.suffix.lower() in EXTS or n in ("Dockerfile", ".env", "AndroidManifest.xml") or n.startswith(".env."):
                try:
                    if p.stat().st_size < 2_000_000:
                        yield p
                except OSError:
                    pass


PLACEHOLDER = re.compile(r"(?i)x{4,}|\*{4,}|example|ejemplo|changeme|your[_-]?|tu[_-]?clave|<[^>]+>|\$\{|\{\{|dummy|placeholder|test|fake|redacted")


def _placeholder(s: str) -> bool:
    return bool(PLACEHOLDER.search(s))


def sast(root: str) -> list[Finding]:
    rootp = Path(root)
    f: list[Finding] = []
    if not rootp.is_dir():
        raise ValueError(f"La carpeta no existe: {root}")
    scanned = 0
    counts: dict[str, int] = {}
    for p in _files(rootp):
        scanned += 1
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        rel = p.relative_to(rootp)
        if "secaudit: ignore-file" in text[:300] or ('"remediation"' in text[:3000] and '"score"' in text[:3000]):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 1000:
                continue
            for name, rx, sev in SECRETS:   # los secretos se buscan siempre, incluso con "nosec"
                m = re.search(rx, line)
                if m and not _placeholder(m.group(0)):
                    f.append(Finding(M, f"Secreto: {name}", sev, f"{rel}:{i}",
                                     "Revocar la clave y moverla a un gestor de secretos o variables de entorno", mask(m.group(0))))
            if "nosec" in line:
                continue
            for name, rx, sev, fix in PATTERNS:
                if re.search(rx, line, re.M) and counts.get(name, 0) < MAX_PER_CHECK:
                    counts[name] = counts.get(name, 0) + 1
                    f.append(Finding(M, name, sev, f"{rel}:{i}", fix, line.strip()[:120]))
        if p.name == ".env":
            f.append(Finding(M, "Archivo .env en el proyecto", "MEDIUM", str(rel), "Agregar .env a .gitignore"))
    f.append(Finding(M, "Archivos analizados", "INFO", f"{scanned} archivos en {rootp.resolve()}"))
    return f


# ------------------------------------------------------------ Dependencias (OSV.dev)
def _deps(root: Path) -> list[tuple[str, str, str, str]]:
    deps: list[tuple[str, str, str, str]] = []  # (ecosistema, nombre, versión, archivo)
    for p in root.rglob("requirements*.txt"):
        if SKIP_DIRS & set(p.parts):
            continue
        for line in p.read_text(errors="replace").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)", line)
            if m:
                deps.append(("PyPI", m.group(1), m.group(2), str(p.relative_to(root))))
    for p in root.rglob("package-lock.json"):
        if "node_modules" in p.parts:
            continue
        try:
            data = json.loads(p.read_text(errors="replace"))
        except ValueError:
            continue
        for k, v in (data.get("packages") or {}).items():
            if k.startswith("node_modules/") and "version" in v:
                deps.append(("npm", k.split("node_modules/")[-1], v["version"], str(p.relative_to(root))))
    for p in root.rglob("pom.xml"):
        if SKIP_DIRS & set(p.parts):
            continue
        txt = p.read_text(errors="replace")
        for g, a, v in re.findall(r"<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([\d][^<$]*)</version>", txt):
            deps.append(("Maven", f"{g}:{a}", v, str(p.relative_to(root))))
    for p in root.rglob("go.sum"):
        for line in p.read_text(errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and not parts[1].endswith("/go.mod"):
                deps.append(("Go", parts[0], parts[1].lstrip("v"), str(p.relative_to(root))))
    for p in list(root.rglob("Cargo.lock")) + list(root.rglob("poetry.lock")):
        if SKIP_DIRS & set(p.parts):
            continue
        eco = "crates.io" if p.name == "Cargo.lock" else "PyPI"
        for name, ver in re.findall(r'\[\[package\]\]\s*name\s*=\s*"([^"]+)"\s*version\s*=\s*"([^"]+)"', p.read_text(errors="replace")):
            deps.append((eco, name, ver, str(p.relative_to(root))))
    for p in root.rglob("Gemfile.lock"):
        for name, ver in re.findall(r"^    ([A-Za-z0-9_.\-]+) \(([\d.]+)\)$", p.read_text(errors="replace"), re.M):
            deps.append(("RubyGems", name, ver, str(p.relative_to(root))))
    for p in root.rglob("composer.lock"):
        try:
            for pkg in json.loads(p.read_text(errors="replace")).get("packages", []):
                deps.append(("Packagist", pkg["name"], pkg["version"].lstrip("v"), str(p.relative_to(root))))
        except (ValueError, KeyError):
            pass
    return list(dict.fromkeys(deps))


def dependencies(root: str) -> list[Finding]:
    rootp = Path(root)
    deps = _deps(rootp)
    if not deps:
        return [Finding(M, "Dependencias", "INFO", "No hay archivos de dependencias con versiones fijas (requirements, package-lock, poetry/Cargo/Gemfile/composer.lock, go.sum, pom.xml)")]
    f: list[Finding] = []
    for i in range(0, len(deps), 500):
        chunk = deps[i:i + 500]
        body = json.dumps({"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v, _ in chunk]}).encode()
        try:
            req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body,
                                         headers={"Content-Type": "application/json", "User-Agent": "SecAudit/1.0"})
            res = json.load(urllib.request.urlopen(req, timeout=60))["results"]
        except Exception as e:  # noqa: BLE001
            return [Finding(M, "Dependencias", "INFO", f"No se pudo consultar OSV.dev: {e}")]
        for (eco, name, ver, src), r in zip(chunk, res):
            vulns = r.get("vulns") or []
            if vulns:
                ids = ", ".join(v["id"] for v in vulns[:8])
                sev = "CRITICAL" if len(vulns) >= 5 else "HIGH"
                f.append(Finding(M, f"Dependencia vulnerable {name}@{ver}", sev, f"{len(vulns)} avisos ({eco}, {src})",
                                 f"Actualizar {name} a una versión corregida", ids))
    f.append(Finding(M, "Dependencias analizadas", "PASS" if not f else "INFO", f"{len(deps)} paquetes consultados en OSV.dev"))
    return f


# ------------------------------------------------------------ Permisos (incl. NTFS)
def permissions(root: str) -> list[Finding]:
    rootp = Path(root)
    f: list[Finding] = []
    if os_name() == "windows":
        code, out = run(["icacls", str(rootp)])
        for line in out.splitlines():
            if re.search(r"(Everyone|Todos|BUILTIN\\Users|BUILTIN\\Usuarios|Authenticated Users|Usuarios autentificados):.*\((?:[^)]*)(F|M|W)\)", line):
                f.append(Finding(M, "ACL NTFS permisiva", "HIGH", line.strip(), f"icacls {ps_quote(str(rootp))} {_BROAD}"))
        sensitive = [p for p in _files(rootp) if p.name in (".env", "id_rsa", "credentials", "web.config")]
        for p in sensitive[:20]:
            code, out = run(["icacls", str(p)])
            if re.search(r"(Everyone|Todos|Users|Usuarios):", out):
                # Se copian los permisos heredados como explícitos y luego se quitan sólo los grupos amplios:
                # así el propietario no pierde el acceso.
                f.append(Finding(M, "Archivo sensible accesible", "HIGH", str(p),
                                 f"icacls {ps_quote(str(p))} /inheritance:d; icacls {ps_quote(str(p))} {_BROAD}"))
    else:
        for dp, dirs, files in os.walk(rootp):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in files + dirs:
                p = Path(dp) / n
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_mode & stat.S_IWOTH:
                    f.append(Finding(M, "Escribible por todos", "HIGH", str(p), f"chmod o-w {sh_quote(str(p))}"))
                if n in (".env", "id_rsa", "id_ed25519", "credentials") and st.st_mode & (stat.S_IRGRP | stat.S_IROTH):
                    f.append(Finding(M, "Archivo sensible legible", "HIGH", str(p), f"chmod 600 {sh_quote(str(p))}"))
                if len(f) > 100:
                    break
    if not f:
        f.append(Finding(M, "Permisos de archivos", "PASS", f"Sin permisos inseguros en {rootp.resolve()}"))
    return f
