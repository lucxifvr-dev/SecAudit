# secaudit: ignore-file
"""Auditoría web pasiva: TLS, certificado, cabeceras, CSP, cookies, contenido de la página,
archivos expuestos, redirección HTTPS y DNS de correo (SPF/DMARC/CAA).

Sólo hace peticiones GET normales, como un navegador; no envía cargas de ataque."""
from __future__ import annotations

import re
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..core import Finding, run

M = "web"
UA = "Mozilla/5.0 (compatible; SecAudit/2.0; passive security check)"
MAX_BODY = 1_500_000

HEADERS = {
    "strict-transport-security": ("HIGH", "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": ("MEDIUM", "Definir Content-Security-Policy restrictiva"),
    "x-content-type-options": ("LOW", "X-Content-Type-Options: nosniff"),
    "referrer-policy": ("LOW", "Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": ("LOW", "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
    "cross-origin-opener-policy": ("LOW", "Cross-Origin-Opener-Policy: same-origin"),
}
SECOND_LEVEL = {"com", "co", "org", "net", "gob", "gov", "edu", "ac", "or", "ne", "go", "mil", "nom", "ltd", "plc"}


class Ctx:
    """Contexto por auditoría (nada global: seguro entre hilos y entre escaneos)."""
    def __init__(self) -> None:
        self.ssl = ssl.create_default_context()
        self.unverified = False

    def relax(self) -> None:
        self.ssl = ssl._create_unverified_context()  # nosec: sólo para leer cabeceras tras avisar
        self.unverified = True


def normalize(url: str) -> str:
    url = url.strip()
    # Rechaza esquemas sin "//" (javascript:, data:, mailto:…) pero acepta "host:puerto".
    if "://" not in url and re.match(r"^[a-z][a-z0-9+.\-]*:(?!\d)", url, re.I):
        raise ValueError("URL inválida: usa http:// o https:// y un dominio")
    if "://" not in url:
        url = "https://" + url
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("URL inválida: usa http:// o https:// y un dominio")
    return url


def audit(url: str) -> list[Finding]:
    url = normalize(url)
    u = urlparse(url)
    host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    ctx = Ctx()
    f: list[Finding] = []
    if u.scheme == "https":
        f += _tls(host, port, ctx)
    else:
        f.append(Finding(M, "HTTPS", "HIGH", "El sitio se audita por HTTP sin cifrar", "Servir sólo por HTTPS"))
    f += _http(url, ctx)
    f += _redirect(host, ctx)
    f += _dns(host)
    return f


# ------------------------------------------------------------------ TLS
def _tls(host: str, port: int, ctx: Ctx) -> list[Finding]:
    f: list[Finding] = []
    try:
        with socket.create_connection((host, port), timeout=10) as raw, ctx.ssl.wrap_socket(raw, server_hostname=host) as s:
            cert, ver, cipher = s.getpeercert(), s.version(), s.cipher()
    except ssl.SSLCertVerificationError as e:
        msg = str(e.verify_message)
        if "local issuer" in msg:
            ctx.relax()
            return [Finding(M, "Certificado TLS", "MEDIUM", "No verificable con el almacén de CA de este equipo (¿proxy o antivirus con inspección TLS?)",
                            "Repetir desde otra red; revisar CAs raíz instaladas en este equipo")]
        sev = "HIGH" if "expired" in msg else "CRITICAL"
        return [Finding(M, "Certificado TLS", sev, f"Verificación fallida: {msg}", "Instalar un certificado válido para este dominio (p. ej. Let's Encrypt)")]
    except OSError as e:
        return [Finding(M, "Conexión TLS", "HIGH", f"No se pudo conectar: {e}")]

    f.append(Finding(M, "Versión TLS negociada", "PASS" if ver in ("TLSv1.3", "TLSv1.2") else "HIGH", f"{ver} · {cipher[0]}",
                     "Deshabilitar TLS < 1.2"))
    if cipher and re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5", cipher[0]):
        f.append(Finding(M, "Cifrado débil", "HIGH", cipher[0], "Usar sólo suites AEAD (AES-GCM, ChaCha20)"))
    exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days = (exp - datetime.now(timezone.utc)).days
    f.append(Finding(M, "Expiración del certificado", "PASS" if days > 21 else ("HIGH" if days < 7 else "MEDIUM"),
                     f"Vence el {exp:%Y-%m-%d} (en {days} días)", "Automatizar la renovación con ACME"))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    f.append(Finding(M, "Certificado", "INFO", f"Emisor: {issuer.get('organizationName', '?')} · {len(sans)} nombres cubiertos",
                     evidence=", ".join(sans[:8])))
    if any(s.startswith("*.") for s in sans):
        f.append(Finding(M, "Certificado comodín", "LOW", "Un certificado *.dominio robado sirve para todos los subdominios",
                         "Preferir certificados por servicio"))

    for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE   # nosec: sólo se prueba el apretón de manos
        try:
            c.minimum_version = c.maximum_version = v
            c.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((host, port), timeout=5) as raw, c.wrap_socket(raw, server_hostname=host):
                f.append(Finding(M, f"Protocolo {name}", "MEDIUM", "Aceptado por el servidor", f"Deshabilitar {name} en el servidor"))
        except (ssl.SSLError, OSError, ValueError):
            f.append(Finding(M, f"Protocolo {name}", "PASS", "Rechazado"))
    return f


# ------------------------------------------------------------------ HTTP
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _fetch(url: str, ctx: Ctx, follow: bool = True):
    https = urllib.request.HTTPSHandler(context=ctx.ssl)
    opener = urllib.request.build_opener(https) if follow else urllib.request.build_opener(https, _NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        return opener.open(req, timeout=15)
    except urllib.error.HTTPError as e:
        return e


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[tuple[str, bool]] = []   # (src, tiene integrity)
        self.styles: list[tuple[str, bool]] = []
        self.resources: list[str] = []
        self.forms: list[str] = []
        self.passwords = 0
        self.generator = ""
        self.inline_handlers = 0
        self.blank_links = 0

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if any(k.startswith("on") for k in a):
            self.inline_handlers += 1
        if tag == "script" and a.get("src"):
            self.scripts.append((a["src"], "integrity" in a))
            self.resources.append(a["src"])
        elif tag == "link" and "stylesheet" in a.get("rel", "") and a.get("href"):
            self.styles.append((a["href"], "integrity" in a))
            self.resources.append(a["href"])
        elif tag in ("img", "iframe", "audio", "video", "source", "embed") and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.passwords += 1
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")
        elif tag == "a" and a.get("target") == "_blank" and "noopener" not in a.get("rel", "") and "noreferrer" not in a.get("rel", ""):
            self.blank_links += 1


def _content(body: str, page_url: str) -> list[Finding]:
    f: list[Finding] = []
    p = _Page()
    try:
        p.feed(body)
    except Exception:  # noqa: BLE001 — HTML roto no debe cortar la auditoría
        return f
    origin = urlparse(page_url).netloc
    https = page_url.startswith("https://")

    ext = [(s, i) for s, i in p.scripts + p.styles if urlparse(urljoin(page_url, s)).netloc not in ("", origin)]
    no_sri = [s for s, i in ext if not i]
    if no_sri:
        f.append(Finding(M, "Integridad de recursos externos (SRI)", "MEDIUM",
                         f"{len(no_sri)} scripts/estilos de terceros sin atributo integrity",
                         "Añadir integrity=\"sha384-…\" crossorigin=\"anonymous\" o servirlos desde el propio dominio",
                         ", ".join(sorted({urlparse(urljoin(page_url, s)).netloc for s in no_sri}))[:200]))
    elif ext:
        f.append(Finding(M, "Integridad de recursos externos (SRI)", "PASS", f"{len(ext)} recursos externos con integrity"))
    third = sorted({urlparse(urljoin(page_url, s)).netloc for s, _ in p.scripts} - {"", origin})
    if third:
        f.append(Finding(M, "Scripts de terceros", "INFO", f"{len(third)} dominios ejecutan código en la página", evidence=", ".join(third)[:300]))

    if https:
        mixed = [r for r in p.resources if r.startswith("http://")]
        if mixed:
            f.append(Finding(M, "Contenido mixto", "MEDIUM", f"{len(mixed)} recursos cargados por HTTP en una página HTTPS",
                             "Cargar todo por https:// o añadir CSP upgrade-insecure-requests", ", ".join(mixed[:5])))
    insecure_forms = [a for a in p.forms if a.startswith("http://")]
    if insecure_forms or (p.passwords and not https):
        f.append(Finding(M, "Formulario envía datos sin cifrar", "HIGH", "Hay formularios que envían por HTTP",
                         "Usar action=\"https://…\"", ", ".join(insecure_forms[:3])))
    if p.generator:
        sev = "LOW" if re.search(r"\d", p.generator) else "INFO"
        f.append(Finding(M, "Divulgación de tecnología (generator)", sev, p.generator, "Quitar la versión de la etiqueta meta generator"))
    if p.blank_links:
        f.append(Finding(M, "Enlaces target=_blank sin noopener", "LOW", f"{p.blank_links} enlaces (reverse tabnabbing en navegadores antiguos)",
                         "Añadir rel=\"noopener noreferrer\""))
    if p.inline_handlers > 20:
        f.append(Finding(M, "Manejadores de eventos en línea", "INFO", f"{p.inline_handlers} atributos on*= dificultan una CSP estricta"))
    for rx, name in ((r"AKIA[0-9A-Z]{16}", "clave AWS"), (r"AIza[0-9A-Za-z_\-]{35}", "clave Google API"),
                     (r"sk_live_[0-9a-zA-Z]{24,}", "clave Stripe live"), (r"-----BEGIN [A-Z ]*PRIVATE KEY", "clave privada")):
        m = re.search(rx, body)
        if m:
            f.append(Finding(M, f"Secreto en el HTML: {name}", "CRITICAL" if "Google" not in name else "MEDIUM",
                             "Visible para cualquier visitante", "Revocar la clave y no incluirla en el front-end", m.group(0)[:6] + "…"))
    return f


def _http(url: str, ctx: Ctx) -> list[Finding]:
    f: list[Finding] = []
    try:
        r = _fetch(url, ctx)
    except (urllib.error.URLError, OSError) as e:
        return [Finding(M, "HTTP", "HIGH", f"No se pudo obtener {url}: {getattr(e, 'reason', e)}")]
    h = {k.lower(): v for k, v in r.headers.items()}
    final = r.url if hasattr(r, "url") and r.url else url
    f.append(Finding(M, "Respuesta HTTP", "INFO", f"{r.status} {final}" + (" (sin verificar certificado)" if ctx.unverified else "")))

    for name, (sev, fix) in HEADERS.items():
        if name in h:
            f.append(Finding(M, f"Cabecera {name}", "PASS", h[name][:150]))
        elif not (name == "strict-transport-security" and not final.startswith("https")):
            f.append(Finding(M, f"Cabecera {name}", sev, "Ausente", fix))

    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        f.append(Finding(M, "Protección clickjacking", "MEDIUM", "Sin X-Frame-Options ni frame-ancestors",
                         "Content-Security-Policy: frame-ancestors 'self'"))
    hsts = h.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts)
    if m and int(m.group(1)) < 15552000:
        f.append(Finding(M, "HSTS max-age corto", "LOW", f"{m.group(1)}s (< 180 días)", "max-age=31536000; includeSubDomains; preload"))

    if csp:
        directives = {d.strip().split()[0].lower(): d.strip() for d in csp.split(";") if d.strip()}
        script = directives.get("script-src") or directives.get("default-src", "")
        if not script:
            f.append(Finding(M, "CSP sin default-src/script-src", "MEDIUM", csp[:120], "Definir default-src 'self'"))
        else:
            nonce = "'nonce-" in script or "'strict-dynamic'" in script
            if "'unsafe-inline'" in script and not nonce:
                f.append(Finding(M, "CSP permite 'unsafe-inline'", "MEDIUM", "Anula la protección contra XSS", "Usar nonces o hashes"))
            if "'unsafe-eval'" in script:
                f.append(Finding(M, "CSP permite 'unsafe-eval'", "MEDIUM", script[:120], "Eliminar 'unsafe-eval'"))
            if re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", script):
                f.append(Finding(M, "CSP con comodines en scripts", "MEDIUM", script[:120], "Listar orígenes concretos"))
        if "object-src" not in directives and "'none'" not in directives.get("default-src", ""):
            f.append(Finding(M, "CSP sin object-src 'none'", "LOW", "Plugins no restringidos", "object-src 'none'"))
    elif "content-security-policy-report-only" in h:
        f.append(Finding(M, "CSP sólo en modo informe", "LOW", "Report-Only no bloquea nada", "Pasar la política a Content-Security-Policy"))

    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if hdr in h and re.search(r"\d", h[hdr]):
            f.append(Finding(M, f"Divulgación de versión ({hdr})", "LOW", h[hdr], f"Ocultar la versión en la cabecera {hdr}"))

    acao = h.get("access-control-allow-origin")
    if acao == "*":
        sev = "HIGH" if h.get("access-control-allow-credentials", "").lower() == "true" else "LOW"
        f.append(Finding(M, "CORS permisivo", sev, "Access-Control-Allow-Origin: *", "Restringir a orígenes concretos"))
    elif acao == "null":
        f.append(Finding(M, "CORS acepta origen null", "MEDIUM", "Explotable desde iframes con sandbox", "No permitir 'null'"))

    for c in r.headers.get_all("Set-Cookie") or []:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        miss = [a for a in ("secure", "httponly", "samesite") if not re.search(rf";\s*{a}", low)]
        sensitive = bool(re.search(r"sess|auth|token|jwt|sid|login", name, re.I))
        if "samesite=none" in low and "secure" not in miss:
            miss.append("SameSite=None (envío entre sitios)")
        if miss:
            sev = ("HIGH" if sensitive else "MEDIUM") if "secure" in miss or "httponly" in miss else "LOW"
            f.append(Finding(M, f"Cookie {name}", sev, f"Faltan atributos: {', '.join(miss)}" + (" · parece de sesión" if sensitive else ""),
                             "Set-Cookie: …; Secure; HttpOnly; SameSite=Lax"))
        else:
            f.append(Finding(M, f"Cookie {name}", "PASS", "Secure; HttpOnly; SameSite"))

    ctype = h.get("content-type", "")
    if "html" in ctype:
        try:
            raw = r.read(MAX_BODY)
            charset = re.search(r"charset=([\w-]+)", ctype)
            f += _content(raw.decode(charset.group(1) if charset else "utf-8", errors="replace"), final)
        except (OSError, LookupError):
            pass

    f += _exposed(final, ctx)
    return f


# Firmas de contenido: evita falsos positivos de páginas 404 "suaves" que responden 200.
EXPOSED = [
    ("/.git/HEAD", "CRITICAL", r"^ref: refs/", "Repositorio git descargable: todo el código fuente e historial"),
    ("/.git/config", "CRITICAL", r"\[core\]", "Configuración git expuesta"),
    ("/.env", "CRITICAL", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "Variables de entorno (contraseñas, claves) expuestas"),
    ("/.DS_Store", "LOW", r"Bud1", "Listado de archivos del directorio"),
    ("/server-status", "MEDIUM", r"Apache Server Status", "Estado interno de Apache y URLs de usuarios"),
    ("/phpinfo.php", "MEDIUM", r"PHP Version|phpinfo\(\)", "Configuración completa de PHP"),
    ("/wp-config.php.bak", "CRITICAL", r"DB_PASSWORD", "Copia de configuración de WordPress"),
    ("/backup.sql", "CRITICAL", r"(?i)(CREATE TABLE|INSERT INTO)", "Volcado de base de datos"),
    ("/.aws/credentials", "CRITICAL", r"aws_access_key_id", "Credenciales de AWS"),
    ("/actuator/env", "HIGH", r"propertySources|activeProfiles", "Spring Boot Actuator expone configuración"),
    ("/.svn/entries", "HIGH", r"^\d+\s*$|dir", "Repositorio SVN expuesto"),
]


def _exposed(page_url: str, ctx: Ctx) -> list[Finding]:
    f: list[Finding] = []
    u = urlparse(page_url)
    base = f"{u.scheme}://{u.netloc}"
    for path, sev, sig, what in EXPOSED:
        try:
            rr = _fetch(base + path, ctx, follow=False)
            if rr.status != 200:
                continue
            body = rr.read(4000).decode(errors="replace")
            if re.search(sig, body) and "<html" not in body[:500].lower():
                f.append(Finding(M, f"Expuesto {path}", sev, what, f"Bloquear el acceso a {path} en el servidor web", body[:60].strip()))
        except (urllib.error.URLError, OSError):
            pass
    try:
        rr = _fetch(base + "/.well-known/security.txt", ctx)
        body = rr.read(4000).decode(errors="replace") if rr.status == 200 else ""
        if "contact:" in body.lower():
            m = re.search(r"(?im)^expires:\s*(\S+)", body)
            expired = False
            if m:
                try:
                    expired = datetime.fromisoformat(m.group(1).replace("Z", "+00:00")) < datetime.now(timezone.utc)
                except ValueError:
                    pass
            f.append(Finding(M, "security.txt", "LOW" if expired else "PASS", "Vencido" if expired else "Presente",
                             "Actualizar el campo Expires"))
        else:
            f.append(Finding(M, "security.txt", "INFO", "Ausente: los investigadores no saben a quién avisar",
                             "Publicar /.well-known/security.txt (RFC 9116)"))
    except (urllib.error.URLError, OSError):
        pass
    return f


def _redirect(host: str, ctx: Ctx) -> list[Finding]:
    try:
        r = _fetch(f"http://{host}/", ctx, follow=False)
        loc = r.headers.get("Location", "")
        ok = r.status in (301, 302, 307, 308) and loc.startswith("https://")
        return [Finding(M, "Redirección HTTP→HTTPS", "PASS" if ok else "MEDIUM",
                        f"{r.status} → {loc}" if loc else f"HTTP responde {r.status} sin redirigir", "Redirigir con 301 a HTTPS")]
    except (urllib.error.URLError, OSError):
        return [Finding(M, "Redirección HTTP→HTTPS", "INFO", "Puerto 80 cerrado")]


# ------------------------------------------------------------------ DNS
def registrable(host: str) -> str:
    """Dominio registrable aproximado: ejemplo.com.ar, ejemplo.co.uk, ejemplo.com."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _txt(name: str, rtype: str = "TXT") -> str | None:
    code, out = run(["nslookup", f"-type={rtype}", name], timeout=10)
    return None if code == 127 else out


def _dns(host: str) -> list[Finding]:
    f: list[Finding] = []
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(host, None)})
        f.append(Finding(M, "Resolución DNS", "INFO", ", ".join(ips)))
    except socket.gaierror as e:
        return [Finding(M, "Resolución DNS", "HIGH", str(e))]
    try:
        import ipaddress
        if any(ipaddress.ip_address(i).is_private for i in ips):
            return f   # sitio interno: no aplica correo/CAA
    except ValueError:
        pass
    domain = registrable(host)
    spf = _txt(domain)
    if spf is None:
        return f
    spf_rec = re.search(r'"?(v=spf1[^"\n]*)', spf)
    f.append(Finding(M, "SPF", "PASS" if spf_rec else "MEDIUM", spf_rec.group(1)[:150] if spf_rec else f"{domain} no tiene registro SPF",
                     f'TXT {domain} "v=spf1 include:… -all"'))
    if spf_rec and re.search(r"[+?]all", spf_rec.group(1)):
        f.append(Finding(M, "SPF demasiado permisivo", "HIGH", "+all/?all permite a cualquiera enviar en nombre del dominio", "Terminar con -all o ~all"))
    dmarc = _txt("_dmarc." + domain) or ""
    rec = re.search(r'"?(v=DMARC1[^"\n]*)', dmarc)
    f.append(Finding(M, "DMARC", "PASS" if rec else "MEDIUM", rec.group(1)[:150] if rec else "Sin registro DMARC",
                     f'TXT _dmarc.{domain} "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"'))
    if rec and re.search(r"p=none", rec.group(1)):
        f.append(Finding(M, "DMARC sólo monitoriza (p=none)", "LOW", "No bloquea correos falsificados", "Subir a p=quarantine y luego p=reject"))
    caa = _txt(domain, "CAA") or ""
    has = re.search(r"issue", caa)
    f.append(Finding(M, "CAA", "PASS" if has else "LOW", "Presente" if has else "Sin registro CAA: cualquier CA puede emitir certificados",
                     f'CAA {domain} 0 issue "letsencrypt.org"'))
    return f
