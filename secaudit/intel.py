"""Inteligencia sobre los hallazgos:

* Rutas de ataque: combina hallazgos sueltos en escenarios reales de intrusión.
* Cumplimiento: mapea cada control a CIS v8, NIST CSF, ISO 27001:2022, OWASP Top 10 y OWASP MASVS.
* Prioridad: ordena qué arreglar primero según impacto, rutas de ataque y facilidad.
* Scripts de remediación: genera scripts revisables (PowerShell / bash) con confirmación por paso.
"""
from __future__ import annotations

import re
from datetime import datetime

from .core import WEIGHTS, Finding, Report

# --------------------------------------------------------------------- cumplimiento
FRAMEWORKS = ["CIS v8", "NIST CSF", "ISO 27001", "OWASP Top 10", "OWASP MASVS"]
MAP: list[tuple[str, dict[str, str]]] = [
    (r"firewall", {"CIS v8": "4.4 Firewall en servidores", "NIST CSF": "PR.AC-5", "ISO 27001": "A.8.20 Seguridad de redes"}),
    (r"defender|antivirus|firmas", {"CIS v8": "10.1 Anti-malware", "NIST CSF": "DE.CM-4", "ISO 27001": "A.8.7 Protección contra malware"}),
    (r"bitlocker|filevault|cifrado", {"CIS v8": "3.6 Cifrado de dispositivos", "NIST CSF": "PR.DS-1", "ISO 27001": "A.8.24 Uso de criptografía", "OWASP MASVS": "MASVS-STORAGE"}),
    (r"parche|hotfix|actualizaci|paquetes|versión de android", {"CIS v8": "7.3 Parches del SO", "NIST CSF": "PR.IP-12", "ISO 27001": "A.8.8 Vulnerabilidades técnicas"}),
    (r"uac|administrador|uid 0|suid|^root$|control de acceso obligatorio|sip|gatekeeper", {"CIS v8": "5.4 Privilegios de administrador", "NIST CSF": "PR.AC-4", "ISO 27001": "A.8.2 Accesos privilegiados"}),
    (r"contraseña|password|invitado|ssh|bloqueo", {"CIS v8": "5.2 Contraseñas únicas", "NIST CSF": "PR.AC-1", "ISO 27001": "A.5.17 Información de autenticación", "OWASP MASVS": "MASVS-AUTH"}),
    (r"smb|rdp|escritorio remoto|escucha|telnet|llmnr|netbios|:\d+ \(", {"CIS v8": "4.8 Servicios innecesarios", "NIST CSF": "PR.PT-3", "ISO 27001": "A.8.21 Servicios de red"}),
    (r"tls|certificado|https|hsts|protocolo|contenido mixto", {"CIS v8": "3.10 Cifrado en tránsito", "NIST CSF": "PR.DS-2", "ISO 27001": "A.8.24 Uso de criptografía", "OWASP Top 10": "A02 Fallos criptográficos"}),
    (r"cabecera|csp|clickjacking|cookie|cors|divulgaci|integridad|debug", {"OWASP Top 10": "A05 Configuración insegura", "NIST CSF": "PR.IP-1", "ISO 27001": "A.8.9 Gestión de configuración"}),
    (r"secreto|\.env|expuesto|\.git", {"OWASP Top 10": "A02 Fallos criptográficos", "CIS v8": "3.11 Datos sensibles en reposo", "ISO 27001": "A.8.12 Prevención de fuga de datos"}),
    (r"sql|eval|comando|os\.system|deserializa|innerhtml|xss", {"OWASP Top 10": "A03 Inyección", "ISO 27001": "A.8.28 Codificación segura", "CIS v8": "16.1 Desarrollo seguro"}),
    (r"dependencia", {"OWASP Top 10": "A06 Componentes vulnerables", "NIST CSF": "ID.RA-1", "ISO 27001": "A.8.8 Vulnerabilidades técnicas", "CIS v8": "16.4 Componentes de terceros"}),
    (r"hash débil|aleatoriedad", {"OWASP Top 10": "A02 Fallos criptográficos", "ISO 27001": "A.8.24 Uso de criptografía"}),
    (r"permiso|acl|escribible|legible|accesible", {"CIS v8": "3.3 Listas de control de acceso", "NIST CSF": "PR.AC-4", "ISO 27001": "A.8.3 Restricción de acceso"}),
    (r"spf|dmarc|caa", {"CIS v8": "9.5 DMARC", "NIST CSF": "PR.DS-5", "ISO 27001": "A.5.14 Transferencia de información"}),
    (r"bootloader|verified boot|root|build de depuración", {"OWASP MASVS": "MASVS-RESILIENCE"}),
    (r"adb|depuración|fuentes desconocidas|package_verifier|install_non_market|fuera de tienda|accesibilidad|administradores de dispositivo|lectores de notif", {"OWASP MASVS": "MASVS-PLATFORM", "CIS v8": "2.5 Software autorizado"}),
    (r"ca de usuario|proxy|dns privado|tráfico en claro", {"OWASP MASVS": "MASVS-NETWORK"}),
    (r"android: app debuggable|backup permitido|componente exportado", {"OWASP MASVS": "MASVS-CODE"}),
    (r"contenedor|docker", {"CIS v8": "4.1 Configuración segura", "ISO 27001": "A.8.9 Gestión de configuración"}),
]


def tag(f: Finding) -> None:
    text = f.check.lower()
    tags = set(f.tags)
    for rx, fw in MAP:
        if re.search(rx, text):
            tags.update(f"{k}: {v}" for k, v in fw.items())
    f.tags = sorted(tags)


def compliance(findings: list[Finding]) -> dict:
    out: dict[str, dict[str, dict]] = {fw: {} for fw in FRAMEWORKS}
    for f in findings:
        if f.severity == "INFO":
            continue
        for t in f.tags:
            fw, _, ctl = t.partition(": ")
            if fw in out:
                c = out[fw].setdefault(ctl, {"pass": 0, "fail": 0, "worst": "PASS", "ids": []})
                c["fail" if f.failing else "pass"] += 1
                c["ids"].append(f.id)
                if f.failing and WEIGHTS[f.severity] > WEIGHTS[c["worst"]]:
                    c["worst"] = f.severity
    return {fw: dict(sorted(ctls.items())) for fw, ctls in out.items() if ctls}


# --------------------------------------------------------------------- rutas de ataque
# Cada ruta: grupos de condiciones (regex sobre "módulo|control|detalle" de hallazgos que FALLAN).
# Se activa si se cumplen al menos `min` grupos; el primero de `required` es obligatorio.
PATHS = [
    {
        "id": "ransomware", "title": "Ransomware que se propaga por la red interna",
        "severity": "CRITICAL",
        "required": [r"smb|netbios|escucha 445|escucha 139"],
        "groups": [r"smb|netbios|escucha 445|escucha 139", r"firewall", r"defender|antivirus|firmas", r"parche|hotfix", r"uac|llmnr"],
        "min": 2,
        "narrative": "Un equipo infectado de la red alcanza el servicio de archivos compartidos (SMB), explota un parche faltante o roba credenciales, y cifra los archivos de este equipo y de todos los que comparten recursos.",
        "impact": "Pérdida o secuestro de todos los archivos; parada del negocio.",
        "break": "Cerrar SMB/NetBIOS a redes no confiables y aplicar parches: con esos dos pasos la cadena se rompe.",
    },
    {
        "id": "rdp", "title": "Toma de control por escritorio remoto",
        "severity": "CRITICAL",
        "required": [r"escritorio remoto|escucha 3389|rdp"],
        "groups": [r"escritorio remoto|escucha 3389|rdp", r"contraseña|invitado", r"parche|hotfix", r"firewall"],
        "min": 2,
        "narrative": "RDP es el principal punto de entrada de ransomware. Con contraseñas débiles o sin parches, bots de Internet prueban credenciales hasta entrar con escritorio completo.",
        "impact": "Control total e interactivo del equipo.",
        "break": "Deshabilitar RDP o ponerlo detrás de VPN con NLA y MFA.",
    },
    {
        "id": "db", "title": "Base de datos expuesta y saqueable",
        "severity": "CRITICAL",
        "required": [r"redis|mongodb|mysql|postgresql|elasticsearch|memcached|mssql|oracle"],
        "groups": [r"redis|mongodb|mysql|postgresql|elasticsearch|memcached|mssql|oracle", r"firewall"],
        "min": 1,
        "narrative": "Servicios de datos escuchando fuera de localhost son detectados por buscadores como Shodan en horas. Muchos (Redis, MongoDB, Elasticsearch) no exigen contraseña por defecto.",
        "impact": "Robo o borrado de toda la base de datos; en Redis, ejecución de código.",
        "break": "Escuchar sólo en 127.0.0.1 y exigir autenticación.",
    },
    {
        "id": "localpriv", "title": "Escalada local a administrador",
        "severity": "HIGH",
        "required": [r"uac|uid 0|suid|escribible|acl ntfs|control de acceso obligatorio|sip"],
        "groups": [r"uac|uid 0|suid|escribible|acl ntfs|control de acceso obligatorio|sip", r"parche|hotfix|paquetes", r"defender|antivirus"],
        "min": 2,
        "narrative": "Un programa malicioso que corre como usuario normal aprovecha la falta de aislamiento de privilegios o un parche pendiente y se convierte en administrador, desactiva las defensas y se queda.",
        "impact": "Persistencia completa y desactivación de defensas.",
        "break": "Activar UAC/SELinux/SIP y quitar permisos de escritura indebidos.",
    },
    {
        "id": "poison", "title": "Robo de credenciales en la red local",
        "severity": "HIGH",
        "required": [r"llmnr"],
        "groups": [r"llmnr", r"smb|netbios|escucha 445", r"contraseña"],
        "min": 2,
        "narrative": "Un atacante en la misma red (Wi-Fi de oficina, hotel) responde falsas peticiones LLMNR/NetBIOS, captura hashes NTLM y los descifra o los reutiliza contra SMB.",
        "impact": "Credenciales de dominio o locales robadas sin tocar el equipo.",
        "break": "Deshabilitar LLMNR y NetBIOS sobre TCP/IP.",
    },
    {
        "id": "session", "title": "Secuestro de sesión de usuarios web",
        "severity": "HIGH",
        "required": [r"cookie"],
        "groups": [r"cookie", r"content-security-policy|csp", r"strict-transport|hsts|redirección", r"integridad|innerhtml|xss"],
        "min": 2,
        "narrative": "Un script inyectado (XSS o librería externa comprometida) lee las cookies sin HttpOnly, o una red insegura las captura sin Secure/HSTS. El atacante entra como la víctima.",
        "impact": "Toma de cuentas de usuarios y administradores del sitio.",
        "break": "Cookies Secure+HttpOnly+SameSite y una CSP sin 'unsafe-inline'.",
    },
    {
        "id": "mitm", "title": "Intercepción del tráfico (hombre en el medio)",
        "severity": "HIGH",
        "required": [r"tls|certificado|hsts|strict-transport|redirección|https|contenido mixto|tráfico en claro|ca de usuario"],
        "groups": [r"protocolo tls 1\.[01]|versión tls", r"strict-transport|hsts", r"redirección|https$|contenido mixto", r"certificado", r"tráfico en claro|ca de usuario|proxy"],
        "min": 2,
        "narrative": "En una red pública el atacante fuerza HTTP o un protocolo antiguo, y lee o modifica todo lo que viaja: contraseñas, formularios, descargas.",
        "impact": "Robo de credenciales y manipulación de contenido.",
        "break": "HSTS con preload, redirección 301 a HTTPS y sólo TLS 1.2+.",
    },
    {
        "id": "phish", "title": "Suplantación del dominio por correo",
        "severity": "HIGH",
        "required": [r"spf|dmarc"],
        "groups": [r"spf", r"dmarc"],
        "min": 1,
        "narrative": "Sin SPF y DMARC estrictos cualquiera puede enviar correos que parecen venir de tu dominio: facturas falsas, cambios de cuenta bancaria, phishing a clientes.",
        "impact": "Fraude a clientes y daño de reputación.",
        "break": "SPF con -all y DMARC con p=reject.",
    },
    {
        "id": "secrets", "title": "Credenciales filtradas desde el código",
        "severity": "CRITICAL",
        "required": [r"secreto|\.env|\.git"],
        "groups": [r"secreto", r"\.env|\.git", r"legible|accesible|acl"],
        "min": 1,
        "narrative": "Claves y contraseñas escritas en el código terminan en repositorios, copias de seguridad o en el servidor web. Los bots escanean GitHub buscando claves en segundos tras cada push.",
        "impact": "Acceso a la nube, pagos o bases de datos con la identidad de la empresa.",
        "break": "Revocar las claves hoy mismo y moverlas a un gestor de secretos.",
    },
    {
        "id": "supply", "title": "Ejecución remota vía dependencias o inyección",
        "severity": "HIGH",
        "required": [r"dependencia|sql|deserializa|shell=true|eval"],
        "groups": [r"dependencia", r"sql", r"deserializa", r"shell=true|os\.system|eval"],
        "min": 2,
        "narrative": "Una librería con vulnerabilidad conocida más patrones peligrosos en el código propio dan al atacante varias vías para ejecutar código o leer la base de datos desde una petición web.",
        "impact": "Ejecución de código en el servidor o fuga de la base de datos.",
        "break": "Actualizar dependencias vulnerables y parametrizar consultas.",
    },
    {
        "id": "phone", "title": "Teléfono comprometible por malware",
        "severity": "CRITICAL",
        "required": [r"^android\|"],
        "groups": [r"bootloader|verified boot|root|build de depuración", r"parche de seguridad|versión de android", r"fuentes desconocidas|install_non_market|fuera de tienda|package_verifier",
                   r"accesibilidad|administradores de dispositivo|lectores de notif", r"ca de usuario|proxy", r"bloqueo de pantalla|cifrado|adb"],
        "min": 3,
        "narrative": "Una app instalada fuera de la tienda obtiene permisos de accesibilidad o administrador, lee pantallas y SMS de verificación, y sin parches recientes puede escalar a control total.",
        "impact": "Robo de cuentas bancarias, mensajes, 2FA y fotos.",
        "break": "Instalar el último parche, revocar accesibilidad desconocida y bloquear fuentes desconocidas.",
    },
]


def _text(f: Finding) -> str:
    # Sólo módulo y control: el detalle es texto libre y produce coincidencias falsas
    # (p. ej. un aviso TLS que menciona "antivirus" no es un fallo del antivirus).
    return f"{f.module}|{f.check}".lower()


def attack_paths(findings: list[Finding]) -> list[dict]:
    fail = [f for f in findings if f.failing]
    out = []
    for p in PATHS:
        if not all(any(re.search(rq, _text(f)) for f in fail) for rq in p["required"]):
            continue
        steps, seen = [], set()
        for g in p["groups"]:
            hit = next((f for f in fail if re.search(g, _text(f)) and f.id not in seen), None)
            if hit:
                seen.add(hit.id)
                steps.append({"id": hit.id, "module": hit.module, "check": hit.check, "severity": hit.severity})
        if len(steps) >= p["min"]:
            out.append({k: p[k] for k in ("id", "title", "severity", "narrative", "impact", "break")} | {"steps": steps})
    return sorted(out, key=lambda x: -WEIGHTS[x["severity"]] - len(x["steps"]))


# --------------------------------------------------------------------- prioridad
def priorities(findings: list[Finding], paths: list[dict], n: int = 8) -> list[str]:
    in_path: dict[str, int] = {}
    for p in paths:
        for s in p["steps"]:
            in_path[s["id"]] = in_path.get(s["id"], 0) + 1
    scored = [(WEIGHTS[f.severity] * (1 + in_path.get(f.id, 0)) + (4 if f.fix else 0), f.id) for f in findings if f.failing]
    return [i for _, i in sorted(scored, reverse=True)[:n]]


# --------------------------------------------------------------------- scripts de remediación
CMD = re.compile(r"^(Set-|Disable-|Enable-|Update-|Remove-|New-|net |netsh |reg |icacls |sysctl |chmod |ufw |sudo |apt |dnf |"
                 r"softwareupdate |fdesetup |systemctl |sed |/usr/libexec/|spctl |adb |passwd )")


def derive_fix(f: Finding) -> None:
    if not f.fix and f.failing and f.remediation and CMD.match(f.remediation) and "<" not in f.remediation:
        f.fix = f.remediation


def _platform_of(f: Finding, host_os: str) -> str | None:
    if f.module == "android":
        return "android"
    if f.module in ("system", "network"):
        return host_os
    if f.module == "code" and re.match(r"^(icacls|chmod)", f.fix):
        return "windows" if f.fix.startswith("icacls") else host_os
    return None


def fix_scripts(findings: list[Finding], host_os: str) -> dict[str, str]:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    by: dict[str, list[Finding]] = {}
    for f in findings:
        p = _platform_of(f, host_os) if f.fix else None
        if p:
            by.setdefault(p, []).append(f)
    out: dict[str, str] = {}
    for plat, fs in by.items():
        if plat == "windows":
            lines = [
                "#Requires -RunAsAdministrator",
                f"# Script de remediación generado por SecAudit — {stamp}",
                "# REVÍSALO antes de ejecutarlo. Cada cambio pide confirmación.",
                "$ErrorActionPreference = 'Stop'",
                "try { Checkpoint-Computer -Description 'SecAudit antes de remediar' -RestorePointType MODIFY_SETTINGS } catch { Write-Warning 'No se pudo crear punto de restauración' }",
                "function Ask($t){ (Read-Host \"$t  ¿Aplicar? (s/N)\") -match '^[sSyY]' }",
            ]
            for f in fs:
                lines += ["", f"# [{f.severity}] {f.check} — {f.detail}",
                          f"if (Ask '{_ps_quote(f.check)}') {{ try {{ {f.fix}; Write-Host '  ✓ aplicado' -ForegroundColor Green }} catch {{ Write-Warning $_ }} }}"]
            out["windows"] = "\r\n".join(lines) + "\r\n"
        elif plat in ("linux", "darwin"):
            lines = ["#!/usr/bin/env bash", f"# Script de remediación generado por SecAudit — {stamp}",
                     "# REVÍSALO antes de ejecutarlo. Cada cambio pide confirmación. Ejecutar con sudo.",
                     "set -u", 'ask(){ read -r -p "$1  ¿Aplicar? (s/N) " a; [[ "$a" =~ ^[sSyY] ]]; }',
                     '[[ $EUID -eq 0 ]] || { echo "Ejecuta con sudo"; exit 1; }']
            for f in fs:
                lines += ["", f"# [{f.severity}] {f.check} — {f.detail}",
                          f"if ask {_sh_quote(f.check)}; then {f.fix} && echo '  ✓ aplicado'; fi"]
            out[plat] = "\n".join(lines) + "\n"
        elif plat == "android":
            lines = ["#!/usr/bin/env bash", f"# Ajustes Android vía ADB — SecAudit {stamp}", "# Revísalo antes de ejecutarlo.",
                     'ask(){ read -r -p "$1  ¿Aplicar? (s/N) " a; [[ "$a" =~ ^[sSyY] ]]; }']
            for f in fs:
                lines += ["", f"# [{f.severity}] {f.check}", f"if ask {_sh_quote(f.check)}; then {f.fix}; fi"]
            out["android"] = "\n".join(lines) + "\n"
    return out


def _ps_quote(s: str) -> str:
    return s.replace("'", "''")


def _sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


# --------------------------------------------------------------------- pipeline
def enrich(r: Report) -> None:
    for f in r.findings:
        derive_fix(f)
        tag(f)
    paths = attack_paths(r.findings)
    r.extra["attack_paths"] = paths
    r.extra["compliance"] = compliance(r.findings)
    r.extra["priorities"] = priorities(r.findings, paths)
    r.extra["fix_scripts"] = fix_scripts(r.findings, r.os)
