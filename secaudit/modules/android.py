"""Auditoría de dispositivos Android vía ADB, sin root."""
from __future__ import annotations

import re
from datetime import date

from ..core import Finding, run

M = "android"


def _sh(serial: str | None, *cmd: str) -> str:
    base = ["adb"] + (["-s", serial] if serial else [])
    return run(base + ["shell", *cmd], timeout=30)[1].strip()


def devices() -> list[str]:
    code, out = run(["adb", "devices"])
    return [l.split()[0] for l in out.splitlines()[1:] if l.strip().endswith("device")]


def audit(serial: str | None = None) -> list[Finding]:
    if serial and not re.fullmatch(r"[\w.:\-]{1,64}", serial):
        raise ValueError("Número de serie ADB inválido")
    devs = devices()
    if not devs:
        return [Finding(M, "ADB", "INFO", "No hay dispositivos Android conectados (o adb no está instalado)",
                        "Instale platform-tools, active Depuración USB y autorice este equipo")]
    serial = serial or devs[0]
    g = lambda *c: _sh(serial, *c)  # noqa: E731
    prop = lambda k: g("getprop", k)  # noqa: E731
    f: list[Finding] = [Finding(M, "Dispositivo", "INFO",
                                f"{prop('ro.product.manufacturer')} {prop('ro.product.model')} — Android {prop('ro.build.version.release')} (SDK {prop('ro.build.version.sdk')})")]

    # Parche de seguridad
    patch = prop("ro.build.version.security_patch")
    try:
        days = (date.today() - date.fromisoformat(patch)).days
        f.append(Finding(M, "Parche de seguridad", "PASS" if days <= 90 else ("CRITICAL" if days > 365 else "HIGH"),
                         f"{patch} ({days} días)", "Instalar la última actualización del fabricante"))
    except ValueError:
        f.append(Finding(M, "Parche de seguridad", "INFO", patch or "desconocido"))

    sdk = prop("ro.build.version.sdk")
    if sdk.isdigit() and int(sdk) < 31:
        f.append(Finding(M, "Versión de Android", "HIGH", f"SDK {sdk} probablemente sin soporte", "Actualizar o reemplazar el dispositivo"))

    # Cifrado
    crypto = prop("ro.crypto.state")
    f.append(Finding(M, "Cifrado", "PASS" if crypto == "encrypted" else "CRITICAL", crypto or "desconocido", "Activar cifrado del dispositivo"))

    # Bootloader / verified boot / build
    vb = prop("ro.boot.verifiedbootstate")
    f.append(Finding(M, "Verified Boot", "PASS" if vb == "green" else "HIGH", vb or "?", "Bloquear bootloader"))
    if prop("ro.boot.flash.locked") == "0":
        f.append(Finding(M, "Bootloader", "HIGH", "Desbloqueado", "fastboot flashing lock"))
    if prop("ro.debuggable") == "1" or "test-keys" in prop("ro.build.tags"):
        f.append(Finding(M, "Build de depuración", "HIGH", "ROM debuggable o firmada con test-keys", "Usar ROM oficial de producción"))
    if "su" in g("which", "su"):
        f.append(Finding(M, "Root", "CRITICAL", "Binario su presente", "Eliminar root"))

    # Bloqueo de pantalla: "locksettings verify" sin credencial sólo tiene éxito si NO hay PIN/patrón/contraseña.
    ver = g("locksettings", "verify").lower()
    if "verified successfully" in ver:
        f.append(Finding(M, "Bloqueo de pantalla", "CRITICAL", "Sin PIN, patrón ni contraseña: cualquiera que tome el teléfono accede a todo",
                         "Ajustes > Seguridad > Bloqueo de pantalla"))
    elif ver:
        f.append(Finding(M, "Bloqueo de pantalla", "PASS", "Credencial configurada"))
    else:
        f.append(Finding(M, "Bloqueo de pantalla", "INFO", "No se pudo determinar"))

    # Ajustes globales
    settings = [
        ("global", "adb_enabled", "1", "MEDIUM", "Depuración USB activa", "Desactivar Depuración USB tras auditar"),
        ("global", "adb_wifi_enabled", "1", "HIGH", "Depuración inalámbrica activa", "Desactivar depuración inalámbrica"),
        ("global", "development_settings_enabled", "1", "LOW", "Opciones de desarrollador activas", "Desactivarlas"),
        ("secure", "install_non_market_apps", "1", "MEDIUM", "Fuentes desconocidas permitidas", "Desactivar"),
        ("global", "package_verifier_enable", "0", "HIGH", "Verificación de apps (Play Protect) desactivada", "Activar Play Protect"),
        ("global", "stay_on_while_plugged_in", "7", "LOW", "Pantalla siempre encendida al cargar", "Desactivar"),
        ("system", "screen_off_timeout", None, None, "", ""),
    ]
    adb = f"adb -s {serial} shell settings put"
    for ns, key, bad, sev, msg, fix in settings:
        val = g("settings", "get", ns, key)
        if key == "screen_off_timeout":
            if val.isdigit() and int(val) > 300000:
                f.append(Finding(M, "Bloqueo automático", "LOW", f"{int(val)//1000}s", "≤ 2 minutos"))
            continue
        if val == bad:
            good = {"package_verifier_enable": "1", "stay_on_while_plugged_in": "0"}.get(key, "0")
            f.append(Finding(M, key, sev, msg, fix, fix=f"{adb} {ns} {key} {good}"))
        else:
            f.append(Finding(M, key, "PASS", f"={val}"))

    # Red
    if g("settings", "get", "global", "http_proxy") not in ("null", "", ":0"):
        f.append(Finding(M, "Proxy global", "MEDIUM", g("settings", "get", "global", "http_proxy"), "Verificar que el proxy sea legítimo"))
    pdns = g("settings", "get", "global", "private_dns_mode")
    f.append(Finding(M, "DNS privado", "PASS" if pdns in ("hostname", "opportunistic") else "LOW", pdns, "Activar DNS privado (DoT)"))
    certs = g("ls", "/data/misc/user/0/cacerts-added")
    if certs and "No such file" not in certs and "denied" not in certs:
        f.append(Finding(M, "CA de usuario instaladas", "MEDIUM", certs[:200], "Eliminar certificados CA no reconocidos"))

    # Apps
    third = [l.replace("package:", "") for l in g("pm", "list", "packages", "-3").splitlines()]
    f.append(Finding(M, "Apps de terceros", "INFO", f"{len(third)} instaladas"))
    sideload = [l for l in g("pm", "list", "packages", "-3", "-i").splitlines()
                if "installer=null" in l or "installer=com.android.shell" in l]
    if sideload:
        f.append(Finding(M, "Apps instaladas fuera de tienda", "MEDIUM", ", ".join(s.split()[0].replace("package:", "") for s in sideload[:15]),
                         "Revisar origen de estas apps"))
    admins = re.findall(r"admin=\{?ComponentInfo\{([^/]+)", g("dumpsys", "device_policy"))
    if admins:
        f.append(Finding(M, "Administradores de dispositivo", "MEDIUM", ", ".join(sorted(set(admins))), "Revocar los no reconocidos"))
    a11y = g("settings", "get", "secure", "enabled_accessibility_services")
    if a11y not in ("null", ""):
        f.append(Finding(M, "Servicios de accesibilidad", "MEDIUM", a11y[:200], "Abusados por malware: revocar los no reconocidos"))
    notif = g("settings", "get", "secure", "enabled_notification_listeners")
    if notif not in ("null", ""):
        f.append(Finding(M, "Lectores de notificaciones", "LOW", notif[:200], "Revisar permisos"))
    return f
