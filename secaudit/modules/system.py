"""Auditoría de cumplimiento del sistema operativo local (Windows, Linux, macOS)."""
from __future__ import annotations

import json
import os
import re
import stat
from datetime import date
from pathlib import Path

from ..core import Finding, os_name, ps_quote, run, sh_quote

M = "system"


def audit() -> list[Finding]:
    name = os_name()
    if name == "windows":
        return _windows()
    if name == "linux":
        return _linux()
    if name == "darwin":
        return _macos()
    return [Finding(M, "SO", "INFO", f"Sistema {name} no soportado para auditoría local")]


# ======================================================================= Windows
# Una sola invocación de PowerShell que devuelve JSON: ~10x más rápido que un proceso por control.
WIN_PROBE = r"""
$ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue'
$r=[ordered]@{}
function T($k,[scriptblock]$b){ try { $r[$k] = & $b } catch { $r[$k] = $null } }
$pol='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$ts='HKLM:\System\CurrentControlSet\Control\Terminal Server'
T admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
T os { $o=Get-CimInstance Win32_OperatingSystem; @{cap=$o.Caption; build=[int]$o.BuildNumber} }
T fw { @(Get-NetFirewallProfile | ForEach-Object { @{n="$($_.Name)"; e=[bool]$_.Enabled; inb="$($_.DefaultInboundAction)"} }) }
T def { $s=Get-MpComputerStatus; if($s){ @{rt=$s.RealTimeProtectionEnabled; av=$s.AntivirusEnabled; age=$s.AntivirusSignatureAge; tamper=$s.IsTamperProtected} } }
T pua { (Get-MpPreference).PUAProtection }
T asr { @((Get-MpPreference).AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 1 }).Count }
T bl { "$((Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus)" }
T bl2 { (Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'").ProtectionStatus }
T uac { (Get-ItemProperty $pol).EnableLUA }
T uacp { (Get-ItemProperty $pol).ConsentPromptBehaviorAdmin }
T smb1 { (Get-SmbServerConfiguration).EnableSMB1Protocol }
T smbsign { (Get-SmbServerConfiguration).RequireSecuritySignature }
T shares { @(Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object Name) }
T rdp { (Get-ItemProperty $ts).fDenyTSConnections }
T nla { (Get-ItemProperty "$ts\WinStations\RDP-Tcp").UserAuthentication }
T guest { @(Get-LocalUser | Where-Object { $_.SID -like '*-501' -and $_.Enabled } | ForEach-Object Name) }
T nopw { @(Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired } | ForEach-Object Name) }
T admins { @(Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object Name) }
T hotfix { (Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn.ToString('yyyy-MM-dd') }
T llmnr { (Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient').EnableMulticast }
T nbt { @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | ForEach-Object TcpipNetbiosOptions) }
T wdigest { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest').UseLogonCredential }
T lsa { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').RunAsPPL }
T autologon { $w=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; @{on="$($w.AutoAdminLogon)"; pw=[bool]$w.DefaultPassword} }
T autorun { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer').NoDriveTypeAutoRun }
T secureboot { Confirm-SecureBootUEFI }
T tpm { (Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm).IsEnabled_InitialValue }
T sbl { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging }
T psv2 { "$((Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root).State)" }
T wu { "$((Get-Service wuauserv).StartType)" }
$r | ConvertTo-Json -Depth 4 -Compress
"""

REG_POL = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"


def _win_probe() -> dict:
    code, out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WIN_PROBE], timeout=180)
    m = re.search(r"\{.*\}\s*$", out, re.S)
    try:
        d = json.loads(m.group(0)) if m else {}
        # PowerShell convierte una lista de un solo elemento en un valor suelto: normalizar a lista,
        # si no "Administrator" se recorre letra por letra y aparecen 13 "administradores".
        for k in ("fw", "guest", "nopw", "admins", "shares", "nbt"):
            v = d.get(k)
            if v is not None and not isinstance(v, list):
                d[k] = [v]
        return d
    except ValueError:
        return {}


def _windows() -> list[Finding]:
    d = _win_probe()
    f: list[Finding] = []
    if not d:
        return [Finding(M, "PowerShell", "INFO", "No se pudo consultar el sistema con PowerShell")]
    admin = bool(d.get("admin"))
    need = "" if admin else " (ejecuta como administrador para comprobarlo)"
    if not admin:
        f.append(Finding(M, "Privilegios de la auditoría", "INFO", "Sin administrador: algunos controles no se pueden verificar"))

    # Soporte del sistema operativo
    osd = d.get("os") or {}
    cap, build = str(osd.get("cap", "")), int(osd.get("build") or 0)
    if build and build < 22000 and "LTSC" not in cap and "Server" not in cap:
        f.append(Finding(M, "Windows sin soporte", "CRITICAL", f"{cap} (build {build}): Windows 10 dejó de recibir parches el 14-oct-2025",
                         "Actualizar a Windows 11 o contratar ESU"))
    elif cap:
        f.append(Finding(M, "Versión de Windows", "INFO", f"{cap} (build {build})"))

    # Firewall
    for p in d.get("fw") or []:
        ok = p.get("e")
        f.append(Finding(M, f"Firewall perfil {p['n']}", "PASS" if ok else "HIGH",
                         f"{'Activado' if ok else 'Desactivado'} · entrada por defecto: {p.get('inb')}",
                         f"Set-NetFirewallProfile -Profile {p['n']} -Enabled True"))

    # Defender
    df = d.get("def")
    if isinstance(df, dict):
        rt = df.get("rt")
        f.append(Finding(M, "Defender tiempo real", "PASS" if rt else "CRITICAL", f"Protección en tiempo real: {'activa' if rt else 'inactiva'}",
                         "Set-MpPreference -DisableRealtimeMonitoring $false"))
        age = df.get("age")
        if isinstance(age, int) and age < 60000:
            f.append(Finding(M, "Firmas antivirus", "PASS" if age <= 3 else ("HIGH" if age > 14 else "MEDIUM"),
                             f"Firmas con {age} días", "Update-MpSignature"))
        if df.get("tamper") is False:
            f.append(Finding(M, "Protección contra alteraciones", "MEDIUM", "Desactivada: el malware puede apagar Defender",
                             "Activarla en Seguridad de Windows > Protección antivirus"))
        if d.get("pua") == 0:
            f.append(Finding(M, "Bloqueo de apps no deseadas (PUA)", "LOW", "Desactivado", "Set-MpPreference -PUAProtection Enabled"))
        if d.get("asr") == 0:
            f.append(Finding(M, "Reglas de reducción de superficie (ASR)", "LOW", "Ninguna regla en modo bloqueo",
                             "Configurar reglas ASR por GPO/Intune"))
    else:
        f.append(Finding(M, "Defender", "INFO", "No disponible (¿otro antivirus instalado?)"))

    # Cifrado de disco
    bl, bl2 = d.get("bl") or "", d.get("bl2")
    if bl in ("On", "Off") or bl2 in (0, 1):
        ok = bl == "On" or bl2 == 1
        f.append(Finding(M, "BitLocker unidad sistema", "PASS" if ok else "HIGH",
                         "Protegida" if ok else "Sin cifrar: quien robe el disco lee todo", "Habilitar BitLocker (manage-bde -on C:)"))
    else:
        f.append(Finding(M, "BitLocker", "INFO", "No se pudo consultar" + need))

    # Arranque y hardware
    sb = d.get("secureboot")
    if sb is not None:
        f.append(Finding(M, "Arranque seguro (Secure Boot)", "PASS" if sb else "MEDIUM",
                         "Activo" if sb else "Inactivo: permite bootkits", "Activar Secure Boot en la UEFI"))
    tpm = d.get("tpm")
    if tpm is not None:
        f.append(Finding(M, "TPM", "PASS" if tpm else "MEDIUM", "Habilitado" if tpm else "Deshabilitado", "Habilitar TPM en la UEFI"))

    # UAC
    uac = d.get("uac")
    f.append(Finding(M, "UAC", "PASS" if uac == 1 else "HIGH",
                     "Activado" if uac == 1 else f"Desactivado (EnableLUA={uac}): todo corre con privilegios completos",
                     f"Set-ItemProperty '{REG_POL}' -Name EnableLUA -Value 1"))
    if uac == 1 and d.get("uacp") == 0:
        f.append(Finding(M, "UAC sin confirmación", "MEDIUM", "Los administradores elevan sin aviso",
                         f"Set-ItemProperty '{REG_POL}' -Name ConsentPromptBehaviorAdmin -Value 5"))

    # SMB
    if d.get("smb1") is not None:
        f.append(Finding(M, "SMBv1", "CRITICAL" if d["smb1"] else "PASS", "Habilitado (WannaCry/EternalBlue)" if d["smb1"] else "Deshabilitado",
                         "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"))
    if d.get("smbsign") is False:
        f.append(Finding(M, "Firma SMB obligatoria", "MEDIUM", "No exigida: permite ataques de retransmisión NTLM",
                         "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force"))
    if d.get("shares"):
        f.append(Finding(M, "Carpetas compartidas", "LOW", ", ".join(d["shares"]), "Revisar permisos de cada recurso compartido"))

    # RDP
    if d.get("rdp") == 0:
        nla = d.get("nla")
        f.append(Finding(M, "Escritorio remoto", "MEDIUM" if nla == 1 else "HIGH",
                         f"RDP habilitado ({'con' if nla == 1 else 'SIN'} autenticación a nivel de red)",
                         "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1"))
    else:
        f.append(Finding(M, "Escritorio remoto", "PASS", "RDP deshabilitado"))

    # Cuentas
    guest = d.get("guest") or []
    f.append(Finding(M, "Cuenta invitado", "HIGH" if guest else "PASS", f"Habilitada: {', '.join(guest)}" if guest else "Deshabilitada",
                     f"Disable-LocalUser -Name {ps_quote(guest[0])}" if guest else ""))
    nopw = d.get("nopw") or []
    if nopw:
        f.append(Finding(M, "Cuentas sin contraseña obligatoria", "HIGH", ", ".join(nopw), "Asignar contraseña a estas cuentas"))
    admins = d.get("admins") or []
    if admins:
        f.append(Finding(M, "Administradores locales", "MEDIUM" if len(admins) > 2 else "INFO",
                         f"{len(admins)}: {', '.join(admins)}", "Usar una cuenta estándar para el día a día"))
    al = d.get("autologon") or {}
    if al.get("on") == "1":
        f.append(Finding(M, "Inicio de sesión automático", "HIGH" if al.get("pw") else "MEDIUM",
                         "Activo" + (" con contraseña en texto plano en el registro" if al.get("pw") else ""),
                         "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name AutoAdminLogon -Value 0"))

    # Política de contraseñas y bloqueo (net accounts, también en español)
    out = run(["net", "accounts"])[1]
    m = re.search(r"(?:Minimum password length|Longitud m.nima de la contrase.a)[^\d\n]*(\d+)", out, re.I)
    if m:
        n = int(m.group(1))
        f.append(Finding(M, "Longitud mínima contraseña", "PASS" if n >= 12 else ("HIGH" if n < 8 else "MEDIUM"),
                         f"{n} caracteres", "net accounts /minpwlen:12"))
    m = re.search(r"(?:Lockout threshold|Umbral de bloqueo)[^\n:]*:\s*(\S+)", out, re.I)
    if m:
        v = m.group(1)
        ok = v.isdigit() and 0 < int(v) <= 10
        f.append(Finding(M, "Bloqueo por intentos fallidos", "PASS" if ok else "MEDIUM",
                         f"Umbral: {v}", "net accounts /lockoutthreshold:10"))

    # Parches
    hf = d.get("hotfix") or ""
    if re.match(r"\d{4}-\d{2}-\d{2}$", hf):
        days = (date.today() - date.fromisoformat(hf)).days
        f.append(Finding(M, "Último parche", "PASS" if days <= 45 else ("HIGH" if days > 90 else "MEDIUM"),
                         f"Instalado el {hf} (hace {days} días)", "Ejecutar Windows Update"))
    if d.get("wu") == "Disabled":
        f.append(Finding(M, "Servicio Windows Update", "HIGH", "Deshabilitado", "Set-Service wuauserv -StartupType Manual"))

    # Robo de credenciales
    f.append(Finding(M, "LLMNR", "PASS" if d.get("llmnr") == 0 else "LOW",
                     "Deshabilitado" if d.get("llmnr") == 0 else "Habilitado (envenenamiento de nombres)",
                     "New-Item 'HKLM:\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Set-ItemProperty -Name EnableMulticast -Value 0"))
    nbt = d.get("nbt") or []
    if nbt and any(x != 2 for x in nbt):
        f.append(Finding(M, "NetBIOS sobre TCP/IP", "LOW", "Habilitado en al menos un adaptador",
                         "Deshabilitar NetBIOS en las propiedades IPv4 > WINS"))
    if d.get("wdigest") == 1:
        f.append(Finding(M, "WDigest guarda contraseñas", "CRITICAL", "UseLogonCredential=1: contraseñas en claro en memoria (Mimikatz)",
                         "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -Value 0"))
    lsa = d.get("lsa")
    f.append(Finding(M, "Protección LSA (RunAsPPL)", "PASS" if lsa in (1, 2) else "LOW",
                     "Activa" if lsa in (1, 2) else "Inactiva: facilita volcar credenciales",
                     "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -Value 1"))

    # Superficie de ataque
    ar = d.get("autorun")
    if ar != 255:
        f.append(Finding(M, "AutoRun de unidades", "LOW", f"{'No configurado' if ar is None else f'NoDriveTypeAutoRun={ar}'}: los USB pueden ejecutar contenido",
                         "New-Item 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Force | Set-ItemProperty -Name NoDriveTypeAutoRun -Value 255"))
    if d.get("psv2") == "Enabled":
        f.append(Finding(M, "PowerShell 2.0", "MEDIUM", "Instalado: permite evadir el registro y AMSI",
                         "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart"))
    if d.get("sbl") != 1:
        f.append(Finding(M, "Registro de bloques de script", "LOW", "Desactivado: sin rastro forense de PowerShell",
                         "New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Set-ItemProperty -Name EnableScriptBlockLogging -Value 1"))
    return f


# ======================================================================= Linux
def _read(path: str) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def _sshd(f: list[Finding]) -> None:
    code, eff = run(["sshd", "-T"])  # configuración efectiva (incluye sshd_config.d); requiere root
    if code == 0 and "permitrootlogin" in eff:
        opts = dict(l.split(None, 1) for l in eff.lower().splitlines() if " " in l)
    else:
        cfg = _read("/etc/ssh/sshd_config")
        for inc in sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf")) if Path("/etc/ssh/sshd_config.d").is_dir() else []:
            cfg = _read(str(inc)) + "\n" + cfg
        if not cfg:
            return
        cfg = re.split(r"^\s*Match\s", cfg, flags=re.M | re.I)[0]
        opts = {}
        for k, v in re.findall(r"^\s*(\w+)\s+(\S+)", cfg, re.M):
            opts.setdefault(k.lower(), v.lower())   # en sshd gana la PRIMERA aparición
    checks = [("permitrootlogin", {"no", "prohibit-password", "without-password"}, "HIGH", "PermitRootLogin no"),
              ("passwordauthentication", {"no"}, "MEDIUM", "PasswordAuthentication no (usar llaves)"),
              ("permitemptypasswords", {"no", None}, "CRITICAL", "PermitEmptyPasswords no"),
              ("x11forwarding", {"no", None}, "LOW", "X11Forwarding no"),
              ("maxauthtries", None, "LOW", "MaxAuthTries 4")]
    for key, good, sev, fix in checks:
        val = opts.get(key)
        ok = (val is not None and val.isdigit() and int(val) <= 4) if key == "maxauthtries" else (val in good)
        f.append(Finding(M, f"SSH {key}", "PASS" if ok else sev, f"{key}={val or 'por defecto'}",
                         f"sed -i 's/^#\\?{fix.split()[0]}.*/{fix}/' /etc/ssh/sshd_config && systemctl reload sshd"
                         if "(" not in fix else fix))


def _linux() -> list[Finding]:
    f: list[Finding] = []
    root = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    if not root:
        f.append(Finding(M, "Privilegios de la auditoría", "INFO", "Sin root: algunos controles no se pueden verificar"))
    _sshd(f)

    osr = _read("/etc/os-release")
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)', osr, re.M)
    if m:
        f.append(Finding(M, "Distribución", "INFO", m.group(1)))

    # Firewall
    fw = ""
    for cmd, pat in ((["ufw", "status"], "Status: active"), (["firewall-cmd", "--state"], "running"),
                     (["nft", "list", "ruleset"], "hook input"), (["iptables", "-S", "INPUT"], "-A INPUT")):
        code, out = run(cmd)
        if code == 0 and pat in out:
            fw = cmd[0]
            break
    f.append(Finding(M, "Firewall", "PASS" if fw else "HIGH",
                     f"Activo ({fw})" if fw else "No se detectó firewall activo", "ufw --force enable"))

    # Cuentas
    uid0 = [l.split(":")[0] for l in _read("/etc/passwd").splitlines() if l.count(":") >= 3 and l.split(":")[2] == "0"]
    f.append(Finding(M, "Usuarios UID 0", "PASS" if uid0 == ["root"] else "CRITICAL", ", ".join(uid0) or "-",
                     "Sólo root debe tener UID 0"))
    shadow = _read("/etc/shadow")
    if shadow:
        empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") > 1 and l.split(":")[1] == ""]
        f.append(Finding(M, "Contraseñas vacías", "CRITICAL" if empty else "PASS", ", ".join(empty) or "Ninguna",
                         " && ".join(f"passwd -l {sh_quote(u)}" for u in empty)))
    sudoers = _read("/etc/sudoers") + "".join(_read(str(p)) for p in Path("/etc/sudoers.d").glob("*")) if Path("/etc/sudoers.d").is_dir() else _read("/etc/sudoers")
    nopw = [l.strip() for l in sudoers.splitlines() if "NOPASSWD" in l and "ALL" in l and not l.lstrip().startswith("#")]
    if nopw:
        f.append(Finding(M, "sudo sin contraseña", "MEDIUM", "; ".join(nopw)[:200], "Quitar NOPASSWD con visudo"))

    # Permisos de archivos críticos
    for p, maxmode in (("/etc/passwd", 0o644), ("/etc/shadow", 0o640), ("/etc/gshadow", 0o640),
                       ("/etc/ssh/sshd_config", 0o644), ("/etc/crontab", 0o644)):
        try:
            mode = stat.S_IMODE(os.stat(p).st_mode)
            ok = mode & ~maxmode == 0
            f.append(Finding(M, f"Permisos {p}", "PASS" if ok else "HIGH", oct(mode), f"chmod {oct(maxmode)[2:]} {p}"))
        except OSError:
            pass

    # Kernel
    for key, want, sev in (("kernel.randomize_va_space", "2", "HIGH"), ("net.ipv4.tcp_syncookies", "1", "MEDIUM"),
                           ("net.ipv4.conf.all.accept_redirects", "0", "LOW"), ("net.ipv4.conf.all.send_redirects", "0", "LOW"),
                           ("net.ipv4.conf.all.rp_filter", "1", "LOW"), ("kernel.kptr_restrict", "1", "LOW"),
                           ("kernel.dmesg_restrict", "1", "LOW"), ("fs.protected_symlinks", "1", "MEDIUM"),
                           ("kernel.yama.ptrace_scope", "1", "LOW")):
        val = _read("/proc/sys/" + key.replace(".", "/")).strip()
        if val:
            ok = val == want or (key in ("kernel.kptr_restrict", "kernel.yama.ptrace_scope") and val >= want)
            f.append(Finding(M, f"sysctl {key}", "PASS" if ok else sev, f"={val}", f"sysctl -w {key}={want}"))

    # Actualizaciones
    code, out = run(["apt", "list", "--upgradable"], timeout=90)
    if code == 0 and "Listing" in out:
        lines = [l for l in out.splitlines() if "/" in l]
        sec = [l for l in lines if "-security" in l]
        f.append(Finding(M, "Paquetes pendientes", "HIGH" if sec else ("MEDIUM" if lines else "PASS"),
                         f"{len(lines)} actualizables ({len(sec)} de seguridad)", "apt-get update && apt-get -y upgrade"))
        ua = _read("/etc/apt/apt.conf.d/20auto-upgrades")
        f.append(Finding(M, "Actualizaciones automáticas", "PASS" if 'Unattended-Upgrade "1"' in ua else "LOW",
                         "unattended-upgrades activo" if 'Unattended-Upgrade "1"' in ua else "No configuradas",
                         "apt-get install -y unattended-upgrades && dpkg-reconfigure -fnoninteractive unattended-upgrades"))
    else:
        code, out = run(["dnf", "-q", "check-update", "--security"], timeout=120)
        if code in (0, 100):
            f.append(Finding(M, "Paquetes de seguridad", "HIGH" if code == 100 else "PASS",
                             "Hay actualizaciones de seguridad" if code == 100 else "Al día", "dnf -y upgrade --security"))

    # SUID y escribibles
    code, out = run(["find", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "-xdev", "-perm", "-4000", "-type", "f"], timeout=90)
    suid = sorted({l for l in out.splitlines() if l.startswith("/")})
    gtfo = {"nmap", "vim", "vi", "find", "bash", "sh", "dash", "zsh", "python", "python2", "python3", "perl", "ruby", "php", "less",
            "more", "awk", "gawk", "env", "cp", "mv", "tar", "zip", "nano", "tee", "dd", "node", "lua", "gdb", "docker", "wget", "curl"}
    risky = [s for s in suid if Path(s).name in gtfo or re.match(r"python\d", Path(s).name)]
    f.append(Finding(M, "Binarios SUID peligrosos", "CRITICAL" if risky else "PASS",
                     ", ".join(risky) or f"{len(suid)} SUID, ninguno explotable conocido (GTFOBins)",
                     " && ".join(f"chmod u-s {sh_quote(s)}" for s in risky)))
    code, out = run(["find", "/etc", "/usr/local/bin", "-xdev", "-type", "f", "-perm", "-0002"], timeout=60)
    ww = [l for l in out.splitlines() if l.startswith("/")]
    f.append(Finding(M, "Archivos de sistema escribibles por todos", "HIGH" if ww else "PASS", ", ".join(ww[:10]) or "Ninguno",
                     " && ".join(f"chmod o-w {sh_quote(w)}" for w in ww[:10])))

    # Defensas
    mac = "SELinux" if _read("/sys/fs/selinux/enforce").strip() == "1" else (
        "AppArmor" if _read("/sys/module/apparmor/parameters/enabled").strip() == "Y" else "")
    f.append(Finding(M, "Control de acceso obligatorio", "PASS" if mac else "MEDIUM", mac or "Ni SELinux ni AppArmor activos",
                     "Habilitar AppArmor o SELinux en modo enforcing"))
    for svc, name, sev in (("auditd", "Auditoría del kernel (auditd)", "LOW"), ("fail2ban", "Fail2ban", "LOW")):
        code, out = run(["systemctl", "is-active", svc])
        if code != 127:
            ok = out.strip() == "active"
            f.append(Finding(M, name, "PASS" if ok else sev, out.strip() or "inactivo", f"systemctl enable --now {svc}"))
    return f


# ======================================================================= macOS
def _macos() -> list[Finding]:
    f: list[Finding] = []
    fwbin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    checks = [
        (["fdesetup", "status"], "FileVault is On", "FileVault", "HIGH", "sudo fdesetup enable"),
        (["csrutil", "status"], "enabled", "SIP", "CRITICAL", "Reactivar SIP desde Recovery: csrutil enable"),
        (["spctl", "--status"], "assessments enabled", "Gatekeeper", "HIGH", "spctl --master-enable"),
        ([fwbin, "--getglobalstate"], "enabled", "Firewall", "HIGH", f"{fwbin} --setglobalstate on"),
        ([fwbin, "--getstealthmode"], "enabled", "Firewall modo sigilo", "LOW", f"{fwbin} --setstealthmode on"),
        (["systemsetup", "-getremotelogin"], "off", "Inicio de sesión remoto (SSH)", "MEDIUM", "systemsetup -setremotelogin off"),
    ]
    for cmd, pat, name, sev, fix in checks:
        code, out = run(cmd)
        if code == 127:
            continue
        ok = pat.lower() in out.lower()
        f.append(Finding(M, name, "PASS" if ok else sev, out.strip()[:120], fix))
    code, out = run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"])
    f.append(Finding(M, "Actualizaciones automáticas", "PASS" if out.strip() == "1" else "LOW", f"={out.strip() or 'no definido'}",
                     "defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool true"))
    code, out = run(["softwareupdate", "-l"], timeout=180)
    pending = "No new software available" not in out
    f.append(Finding(M, "Actualizaciones pendientes", "MEDIUM" if pending else "PASS",
                     "Hay actualizaciones pendientes" if pending else "Al día", "softwareupdate -ia"))
    _sshd(f)
    return f
