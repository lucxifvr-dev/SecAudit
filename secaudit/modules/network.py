"""Red: puertos en escucha con el programa responsable, y escaneo TCP de un host autorizado."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor

from ..core import Finding, os_name, run

M = "network"

RISKY = {
    21: ("FTP", "HIGH", "Credenciales en texto plano; usar SFTP"),
    23: ("Telnet", "CRITICAL", "Deshabilitar Telnet; usar SSH"),
    25: ("SMTP", "LOW", "Verificar que no sea relay abierto"),
    53: ("DNS", "LOW", "Evitar resolver recursivo abierto"),
    69: ("TFTP", "HIGH", "Deshabilitar TFTP"),
    110: ("POP3", "MEDIUM", "Usar POP3S (995)"),
    111: ("RPCbind", "MEDIUM", "Deshabilitar rpcbind si no se usa NFS"),
    135: ("MS-RPC", "MEDIUM", "No exponer a redes no confiables"),
    139: ("NetBIOS", "HIGH", "Bloquear en el perímetro"),
    143: ("IMAP", "MEDIUM", "Usar IMAPS (993)"),
    161: ("SNMP", "HIGH", "Usar SNMPv3; cambiar comunidad 'public'"),
    445: ("SMB", "HIGH", "No exponer SMB a redes no confiables"),
    512: ("rexec", "CRITICAL", "Deshabilitar servicios r*"),
    513: ("rlogin", "CRITICAL", "Deshabilitar servicios r*"),
    873: ("rsync", "MEDIUM", "Exigir autenticación en rsyncd"),
    1433: ("MSSQL", "HIGH", "Restringir a red interna"),
    1521: ("Oracle", "HIGH", "Restringir a red interna"),
    1883: ("MQTT", "MEDIUM", "Exigir autenticación y TLS (8883)"),
    2049: ("NFS", "HIGH", "Restringir exports"),
    2375: ("Docker API sin TLS", "CRITICAL", "Nunca exponer el socket Docker sin TLS"),
    3306: ("MySQL", "HIGH", "Escuchar sólo en 127.0.0.1"),
    3389: ("RDP", "HIGH", "Exigir VPN + NLA"),
    5432: ("PostgreSQL", "HIGH", "Escuchar sólo en 127.0.0.1"),
    5555: ("ADB por red", "CRITICAL", "Desactivar depuración ADB por TCP"),
    5900: ("VNC", "HIGH", "Usar túnel SSH/VPN"),
    5984: ("CouchDB", "HIGH", "Activar autenticación"),
    6379: ("Redis", "CRITICAL", "bind 127.0.0.1 y requirepass"),
    8080: ("HTTP alternativo", "LOW", "Revisar si debe estar expuesto"),
    9200: ("Elasticsearch", "CRITICAL", "Activar seguridad y no exponer"),
    10250: ("Kubelet", "CRITICAL", "Exigir autenticación del kubelet"),
    11211: ("Memcached", "HIGH", "bind 127.0.0.1"),
    27017: ("MongoDB", "CRITICAL", "Activar autenticación y bind local"),
}
COMMON = sorted(set(RISKY) | {22, 80, 443, 465, 587, 993, 995, 8443, 5000, 8000, 8888, 5601, 3000, 9000, 9090, 7001, 4443})
BANNERS = [(r"^SSH-", "SSH"), (r"^220.*FTP", "FTP"), (r"^220.*SMTP|ESMTP", "SMTP"), (r"^\+OK", "POP3"),
           (r"^\* OK", "IMAP"), (r"^HTTP/", "HTTP"), (r"redis", "Redis"), (r"^RFB ", "VNC"), (r"mysql|MariaDB", "MySQL")]
LOCAL = {"127.0.0.1", "::1", "localhost"}


# ------------------------------------------------------------------ puertos locales
def _listeners() -> list[tuple[str, int, str]]:
    """Devuelve [(dirección, puerto, proceso)]."""
    out: list[tuple[str, int, str]] = []
    name = os_name()
    if name == "windows":
        ps = ("$p=@{}; Get-Process | ForEach-Object { $p[$_.Id]=$_.ProcessName }; "
              "@(Get-NetTCPConnection -State Listen | ForEach-Object { @{a=$_.LocalAddress; p=$_.LocalPort; n=$p[[int]$_.OwningProcess]} }) | ConvertTo-Json -Compress")
        code, txt = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=60)
        try:
            data = json.loads(txt.strip())
            data = data if isinstance(data, list) else [data]   # un solo puerto llega como objeto suelto
            out = [(d["a"], int(d["p"]), d.get("n") or "?") for d in data]
        except (ValueError, KeyError, TypeError):
            code, txt = run(["netstat", "-ano", "-p", "TCP"])
            for line in txt.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[3].upper() in ("LISTENING", "ESCUCHANDO"):
                    a, _, p = parts[1].rpartition(":")
                    out.append((a, int(p), f"PID {parts[4]}"))
    elif name == "linux":
        code, txt = run(["ss", "-ltnpH"])
        for line in txt.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                a, _, p = parts[3].rpartition(":")
                proc = re.search(r'users:\(\("([^"]+)"', line)
                if p.isdigit():
                    out.append((a.split("%")[0], int(p), proc.group(1) if proc else "?"))
    else:
        code, txt = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        for line in txt.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 9:
                a, _, p = parts[8].rpartition(":")
                if p.isdigit():
                    out.append((a, int(p), parts[0]))
    return out


def listening() -> list[Finding]:
    f: list[Finding] = []
    seen: dict[int, set[str]] = {}
    local_only = 0
    for addr, port, proc in _listeners():
        a = addr.strip("[]")
        if a in LOCAL or a.startswith("127."):
            local_only += 1
            continue
        seen.setdefault(port, set()).add(proc)
    for port in sorted(seen):
        procs = ", ".join(sorted(seen[port]))
        name, sev, fix = RISKY.get(port, (f"tcp/{port}", "INFO", "Confirmar que el servicio es necesario"))
        if port >= 49152 and sev == "INFO":
            continue  # puertos dinámicos (RPC de Windows): ruido
        f.append(Finding(M, f"Escucha {port} ({name})", sev, f"Expuesto a la red por: {procs}", fix))
    f.append(Finding(M, "Servicios sólo locales", "PASS", f"{local_only} servicios escuchan únicamente en localhost"))
    if not seen:
        f.append(Finding(M, "Puertos en escucha", "PASS", "No hay servicios expuestos fuera de localhost"))
    return f


# ------------------------------------------------------------------ escaneo remoto
def _probe(host: str, port: int, timeout: float) -> tuple[int, str] | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(1.2)
            try:
                banner = s.recv(160)
                if not banner and port in (80, 8080, 8000, 8888, 3000, 9000):
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                    banner = s.recv(160)
            except OSError:
                banner = b""
            return port, banner.decode(errors="replace").strip()
    except OSError:
        return None


def validate_host(host: str) -> str:
    """Rechaza rangos y valores que no sean un único host (evita escaneos masivos por error)."""
    host = host.strip()
    if not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,253}", host) or "/" in host:
        raise ValueError("Host inválido: indica una sola IP o nombre, sin rangos")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if ip.is_multicast or ip.is_unspecified:
            raise ValueError("Dirección no escaneable")
    except ValueError as e:
        if "escaneable" in str(e):
            raise
    return host.strip("[]")


def scan(host: str, ports: list[int] | None = None, timeout: float = 0.8) -> list[Finding]:
    """Escaneo TCP connect. Úsese sólo contra equipos propios o con autorización."""
    host = validate_host(host)
    ports = ports or COMMON
    with ThreadPoolExecutor(max_workers=min(200, len(ports))) as ex:
        results = [r for r in ex.map(lambda p: _probe(host, p, timeout), ports) if r]
    f = []
    for port, banner in results:
        name, sev, fix = RISKY.get(port, (f"tcp/{port}", "INFO", "Verificar necesidad"))
        svc = next((n for rx, n in BANNERS if re.search(rx, banner, re.I)), "")
        if svc and svc.lower() not in name.lower():
            name = f"{name} → {svc}"
        ver = re.search(r"(OpenSSH[_\s][\w.]+|Apache/[\d.]+|nginx/[\d.]+|Microsoft-IIS/[\d.]+|vsFTPd [\d.]+|ProFTPD [\d.]+)", banner)
        detail = "Puerto abierto" + (f" · versión anunciada: {ver.group(1)}" if ver else "")
        f.append(Finding(M, f"{host}:{port} ({name})", sev, detail, fix, banner[:120]))
    if not results:
        f.append(Finding(M, f"Escaneo {host}", "PASS", f"Ningún puerto abierto de {len(ports)} probados"))
    return f


def parse_ports(spec: str) -> list[int]:
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if a > b:
                a, b = b, a
            out.update(range(a, b + 1))
        else:
            out.add(int(part))
    ports = sorted(p for p in out if 0 < p < 65536)
    if not ports:
        raise ValueError("Lista de puertos vacía o inválida")
    return ports
