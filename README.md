<p align="center">
  <img src="assets/logo.png" width="96" alt="Logo de .lucxifvr_">
</p>

<h1 align="center">SecAudit</h1>

<p align="center">
  <b>por <a href="https://lucxifvr-dev.github.io">.lucxifvr_</a></b> &nbsp;·&nbsp; <code>// dev &amp; cybersecurity</code>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-f5a524"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-141110">
  <img alt="Sin dependencias" src="https://img.shields.io/badge/dependencias-0-e5243b">
  <a href="https://github.com/lucxifvr-dev/secaudit/actions"><img alt="Pruebas" src="https://github.com/lucxifvr-dev/secaudit/actions/workflows/tests.yml/badge.svg"></a>
</p>

---

Auditoría de seguridad unificada para **Windows, Linux, macOS, Android, redes, sitios web y código**, con panel gráfico local. Sin dependencias: sólo Python 3.10+. Ningún dato sale de tu equipo, salvo la consulta de versiones de paquetes a OSV.dev (desactivable con `--offline`).

## Instalación

```bash
git clone https://github.com/lucxifvr-dev/secaudit.git && cd secaudit
pip install .        # opcional: añade el comando `secaudit`
```

No tiene dependencias externas; también funciona sin instalar, con `python -m secaudit`.

## Empezar

**Windows:** doble clic en `SecAudit.bat` (clic derecho › *Ejecutar como administrador* para los controles completos).
**Linux / macOS:** `sudo ./secaudit.sh`

Se abre el panel en el navegador. Eliges qué auditar, pulsas *Iniciar escaneo* y en segundos tienes el resultado.

## Lo que lo hace distinto

| Función | Qué hace |
|---|---|
| **Rutas de ataque** | Cruza los hallazgos y muestra cómo un atacante los encadenaría (ransomware, toma por RDP, robo de credenciales, MITM, suplantación de correo, teléfono comprometido…) y **qué eslabón romper** para cortar toda la cadena. |
| **Arregla esto primero** | Prioriza según gravedad, cuántas rutas de ataque rompe cada arreglo y si se puede automatizar. |
| **Scripts de remediación** | Genera un `.ps1` / `.sh` revisable: confirmación por cada cambio y punto de restauración en Windows. SecAudit nunca los ejecuta por ti. |
| **Cumplimiento** | Relaciona cada control con CIS v8, NIST CSF, ISO 27001:2022, OWASP Top 10 y OWASP MASVS. |
| **Historial y comparación** | Guarda cada escaneo, dibuja la evolución de la puntuación y marca lo **nuevo** y lo **resuelto**. |
| **Excepciones con vencimiento** | `.secaudit-ignore.json` acepta riesgos con motivo y fecha de caducidad; al vencer, el hallazgo vuelve a aparecer. |
| **Integración CI/CD** | Salida SARIF para GitHub Code Scanning y `--fail-on` para cortar despliegues. |

## Módulos

- **Sistema**
  - Windows: soporte del SO, firewall, Defender (tiempo real, firmas, protección contra alteraciones, PUA, ASR), BitLocker, Secure Boot, TPM, UAC, SMBv1 y firma SMB, RDP/NLA, cuentas, inicio automático, política de contraseñas y bloqueo, parches, LLMNR, NetBIOS, WDigest, protección LSA, AutoRun, PowerShell 2.0 y registro de scripts.
  - Linux: SSH efectivo, firewall, UID 0, contraseñas vacías, sudo sin contraseña, permisos de archivos críticos, sysctl, parches y actualizaciones automáticas, SUID explotables (GTFOBins), archivos escribibles por todos, SELinux/AppArmor, auditd y fail2ban.
  - macOS: FileVault, SIP, Gatekeeper, firewall y modo sigilo, SSH, actualizaciones.
- **Red:** puertos expuestos **con el programa que los abre**, y escaneo TCP con detección de servicio y versión anunciada.
- **Web (pasivo):** TLS y protocolos antiguos, certificado, cabeceras, CSP en detalle, cookies de sesión, CORS, integridad de scripts de terceros (SRI), contenido mixto, formularios inseguros, secretos en el HTML, 11 archivos sensibles expuestos (con firma de contenido para evitar falsos positivos), security.txt, SPF/DMARC/CAA.
- **Android (ADB, sin root):** parche, cifrado, Verified Boot, bootloader, root, bloqueo de pantalla, depuración USB e inalámbrica, Play Protect, fuentes desconocidas, CA de usuario, proxy, DNS privado, apps fuera de tienda, administradores de dispositivo, accesibilidad, lectores de notificaciones.
- **Código:** secretos (enmascarados en el informe), inyección SQL y de comandos, deserialización, TLS sin verificar, XSS, criptografía débil, manifiestos Android, Docker, GitHub Actions, Terraform; dependencias vulnerables en PyPI, npm, Go, Maven, crates.io, RubyGems y Packagist; permisos NTFS/POSIX.

## Línea de comandos

```powershell
python -m secaudit                                  # panel gráfico
python -m secaudit system --html sistema.html --fix-script arreglar.ps1
python -m secaudit web https://ejemplo.com
python -m secaudit network --scan 192.168.1.10 --ports 1-1024
python -m secaudit android
python -m secaudit code C:\proyecto --sarif r.sarif --fail-on HIGH
python -m secaudit all --web ejemplo.com --code . --android --html informe.html
```

Ejemplo de `.secaudit-ignore.json` (el botón *Copiar excepción* del panel lo genera):

```json
[{"id": "3f9a1c0b7e21", "reason": "Servidor de pruebas aislado", "expires": "2027-03-01"},
 {"check": "Escucha 8080.*", "reason": "Servidor de desarrollo"}]
```

## Seguridad del propio SecAudit

- El panel escucha sólo en `127.0.0.1`. Usa un token aleatorio de 256 bits por sesión, que se canjea por una cookie HttpOnly SameSite=Strict.
- Comprueba la cabecera Host (contra DNS rebinding) y el origen de cada POST (contra CSRF). Las entradas se validan con lista blanca.
- La CSP es estricta y el script se autoriza por hash SHA-256, sin `unsafe-inline`. Los datos se insertan siempre como texto: un hallazgo malicioso no puede inyectar HTML.
- Los comandos se lanzan sin shell. Los secretos aparecen enmascarados en los informes, y el historial se guarda en `~/.secaudit` con permisos 600.
- 33 pruebas automáticas en Windows, Linux y macOS (GitHub Actions): `python -m unittest discover -s tests -v`

Escanea sólo equipos y sitios propios o con autorización.

Vulnerabilidades: ver [SECURITY.md](SECURITY.md).

## Licencia y marca

SecAudit es **código abierto** bajo la [licencia MIT](LICENSE). Puedes usarlo, modificarlo y redistribuirlo, también con fines comerciales, **siempre que conserves el aviso `Copyright (c) 2026 .lucxifvr_`** y el texto de la licencia en todas las copias.

El nombre `.lucxifvr_` y su logotipo son marcas de su autor y no están incluidos en la licencia MIT. Puedes decir que tu proyecto está *basado en SecAudit de .lucxifvr_*, pero no presentarlo como la versión oficial. Los detalles están en [NOTICE](NOTICE).

---

<p align="center">
  Hecho por <a href="https://lucxifvr-dev.github.io"><b>.lucxifvr_</b></a> &nbsp;·&nbsp;
  <a href="https://github.com/lucxifvr-dev">GitHub</a>
</p>
