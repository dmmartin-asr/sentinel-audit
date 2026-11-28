"""
core/auditor.py · Motor de auditoría de sentinel-audit.

Solo LEE información del sistema: no modifica, borra ni envía nada.
Devuelve datos "puros" (dataclasses y diccionarios), sin colores ni
formato. Quien los presenta es main.py (pantalla) y core/reporter.py
(Word y PDF). Así el mismo motor sirve para todo.

Compatible con Windows y Linux (psutil, platform, socket, datetime).
Las únicas consultas externas son de solo lectura, sin conexión a Internet
y con argumentos fijos: PowerShell (Centro de seguridad y Windows Update
en modo sin conexión) en Windows; systemctl, apt-get -s y dnf -C en Linux.
"""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

import psutil

# ════════════════════════════════════════════════════════════════════
#  Severidades y umbrales
# ════════════════════════════════════════════════════════════════════
CRITICAL = "critical"   # riesgo claro: actuar cuanto antes
WARNING = "warning"     # conviene revisarlo
INFO = "info"           # dato útil, sin riesgo directo
OK = "ok"               # comprobación superada

SEVERITY_ORDER = {CRITICAL: 0, WARNING: 1, INFO: 2, OK: 3}

UPTIME_WARN_DAYS = 7
CPU_WARN = 85.0
RAM_WARN = 85.0
DISK_WARN = 80.0
DISK_CRIT = 90.0

# Sistemas de archivos que no son discos "reales" (Linux): se ignoran.
IGNORED_FSTYPES = {"", "squashfs", "tmpfs", "devtmpfs", "overlay", "iso9660"}

# ════════════════════════════════════════════════════════════════════
#  Conocimiento sobre puertos
# ════════════════════════════════════════════════════════════════════
# puerto: (servicio, explicación sencilla, recomendación, severidad si está expuesto)
PORT_INFO: dict[int, tuple[str, str, str, str]] = {
    21: (
        "FTP",
        "Transferencia de archivos sin cifrar: usuario y contraseña viajan «en claro».",
        "Si no lo necesitas, desactiva el servicio FTP. Si lo necesitas, sustitúyelo por SFTP o FTPS (cifrados).",
        CRITICAL,
    ),
    22: (
        "SSH",
        "Control remoto cifrado. Seguro si está bien configurado, pero muy atacado con contraseñas por fuerza bruta.",
        "Usa autenticación por clave en lugar de contraseña, desactiva el acceso directo de root "
        "y limita en el cortafuegos qué IPs pueden conectarse.",
        WARNING,
    ),
    23: (
        "Telnet",
        "Control remoto antiguo y sin cifrar. Hoy se considera inseguro.",
        "Desactiva Telnet y usa SSH en su lugar.",
        CRITICAL,
    ),
    445: (
        "SMB",
        "Compartir archivos en redes Windows. Explotado por ransomware como WannaCry.",
        "Si no compartes carpetas, desactiva el uso compartido. Nunca expongas el 445 a Internet, "
        "mantén el sistema actualizado y SMBv1 desactivado.",
        WARNING,
    ),
    3389: (
        "RDP",
        "Escritorio remoto de Windows. Objetivo frecuente si queda expuesto a Internet.",
        "Desactiva el Escritorio remoto si no lo usas. Si lo necesitas, exige NLA, contraseñas robustas "
        "y accede a través de una VPN, nunca directamente desde Internet.",
        WARNING,
    ),
}

GENERIC_PORT_RECOMMENDATION = (
    "Comprueba qué programa usa este puerto y ciérralo o bloquéalo en el cortafuegos si no es necesario."
)

# Nombres legibles para puertos habituales (solo para mostrar).
COMMON_SERVICES = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 123: "NTP", 135: "RPC", 137: "NetBIOS",
    138: "NetBIOS", 139: "NetBIOS", 443: "HTTPS", 631: "IPP (impresión)", 1433: "MS SQL",
    1900: "SSDP/UPnP", 3306: "MySQL", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 5986: "WinRM (TLS)", 6379: "Redis", 7680: "Optimización de entrega",
    8080: "HTTP alternativo", 27017: "MongoDB",
}

EXPOSURE_RANK = {"all": 0, "network": 1, "local": 2}


# ════════════════════════════════════════════════════════════════════
#  Modelos de datos
# ════════════════════════════════════════════════════════════════════
@dataclass
class Finding:
    """Un hallazgo de la auditoría con su recomendación."""

    severity: str
    module: str
    title: str
    detail: str
    recommendation: str


@dataclass
class AuditResult:
    """Todo lo que descubre una auditoría."""

    started_at: datetime
    duration_s: float = 0.0
    is_admin: bool = False
    system: dict = field(default_factory=dict)
    resources: dict = field(default_factory=dict)
    interfaces: list[dict] = field(default_factory=list)
    ports: list[dict] = field(default_factory=list)
    users: list[dict] = field(default_factory=list)
    protection: list[dict] = field(default_factory=list)
    updates: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, severity: str, module: str, title: str, detail: str, recommendation: str = "") -> None:
        self.findings.append(Finding(severity, module, title, detail, recommendation))

    def counts(self) -> dict[str, int]:
        result = {sev: 0 for sev in SEVERITY_ORDER}
        for f in self.findings:
            result[f.severity] += 1
        return result

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER[f.severity])


# ════════════════════════════════════════════════════════════════════
#  Utilidades
# ════════════════════════════════════════════════════════════════════
def human_bytes(n: float) -> str:
    """1536 -> '1.5 KB'."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def human_duration(td: timedelta) -> str:
    """timedelta -> '3 d 4 h 12 min'."""
    total = max(int(td.total_seconds()), 0)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    parts = []
    if days:
        parts.append(f"{days} d")
    if days or hours:
        parts.append(f"{hours} h")
    parts.append(f"{minutes} min")
    return " ".join(parts)


def is_admin() -> bool:
    """¿Se ejecuta con privilegios de administrador (Windows) o root (Linux)?"""
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def service_name(port: int, proto: str) -> str:
    if port in PORT_INFO:
        return PORT_INFO[port][0]
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, proto.lower())
    except OSError:
        return "—"


def classify_bind(ip: str) -> str:
    """¿Desde dónde se puede llegar a un puerto según la IP en la que escucha?"""
    if ip in ("0.0.0.0", "::", ""):
        return "all"        # escucha en TODAS las interfaces
    try:
        if ipaddress.ip_address(ip.split("%")[0]).is_loopback:
            return "local"  # 127.0.0.1 / ::1: solo este equipo
    except ValueError:
        pass
    return "network"        # una IP concreta de una interfaz


def process_name(pid: int | None, cache: dict[int, str]) -> str:
    if not pid:  # None (sin permisos) o 0 (proceso inactivo del sistema)
        return "—"
    if pid not in cache:
        try:
            cache[pid] = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            cache[pid] = "?"
    return cache[pid]


# ════════════════════════════════════════════════════════════════════
#  Módulo 1 · Sistema y uptime
# ════════════════════════════════════════════════════════════════════
def check_system(result: AuditResult) -> None:
    boot = datetime.fromtimestamp(psutil.boot_time())
    uptime = datetime.now() - boot
    days = uptime.total_seconds() / 86400

    result.system = {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "—",
        "python": platform.python_version(),
        "boot_time": boot,
        "uptime": human_duration(uptime),
        "uptime_days": round(days, 1),
    }

    if days >= UPTIME_WARN_DAYS:
        result.add(
            WARNING, "Sistema",
            f"Sin reiniciar desde hace {int(days)} días",
            f"Último arranque: {boot:%d/%m/%Y %H:%M}.",
            "Reinicia el equipo para aplicar las actualizaciones de seguridad pendientes. En Windows usa "
            "«Reiniciar», no «Apagar»: con el Inicio rápido, apagar no completa todas las actualizaciones.",
        )
    else:
        result.add(OK, "Sistema", "Reinicio reciente", f"Encendido desde hace {result.system['uptime']}.")


# ════════════════════════════════════════════════════════════════════
#  Módulo 2 · CPU, RAM y disco
# ════════════════════════════════════════════════════════════════════
def check_resources(result: AuditResult) -> None:
    cpu = psutil.cpu_percent(interval=1)  # mide durante 1 s para que sea fiable
    mem = psutil.virtual_memory()

    disks = []
    seen_devices = set()
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts or part.fstype in IGNORED_FSTYPES or part.device in seen_devices:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:  # lector de tarjetas vacío, unidad sin permisos...
            continue
        seen_devices.add(part.device)
        disks.append({
            "mount": part.mountpoint,
            "fstype": part.fstype,
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": usage.percent,
        })

    result.resources = {
        "cpu_percent": cpu,
        "cpu_logical": psutil.cpu_count(logical=True) or 0,
        "cpu_physical": psutil.cpu_count(logical=False) or 0,
        "ram_total": mem.total,
        "ram_used": mem.total - mem.available,
        "ram_percent": mem.percent,
        "disks": disks,
    }

    problems = 0
    if cpu >= CPU_WARN:
        problems += 1
        result.add(
            WARNING, "Recursos", f"CPU muy alta ({cpu:.0f} %)",
            "El procesador está casi al límite en este momento.",
            "Abre el Administrador de tareas (Windows) o «top» (Linux) y revisa qué proceso consume CPU. "
            "Si no lo reconoces, analízalo con el antivirus.",
        )
    if mem.percent >= RAM_WARN:
        problems += 1
        result.add(
            WARNING, "Recursos", f"Memoria RAM muy alta ({mem.percent:.0f} %)",
            f"Libre: {human_bytes(mem.available)} de {human_bytes(mem.total)}.",
            "Cierra programas que no uses y revisa si algún proceso desconocido acapara memoria.",
        )
    for d in disks:
        if d["percent"] >= DISK_WARN:
            problems += 1
            result.add(
                CRITICAL if d["percent"] >= DISK_CRIT else WARNING, "Recursos",
                f"Disco {d['mount']} casi lleno ({d['percent']:.0f} %)",
                f"Libre: {human_bytes(d['free'])} de {human_bytes(d['total'])}.",
                "Libera espacio: un disco lleno puede impedir instalar actualizaciones de seguridad "
                "y hacer que se pierdan registros (logs) del sistema.",
            )
    if not problems:
        result.add(OK, "Recursos", "CPU, RAM y disco en niveles normales", "Ningún recurso supera los umbrales.")


# ════════════════════════════════════════════════════════════════════
#  Módulo 3 · Interfaces de red e IPs
# ════════════════════════════════════════════════════════════════════
def check_network(result: AuditResult) -> None:
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for name, addr_list in addrs.items():
        st = stats.get(name)
        entry = {
            "name": name,
            "is_up": bool(st and st.isup),
            "speed_mbps": st.speed if st else 0,
            "mac": "",
            "ipv4": [],
            "ipv6": [],
        }
        for a in addr_list:
            if a.family == socket.AF_INET:
                entry["ipv4"].append(a.address)
            elif a.family == socket.AF_INET6:
                entry["ipv6"].append(a.address.split("%")[0])
            elif a.family == psutil.AF_LINK:
                entry["mac"] = a.address
        all_ips = entry["ipv4"] + entry["ipv6"]
        entry["is_loopback"] = bool(all_ips) and all(ipaddress.ip_address(ip).is_loopback for ip in all_ips)
        result.interfaces.append(entry)

    # Activas primero, loopback al final, y por nombre.
    result.interfaces.sort(key=lambda i: (not i["is_up"], i["is_loopback"], i["name"].lower()))

    active = [i for i in result.interfaces if i["is_up"] and not i["is_loopback"]]
    flagged = False
    for iface in active:
        for ip in iface["ipv4"]:
            addr = ipaddress.ip_address(ip)
            if addr.is_global:
                flagged = True
                result.add(
                    WARNING, "Red", f"IP pública en «{iface['name']}»",
                    f"La interfaz tiene la IP pública {ip}: el equipo es alcanzable directamente desde Internet.",
                    "Comprueba que el cortafuegos está activo y que no hay servicios innecesarios en escucha. "
                    "Lo habitual en una red doméstica es estar detrás de un router (IP privada).",
                )
            elif addr.is_link_local:
                flagged = True
                result.add(
                    INFO, "Red", f"«{iface['name']}» sin dirección válida",
                    f"Tiene la IP {ip} (169.254.x.x): no ha recibido configuración del servidor DHCP.",
                    "Revisa el cable o la conexión Wi-Fi y la configuración del router.",
                )
    if not flagged:
        result.add(
            OK if active else INFO, "Red",
            f"{len(active)} interfaz(es) de red activa(s)",
            "Todas las IPv4 activas son privadas o de uso interno.",
        )


# ════════════════════════════════════════════════════════════════════
#  Módulo 4 · Puertos en escucha
# ════════════════════════════════════════════════════════════════════
def check_ports(result: AuditResult, sensitive_ports: list[int]) -> None:
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        result.add(
            INFO, "Puertos", "No se pudieron listar los puertos",
            "El sistema ha denegado el acceso a la tabla de conexiones.",
            "Ejecuta la herramienta como administrador (Windows) o con sudo (Linux).",
        )
        return

    sensitive = set(sensitive_ports)
    names: dict[int, str] = {}
    grouped: dict[tuple[str, int], dict] = {}

    for c in conns:
        if not c.laddr:
            continue
        port = c.laddr.port
        if c.type == socket.SOCK_STREAM:
            if c.status != psutil.CONN_LISTEN:
                continue  # solo TCP en escucha, no conexiones salientes
            proto = "TCP"
        elif c.type == socket.SOCK_DGRAM:
            # UDP no tiene estado "escucha" y el sistema abre muchos puertos
            # temporales: nos quedamos con los de servicios conocidos (<1024)
            # y con los marcados como sensibles.
            if c.raddr or (port >= 1024 and port not in sensitive):
                continue
            proto = "UDP"
        else:
            continue

        key = (proto, port)
        entry = grouped.setdefault(key, {
            "proto": proto,
            "port": port,
            "service": service_name(port, proto),
            "process": process_name(c.pid, names),
            "pid": c.pid,
            "addresses": [],
            "exposure": "local",
            "sensitive": port in sensitive,
        })
        if c.laddr.ip not in entry["addresses"]:
            entry["addresses"].append(c.laddr.ip)
        exposure = classify_bind(c.laddr.ip)
        if EXPOSURE_RANK[exposure] < EXPOSURE_RANK[entry["exposure"]]:
            entry["exposure"] = exposure

    # Severidad de cada puerto
    for p in grouped.values():
        if p["sensitive"]:
            base = PORT_INFO.get(p["port"], ("", "", "", WARNING))[3]
            p["severity"] = base if p["exposure"] != "local" else INFO
        else:
            p["severity"] = OK if p["exposure"] == "local" else INFO

    result.ports = sorted(
        grouped.values(),
        key=lambda p: (SEVERITY_ORDER[p["severity"]], not p["sensitive"], p["port"], p["proto"]),
    )

    # Hallazgos
    found_sensitive = [p for p in result.ports if p["sensitive"]]
    for p in found_sensitive:
        service, _, recommendation, _ = PORT_INFO.get(
            p["port"], (p["service"], "", GENERIC_PORT_RECOMMENDATION, WARNING)
        )
        where = {
            "all": "en todas las interfaces (accesible desde la red)",
            "network": f"en {', '.join(p['addresses'])} (accesible desde esa red)",
            "local": "solo en este equipo (127.0.0.1 / ::1)",
        }[p["exposure"]]
        result.add(
            p["severity"], "Puertos",
            f"Puerto sensible {p['port']}/{p['proto']} ({service}) abierto",
            f"Escucha {where}. Proceso: {p['process']}.",
            recommendation,
        )

    exposed = sum(1 for p in result.ports if p["exposure"] != "local")
    result.add(
        INFO, "Puertos",
        f"{len(result.ports)} puertos en escucha ({exposed} accesibles desde la red)",
        "Cada puerto accesible desde la red es una posible vía de entrada.",
        "Revisa la tabla de puertos y cierra los servicios que no reconozcas o no necesites.",
    )
    if not found_sensitive:
        result.add(OK, "Puertos", "Ningún puerto sensible abierto",
                   f"Comprobados: {', '.join(map(str, sorted(sensitive))) or 'ninguno'}.")


# ════════════════════════════════════════════════════════════════════
#  Módulo 5 · Usuarios con sesión activa
# ════════════════════════════════════════════════════════════════════
LOCAL_HOSTS = {"", "localhost", "127.0.0.1", "::1"}


def is_remote_host(host: str) -> bool:
    # En Linux, ":0" es la pantalla local y "tmux(...)" una terminal local.
    return host not in LOCAL_HOSTS and not host.startswith(":") and "tmux" not in host


def check_users(result: AuditResult) -> None:
    for u in psutil.users():
        host = u.host or ""
        result.users.append({
            "name": u.name,
            "terminal": u.terminal or "—",
            "host": host or "local",
            "started": datetime.fromtimestamp(u.started) if u.started else None,
            "remote": is_remote_host(host),
        })

    remote = [u for u in result.users if u["remote"]]
    for u in remote:
        result.add(
            WARNING, "Usuarios", f"Sesión remota de «{u['name']}»",
            f"Conectado desde {u['host']}"
            + (f" desde el {u['started']:%d/%m/%Y %H:%M}." if u["started"] else "."),
            "Comprueba que reconoces esta conexión. Si no es así, ciérrala, cambia la contraseña "
            "de esa cuenta y revisa los registros de acceso.",
        )

    names = sorted({u["name"] for u in result.users})
    if not result.users:
        result.add(INFO, "Usuarios", "No se detectaron sesiones", "El sistema no informó de sesiones activas.")
    elif not remote:
        result.add(OK, "Usuarios", "Solo sesiones locales", f"Usuarios con sesión: {', '.join(names)}.")


# ════════════════════════════════════════════════════════════════════
#  Módulo 6 · Cortafuegos y antivirus
# ════════════════════════════════════════════════════════════════════
def run_readonly(args: list[str], timeout: float = 15) -> tuple[int, str] | None:
    """Ejecuta una consulta del sistema de forma segura.

    · Lista de argumentos fija, SIN shell (nada de shell=True): ningún dato
      externo puede «inyectar» comandos.
    · Con tiempo máximo: si se cuelga, se abandona y la auditoría sigue.
    """
    try:
        done = subprocess.run(
            args, capture_output=True, timeout=timeout, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),  # sin ventana en Windows
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.returncode, done.stdout.decode("utf-8", errors="replace")


def protection_row(component: str, name: str, active: bool | None, detail: str = "") -> dict:
    return {"component": component, "name": name, "active": active, "detail": detail}


# ── Windows ─────────────────────────────────────────────────────────
# (clave local, clave de directiva de grupo, nombre en castellano)
WIN_FW_PROFILES = (
    ("DomainProfile", "DomainProfile", "Dominio"),
    ("StandardProfile", "PrivateProfile", "Privado"),
    ("PublicProfile", "PublicProfile", "Público"),
)
WIN_FW_LOCAL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
WIN_FW_POLICY = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"

# Ruta absoluta: no dependemos del PATH, que alguien podría manipular para
# que «powershell» apunte a otro programa.
POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
SECURITY_CENTER_QUERY = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$ErrorActionPreference='Stop';"
    "$ns='root/SecurityCenter2';"
    "@{av=@(Get-CimInstance -Namespace $ns -ClassName AntiVirusProduct | Select-Object displayName,productState);"
    "fw=@(Get-CimInstance -Namespace $ns -ClassName FirewallProduct | Select-Object displayName,productState)}"
    " | ConvertTo-Json -Depth 3 -Compress"
)


def _reg_dword(path: str, name: str) -> int | None:
    import winreg  # solo existe en Windows

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return int(value)
    except (OSError, ValueError, TypeError):
        return None


def windows_firewall_profiles() -> dict[str, bool | None]:
    """Estado del Firewall de Windows por perfil, leído del registro.
    Si hay una directiva de grupo (GPO), esa es la que manda."""
    profiles = {}
    for local_key, policy_key, label in WIN_FW_PROFILES:
        value = _reg_dword(f"{WIN_FW_POLICY}\\{policy_key}", "EnableFirewall")
        if value is None:
            value = _reg_dword(f"{WIN_FW_LOCAL}\\{local_key}", "EnableFirewall")
        profiles[label] = None if value is None else bool(value)
    return profiles


def decode_product_state(state: int) -> tuple[bool, bool]:
    """productState del Centro de seguridad -> (activo, firmas al día).

    Ejemplo: 0x061100 -> el dígito 1 de 0x06[1]100 indica activo y el 0 de
    0x0611[0]0 indica firmas al día. 0x060100 sería Defender desactivado.
    """
    enabled = ((state >> 12) & 0xF) == 1
    up_to_date = ((state >> 4) & 0xF) == 0
    return enabled, up_to_date


def _as_list(value: object) -> list[dict]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return [value] if isinstance(value, dict) else []


def powershell_json(script: str, timeout: float = 15) -> dict | None:
    """Ejecuta un script FIJO de PowerShell y devuelve su salida JSON.

    Se pasa con -EncodedCommand (Base64 en UTF-16LE): as\u00ed las comillas del
    script no se rompen al pasar por la l\u00ednea de comandos de Windows.
    """
    if not POWERSHELL.is_file():
        return None
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    res = run_readonly([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], timeout)
    if not res or res[0] != 0:
        return None
    try:
        data = json.loads(res[1].strip().lstrip("\ufeff") or "{}")
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def security_center_products() -> dict[str, list[dict]] | None:
    """Antivirus y cortafuegos registrados en el Centro de seguridad de Windows.
    None si no se puede consultar (p. ej. Windows Server no lo tiene)."""
    data = powershell_json(SECURITY_CENTER_QUERY)
    if data is None:
        return None
    products: dict[str, list[dict]] = {"av": [], "fw": []}
    for key in products:
        for item in _as_list(data.get(key)):
            try:
                enabled, up_to_date = decode_product_state(int(item.get("productState", 0)))
            except (TypeError, ValueError):
                continue
            products[key].append({"name": str(item.get("displayName") or "Desconocido"),
                                  "enabled": enabled, "up_to_date": up_to_date})
    return products


def _protection_windows(result: AuditResult) -> None:
    profiles = windows_firewall_profiles()
    center = security_center_products()

    # ── Cortafuegos ──
    for label, on in profiles.items():
        result.protection.append(protection_row(
            "Cortafuegos", f"Firewall de Windows · perfil {label}", on,
            "" if on is not None else "No se pudo leer el estado"))
    third_party = center["fw"] if center else []
    for p in third_party:
        result.protection.append(protection_row("Cortafuegos", p["name"], p["enabled"], "Producto de terceros"))

    off = [label for label, on in profiles.items() if on is False]
    known = [on for on in profiles.values() if on is not None]
    active_third = [p["name"] for p in third_party if p["enabled"]]
    if not known and not third_party:
        result.add(INFO, "Protección", "No se pudo determinar el estado del cortafuegos",
                   "El registro no devolvió datos.",
                   "Compruébalo en Seguridad de Windows → Firewall y protección de red.")
    elif not off:
        result.add(OK, "Protección", "Cortafuegos de Windows activo en todos los perfiles",
                   "Dominio, Privado y Público protegidos.")
    elif active_third:
        result.add(INFO, "Protección", f"Firewall de Windows desactivado ({', '.join(off)})",
                   f"Hay un cortafuegos de terceros activo: {', '.join(active_third)}.",
                   "Es normal cuando otro producto gestiona el cortafuegos. Verifica que esté actualizado.")
    else:
        result.add(CRITICAL, "Protección", f"Cortafuegos desactivado en perfil {', '.join(off)}",
                   "Sin cortafuegos, cualquier servicio en escucha queda expuesto a la red.",
                   "Actívalo en Seguridad de Windows → Firewall y protección de red, o como administrador con: "
                   "netsh advfirewall set allprofiles state on")

    # ── Antivirus ──
    if center is None:
        result.add(INFO, "Protección", "No se pudo consultar el antivirus",
                   "El Centro de seguridad de Windows no respondió (no existe en Windows Server).",
                   "Compruébalo en PowerShell con: Get-MpComputerStatus")
        return
    for p in center["av"]:
        detail = ("Firmas al día" if p["up_to_date"] else "Firmas desactualizadas") if p["enabled"] else "Desactivado"
        result.protection.append(protection_row("Antivirus", p["name"], p["enabled"], detail))

    active = [p for p in center["av"] if p["enabled"]]
    if not active:
        result.add(CRITICAL, "Protección", "Ningún antivirus activo",
                   "No hay protección en tiempo real contra malware.",
                   "Activa Microsoft Defender en Seguridad de Windows → Protección antivirus y contra amenazas, "
                   "o instala un antivirus de confianza.")
    elif any(not p["up_to_date"] for p in active):
        outdated = ", ".join(p["name"] for p in active if not p["up_to_date"])
        result.add(WARNING, "Protección", "Firmas del antivirus desactualizadas", f"Afecta a: {outdated}.",
                   "Actualiza las definiciones: Seguridad de Windows → Actualizaciones de protección → "
                   "Buscar actualizaciones. Sin firmas nuevas no detecta las amenazas recientes.")
    else:
        result.add(OK, "Protección", "Antivirus activo y actualizado",
                   ", ".join(p["name"] for p in active) + ".")


# ── Linux ───────────────────────────────────────────────────────────
# Procesos de antivirus/EDR conocidos en Linux: nombre del proceso -> producto
LINUX_AV_PROCESSES = {
    "clamd": "ClamAV",
    "freshclam": "ClamAV (actualizador de firmas)",
    "wdavdaemon": "Microsoft Defender for Endpoint",
    "falcon-sensor": "CrowdStrike Falcon",
    "savd": "Sophos",
    "esets_daemon": "ESET",
}


def linux_firewalls() -> list[tuple[str, bool]]:
    found: list[tuple[str, bool]] = []
    # ufw guarda su estado en un fichero legible sin root
    try:
        conf = Path("/etc/ufw/ufw.conf").read_text(encoding="utf-8", errors="replace")
        found.append(("ufw", bool(re.search(r"^\s*ENABLED\s*=\s*yes", conf, re.M | re.I))))
    except OSError:
        pass
    systemctl = shutil.which("systemctl")
    if systemctl:
        for unit in ("firewalld", "nftables"):
            res = run_readonly([systemctl, "is-active", unit], timeout=5)
            if res and res[1].strip() == "active":
                found.append((unit, True))
    return found


def _protection_linux(result: AuditResult) -> None:
    firewalls = linux_firewalls()
    for name, on in firewalls:
        result.protection.append(protection_row("Cortafuegos", name, on))
    if any(on for _, on in firewalls):
        result.add(OK, "Protección", "Cortafuegos activo",
                   ", ".join(n for n, on in firewalls if on) + ".")
    elif firewalls:
        result.add(CRITICAL, "Protección", "Cortafuegos instalado pero inactivo",
                   f"Detectado: {', '.join(n for n, _ in firewalls)}.",
                   "Actívalo. Con ufw: «sudo ufw allow ssh» (si administras en remoto) y después «sudo ufw enable».")
    else:
        result.add(WARNING, "Protección", "No se detectó ningún cortafuegos activo",
                   "Se revisaron ufw, firewalld y nftables. Reglas iptables manuales no se pueden verificar sin root.",
                   "Instala y activa ufw (Debian/Ubuntu) o firewalld (RHEL/Fedora).")

    running = sorted({label for proc in psutil.process_iter(["name"])
                      if (label := LINUX_AV_PROCESSES.get((proc.info.get("name") or "").lower()))})
    for label in running:
        result.protection.append(protection_row("Antivirus", label, True))
    if running:
        result.add(OK, "Protección", "Antivirus en ejecución", ", ".join(running) + ".")
    else:
        result.add(INFO, "Protección", "No se detectó antivirus",
                   "No hay procesos de ClamAV ni de otros antivirus conocidos.",
                   "En un equipo personal Linux no siempre es necesario; en servidores de ficheros o de correo "
                   "valora instalar ClamAV.")


def check_protection(result: AuditResult) -> None:
    if os.name == "nt":
        _protection_windows(result)
    elif sys.platform.startswith("linux"):
        _protection_linux(result)
    else:
        result.add(INFO, "Protección", "Comprobación no disponible en este sistema",
                   f"{platform.system()} todavía no está soportado para cortafuegos/antivirus.")


# ════════════════════════════════════════════════════════════════════
#  Módulo 7 · Actualizaciones pendientes
# ════════════════════════════════════════════════════════════════════
# Microsoft publica parches cada mes («Patch Tuesday»): pasar de 40 días
# sin parchear significa haberse saltado al menos uno.
PATCH_WARN_DAYS = 40
PATCH_CRIT_DAYS = 90
MAX_LISTED_UPDATES = 15

# Categorías de Windows Update (identificadores fijos, no dependen del idioma)
WU_CAT_SECURITY = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
WU_CAT_CRITICAL = "e6cf1350-c01b-414d-a61f-263d14d133b4"
WU_CAT_DEFINITIONS = "e0789628-ce08-4437-be74-2495b842f43b"

# Online=$false: usa la caché de la última búsqueda de Windows Update.
# No conecta a Internet y tarda segundos, no minutos.
WINDOWS_UPDATE_QUERY = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$out = @{ pending = @(); hotfix = $null; kb = $null; error = $null }
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $searcher.Online = $false
    $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $out.pending = @($found.Updates | ForEach-Object {
        @{ title = $_.Title; severity = [string]$_.MsrcSeverity
           categories = @($_.Categories | ForEach-Object { $_.CategoryID }) }
    })
} catch { $out.error = $_.Exception.Message }
try {
    $last = Get-CimInstance Win32_QuickFixEngineering | Where-Object InstalledOn |
            Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last) { $out.hotfix = ([datetime]$last.InstalledOn).ToString('yyyy-MM-dd'); $out.kb = $last.HotFixID }
} catch { }
$out | ConvertTo-Json -Depth 4 -Compress
"""

WIN_REBOOT_KEYS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
)


def _reg_key_exists(path: str) -> bool:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path):
            return True
    except OSError:
        return False


def classify_windows_update(item: dict) -> str:
    categories = {str(c).lower() for c in _as_list_str(item.get("categories"))}
    severity = str(item.get("severity") or "")
    if WU_CAT_DEFINITIONS in categories:
        return "Definiciones"
    if severity == "Critical":
        return "Crítica"
    if WU_CAT_SECURITY in categories or severity in ("Important", "Moderate", "Low"):
        return "Seguridad"
    if WU_CAT_CRITICAL in categories:
        return "Crítica"
    return "Otra"


def _as_list_str(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)] if value else []


def _updates_windows() -> dict:
    data = powershell_json(WINDOWS_UPDATE_QUERY, timeout=90)
    info: dict = {
        "source": "Windows Update (caché de la última búsqueda)",
        "available": data is not None and not data.get("error"),
        "pending": [],
        "last_patch": None,
        "last_patch_id": "",
        "reboot_required": any(_reg_key_exists(k) for k in WIN_REBOOT_KEYS),
    }
    if data is None:
        return info
    for item in _as_list(data.get("pending")):
        info["pending"].append({"title": str(item.get("title") or "—"), "kind": classify_windows_update(item)})
    if data.get("hotfix"):
        try:
            info["last_patch"] = datetime.strptime(str(data["hotfix"]), "%Y-%m-%d")
            info["last_patch_id"] = str(data.get("kb") or "")
        except ValueError:
            pass
    return info


def _mtime(path: str) -> datetime | None:
    try:
        return datetime.fromtimestamp(Path(path).stat().st_mtime)
    except OSError:
        return None


def _updates_linux() -> dict:
    info: dict = {
        "source": "",
        "available": False,
        "pending": [],
        "last_patch": None,
        "last_patch_id": "",
        "reboot_required": Path("/var/run/reboot-required").exists(),
    }
    apt_get, dnf = shutil.which("apt-get"), shutil.which("dnf")
    if apt_get:
        # -s = simulación: no instala nada y no necesita root.
        info["source"] = "APT (simulación con apt-get -s, sin descargar)"
        res = run_readonly([apt_get, "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=60)
        if res and res[0] == 0:
            info["available"] = True
            for line in res[1].splitlines():
                if line.startswith("Inst "):
                    name = line.split()[1]
                    info["pending"].append({"title": name, "kind": "Seguridad" if "-security" in line else "Otra"})
        info["last_patch"] = _mtime("/var/log/apt/history.log")
    elif dnf:
        # -C = solo caché local: no se conecta a los repositorios.
        info["source"] = "DNF (caché local con dnf -C)"
        res = run_readonly([dnf, "-C", "-q", "check-update"], timeout=60)
        if res and res[0] in (0, 100):  # 100 = hay actualizaciones
            info["available"] = True
            sec = run_readonly([dnf, "-C", "-q", "updateinfo", "list", "--security"], timeout=60)
            security_pkgs = {line.split()[-1] for line in (sec[1].splitlines() if sec else []) if line.strip()}
            for line in res[1].splitlines():
                parts = line.split()
                if len(parts) == 3 and "." in parts[0]:
                    pkg = parts[0].rsplit(".", 1)[0]
                    is_sec = any(p.startswith(pkg + "-") for p in security_pkgs)
                    info["pending"].append({"title": parts[0], "kind": "Seguridad" if is_sec else "Otra"})
        info["last_patch"] = _mtime("/var/lib/dnf/history.sqlite")
    return info


def updates_summary(info: dict) -> list[tuple[str, str]]:
    """Resumen clave/valor del módulo, común para pantalla e informes."""
    if not info:
        return []
    pending = [u for u in info["pending"] if u["kind"] != "Definiciones"]
    urgent = sum(1 for u in pending if u["kind"] in ("Crítica", "Seguridad"))
    definitions = len(info["pending"]) - len(pending)
    pending_text = f"{len(pending)} ({urgent} de seguridad o críticas)"
    if definitions:
        pending_text += f" + {definitions} de firmas de antivirus"
    last = info["last_patch"]
    if last:
        kb = f" · {info['last_patch_id']}" if info["last_patch_id"] else ""
        last_text = f"{last:%d/%m/%Y}{kb} (hace {(datetime.now() - last).days} días)"
    else:
        last_text = "Desconocido"
    return [
        ("Origen", info["source"] or "—"),
        ("Pendientes", pending_text if info["available"] else "No consultado"),
        ("Último parche del sistema", last_text),
        ("Reinicio pendiente", "Sí" if info["reboot_required"] else "No"),
    ]


def check_updates(result: AuditResult) -> None:
    if os.name == "nt":
        info = _updates_windows()
    elif sys.platform.startswith("linux"):
        info = _updates_linux()
    else:
        result.add(INFO, "Actualizaciones", "Comprobación no disponible en este sistema", platform.system())
        return
    result.updates = info

    if not info["available"]:
        result.add(
            INFO, "Actualizaciones", "No se pudo consultar las actualizaciones pendientes",
            f"Origen: {info['source'] or 'gestor de paquetes no reconocido'}.",
            "Compruébalo manualmente: Configuración → Windows Update, o «apt list --upgradable» / «dnf check-update».",
        )

    pending = [u for u in info["pending"] if u["kind"] != "Definiciones"]  # las firmas las evalúa el módulo de antivirus
    critical = [u for u in pending if u["kind"] == "Crítica"]
    security = [u for u in pending if u["kind"] == "Seguridad"]
    others = [u for u in pending if u["kind"] == "Otra"]
    recommendation = ("Instálalas cuanto antes: Configuración → Windows Update → Buscar actualizaciones."
                      if os.name == "nt" else
                      "Instálalas cuanto antes: «sudo apt update && sudo apt upgrade» o «sudo dnf upgrade».")

    if critical:
        result.add(CRITICAL, "Actualizaciones", f"{len(critical)} actualización(es) crítica(s) pendiente(s)",
                   "; ".join(u["title"] for u in critical[:3]) + ("…" if len(critical) > 3 else ""),
                   recommendation + " Corrigen fallos que se están explotando o son muy graves.")
    if security:
        result.add(WARNING, "Actualizaciones", f"{len(security)} actualización(es) de seguridad pendiente(s)",
                   "; ".join(u["title"] for u in security[:3]) + ("…" if len(security) > 3 else ""),
                   recommendation)
    if others:
        result.add(INFO, "Actualizaciones", f"{len(others)} actualización(es) no de seguridad pendiente(s)",
                   "Mejoras, controladores o paquetes sin parche de seguridad.",
                   "Instálalas cuando puedas; no son urgentes.")
    if info["available"] and not pending:
        result.add(OK, "Actualizaciones", "Sin actualizaciones pendientes",
                   f"Según {info['source']}. Si hace tiempo que no se busca, puede haber novedades.")

    if info["reboot_required"]:
        result.add(WARNING, "Actualizaciones", "Reinicio pendiente para terminar de actualizar",
                   "Hay actualizaciones instaladas que no protegen hasta que el equipo se reinicia.",
                   "Reinicia el equipo en cuanto puedas (en Windows, usa «Reiniciar», no «Apagar»).")

    last = info["last_patch"]
    if last:
        days = (datetime.now() - last).days
        label = f" ({info['last_patch_id']})" if info["last_patch_id"] else ""
        detail = f"Último parche del sistema: {last:%d/%m/%Y}{label}, hace {days} días."
        if days > PATCH_CRIT_DAYS:
            result.add(CRITICAL, "Actualizaciones", f"Sin parchear el sistema desde hace {days} días", detail,
                       "El sistema acumula vulnerabilidades conocidas. " + recommendation)
        elif days > PATCH_WARN_DAYS:
            result.add(WARNING, "Actualizaciones", f"Sin parchear el sistema desde hace {days} días", detail,
                       "Se ha saltado al menos un ciclo mensual de parches. " + recommendation)
        else:
            result.add(OK, "Actualizaciones", "Sistema parcheado recientemente", detail)


# ════════════════════════════════════════════════════════════════════
#  Orquestador
# ════════════════════════════════════════════════════════════════════
def run_audit(
    sensitive_ports: list[int],
    progress: Callable[[str], None] | None = None,
) -> AuditResult:
    """Ejecuta todos los módulos. Si uno falla, se anota y se sigue con el resto."""
    result = AuditResult(started_at=datetime.now(), is_admin=is_admin())
    start = time.perf_counter()

    steps: list[tuple[str, Callable[[], None]]] = [
        ("sistema", lambda: check_system(result)),
        ("CPU, RAM y disco", lambda: check_resources(result)),
        ("interfaces de red", lambda: check_network(result)),
        ("puertos en escucha", lambda: check_ports(result, sensitive_ports)),
        ("usuarios con sesión", lambda: check_users(result)),
        ("cortafuegos y antivirus", lambda: check_protection(result)),
        ("actualizaciones pendientes", lambda: check_updates(result)),
    ]
    for label, step in steps:
        if progress:
            progress(label)
        try:
            step()
        except Exception as exc:  # noqa: BLE001 — un módulo roto no tumba la auditoría
            result.errors.append(f"{label}: {type(exc).__name__}: {exc}")

    if not result.is_admin:
        result.add(
            INFO, "General", "Auditoría sin privilegios de administrador",
            "Algunos procesos, puertos o sesiones pueden no mostrarse completos.",
            "Para un análisis completo, ejecuta la terminal como administrador (Windows) o usa sudo (Linux).",
        )

    result.duration_s = round(time.perf_counter() - start, 2)
    return result
