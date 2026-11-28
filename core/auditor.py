"""
core/auditor.py · Motor de auditoría de sentinel-audit.

Solo LEE información del sistema: no modifica, borra ni envía nada.
Devuelve datos "puros" (dataclasses y diccionarios), sin colores ni
formato. Quien los presenta es main.py (pantalla) y, en el Hito 3,
core/reporter.py (Word y PDF). Así el mismo motor sirve para todo.

Compatible con Windows y Linux (psutil, platform, socket, datetime).
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import platform
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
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
