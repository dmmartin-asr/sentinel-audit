#!/usr/bin/env python3
"""
sentinel-audit · Herramienta CLI de auditoría básica de seguridad.

  [1] Auditoría rápida en pantalla            (core/auditor.py)
  [2] Auditoría completa + informe Word/PDF    (core/reporter.py)
  [3] Configurar identidad / cliente           (config.local.json)
  [4] Guía en lenguaje sencillo

Autor: dmmartin
"""

from __future__ import annotations

import copy
import json
import os
import platform
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from core.auditor import (
    CPU_WARN,
    CRITICAL,
    DISK_WARN,
    INFO,
    MAX_LISTED_UPDATES,
    OK,
    PORT_INFO,
    RAM_WARN,
    WARNING,
    AuditResult,
    human_bytes,
    run_audit,
    updates_summary,
)
from core.reporter import generate_reports

# ════════════════════════════════════════════════════════════════════
#  Constantes
# ════════════════════════════════════════════════════════════════════
APP_NAME = "sentinel-audit"
APP_VERSION = "1.2.0"

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"              # marca por defecto (se sube a GitHub)
LOCAL_CONFIG_FILE = BASE_DIR / "config.local.json"  # datos de cliente (ignorado por git)

HEX_COLOR = re.compile(r"^#[0-9A-Fa-f]{6}$")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
BADGE_MAX = 5
TEXT_MAX = 60

# Valores de respaldo si config.json falta, está roto o tiene datos inválidos.
DEFAULT_CONFIG: dict[str, Any] = {
    "brand": {"badge": "DMM", "author": "dmmartin", "entity": "dmmartin"},
    "theme": {"background": "#0D1117", "accent": "#D90429"},
    "report": {"output_dir": "reports"},
    "audit": {"sensitive_ports": [21, 22, 23, 445, 3389]},
}


# ════════════════════════════════════════════════════════════════════
#  Configuración
# ════════════════════════════════════════════════════════════════════
def deep_merge(base: dict, override: dict) -> dict:
    """Combina dos diccionarios: los valores de `override` ganan."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def read_json(path: Path) -> tuple[dict, str | None]:
    """Lee un JSON de forma segura. Devuelve (datos, aviso_o_None)."""
    try:
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)  # json.load NO ejecuta código: es seguro
    except json.JSONDecodeError as exc:
        return {}, f"{path.name}: JSON mal formado (línea {exc.lineno}). Uso valores por defecto."
    except OSError as exc:
        return {}, f"{path.name}: no se pudo leer ({exc.strerror})."
    if not isinstance(data, dict):
        return {}, f"{path.name}: debe contener un objeto JSON {{ ... }}."
    return data, None


def clean_badge(value: object) -> str:
    """Insignia: solo letras/números, en mayúsculas, máximo 5 caracteres."""
    return re.sub(r"[^A-Za-z0-9]", "", str(value)).upper()[:BADGE_MAX]


def clean_text(value: object) -> str:
    """Texto libre: sin caracteres de control (saltos, escapes ANSI...) y con longitud máxima."""
    return CONTROL_CHARS.sub("", str(value)).strip()[:TEXT_MAX]


def sanitize_config(cfg: dict) -> dict:
    """Valida cada campo; lo que no sea correcto vuelve al valor por defecto."""
    # Si una sección no es un diccionario (p. ej. "brand": "x"), se restaura.
    for section, default in DEFAULT_CONFIG.items():
        if not isinstance(cfg.get(section), dict):
            cfg[section] = copy.deepcopy(default)

    brand = cfg["brand"]
    brand["badge"] = clean_badge(brand.get("badge", "")) or DEFAULT_CONFIG["brand"]["badge"]
    for key in ("author", "entity"):
        brand[key] = clean_text(brand.get(key, "")) or DEFAULT_CONFIG["brand"][key]

    # Carpeta de informes: SIEMPRE dentro del proyecto. Así un config.json
    # manipulado ("../../Windows", "C:\\...") no puede escribir fuera.
    out = str(cfg["report"].get("output_dir", "")).strip()
    target = (BASE_DIR / out).resolve() if out else BASE_DIR
    if Path(out).is_absolute() or BASE_DIR not in target.parents:
        cfg["report"]["output_dir"] = DEFAULT_CONFIG["report"]["output_dir"]
    else:
        cfg["report"]["output_dir"] = out

    theme = cfg["theme"]
    for key in ("background", "accent"):
        if not HEX_COLOR.match(str(theme.get(key, ""))):
            theme[key] = DEFAULT_CONFIG["theme"][key]

    ports = cfg["audit"].get("sensitive_ports")
    if not isinstance(ports, list):
        ports = DEFAULT_CONFIG["audit"]["sensitive_ports"]
    # bool es subclase de int en Python, por eso se excluye a propósito.
    cfg["audit"]["sensitive_ports"] = sorted(
        {p for p in ports if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536}
    )
    return cfg


def load_config() -> tuple[dict, list[str]]:
    """Por defecto ← config.json ← config.local.json (si existe)."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    warnings: list[str] = []
    for path in (CONFIG_FILE, LOCAL_CONFIG_FILE):
        if not path.exists():
            if path == CONFIG_FILE:
                warnings.append("config.json no encontrado. Uso valores por defecto.")
            continue
        data, warning = read_json(path)
        if warning:
            warnings.append(warning)
        cfg = deep_merge(cfg, data)
    return sanitize_config(cfg), warnings


def reload_config(cfg: dict) -> None:
    """Recarga la configuración en el MISMO diccionario (las funciones del menú lo comparten)."""
    fresh, _ = load_config()
    cfg.clear()
    cfg.update(fresh)


def save_local_brand(brand: dict) -> None:
    """Guarda la identidad en config.local.json (ignorado por git), conservando otras claves."""
    data: dict = {}
    if LOCAL_CONFIG_FILE.exists():
        data, _ = read_json(LOCAL_CONFIG_FILE)  # si estaba roto, se rehace
    data["brand"] = brand
    # Escritura atómica: primero a un temporal y luego se renombra. Si se
    # corta la luz a mitad, nunca queda un JSON a medio escribir.
    tmp = LOCAL_CONFIG_FILE.with_name(LOCAL_CONFIG_FILE.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, LOCAL_CONFIG_FILE)


# ════════════════════════════════════════════════════════════════════
#  Consola y estilos
# ════════════════════════════════════════════════════════════════════
def build_console(cfg: dict) -> Console:
    accent = cfg["theme"]["accent"]
    theme = Theme(
        {
            "accent": f"bold {accent}",
            "warn": f"bold {accent}",
            "muted": "grey50",
            "soft": "grey70",
            "strong": "bold grey93",
            # Niveles de los hallazgos
            "sev.critical": f"bold white on {accent}",
            "sev.warning": f"bold {accent}",
            "sev.info": "grey62",
            "sev.ok": "bold white",
        }
    )
    # highlight=False: evita que rich coloree números/rutas por su cuenta.
    return Console(theme=theme, highlight=False)


class MenuPrompt(Prompt):
    """Prompt de rich con el mensaje de error en castellano."""

    illegal_choice_message = "[warn]✖ Opción no válida.[/] [muted]Escribe uno de los números del menú.[/]"


class SiNo(Confirm):
    """Confirmación s/n en castellano (rich usa y/n por defecto)."""

    choices = ["s", "n"]
    validate_error_message = "[warn]✖ Responde s (sí) o n (no).[/]"


def pause(console: Console) -> None:
    console.print()
    console.input("[muted]Pulsa [strong]Enter[/] para volver al menú…[/]")


# ════════════════════════════════════════════════════════════════════
#  Cabecera HUD + insignia
# ════════════════════════════════════════════════════════════════════
def render_badge(cfg: dict) -> Panel:
    """Insignia tipográfica de esquina (sin imágenes): siglas en un bloque oscuro con borde rojo."""
    badge = Text(cfg["brand"]["badge"], style="bold white", justify="center")
    return Panel(
        badge,
        box=box.HEAVY,
        border_style=cfg["theme"]["accent"],
        style=f"on {cfg['theme']['background']}",
        width=len(badge) + 6,
        padding=(0, 1),
    )


def render_header(cfg: dict) -> Panel:
    accent = cfg["theme"]["accent"]
    bg = cfg["theme"]["background"]

    # Los datos de config.json se insertan como Text, NUNCA como markup:
    # así un valor como "[blink]x" no puede alterar la interfaz.
    title = Text.assemble(
        (cfg["brand"]["author"], "bold white"),
        ("  //  ", f"bold {accent}"),
        (APP_NAME, "bold white"),
    )
    subtitle = Text(f"Auditoría básica de seguridad · v{APP_VERSION}", style="grey62")
    status = Text.assemble(
        ("● ", f"bold {accent}"),
        ("SO ", "grey50"),
        (f"{platform.system()} {platform.release()}", "grey85"),
        ("   ENTIDAD ", "grey50"),
        (cfg["brand"]["entity"], "grey85"),
        ("   FECHA ", "grey50"),
        (datetime.now().strftime("%d/%m/%Y %H:%M"), "grey85"),
    )

    grid = Table.grid(expand=True)
    grid.add_column(ratio=1, vertical="middle")
    grid.add_column(justify="right", vertical="middle")
    grid.add_row(Group(title, subtitle, Text(""), status), render_badge(cfg))

    return Panel(
        grid,
        box=box.HEAVY,
        border_style="grey30",
        style=f"on {bg}",
        padding=(1, 2),
        title=Text(" SENTINEL // HUD ", style=f"bold white on {accent}"),
        title_align="left",
    )


# ════════════════════════════════════════════════════════════════════
#  Menú principal
# ════════════════════════════════════════════════════════════════════
# (tecla, acción, descripción)
MENU_OPTIONS = [
    ("1", "Auditoría rápida del sistema", "Resumen en pantalla, no guarda nada"),
    ("2", "Auditoría completa + informe", "Genera Word (.docx) y PDF en reports/"),
    ("3", "Configurar identidad", "Cambiar siglas, autor o entidad / cliente"),
    ("4", "Guía de opciones", "Qué analiza cada módulo y para qué sirve"),
    ("0", "Salir", ""),
]


def render_menu() -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        border_style="grey30",
        header_style="grey50",
        expand=True,
        pad_edge=False,
    )
    table.add_column("", width=5, no_wrap=True)
    table.add_column("ACCIÓN", style="strong")
    table.add_column("DESCRIPCIÓN", style="soft")

    for key, action, desc in MENU_OPTIONS:
        table.add_row(Text(f"[{key}]", style="accent"), action, desc)
    return table


# ════════════════════════════════════════════════════════════════════
#  [4] Guía didáctica
# ════════════════════════════════════════════════════════════════════
GUIDE_MODULES = [
    (
        "Sistema y uptime",
        "Nombre del equipo, sistema operativo, versión y cuánto tiempo lleva encendido sin reiniciar.",
        "Un equipo que lleva semanas sin reiniciarse suele tener actualizaciones de seguridad "
        "descargadas pero sin aplicar. Reiniciar es parte de estar protegido.",
    ),
    (
        "CPU, RAM y disco",
        "Cuánto se está usando el procesador, la memoria y el espacio de almacenamiento.",
        "Un uso muy alto sin motivo puede indicar un programa no deseado (por ejemplo, "
        "uno que mina criptomonedas a escondidas). Un disco lleno puede impedir actualizaciones.",
    ),
    (
        "Red e IPs",
        "Las tarjetas de red del equipo (Wi-Fi, cable, VPN, virtuales) y su dirección IP.",
        "La IP es la «dirección postal» del equipo en la red. Conviene saber por dónde está "
        "conectado y detectar conexiones que no reconoces.",
    ),
    (
        "Puertos en escucha",
        "Las «puertas» abiertas por las que el equipo acepta conexiones desde fuera.",
        "Cada puerta abierta es una posible entrada. No todas son peligrosas, pero las "
        "sensibles (tabla de abajo) se marcan en rojo para que las revises.",
    ),
    (
        "Usuarios con sesión",
        "Quién tiene una sesión iniciada ahora mismo en el equipo, y desde cuándo.",
        "Si aparece un usuario o una conexión remota que no reconoces, podría tratarse de un "
        "acceso no autorizado.",
    ),
    (
        "Cortafuegos y antivirus",
        "Si el cortafuegos (el «portero» que decide qué conexiones entran) y el antivirus "
        "están encendidos, y si el antivirus tiene sus firmas al día.",
        "Son las dos defensas básicas de cualquier equipo. Un antivirus sin actualizar no "
        "reconoce las amenazas nuevas, y sin cortafuegos cualquier puerta abierta queda a la vista.",
    ),
    (
        "Actualizaciones",
        "Si quedan parches del sistema por instalar, cuándo se instaló el último y si falta "
        "un reinicio para terminar de aplicarlos.",
        "La mayoría de ataques aprovechan fallos ya conocidos y corregidos. Un equipo sin "
        "actualizar es como una puerta con una cerradura cuya llave ya circula por Internet.",
    ),
    (
        "Informe Word / PDF",
        "Un documento con todos los resultados y una recomendación por cada hallazgo.",
        "Sirve para entregarlo a un responsable o cliente, o para comparar el estado del "
        "equipo a lo largo del tiempo.",
    ),
]

def show_guide(console: Console, cfg: dict) -> None:
    console.clear()
    console.print(render_header(cfg))
    console.print()

    console.print(
        Panel(
            Text(
                "Imagina tu ordenador como un edificio. sentinel-audit hace una ronda de vigilancia: "
                "comprueba el estado del edificio, quién está dentro y qué puertas están abiertas. "
                "Después te dice qué conviene revisar.",
                style="soft",
            ),
            title=Text(" ¿QUÉ ES ESTO? ", style="bold white on " + cfg["theme"]["accent"]),
            title_align="left",
            box=box.HEAVY,
            border_style="grey30",
            padding=(1, 2),
        )
    )

    modules = Table(
        box=box.SIMPLE_HEAD,
        border_style="grey30",
        header_style="grey50",
        show_lines=True,
        expand=True,
        title=Text("MÓDULOS DE ANÁLISIS", style="accent"),
        title_justify="left",
    )
    modules.add_column("MÓDULO", style="strong", ratio=2)
    modules.add_column("¿QUÉ MIRA?", style="soft", ratio=4)
    modules.add_column("¿POR QUÉ IMPORTA?", style="soft", ratio=5)
    for name, what, why in GUIDE_MODULES:
        modules.add_row(name, what, why)
    console.print(modules)

    ports = Table(
        box=box.SIMPLE_HEAD,
        border_style="grey30",
        header_style="grey50",
        expand=True,
        title=Text("PUERTOS QUE SE MARCAN COMO SENSIBLES", style="accent"),
        title_justify="left",
    )
    ports.add_column("PUERTO", justify="right", style="accent", no_wrap=True)
    ports.add_column("SERVICIO", style="strong", no_wrap=True)
    ports.add_column("EN LENGUAJE SENCILLO", style="soft")
    for port in cfg["audit"]["sensitive_ports"]:
        # PORT_INFO vive ahora en core/auditor.py: una sola fuente de verdad.
        info = PORT_INFO.get(port)
        service, explanation = (info[0], info[1]) if info else ("—", "Marcado como sensible en config.json.")
        ports.add_row(str(port), service, explanation)
    console.print(ports)

    console.print(
        Panel(
            Text.assemble(
                ("■ ", "accent"),
                ("Solo lectura. ", "strong"),
                ("La herramienta no modifica, borra ni envía nada fuera de tu equipo. "
                 "Los informes se guardan en reports/, que nunca se sube a GitHub.", "soft"),
            ),
            box=box.HEAVY,
            border_style="grey30",
            padding=(0, 2),
        )
    )
    pause(console)


# ════════════════════════════════════════════════════════════════════
#  [1] Auditoría rápida (resumen en pantalla)
# ════════════════════════════════════════════════════════════════════
SEVERITY_LABELS = {CRITICAL: "■ CRÍTICO", WARNING: "▲ ALERTA", INFO: "● INFO", OK: "✔ OK"}
EXPOSURE_LABELS = {"all": "Toda la red", "network": "Red (IP concreta)", "local": "Solo este equipo"}


def T(value: Any, style: str = "") -> Text:
    """Convierte un dato del sistema en Text SIN interpretar markup.

    Nombres de procesos, interfaces o usuarios los decide quien los crea
    (incluido un posible malware): nunca se meten como markup de rich.
    """
    return Text("—" if value in (None, "") else str(value), style=style)


def severity_text(severity: str) -> Text:
    return Text(f" {SEVERITY_LABELS[severity]} ", style=f"sev.{severity}")


def section(console: Console, title: str) -> None:
    console.print()
    console.print(Rule(Text(f" {title} ", style="accent"), style="grey30", align="left"))


def data_table(*headers: str) -> Table:
    table = Table(box=box.SIMPLE_HEAD, border_style="grey30", header_style="grey50", expand=True, pad_edge=False)
    for header in headers:
        table.add_column(header)
    return table


def protection_state(active: bool | None) -> Text:
    if active is None:
        return Text("? Desconocido", style="muted")
    return Text("● Activo", style="strong") if active else Text(" ✖ INACTIVO ", style="sev.critical")


def usage_bar(percent: float, warn: float, width: int = 24) -> Text:
    """Barra de uso estilo HUD: blanca si es normal, roja si supera el umbral."""
    filled = max(0, min(width, round(percent / 100 * width)))
    style = "accent" if percent >= warn else "strong"
    return Text.assemble(("█" * filled, style), ("░" * (width - filled), "grey30"), (f" {percent:5.1f} %", style))


def render_summary(console: Console, result: AuditResult) -> None:
    counts = result.counts()
    summary = Text.assemble(
        severity_text(CRITICAL), (f" {counts[CRITICAL]}    ", "strong"),
        severity_text(WARNING), (f" {counts[WARNING]}    ", "strong"),
        severity_text(INFO), (f" {counts[INFO]}    ", "strong"),
        severity_text(OK), (f" {counts[OK]}", "strong"),
        (f"\n\nDuración {result.duration_s} s  ·  Privilegios: ", "muted"),
        ("administrador" if result.is_admin else "usuario estándar", "soft"),
    )
    console.print()
    console.print(Panel(summary, title=Text(" RESUMEN ", style="sev.critical"), title_align="left",
                        box=box.HEAVY, border_style="grey30", padding=(1, 2)))


def render_findings(console: Console, result: AuditResult) -> None:
    section(console, "HALLAZGOS Y RECOMENDACIONES")
    table = data_table("NIVEL", "MÓDULO", "HALLAZGO", "RECOMENDACIÓN")
    table.show_lines = True
    table.columns[0].no_wrap = True
    for f in result.sorted_findings():
        table.add_row(
            severity_text(f.severity),
            T(f.module, "muted"),
            Text.assemble(T(f.title, "strong"), "\n", T(f.detail, "soft")),
            T(f.recommendation, "soft"),
        )
    console.print(table)

    if result.errors:
        section(console, "MÓDULOS CON ERRORES")
        for err in result.errors:
            console.print(T(f"  ✖ {err}", "warn"))


def render_audit(console: Console, result: AuditResult) -> None:
    render_summary(console, result)

    # ── Sistema ──────────────────────────────────────────────
    section(console, "SISTEMA")
    s = result.system
    if s:
        grid = Table.grid(padding=(0, 3))
        grid.add_column(style="muted", no_wrap=True)
        grid.add_column(style="strong")
        grid.add_row("Equipo", T(s["hostname"]))
        grid.add_row("Sistema", T(f"{s['os']}  ({s['os_version']})"))
        grid.add_row("Arquitectura", T(s["architecture"]))
        grid.add_row("Último arranque", T(f"{s['boot_time']:%d/%m/%Y %H:%M}"))
        grid.add_row("Tiempo encendido", T(s["uptime"]))
        console.print(grid)
    else:
        console.print(T("Sin datos.", "muted"))

    # ── Recursos ─────────────────────────────────────────────
    section(console, "CPU · RAM · DISCO")
    r = result.resources
    if r:
        table = data_table("RECURSO", "USO", "DETALLE")
        table.columns[1].no_wrap = True
        table.add_row(T("CPU", "strong"), usage_bar(r["cpu_percent"], CPU_WARN),
                      T(f"{r['cpu_physical']} núcleos / {r['cpu_logical']} hilos", "soft"))
        table.add_row(T("RAM", "strong"), usage_bar(r["ram_percent"], RAM_WARN),
                      T(f"{human_bytes(r['ram_used'])} usados de {human_bytes(r['ram_total'])}", "soft"))
        for d in r["disks"]:
            table.add_row(T(f"Disco {d['mount']}", "strong"), usage_bar(d["percent"], DISK_WARN),
                          T(f"{human_bytes(d['free'])} libres de {human_bytes(d['total'])} · {d['fstype']}", "soft"))
        console.print(table)
    else:
        console.print(T("Sin datos.", "muted"))

    # ── Red ──────────────────────────────────────────────────
    section(console, "INTERFACES DE RED")
    active = [i for i in result.interfaces if i["is_up"] and not i["is_loopback"]]
    table = data_table("INTERFAZ", "IPv4", "IPv6", "MAC", "VELOCIDAD")
    for i in active:
        table.add_row(
            T(i["name"], "strong"),
            T("\n".join(i["ipv4"])),
            T("\n".join(i["ipv6"]), "soft"),
            T(i["mac"], "muted"),
            T(f"{i['speed_mbps']} Mb/s" if i["speed_mbps"] else "", "muted"),
        )
    console.print(table)
    hidden = len(result.interfaces) - len(active)
    if hidden:
        console.print(T(f"  {hidden} interfaz(es) inactiva(s) o de loopback ocultas.", "muted"))

    # ── Puertos ──────────────────────────────────────────────
    section(console, "PUERTOS EN ESCUCHA")
    if result.ports:
        table = data_table("PUERTO", "PROTO", "SERVICIO", "PROCESO", "EXPOSICIÓN", "NIVEL")
        table.columns[0].justify = "right"
        for p in result.ports:
            table.add_row(
                T(p["port"], "accent" if p["sensitive"] else "strong"),
                T(p["proto"], "muted"),
                T(p["service"], "soft"),
                T(p["process"], "soft"),
                T(EXPOSURE_LABELS[p["exposure"]], "muted" if p["exposure"] == "local" else "strong"),
                severity_text(p["severity"]),
            )
        console.print(table)
    else:
        console.print(T("No se encontraron puertos en escucha (o no hay permisos para verlos).", "muted"))

    # ── Usuarios ─────────────────────────────────────────────
    section(console, "USUARIOS CON SESIÓN")
    if result.users:
        table = data_table("USUARIO", "TERMINAL", "ORIGEN", "DESDE")
        for u in result.users:
            table.add_row(
                T(u["name"], "strong"),
                T(u["terminal"], "soft"),
                T(u["host"], "accent" if u["remote"] else "soft"),
                T(f"{u['started']:%d/%m/%Y %H:%M}" if u["started"] else "", "muted"),
            )
        console.print(table)
    else:
        console.print(T("Sin sesiones detectadas.", "muted"))

    # ── Cortafuegos y antivirus ──────────────────────────────
    section(console, "CORTAFUEGOS Y ANTIVIRUS")
    if result.protection:
        table = data_table("COMPONENTE", "PRODUCTO / PERFIL", "ESTADO", "DETALLE")
        table.columns[2].no_wrap = True
        for p in result.protection:
            table.add_row(
                T(p["component"], "muted"),
                T(p["name"], "strong"),
                protection_state(p["active"]),
                T(p["detail"], "soft"),
            )
        console.print(table)
    else:
        console.print(T("Sin datos de protección para este sistema.", "muted"))

    # ── Actualizaciones ──────────────────────────────────────
    section(console, "ACTUALIZACIONES")
    u = result.updates
    if u:
        grid = Table.grid(padding=(0, 3))
        grid.add_column(style="muted", no_wrap=True)
        grid.add_column(style="strong")
        for key, value in updates_summary(u):
            alert = (key == "Reinicio pendiente" and value == "Sí")
            grid.add_row(key, T(value, "accent" if alert else "strong"))
        console.print(grid)
        if u["pending"]:
            table = data_table("ACTUALIZACIÓN PENDIENTE", "TIPO")
            table.columns[1].no_wrap = True
            for item in u["pending"][:MAX_LISTED_UPDATES]:
                urgent = item["kind"] in ("Crítica", "Seguridad")
                table.add_row(T(item["title"], "soft"), T(item["kind"], "accent" if urgent else "muted"))
            console.print()
            console.print(table)
            extra = len(u["pending"]) - MAX_LISTED_UPDATES
            if extra > 0:
                console.print(T(f"  … y {extra} más.", "muted"))
    else:
        console.print(T("Sin datos de actualizaciones para este sistema.", "muted"))

    render_findings(console, result)

    console.print()
    console.print(Text.assemble(
        ("■ ", "accent"),
        ("Resumen solo en pantalla: no se ha guardado nada. ", "soft"),
        ("Para generar el informe Word/PDF usa la opción [2].", "muted"),
    ))


def audit_with_spinner(console: Console, cfg: dict) -> AuditResult:
    with console.status(
        "[accent]Iniciando auditoría…[/]", spinner="dots", spinner_style=cfg["theme"]["accent"]
    ) as status:
        return run_audit(
            cfg["audit"]["sensitive_ports"],
            progress=lambda step: status.update(f"[accent]›[/] Analizando [strong]{step}[/]…"),
        )


def run_quick_audit(console: Console, cfg: dict) -> None:
    console.clear()
    console.print(render_header(cfg))
    result = audit_with_spinner(console, cfg)
    render_audit(console, result)
    pause(console)


# ════════════════════════════════════════════════════════════════════
#  [2] Auditoría completa + informe Word / PDF
# ════════════════════════════════════════════════════════════════════
def run_full_audit(console: Console, cfg: dict) -> None:
    console.clear()
    console.print(render_header(cfg))
    result = audit_with_spinner(console, cfg)

    out_dir = BASE_DIR / cfg["report"]["output_dir"]
    with console.status("[accent]›[/] Generando informe [strong]Word y PDF[/]…",
                        spinner="dots", spinner_style=cfg["theme"]["accent"]):
        paths, errors = generate_reports(result, cfg, out_dir, APP_VERSION)

    render_summary(console, result)
    render_findings(console, result)

    section(console, "INFORMES GENERADOS")
    labels = {"docx": "Word", "pdf": "PDF "}
    for kind, path in paths.items():
        console.print(Text.assemble(("  ✔ ", "accent"), (f"{labels[kind]}  ", "strong"),
                                    T(path.relative_to(BASE_DIR), "soft")))
    for err in errors:
        console.print(T(f"  ✖ No se pudo generar {err}", "warn"))

    console.print()
    console.print(Panel(
        Text.assemble(
            ("■ ", "accent"),
            ("Contienen datos reales de este equipo ", "strong"),
            ("(IPs, puertos, usuarios). No los publiques. La carpeta de informes y los archivos "
             ".docx/.pdf están excluidos de git en .gitignore.", "soft"),
        ),
        box=box.HEAVY, border_style="grey30", padding=(0, 2),
    ))
    pause(console)


# ════════════════════════════════════════════════════════════════════
#  [3] Configurar identidad / cliente
# ════════════════════════════════════════════════════════════════════
def ask_badge(console: Console, current: str) -> str:
    while True:
        raw = Prompt.ask(f"[accent]›[/] Siglas de la insignia [muted](1-{BADGE_MAX} letras o números)[/]",
                         default=current, console=console).strip()
        cleaned = clean_badge(raw)
        if cleaned and cleaned == raw.upper():
            return cleaned
        console.print(T(f"  ✖ Usa solo letras y números sin espacios, máximo {BADGE_MAX}. Ejemplo: DMM, ACME, SOC1.",
                        "warn"))


def ask_text(console: Console, label: str, current: str) -> str:
    while True:
        value = clean_text(Prompt.ask(f"[accent]›[/] {label}", default=current, console=console))
        if value:
            return value
        console.print(T(f"  ✖ No puede quedar vacío (máximo {TEXT_MAX} caracteres).", "warn"))


def render_identity(cfg: dict) -> Table:
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="muted", no_wrap=True)
    grid.add_column()
    grid.add_row("Insignia", render_badge(cfg))
    grid.add_row("Autor", T(cfg["brand"]["author"], "strong"))
    grid.add_row("Entidad / cliente", T(cfg["brand"]["entity"], "strong"))
    grid.add_row("Pie de informe", T(f"Audited by {cfg['brand']['author']}", "soft"))
    origin = ("config.local.json  (privado, no se sube a GitHub)" if LOCAL_CONFIG_FILE.exists()
              else "config.json  (marca por defecto del repositorio)")
    grid.add_row("Origen", T(origin, "soft"))
    return grid


def configure_identity(console: Console, cfg: dict) -> None:
    while True:
        console.clear()
        console.print(render_header(cfg))
        section(console, "IDENTIDAD ACTUAL")
        console.print(render_identity(cfg))
        console.print()
        console.print(T("Los cambios se guardan en config.local.json, que está en .gitignore: el nombre de "
                        "un cliente real nunca acaba en tu repositorio público.", "muted"))

        options = [("1", "Editar siglas, autor y entidad")]
        if LOCAL_CONFIG_FILE.exists():
            options.append(("2", "Restablecer la marca por defecto (borra config.local.json)"))
        options.append(("0", "Volver al menú principal"))
        section(console, "OPCIONES")
        for key, text in options:
            console.print(Text.assemble((f" [{key}]  ", "accent"), (text, "strong")))
        console.print()

        choice = MenuPrompt.ask("[accent]›[/] [strong]Elige una opción[/]",
                                choices=[k for k, _ in options], show_choices=False, console=console)
        if choice == "0":
            return

        if choice == "2":
            if SiNo.ask("[accent]›[/] ¿Borrar config.local.json y volver a la marca por defecto?",
                        default=False, console=console):
                LOCAL_CONFIG_FILE.unlink(missing_ok=True)
                reload_config(cfg)
            continue

        # choice == "1": edición guiada (Enter mantiene el valor actual)
        console.print()
        console.print(T("Pulsa Enter para mantener el valor entre paréntesis.", "muted"))
        brand = {
            "badge": ask_badge(console, cfg["brand"]["badge"]),
            "author": ask_text(console, "Autor [muted](aparece en «Audited by …»)[/]", cfg["brand"]["author"]),
            "entity": ask_text(console, "Entidad o cliente auditado", cfg["brand"]["entity"]),
        }

        preview = copy.deepcopy(cfg)
        preview["brand"] = brand
        section(console, "VISTA PREVIA")
        console.print(render_identity(preview))
        console.print()
        if SiNo.ask("[accent]›[/] ¿Guardar estos cambios?", default=True, console=console):
            try:
                save_local_brand(brand)
            except OSError as exc:
                console.print(T(f"  ✖ No se pudo guardar: {exc.strerror}", "warn"))
                pause(console)
                continue
            reload_config(cfg)
            console.print(Text.assemble(("  ✔ ", "accent"), ("Identidad guardada en config.local.json.", "strong")))
            pause(console)


# ════════════════════════════════════════════════════════════════════
#  Bucle principal
# ════════════════════════════════════════════════════════════════════
def main() -> int:
    cfg, warnings = load_config()
    console = build_console(cfg)

    actions = {
        "1": lambda: run_quick_audit(console, cfg),
        "2": lambda: run_full_audit(console, cfg),
        "3": lambda: configure_identity(console, cfg),
        "4": lambda: show_guide(console, cfg),
    }

    try:
        while True:
            console.clear()
            console.print(render_header(cfg))
            for warning in warnings:
                console.print(Text(f"⚠ {warning}", style="warn"))
            console.print(render_menu())

            choice = MenuPrompt.ask(
                "[accent]›[/] [strong]Elige una opción[/]",
                choices=["1", "2", "3", "4", "0"],
                show_choices=False,
                console=console,
            )
            if choice == "0":
                break
            actions[choice]()
    except (KeyboardInterrupt, EOFError):
        # Ctrl+C o fin de entrada: salimos limpio, sin traza de error.
        console.print()

    console.print(
        Text.assemble(
            ("■ ", "accent"),
            ("Sesión finalizada. ", "strong"),
            (f"Audited by {cfg['brand']['author']}", "muted"),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
