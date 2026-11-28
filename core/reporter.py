"""
core/reporter.py · Generador de informes de sentinel-audit.

Convierte un AuditResult (core/auditor.py) en dos documentos:
  · Word (.docx) con python-docx
  · PDF (.pdf)   con fpdf2 (Python puro, sin dependencias del sistema)

Ambos llevan en la esquina superior derecha una insignia tipográfica
(siglas de config.json sobre fondo oscuro con detalle rojo) generada
por código, sin imágenes externas, y el pie «Audited by <autor>».
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_ROW_HEIGHT_RULE, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

from core.auditor import (
    CRITICAL,
    INFO,
    MAX_LISTED_UPDATES,
    OK,
    WARNING,
    AuditResult,
    human_bytes,
    updates_summary,
)

APP_NAME = "sentinel-audit"

# Colores neutros (los de marca salen de config.json)
TEXT = "24292F"
SOFT = "57606A"
MUTED = "8C959F"
LINE = "D8DEE4"
ZEBRA = "F6F8FA"

EXPOSURE_LABELS = {"all": "Toda la red", "network": "Red (IP concreta)", "local": "Solo este equipo"}
CONFIDENTIAL = (
    "Documento confidencial: contiene información técnica real del equipo auditado "
    "(IPs, puertos, usuarios). No lo publiques ni lo compartas por canales no seguros."
)


# ════════════════════════════════════════════════════════════════════
#  Utilidades comunes
# ════════════════════════════════════════════════════════════════════
@dataclass
class Cell:
    """Contenido de una celda de tabla con estilo opcional."""

    text: str
    bold: bool = False
    color: str | None = None  # hex sin '#'
    fill: str | None = None
    sub: str | None = None    # segunda línea, en gris
    center: bool = False


def hex_of(color: str) -> str:
    return color.lstrip("#").upper()


def rgb(hex6: str) -> tuple[int, int, int]:
    h = hex_of(hex6)
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def severity_styles(accent: str, bg: str) -> dict[str, tuple[str, str, str]]:
    """nivel -> (etiqueta, color de texto, color de fondo)."""
    return {
        CRITICAL: ("CRÍTICO", "FFFFFF", accent),
        WARNING: ("ALERTA", accent, "FDE8EB"),
        INFO: ("INFO", SOFT, "EEF1F4"),
        OK: ("OK", "FFFFFF", bg),
    }


_XML_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def xml_safe(text: object) -> str:
    """Word (XML) no admite caracteres de control: un nombre de proceso
    malicioso con ellos rompería el informe. Se eliminan."""
    return _XML_INVALID.sub("", "—" if text in (None, "") else str(text))


def report_basename(result: AuditResult) -> str:
    """Nombre de archivo seguro: sin espacios, barras ni caracteres raros."""
    host = re.sub(r"[^A-Za-z0-9_-]", "_", str(result.system.get("hostname") or "equipo"))[:40]
    return f"{APP_NAME}_{host}_{result.started_at:%Y%m%d-%H%M%S}"


def _restrict_permissions(path: Path, mode: int) -> None:
    """En Linux/macOS, que solo el propietario pueda leer los informes."""
    if os.name == "posix":
        os.chmod(path, mode)


# Filas de las tablas de detalle, compartidas por Word y PDF ----------
def rows_metadata(result: AuditResult, cfg: dict) -> list[tuple[str, str]]:
    s = result.system
    return [
        ("Equipo auditado", s.get("hostname", "—")),
        ("Sistema operativo", f"{s.get('os', '—')} ({s.get('os_version', '—')})"),
        ("Arquitectura", s.get("architecture", "—")),
        ("Fecha de la auditoría", f"{result.started_at:%d/%m/%Y %H:%M:%S}"),
        ("Duración", f"{result.duration_s} s"),
        ("Privilegios", "Administrador" if result.is_admin else "Usuario estándar (resultados parciales)"),
        ("Auditor", cfg["brand"]["author"]),
        ("Entidad / cliente", cfg["brand"]["entity"]),
    ]


def rows_system(result: AuditResult) -> list[tuple[str, str]]:
    s = result.system
    if not s:
        return []
    return [
        ("Último arranque", f"{s['boot_time']:%d/%m/%Y %H:%M}"),
        ("Tiempo encendido", s["uptime"]),
        ("Procesador", s["processor"]),
        ("Python", s["python"]),
    ]


def rows_resources(result: AuditResult) -> list[tuple[str, str, str]]:
    r = result.resources
    if not r:
        return []
    rows = [
        ("CPU", f"{r['cpu_percent']:.1f} %", f"{r['cpu_physical']} núcleos / {r['cpu_logical']} hilos"),
        ("RAM", f"{r['ram_percent']:.1f} %", f"{human_bytes(r['ram_used'])} usados de {human_bytes(r['ram_total'])}"),
    ]
    for d in r["disks"]:
        rows.append((f"Disco {d['mount']}", f"{d['percent']:.1f} %",
                     f"{human_bytes(d['free'])} libres de {human_bytes(d['total'])} · {d['fstype']}"))
    return rows


def rows_network(result: AuditResult) -> list[tuple[str, str, str, str]]:
    return [
        (i["name"], "\n".join(i["ipv4"]) or "—", "\n".join(i["ipv6"]) or "—", i["mac"] or "—")
        for i in result.interfaces
        if i["is_up"] and not i["is_loopback"]
    ]


def rows_users(result: AuditResult) -> list[tuple[str, str, str, str]]:
    return [
        (u["name"], u["terminal"], u["host"], f"{u['started']:%d/%m/%Y %H:%M}" if u["started"] else "—")
        for u in result.users
    ]


def rows_protection(result: AuditResult, styles: dict) -> list[list]:
    """Componente | Producto / perfil | Estado (celda coloreada) | Detalle."""
    rows = []
    for p in result.protection:
        if p["active"] is None:
            label, fg, fill = "DESCONOCIDO", SOFT, styles[INFO][2]
        elif p["active"]:
            label, fg, fill = "ACTIVO", "FFFFFF", styles[OK][2]
        else:
            label, fg, fill = "INACTIVO", "FFFFFF", styles[CRITICAL][2]
        rows.append([p["component"], Cell(p["name"], bold=True),
                     Cell(label, bold=True, color=fg, fill=fill, center=True), p["detail"] or "—"])
    return rows


def rows_pending_updates(result: AuditResult, accent: str) -> list[list]:
    pending = result.updates.get("pending", []) if result.updates else []
    rows: list[list] = []
    for u in pending[:MAX_LISTED_UPDATES]:
        urgent = u["kind"] in ("Crítica", "Seguridad")
        rows.append([u["title"], Cell(u["kind"], bold=urgent, color=accent if urgent else SOFT)])
    if len(pending) > MAX_LISTED_UPDATES:
        rows.append([Cell(f"… y {len(pending) - MAX_LISTED_UPDATES} más", color=MUTED), ""])
    return rows


def summary_sentence(result: AuditResult) -> str:
    c = result.counts()
    attention = c[CRITICAL] + c[WARNING]
    if attention == 0:
        return "No se han detectado riesgos relevantes. Revisa igualmente la información del detalle técnico."
    return (
        f"Se han identificado {attention} hallazgo(s) que requieren atención "
        f"({c[CRITICAL]} crítico(s) y {c[WARNING]} alerta(s)). Cada uno incluye una recomendación concreta."
    )


# ════════════════════════════════════════════════════════════════════
#  WORD (.docx)
# ════════════════════════════════════════════════════════════════════
# Word exige que los elementos XML de propiedades vayan en un orden fijo.
# Si no se respeta, el documento puede abrirse como «dañado».
_TCPR_ORDER = ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap",
               "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark"]
_TBLPR_ORDER = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
                "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders",
                "shd", "tblLayout", "tblCellMar", "tblLook"]
_PPR_ORDER = ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr", "widowControl",
              "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs", "suppressAutoHyphens",
              "kinsoku", "wordWrap", "overflowPunct", "topLinePunct", "autoSpaceDE", "autoSpaceDN",
              "bidi", "adjustRightInd", "snapToGrid", "spacing", "ind", "contextualSpacing",
              "mirrorIndents", "suppressOverlap", "jc", "textDirection", "textAlignment",
              "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr", "sectPr", "pPrChange"]


def _insert_ordered(parent, child, order: list[str]) -> None:
    tag = child.tag.split("}")[-1]
    old = parent.find(qn(f"w:{tag}"))
    if old is not None:
        parent.remove(old)
    position = order.index(tag)
    for index, element in enumerate(parent):
        name = element.tag.split("}")[-1]
        if name in order and order.index(name) > position:
            parent.insert(index, child)
            return
    parent.append(child)


def _borders(tag: str, **sides: tuple[str, int] | None):
    """Crea <w:tcBorders>, <w:tblBorders> o <w:pBdr>. Lado=None -> sin borde."""
    element = OxmlElement(f"w:{tag}")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        if side not in sides:
            continue
        b = OxmlElement(f"w:{side}")
        spec = sides[side]
        if spec is None:
            b.set(qn("w:val"), "nil")
        else:
            color, size = spec
            b.set(qn("w:val"), "single")
            b.set(qn("w:sz"), str(size))   # en octavos de punto
            b.set(qn("w:space"), "4" if tag == "pBdr" else "0")
            b.set(qn("w:color"), color)
        element.append(b)
    return element


def _shade(cell, fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    _insert_ordered(cell._tc.get_or_add_tcPr(), shd, _TCPR_ORDER)


def _cell_borders(cell, **sides) -> None:
    _insert_ordered(cell._tc.get_or_add_tcPr(), _borders("tcBorders", **sides), _TCPR_ORDER)


def _table_borders(table, **sides) -> None:
    _insert_ordered(table._tbl.tblPr, _borders("tblBorders", **sides), _TBLPR_ORDER)


def _paragraph_border(paragraph, **sides) -> None:
    _insert_ordered(paragraph._p.get_or_add_pPr(), _borders("pBdr", **sides), _PPR_ORDER)


def _run(paragraph, text: object, *, bold=False, italic=False, size: float | None = None, color: str | None = None):
    run = paragraph.add_run(xml_safe(text))
    run.bold = bold
    run.italic = italic
    if size:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    return run


def _tight(paragraph, before: float = 0, after: float = 0) -> None:
    paragraph.paragraph_format.space_before = Pt(before)
    paragraph.paragraph_format.space_after = Pt(after)


def _add_field(paragraph, instruction: str, size: float, color: str) -> None:
    """Campo de Word (p. ej. PAGE o NUMPAGES): se actualiza solo al abrir."""
    def fld(kind: str):
        run = paragraph.add_run()
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        run._r.append(el)
        return run

    fld("begin")
    run = paragraph.add_run()
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {instruction} "
    run._r.append(instr)
    fld("separate")
    _run(paragraph, "1", size=size, color=color)
    fld("end")


def _fill_cell(cell, spec: Cell | str, size: float = 8.5) -> None:
    spec = spec if isinstance(spec, Cell) else Cell(str(spec))
    p = cell.paragraphs[0]
    _tight(p)
    if spec.center:
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _run(p, spec.text, bold=spec.bold, size=size, color=spec.color or TEXT)
    if spec.sub:
        p2 = cell.add_paragraph()
        _tight(p2, before=1)
        _run(p2, spec.sub, size=size - 0.5, color=SOFT)
    if spec.fill:
        _shade(cell, spec.fill)
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def _docx_table(doc, headers: list[str] | None, rows: list[list], widths_cm: list[float], bg: str, accent: str):
    table = doc.add_table(rows=0, cols=len(widths_cm))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    _table_borders(table, top=(LINE, 4), bottom=(LINE, 4), insideH=(LINE, 4),
                   left=None, right=None, insideV=None)

    if headers:
        row = table.add_row()
        trPr = row._tr.get_or_add_trPr()
        repeat = OxmlElement("w:tblHeader")  # repetir cabecera en cada página
        repeat.set(qn("w:val"), "true")
        trPr.append(repeat)
        for cell, header in zip(row.cells, headers):
            _fill_cell(cell, Cell(header.upper(), bold=True, color="FFFFFF", fill=bg), size=8)
            _cell_borders(cell, bottom=(accent, 18))   # acento rojo bajo la cabecera

    for index, values in enumerate(rows):
        row = table.add_row()
        for cell, value in zip(row.cells, values):
            _fill_cell(cell, value)
            if index % 2 == 1 and not (isinstance(value, Cell) and value.fill):
                _shade(cell, ZEBRA)

    for row in table.rows:
        for cell, width in zip(row.cells, widths_cm):
            cell.width = Cm(width)
    doc.add_paragraph()  # aire después de la tabla
    return table


def _docx_heading(doc, text: str, accent: str, bg: str) -> None:
    p = doc.add_paragraph()
    _tight(p, before=10, after=6)
    p.paragraph_format.keep_with_next = True
    _paragraph_border(p, left=(accent, 24))  # barra roja a la izquierda
    _run(p, text.upper(), bold=True, size=12, color=bg)


def _docx_header(section, brand: dict, accent: str, bg: str) -> None:
    header = section.header
    table = header.add_table(rows=1, cols=2, width=Cm(17))
    table.autofit = False
    _table_borders(table, top=None, left=None, bottom=None, right=None, insideH=None, insideV=None)
    row = table.rows[0]
    row.height = Cm(1.25)
    row.height_rule = WD_ROW_HEIGHT_RULE.AT_LEAST
    left, right = row.cells

    p = left.paragraphs[0]
    _tight(p)
    _run(p, APP_NAME, bold=True, size=9, color=bg)
    _run(p, "  //  ", bold=True, size=9, color=accent)
    _run(p, "Informe de auditoría de seguridad", size=9, color=SOFT)
    p2 = left.add_paragraph()
    _tight(p2, before=1)
    _run(p2, brand["entity"], size=8, color=MUTED)
    left.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER

    # Insignia de esquina: siglas blancas sobre fondo oscuro con barra roja.
    _cell_borders(right, bottom=(accent, 36))
    _fill_cell(right, Cell(brand["badge"], bold=True, color="FFFFFF", fill=bg, center=True), size=15)

    left.width, right.width = Cm(14.2), Cm(2.8)

    # El encabezado debe terminar en párrafo: movemos la tabla arriba y
    # dejamos el párrafo vacío original debajo, muy pequeño.
    header._element.remove(table._tbl)
    header._element.insert(0, table._tbl)
    spacer = header.paragraphs[-1]
    _tight(spacer)
    _run(spacer, "", size=2)


def _docx_footer(section, brand: dict, accent: str) -> None:
    p = section.footer.paragraphs[0]
    _tight(p, before=4)
    _paragraph_border(p, top=(accent, 6))
    _run(p, "Audited by ", size=8, color=MUTED)
    _run(p, brand["author"], bold=True, size=8, color=accent)
    _run(p, f"   ·   {APP_NAME}   ·   Página ", size=8, color=MUTED)
    _add_field(p, "PAGE", 8, MUTED)
    _run(p, " de ", size=8, color=MUTED)
    _add_field(p, "NUMPAGES", 8, MUTED)


def build_docx(result: AuditResult, cfg: dict, path: Path, version: str) -> None:
    accent, bg = hex_of(cfg["theme"]["accent"]), hex_of(cfg["theme"]["background"])
    brand = cfg["brand"]
    styles = severity_styles(accent, bg)

    doc = Document()
    doc.core_properties.title = f"Informe de auditoría · {result.system.get('hostname', '')}"
    doc.core_properties.author = brand["author"]
    doc.core_properties.comments = f"Generado con {APP_NAME} v{version}"

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10)

    section = doc.sections[0]
    section.page_width, section.page_height = Cm(21), Cm(29.7)
    section.left_margin = section.right_margin = Cm(2)
    section.top_margin, section.bottom_margin = Cm(3), Cm(2.2)
    section.header_distance = section.footer_distance = Cm(1)
    _docx_header(section, brand, accent, bg)
    _docx_footer(section, brand, accent)

    # ── Portada ──────────────────────────────────────────────
    p = doc.add_paragraph()
    _tight(p, after=2)
    _run(p, "Informe de auditoría de seguridad", bold=True, size=22, color=bg)
    p = doc.add_paragraph()
    _tight(p, after=10)
    _run(p, f"{APP_NAME} v{version}  ·  {result.started_at:%d/%m/%Y %H:%M}", bold=True, size=10, color=accent)
    _paragraph_border(p, bottom=(accent, 12))

    _docx_heading(doc, "Datos de la auditoría", accent, bg)
    _docx_table(doc, None, [[Cell(k, bold=True, color=SOFT, fill=ZEBRA), v] for k, v in rows_metadata(result, cfg)],
                [5, 12], bg, accent)

    # ── Resumen ejecutivo ────────────────────────────────────
    _docx_heading(doc, "Resumen ejecutivo", accent, bg)
    counts = result.counts()
    order = (CRITICAL, WARNING, INFO, OK)
    _docx_table(
        doc,
        [styles[s][0] for s in order],
        [[Cell(str(counts[s]), bold=True, color=styles[s][1], fill=styles[s][2], center=True) for s in order]],
        [4.25] * 4, bg, accent,
    )
    p = doc.add_paragraph()
    _run(p, summary_sentence(result), color=TEXT)

    # ── Hallazgos ────────────────────────────────────────────
    _docx_heading(doc, "Hallazgos y recomendaciones", accent, bg)
    rows = []
    for f in result.sorted_findings():
        label, fg, fill = styles[f.severity]
        rows.append([
            Cell(label, bold=True, color=fg, fill=fill, center=True),
            Cell(f.module, color=SOFT),
            Cell(f.title, bold=True, sub=f.detail),
            Cell(f.recommendation or "—"),
        ])
    _docx_table(doc, ["Nivel", "Módulo", "Hallazgo", "Recomendación"], rows, [2.2, 2.2, 6.1, 6.5], bg, accent)

    # ── Detalle técnico ──────────────────────────────────────
    _docx_heading(doc, "Detalle técnico · Sistema", accent, bg)
    _docx_table(doc, None, [[Cell(k, bold=True, color=SOFT, fill=ZEBRA), v] for k, v in rows_system(result)],
                [5, 12], bg, accent)

    _docx_heading(doc, "Detalle técnico · CPU, RAM y disco", accent, bg)
    _docx_table(doc, ["Recurso", "Uso", "Detalle"], [list(r) for r in rows_resources(result)], [4, 2.5, 10.5], bg, accent)

    _docx_heading(doc, "Detalle técnico · Interfaces de red", accent, bg)
    _docx_table(doc, ["Interfaz", "IPv4", "IPv6", "MAC"], [list(r) for r in rows_network(result)],
                [4.2, 3.3, 5.5, 4], bg, accent)

    _docx_heading(doc, "Detalle técnico · Puertos en escucha", accent, bg)
    rows = []
    for port in result.ports:
        label, fg, fill = styles[port["severity"]]
        rows.append([
            Cell(str(port["port"]), bold=True, color=accent if port["sensitive"] else TEXT),
            port["proto"], port["service"], port["process"], EXPOSURE_LABELS[port["exposure"]],
            Cell(label, bold=True, color=fg, fill=fill, center=True),
        ])
    _docx_table(doc, ["Puerto", "Proto", "Servicio", "Proceso", "Exposición", "Nivel"], rows,
                [1.7, 1.4, 2.9, 4.9, 3.9, 2.2], bg, accent)

    _docx_heading(doc, "Detalle técnico · Usuarios con sesión", accent, bg)
    _docx_table(doc, ["Usuario", "Terminal", "Origen", "Desde"], [list(r) for r in rows_users(result)],
                [4.5, 3.5, 4.5, 4.5], bg, accent)

    _docx_heading(doc, "Detalle técnico · Cortafuegos y antivirus", accent, bg)
    _docx_table(doc, ["Componente", "Producto / perfil", "Estado", "Detalle"], rows_protection(result, styles),
                [3, 6.5, 2.7, 4.8], bg, accent)

    _docx_heading(doc, "Detalle técnico · Actualizaciones", accent, bg)
    _docx_table(doc, None, [[Cell(k, bold=True, color=SOFT, fill=ZEBRA), v] for k, v in updates_summary(result.updates)],
                [5, 12], bg, accent)
    pending_rows = rows_pending_updates(result, accent)
    if pending_rows:
        _docx_table(doc, ["Actualización pendiente", "Tipo"], pending_rows, [14, 3], bg, accent)

    if result.errors:
        _docx_heading(doc, "Módulos con errores", accent, bg)
        for err in result.errors:
            _run(doc.add_paragraph(), err, color=accent)

    p = doc.add_paragraph()
    _tight(p, before=12)
    _run(p, CONFIDENTIAL, italic=True, size=8, color=MUTED)

    doc.save(path)


# ════════════════════════════════════════════════════════════════════
#  PDF (.pdf)
# ════════════════════════════════════════════════════════════════════
# Las fuentes base de PDF (Helvetica) solo cubren latin-1: tildes y ñ sí,
# pero no símbolos como «—» o «…». Se sustituyen; lo demás pasa a «?».
_PDF_MAP = str.maketrans({
    "—": "-", "–": "-", "…": "...", "“": '"', "”": '"', "‘": "'", "’": "'",
    "•": "-", "■": "", "▲": "", "●": "", "✔": "", " ": " ",
})


def pdf_safe(text: object) -> str:
    raw = "—" if text in (None, "") else str(text)
    return raw.translate(_PDF_MAP).encode("latin-1", "replace").decode("latin-1")


class _SentinelPDF(FPDF):
    def __init__(self, brand: dict, accent: str, bg: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.brand = brand
        self.accent = rgb(accent)
        self.bg = rgb(bg)
        self.set_margins(18, 32, 18)
        self.set_auto_page_break(True, margin=22)

    def header(self) -> None:
        # Insignia de esquina superior derecha
        w, h, y = 26, 12, 10
        x = self.w - self.r_margin - w
        self.set_fill_color(*self.bg)
        self.rect(x, y, w, h, style="F")
        self.set_fill_color(*self.accent)
        self.rect(x, y + h, w, 1.5, style="F")
        self.set_xy(x, y)
        self.set_font("Helvetica", "B", 15)
        self.set_text_color(255, 255, 255)
        self.cell(w, h, pdf_safe(self.brand["badge"]), align="C")

        # Texto de cabecera a la izquierda
        self.set_xy(self.l_margin, y + 1.5)
        for text, style, color in ((APP_NAME, "B", self.bg), ("  //  ", "B", self.accent),
                                   ("Informe de auditoría de seguridad", "", rgb(SOFT))):
            self.set_font("Helvetica", style, 9)
            self.set_text_color(*color)
            self.cell(self.get_string_width(pdf_safe(text)), 5, pdf_safe(text))
        self.set_xy(self.l_margin, y + 6.5)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*rgb(MUTED))
        self.cell(self.epw - w - 4, 4, pdf_safe(self.brand["entity"]))

        self.set_draw_color(*rgb(LINE))
        self.set_line_width(0.2)
        self.line(self.l_margin, 26, self.w - self.r_margin, 26)
        # Devolver el cursor al inicio del área de contenido: si no, el texto
        # de la página (o una tabla que continúa) se pinta encima de la cabecera.
        self.set_xy(self.l_margin, self.t_margin)

    def footer(self) -> None:
        self.set_y(-15)
        self.set_draw_color(*self.accent)
        self.set_line_width(0.6)
        self.line(self.l_margin, self.get_y(), self.l_margin + 22, self.get_y())
        self.set_line_width(0.2)
        self.set_y(-13)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*rgb(MUTED))
        self.cell(self.get_string_width("Audited by "), 5, "Audited by ")
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(*self.accent)
        author = pdf_safe(self.brand["author"])
        self.cell(self.get_string_width(author), 5, author)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*rgb(MUTED))
        self.cell(0, 5, f"{APP_NAME}   ·   Página {self.page_no()}/{{nb}}", align="R")


def _pdf_heading(pdf: _SentinelPDF, text: str) -> None:
    pdf.ln(4)
    if pdf.get_y() > pdf.h - 50:
        pdf.add_page()
    y = pdf.get_y()
    pdf.set_fill_color(*pdf.accent)
    pdf.rect(pdf.l_margin, y + 0.8, 1.6, 5.4, style="F")
    pdf.set_x(pdf.l_margin + 4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(*pdf.bg)
    pdf.cell(0, 7, pdf_safe(text.upper()), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1.5)


def _pdf_table(pdf: _SentinelPDF, headers: list[str] | None, rows: list[list], widths: list[float]) -> None:
    if not rows:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(*rgb(MUTED))
        pdf.cell(0, 6, "Sin datos.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        return
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*rgb(TEXT))
    pdf.set_draw_color(*rgb(LINE))
    # fpdf2 usa el color de relleno activo como fondo de las filas «sin
    # relleno»: si quedara el rojo de la barra de título, saldrían rojas.
    pdf.set_fill_color(255, 255, 255)
    with pdf.table(
        col_widths=widths,
        first_row_as_headings=bool(headers),
        headings_style=FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=pdf.bg),
        line_height=4.8,
        text_align="LEFT",
        borders_layout="HORIZONTAL_LINES",
        cell_fill_color=rgb(ZEBRA),
        cell_fill_mode="ROWS",
        padding=1.4,
    ) as table:
        if headers:
            row = table.row()
            for header in headers:
                row.cell(pdf_safe(header.upper()))
        for values in rows:
            row = table.row()
            for value in values:
                if isinstance(value, Cell):
                    style = FontFace(
                        emphasis="BOLD" if value.bold else None,
                        color=rgb(value.color) if value.color else None,
                        fill_color=rgb(value.fill) if value.fill else None,
                    )
                    text = value.text + (f"\n{value.sub}" if value.sub else "")
                    row.cell(pdf_safe(text), style=style, align="CENTER" if value.center else None)
                else:
                    row.cell(pdf_safe(value))
    pdf.ln(2)


def _pdf_findings(pdf: _SentinelPDF, result: AuditResult, styles: dict) -> None:
    """Cada hallazgo como una «tarjeta»: nivel, título, detalle y recomendación."""
    base = pdf.l_margin
    indent = 24
    for f in result.sorted_findings():
        if pdf.get_y() > pdf.h - 45:
            pdf.add_page()
        label, fg, fill = styles[f.severity]
        y = pdf.get_y()
        pdf.set_fill_color(*rgb(fill))
        pdf.set_text_color(*rgb(fg))
        pdf.set_font("Helvetica", "B", 7.5)
        pdf.cell(20, 5.5, pdf_safe(label), align="C", fill=True)

        pdf.set_left_margin(base + indent)
        pdf.set_xy(base + indent, y)
        pdf.set_font("Helvetica", "", 7.5)
        pdf.set_text_color(*rgb(MUTED))
        pdf.cell(0, 5.5, pdf_safe(f.module.upper()), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(*rgb(TEXT))
        pdf.multi_cell(0, 5, pdf_safe(f.title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(*rgb(SOFT))
        pdf.multi_cell(0, 4.6, pdf_safe(f.detail), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if f.recommendation:
            pdf.ln(0.8)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*pdf.accent)
            pdf.write(4.6, pdf_safe("Recomendación: "))
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(*rgb(TEXT))
            pdf.write(4.6, pdf_safe(f.recommendation))
            pdf.ln(4.6)
        pdf.set_left_margin(base)

        pdf.ln(2)
        pdf.set_draw_color(*rgb(LINE))
        pdf.line(base, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(3)


def build_pdf(result: AuditResult, cfg: dict, path: Path, version: str) -> None:
    accent, bg = hex_of(cfg["theme"]["accent"]), hex_of(cfg["theme"]["background"])
    brand = cfg["brand"]
    styles = severity_styles(accent, bg)

    pdf = _SentinelPDF(brand, accent, bg)
    pdf.set_title(f"Informe de auditoría · {result.system.get('hostname', '')}")
    pdf.set_author(brand["author"])
    pdf.set_creator(f"{APP_NAME} v{version}")
    pdf.add_page()

    # ── Portada ──────────────────────────────────────────────
    pdf.set_font("Helvetica", "B", 22)
    pdf.set_text_color(*pdf.bg)
    pdf.cell(0, 11, pdf_safe("Informe de auditoría de seguridad"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*pdf.accent)
    pdf.cell(0, 6, pdf_safe(f"{APP_NAME} v{version}  ·  {result.started_at:%d/%m/%Y %H:%M}"),
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(*pdf.accent)
    pdf.set_line_width(0.5)
    pdf.line(pdf.l_margin, pdf.get_y() + 1.5, pdf.w - pdf.r_margin, pdf.get_y() + 1.5)
    pdf.set_line_width(0.2)
    pdf.ln(4)

    _pdf_heading(pdf, "Datos de la auditoría")
    _pdf_table(pdf, None, [[Cell(k, bold=True, color=SOFT), v] for k, v in rows_metadata(result, cfg)], [32, 68])

    # ── Resumen ejecutivo ────────────────────────────────────
    _pdf_heading(pdf, "Resumen ejecutivo")
    counts = result.counts()
    gap, box_h = 3, 18
    box_w = (pdf.epw - gap * 3) / 4
    x, y = pdf.l_margin, pdf.get_y()
    for sev in (CRITICAL, WARNING, INFO, OK):
        label, fg, fill = styles[sev]
        pdf.set_fill_color(*rgb(fill))
        pdf.rect(x, y, box_w, box_h, style="F")
        pdf.set_text_color(*rgb(fg))
        pdf.set_xy(x, y + 2.5)
        pdf.set_font("Helvetica", "B", 17)
        pdf.cell(box_w, 8, str(counts[sev]), align="C")
        pdf.set_xy(x, y + 11)
        pdf.set_font("Helvetica", "B", 8)
        pdf.cell(box_w, 5, pdf_safe(label), align="C")
        x += box_w + gap
    pdf.set_xy(pdf.l_margin, y + box_h + 4)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*rgb(TEXT))
    pdf.multi_cell(0, 5, pdf_safe(summary_sentence(result)), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ── Hallazgos ────────────────────────────────────────────
    _pdf_heading(pdf, "Hallazgos y recomendaciones")
    _pdf_findings(pdf, result, styles)

    # ── Detalle técnico ──────────────────────────────────────
    _pdf_heading(pdf, "Detalle técnico · Sistema")
    _pdf_table(pdf, None, [[Cell(k, bold=True, color=SOFT), v] for k, v in rows_system(result)], [32, 68])

    _pdf_heading(pdf, "Detalle técnico · CPU, RAM y disco")
    _pdf_table(pdf, ["Recurso", "Uso", "Detalle"], [list(r) for r in rows_resources(result)], [25, 15, 60])

    _pdf_heading(pdf, "Detalle técnico · Interfaces de red")
    _pdf_table(pdf, ["Interfaz", "IPv4", "IPv6", "MAC"], [list(r) for r in rows_network(result)], [24, 20, 34, 22])

    _pdf_heading(pdf, "Detalle técnico · Puertos en escucha")
    rows = []
    for port in result.ports:
        label, fg, fill = styles[port["severity"]]
        rows.append([
            Cell(str(port["port"]), bold=True, color=accent if port["sensitive"] else TEXT),
            port["proto"], port["service"], port["process"], EXPOSURE_LABELS[port["exposure"]],
            Cell(label, bold=True, color=fg, fill=fill, center=True),
        ])
    _pdf_table(pdf, ["Puerto", "Proto", "Servicio", "Proceso", "Exposición", "Nivel"], rows, [10, 8, 16, 30, 22, 14])

    _pdf_heading(pdf, "Detalle técnico · Usuarios con sesión")
    _pdf_table(pdf, ["Usuario", "Terminal", "Origen", "Desde"], [list(r) for r in rows_users(result)], [28, 20, 26, 26])

    _pdf_heading(pdf, "Detalle técnico · Cortafuegos y antivirus")
    _pdf_table(pdf, ["Componente", "Producto / perfil", "Estado", "Detalle"], rows_protection(result, styles),
               [18, 38, 16, 28])

    _pdf_heading(pdf, "Detalle técnico · Actualizaciones")
    _pdf_table(pdf, None, [[Cell(k, bold=True, color=SOFT), v] for k, v in updates_summary(result.updates)], [32, 68])
    pending_rows = rows_pending_updates(result, accent)
    if pending_rows:
        _pdf_table(pdf, ["Actualización pendiente", "Tipo"], pending_rows, [82, 18])

    if result.errors:
        _pdf_heading(pdf, "Módulos con errores")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(*pdf.accent)
        for err in result.errors:
            pdf.multi_cell(0, 5, pdf_safe(err), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(6)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(*rgb(MUTED))
    pdf.multi_cell(0, 4.2, pdf_safe(CONFIDENTIAL), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.output(str(path))


# ════════════════════════════════════════════════════════════════════
#  Punto de entrada
# ════════════════════════════════════════════════════════════════════
def generate_reports(
    result: AuditResult, cfg: dict, out_dir: Path, version: str
) -> tuple[dict[str, Path], list[str]]:
    """Genera Word y PDF. Si uno falla, el otro se genera igualmente."""
    out_dir.mkdir(parents=True, exist_ok=True)
    _restrict_permissions(out_dir, 0o700)
    base = report_basename(result)

    paths: dict[str, Path] = {}
    errors: list[str] = []
    for kind, builder in (("docx", build_docx), ("pdf", build_pdf)):
        path = out_dir / f"{base}.{kind}"
        try:
            builder(result, cfg, path, version)
            _restrict_permissions(path, 0o600)
            paths[kind] = path
        except Exception as exc:  # noqa: BLE001 — informar y seguir con el otro formato
            errors.append(f"{kind.upper()}: {type(exc).__name__}: {exc}")
    return paths, errors
