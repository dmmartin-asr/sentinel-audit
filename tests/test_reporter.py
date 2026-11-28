"""Tests del generador de informes (core/reporter.py)."""

from __future__ import annotations

import zipfile

import docx
import pytest
from lxml import etree

from core import reporter as rp

VERSION = "test"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


@pytest.fixture
def reports(fake_result, cfg, tmp_path):
    """Genera Word y PDF de la auditoría de prueba en una carpeta temporal."""
    paths, errors = rp.generate_reports(fake_result, cfg, tmp_path / "reports", VERSION)
    assert errors == []
    return paths


# ── Utilidades de seguridad ─────────────────────────────────────────
def test_nombre_de_archivo_seguro(fake_result):
    fake_result.system["hostname"] = "../../evil host\\name"
    name = rp.report_basename(fake_result)
    assert name == "sentinel-audit_______evil_host_name_20261128-184000"
    assert "/" not in name and "\\" not in name and ".." not in name


def test_nombre_de_archivo_sin_hostname(fake_result):
    fake_result.system = {}
    assert rp.report_basename(fake_result).startswith("sentinel-audit_equipo_")


def test_xml_safe_elimina_caracteres_de_control():
    assert rp.xml_safe("proc\x00\x07\x1fess") == "process"
    assert rp.xml_safe("línea\tcon\ttabs\n") == "línea\tcon\ttabs\n"  # tab y salto de línea sí valen
    assert rp.xml_safe(None) == "—"


def test_pdf_safe_convierte_a_latin1():
    assert rp.pdf_safe("a—b … «ñ»") == "a-b ... «ñ»"
    assert rp.pdf_safe("漢") == "?"
    rp.pdf_safe("cualquier texto ✔ ■ ▲").encode("latin-1")  # no debe lanzar error


def test_colores_de_marca():
    assert rp.rgb("#D90429") == (217, 4, 41)
    assert rp.hex_of("#0d1117") == "0D1117"


# ── Generación de los documentos ────────────────────────────────────
def test_se_generan_ambos_formatos(reports):
    assert set(reports) == {"docx", "pdf"}
    for path in reports.values():
        assert path.exists() and path.stat().st_size > 1000
        assert path.name.startswith("sentinel-audit_PC-PRUEBA_20261128-184000")


def test_pdf_valido(reports):
    data = reports["pdf"].read_bytes()
    assert data.startswith(b"%PDF-")
    assert data.rstrip().endswith(b"%%EOF")


def test_word_tiene_insignia_y_pie(reports, cfg):
    document = docx.Document(reports["docx"])
    header_cells = [c.text for c in document.sections[0].header.tables[0].rows[0].cells]
    assert header_cells[1] == cfg["brand"]["badge"]                    # insignia DMM en la esquina
    footer = document.sections[0].footer.paragraphs[0].text
    assert f"Audited by {cfg['brand']['author']}" in footer


def test_word_incluye_hallazgos_y_recomendaciones(reports):
    document = docx.Document(reports["docx"])
    text = "\n".join(cell.text for table in document.tables for row in table.rows for cell in row.cells)
    for expected in ("Ningún antivirus activo", "Activa Defender.", "CRÍTICO", "KB0000001", "Windows Defender"):
        assert expected in text


def test_word_respeta_el_orden_xml_que_exige_word(reports):
    """Si el orden de las propiedades XML no es el del estándar, Word dice «documento dañado»."""
    orders = {"tcPr": rp._TCPR_ORDER, "tblPr": rp._TBLPR_ORDER, "pPr": rp._PPR_ORDER}
    problems = []
    with zipfile.ZipFile(reports["docx"]) as z:
        for part in (n for n in z.namelist() if n.startswith("word/") and n.endswith(".xml")):
            root = etree.fromstring(z.read(part))
            for tag, order in orders.items():
                for element in root.iter(W + tag):
                    names = [child.tag.replace(W, "") for child in element]
                    positions = [order.index(n) for n in names if n in order]
                    unknown = [n for n in names if n not in order]
                    if positions != sorted(positions) or unknown:
                        problems.append((part, tag, names))
    assert problems == []


def test_marca_de_cliente_en_los_informes(fake_result, cfg, tmp_path):
    cfg["brand"] = {"badge": "ACME", "author": "Ana", "entity": "ACME S.L."}
    paths, errors = rp.generate_reports(fake_result, cfg, tmp_path, VERSION)
    assert errors == []
    document = docx.Document(paths["docx"])
    assert document.sections[0].header.tables[0].rows[0].cells[1].text == "ACME"
    assert "Audited by Ana" in document.sections[0].footer.paragraphs[0].text


def test_datos_maliciosos_no_rompen_los_informes(fake_result, cfg, tmp_path):
    """Un proceso con caracteres de control o símbolos raros no debe romper Word ni PDF."""
    fake_result.ports[0]["process"] = "malware\x00\x1b[31m.exe 漢字 ✔"
    fake_result.users[0]["name"] = "<script>alert(1)</script>"
    paths, errors = rp.generate_reports(fake_result, cfg, tmp_path, VERSION)
    assert errors == []
    assert docx.Document(paths["docx"])  # se vuelve a abrir sin error


def test_auditoria_vacia_genera_informes(cfg, tmp_path):
    """Si todos los módulos fallan, el informe se genera igualmente (con «Sin datos»)."""
    from datetime import datetime

    from core.auditor import AuditResult

    empty = AuditResult(started_at=datetime(2026, 1, 1))
    empty.errors.append("sistema: RuntimeError: prueba")
    paths, errors = rp.generate_reports(empty, cfg, tmp_path, VERSION)
    assert errors == [] and set(paths) == {"docx", "pdf"}


def test_un_formato_que_falla_no_impide_el_otro(fake_result, cfg, tmp_path, monkeypatch):
    def broken(*args):
        raise RuntimeError("Word roto")

    monkeypatch.setattr(rp, "build_docx", broken)
    paths, errors = rp.generate_reports(fake_result, cfg, tmp_path, VERSION)
    assert set(paths) == {"pdf"}
    assert errors == ["DOCX: RuntimeError: Word roto"]
