"""Tests de la configuración (main.py): validación y protecciones de seguridad."""

from __future__ import annotations

import json
import os

import pytest

import main


def sanitize(override: dict) -> dict:
    return main.sanitize_config(main.deep_merge(main.DEFAULT_CONFIG, override))


# ── Siglas y textos ─────────────────────────────────────────────────
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("DMM", "DMM"),
        ("dmm", "DMM"),               # pasa a mayúsculas
        ("ac me!", "ACME"),           # quita espacios y símbolos
        ("ABCDEFGH", "ABCDE"),        # máximo 5
        ("[blink]x", "BLINKX"[:5]),   # el markup no sobrevive
        ("", ""),
    ],
)
def test_clean_badge(raw, expected):
    assert main.clean_badge(raw) == expected


def test_clean_text_quita_caracteres_de_control_y_limita_longitud():
    assert main.clean_text("Eve\x1b[31m\nFAKE") == "Eve[31mFAKE"  # sin ESC ni salto de línea
    assert len(main.clean_text("x" * 500)) == main.TEXT_MAX
    assert main.clean_text("   dmmartin   ") == "dmmartin"


# ── sanitize_config ─────────────────────────────────────────────────
def test_config_valida_se_respeta():
    cfg = sanitize({"brand": {"badge": "ACME", "author": "Ana", "entity": "ACME S.L."}})
    assert cfg["brand"] == {"badge": "ACME", "author": "Ana", "entity": "ACME S.L."}


def test_seccion_con_tipo_incorrecto_vuelve_al_valor_por_defecto():
    cfg = sanitize({"brand": "esto no es un diccionario", "theme": 42})
    assert cfg["brand"] == main.DEFAULT_CONFIG["brand"]
    assert cfg["theme"] == main.DEFAULT_CONFIG["theme"]


def test_campos_vacios_vuelven_al_valor_por_defecto():
    cfg = sanitize({"brand": {"badge": "!!!", "author": "   ", "entity": ""}})
    assert cfg["brand"] == main.DEFAULT_CONFIG["brand"]


@pytest.mark.parametrize("color", ["red", "#FFF", "#GGGGGG", "D90429", None, 123])
def test_colores_invalidos_se_rechazan(color):
    cfg = sanitize({"theme": {"accent": color}})
    assert cfg["theme"]["accent"] == main.DEFAULT_CONFIG["theme"]["accent"]


def test_puertos_sensibles_solo_enteros_validos():
    cfg = sanitize({"audit": {"sensitive_ports": [22, True, 99999, "80", 0, -1, 3389, 22]}})
    # bool es un int en Python: se excluye a propósito. Sin duplicados y ordenados.
    assert cfg["audit"]["sensitive_ports"] == [22, 3389]


ONLY_WINDOWS = pytest.mark.skipif(os.name != "nt", reason="«C:/...» solo es una ruta absoluta en Windows")


@pytest.mark.parametrize(
    "bad_dir",
    ["../../Windows", "../fuera", pytest.param("C:/Windows/Temp", marks=ONLY_WINDOWS), "/etc", ".", "", "informes/../../x"],
)
def test_carpeta_de_informes_no_puede_salir_del_proyecto(bad_dir):
    """Path traversal: un config.json manipulado no debe escribir fuera del proyecto."""
    assert sanitize({"report": {"output_dir": bad_dir}})["report"]["output_dir"] == "reports"


def test_carpeta_de_informes_valida_dentro_del_proyecto():
    assert sanitize({"report": {"output_dir": "informes/2026"}})["report"]["output_dir"] == "informes/2026"


def test_deep_merge_no_modifica_los_valores_por_defecto():
    before = json.dumps(main.DEFAULT_CONFIG, sort_keys=True)
    main.deep_merge(main.DEFAULT_CONFIG, {"brand": {"badge": "XXX"}})
    assert json.dumps(main.DEFAULT_CONFIG, sort_keys=True) == before


# ── Lectura y escritura de ficheros ─────────────────────────────────
def test_read_json_mal_formado_no_rompe(tmp_path):
    broken = tmp_path / "config.json"
    broken.write_text('{"brand": {"badge": "DMM",,}', encoding="utf-8")
    data, warning = main.read_json(broken)
    assert data == {}
    assert "mal formado" in warning


def test_read_json_que_no_es_objeto(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    data, warning = main.read_json(path)
    assert data == {} and warning


def test_load_config_combina_capas(tmp_path, monkeypatch):
    (tmp_path / "config.json").write_text(json.dumps({"brand": {"badge": "BASE", "author": "a"}}), encoding="utf-8")
    (tmp_path / "config.local.json").write_text(json.dumps({"brand": {"badge": "LOCAL"}}), encoding="utf-8")
    monkeypatch.setattr(main, "CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr(main, "LOCAL_CONFIG_FILE", tmp_path / "config.local.json")
    cfg, warnings = main.load_config()
    assert warnings == []
    assert cfg["brand"]["badge"] == "LOCAL"   # config.local.json gana
    assert cfg["brand"]["author"] == "a"      # lo que no redefine se hereda de config.json


def test_load_config_sin_config_json_avisa_y_usa_defecto(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "CONFIG_FILE", tmp_path / "no-existe.json")
    monkeypatch.setattr(main, "LOCAL_CONFIG_FILE", tmp_path / "tampoco.json")
    cfg, warnings = main.load_config()
    assert cfg["brand"] == main.DEFAULT_CONFIG["brand"]
    assert any("no encontrado" in w for w in warnings)


def test_save_local_brand_conserva_otras_claves_y_no_deja_temporales(tmp_path, monkeypatch):
    local = tmp_path / "config.local.json"
    local.write_text(json.dumps({"theme": {"accent": "#112233"}}), encoding="utf-8")
    monkeypatch.setattr(main, "LOCAL_CONFIG_FILE", local)

    main.save_local_brand({"badge": "ACME", "author": "Ana", "entity": "ACME S.L."})

    data = json.loads(local.read_text(encoding="utf-8"))
    assert data["brand"]["badge"] == "ACME"
    assert data["theme"]["accent"] == "#112233"          # no se pierde lo que ya había
    assert list(tmp_path.glob("*.tmp")) == []           # escritura atómica: sin restos


def test_config_json_del_repositorio_es_valido():
    """El config.json que se sube a GitHub debe cargarse sin avisos."""
    data, warning = main.read_json(main.CONFIG_FILE)
    assert warning is None
    assert main.sanitize_config(main.deep_merge(main.DEFAULT_CONFIG, data))["brand"]["badge"] == data["brand"]["badge"]
