"""Tests del motor de auditoría (core/auditor.py).

Las funciones que leen el sistema se sustituyen con monkeypatch por datos
inventados: así cada test comprueba la LÓGICA (qué nivel se asigna, qué
se recomienda) y da el mismo resultado en cualquier equipo.
"""

from __future__ import annotations

from collections import namedtuple
from datetime import datetime, timedelta

import psutil
import pytest

from core import auditor as a
from core.auditor import CRITICAL, INFO, OK, WARNING, AuditResult


def new_result() -> AuditResult:
    return AuditResult(started_at=datetime.now())


def levels(result: AuditResult, module: str | None = None) -> list[tuple[str, str]]:
    return [(f.severity, f.title) for f in result.findings if module is None or f.module == module]


# ── Utilidades ──────────────────────────────────────────────────────
@pytest.mark.parametrize(("n", "text"), [(0, "0 B"), (512, "512 B"), (1536, "1.5 KB"), (5 * 1024**3, "5.0 GB")])
def test_human_bytes(n, text):
    assert a.human_bytes(n) == text


@pytest.mark.parametrize(
    ("td", "text"),
    [(timedelta(minutes=5), "5 min"), (timedelta(hours=2, minutes=1), "2 h 1 min"),
     (timedelta(days=3, hours=4, minutes=12), "3 d 4 h 12 min"), (timedelta(seconds=-10), "0 min")],
)
def test_human_duration(td, text):
    assert a.human_duration(td) == text


@pytest.mark.parametrize(
    ("ip", "exposure"),
    [("0.0.0.0", "all"), ("::", "all"), ("127.0.0.1", "local"), ("::1", "local"),
     ("192.168.1.10", "network"), ("fe80::1%12", "network")],
)
def test_classify_bind(ip, exposure):
    assert a.classify_bind(ip) == exposure


@pytest.mark.parametrize(
    ("host", "remote"),
    [("", False), ("localhost", False), (":0", False), ("tmux(1234).%0", False),
     ("10.0.0.5", True), ("atacante.example", True)],
)
def test_is_remote_host(host, remote):
    assert a.is_remote_host(host) is remote


def test_counts_y_orden_de_hallazgos(fake_result):
    assert fake_result.counts() == {CRITICAL: 1, WARNING: 1, INFO: 1, OK: 1}
    assert [f.severity for f in fake_result.sorted_findings()] == [CRITICAL, WARNING, INFO, OK]


# ── Puertos ─────────────────────────────────────────────────────────
Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "laddr raddr status type pid")


def fake_conn(ip, port, *, udp=False, status=psutil.CONN_LISTEN, raddr=()):
    import socket

    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    return Conn(Addr(ip, port), raddr, "NONE" if udp else status, kind, None)


def run_ports(monkeypatch, conns, sensitive=(21, 22, 23, 445, 3389)) -> AuditResult:
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": conns)
    result = new_result()
    a.check_ports(result, list(sensitive))
    return result


def test_puerto_sensible_expuesto_genera_alerta(monkeypatch):
    result = run_ports(monkeypatch, [fake_conn("0.0.0.0", 445)])
    assert result.ports[0]["exposure"] == "all"
    assert (WARNING, "Puerto sensible 445/TCP (SMB) abierto") in levels(result)


@pytest.mark.parametrize("port", [21, 23])
def test_servicios_sin_cifrar_expuestos_son_criticos(monkeypatch, port):
    result = run_ports(monkeypatch, [fake_conn("0.0.0.0", port)])
    assert result.ports[0]["severity"] == CRITICAL


def test_puerto_sensible_solo_local_no_es_alerta(monkeypatch):
    result = run_ports(monkeypatch, [fake_conn("127.0.0.1", 3389)])
    assert result.ports[0]["exposure"] == "local"
    assert result.ports[0]["severity"] == INFO


def test_ipv4_e_ipv6_del_mismo_puerto_se_agrupan_con_la_peor_exposicion(monkeypatch):
    result = run_ports(monkeypatch, [fake_conn("127.0.0.1", 22), fake_conn("::", 22)])
    assert len(result.ports) == 1
    assert result.ports[0]["exposure"] == "all"
    assert sorted(result.ports[0]["addresses"]) == ["127.0.0.1", "::"]


def test_se_ignoran_conexiones_salientes_y_udp_efimeros(monkeypatch):
    conns = [
        fake_conn("192.168.1.10", 51000, status=psutil.CONN_ESTABLISHED),  # TCP no en escucha
        fake_conn("0.0.0.0", 55555, udp=True),                              # UDP efímero
        fake_conn("0.0.0.0", 137, udp=True),                                # UDP de servicio conocido
    ]
    result = run_ports(monkeypatch, conns)
    assert [(p["proto"], p["port"]) for p in result.ports] == [("UDP", 137)]


def test_sin_puertos_sensibles_da_ok(monkeypatch):
    result = run_ports(monkeypatch, [fake_conn("127.0.0.1", 8080)])
    assert (OK, "Ningún puerto sensible abierto") in levels(result)


def test_sin_permisos_para_listar_puertos(monkeypatch):
    def denied(kind="inet"):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", denied)
    result = new_result()
    a.check_ports(result, [22])
    assert levels(result) == [(INFO, "No se pudieron listar los puertos")]


# ── Cortafuegos y antivirus (Windows, simulado) ─────────────────────
ALL_ON = {"Dominio": True, "Privado": True, "Público": True}
SOME_OFF = {"Dominio": True, "Privado": False, "Público": False}
DEFENDER_OK = {"name": "Windows Defender", "enabled": True, "up_to_date": True}


def run_windows_protection(monkeypatch, profiles, center) -> AuditResult:
    monkeypatch.setattr(a, "windows_firewall_profiles", lambda: profiles)
    monkeypatch.setattr(a, "security_center_products", lambda: center)
    result = new_result()
    a._protection_windows(result)
    return result


@pytest.mark.parametrize(
    ("state", "expected"),
    [(0x061100, (True, True)), (0x060100, (False, True)), (0x061110, (True, False)), (0x062100, (False, True))],
)
def test_decode_product_state(state, expected):
    assert a.decode_product_state(state) == expected


def test_todo_activo_da_ok(monkeypatch):
    result = run_windows_protection(monkeypatch, ALL_ON, {"av": [DEFENDER_OK], "fw": []})
    assert [s for s, _ in levels(result)] == [OK, OK]


def test_cortafuegos_apagado_es_critico(monkeypatch):
    result = run_windows_protection(monkeypatch, SOME_OFF, {"av": [DEFENDER_OK], "fw": []})
    assert (CRITICAL, "Cortafuegos desactivado en perfil Privado, Público") in levels(result)


def test_cortafuegos_de_terceros_compensa(monkeypatch):
    third = {"name": "Norton", "enabled": True, "up_to_date": True}
    result = run_windows_protection(monkeypatch, SOME_OFF, {"av": [DEFENDER_OK], "fw": [third]})
    assert levels(result)[0][0] == INFO


def test_sin_antivirus_activo_es_critico(monkeypatch):
    off = {**DEFENDER_OK, "enabled": False}
    result = run_windows_protection(monkeypatch, ALL_ON, {"av": [off], "fw": []})
    assert (CRITICAL, "Ningún antivirus activo") in levels(result)


def test_firmas_desactualizadas_son_alerta(monkeypatch):
    old = {**DEFENDER_OK, "up_to_date": False}
    result = run_windows_protection(monkeypatch, ALL_ON, {"av": [old], "fw": []})
    assert (WARNING, "Firmas del antivirus desactualizadas") in levels(result)


def test_sin_centro_de_seguridad_informa(monkeypatch):
    result = run_windows_protection(monkeypatch, ALL_ON, None)
    assert (INFO, "No se pudo consultar el antivirus") in levels(result)


# ── Cortafuegos y antivirus (Linux, simulado) ───────────────────────
Proc = namedtuple("Proc", "info")


def run_linux_protection(monkeypatch, firewalls, process_names) -> AuditResult:
    monkeypatch.setattr(a, "linux_firewalls", lambda: firewalls)
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [Proc({"name": n}) for n in process_names])
    result = new_result()
    a._protection_linux(result)
    return result


def test_linux_ufw_activo_y_clamav(monkeypatch):
    result = run_linux_protection(monkeypatch, [("ufw", True)], ["bash", "clamd"])
    assert [s for s, _ in levels(result)] == [OK, OK]


def test_linux_ufw_instalado_pero_inactivo_es_critico(monkeypatch):
    result = run_linux_protection(monkeypatch, [("ufw", False)], [])
    assert levels(result)[0] == (CRITICAL, "Cortafuegos instalado pero inactivo")


def test_linux_sin_cortafuegos_ni_antivirus(monkeypatch):
    result = run_linux_protection(monkeypatch, [], ["bash"])
    assert levels(result) == [(WARNING, "No se detectó ningún cortafuegos activo"), (INFO, "No se detectó antivirus")]


# ── Actualizaciones ─────────────────────────────────────────────────
def updates_info(**overrides) -> dict:
    info = {"source": "prueba", "available": True, "pending": [], "reboot_required": False,
            "last_patch": datetime.now() - timedelta(days=5), "last_patch_id": "KB1"}
    info.update(overrides)
    return info


def run_updates(monkeypatch, info) -> AuditResult:
    # Se parchean las dos variantes: el test vale igual en Windows que en Linux.
    monkeypatch.setattr(a, "_updates_windows", lambda: info)
    monkeypatch.setattr(a, "_updates_linux", lambda: info)
    result = new_result()
    a.check_updates(result)
    return result


@pytest.mark.parametrize(
    ("item", "kind"),
    [({"categories": [a.WU_CAT_DEFINITIONS]}, "Definiciones"),
     ({"severity": "Critical"}, "Crítica"),
     ({"categories": [a.WU_CAT_SECURITY.upper()]}, "Seguridad"),   # no distingue mayúsculas
     ({"severity": "Important"}, "Seguridad"),
     ({"categories": [a.WU_CAT_CRITICAL]}, "Crítica"),
     ({"categories": []}, "Otra")],
)
def test_classify_windows_update(item, kind):
    assert a.classify_windows_update(item) == kind


def test_sistema_al_dia(monkeypatch):
    result = run_updates(monkeypatch, updates_info())
    assert [s for s, _ in levels(result)] == [OK, OK]


def test_pendientes_por_tipo(monkeypatch):
    pending = [{"title": "A", "kind": "Crítica"}, {"title": "B", "kind": "Seguridad"},
               {"title": "C", "kind": "Otra"}, {"title": "D", "kind": "Definiciones"}]
    result = run_updates(monkeypatch, updates_info(pending=pending))
    found = levels(result)
    assert (CRITICAL, "1 actualización(es) crítica(s) pendiente(s)") in found
    assert (WARNING, "1 actualización(es) de seguridad pendiente(s)") in found
    assert (INFO, "1 actualización(es) no de seguridad pendiente(s)") in found
    # Las firmas de antivirus no cuentan aquí (las evalúa el módulo de protección)
    assert not any("Definiciones" in t for _, t in found)


@pytest.mark.parametrize(("days", "severity"), [(10, OK), (41, WARNING), (91, CRITICAL)])
def test_umbrales_de_dias_sin_parchear(monkeypatch, days, severity):
    result = run_updates(monkeypatch, updates_info(last_patch=datetime.now() - timedelta(days=days)))
    assert levels(result)[-1][0] == severity


def test_reinicio_pendiente_es_alerta(monkeypatch):
    result = run_updates(monkeypatch, updates_info(reboot_required=True))
    assert (WARNING, "Reinicio pendiente para terminar de actualizar") in levels(result)


def test_updates_summary_separa_firmas_de_antivirus():
    info = updates_info(pending=[{"title": "A", "kind": "Seguridad"}, {"title": "B", "kind": "Definiciones"}])
    summary = dict(a.updates_summary(info))
    assert summary["Pendientes"] == "1 (1 de seguridad o críticas) + 1 de firmas de antivirus"


# ── Robustez y prueba real ──────────────────────────────────────────
def test_un_modulo_que_falla_no_tumba_la_auditoria(monkeypatch):
    def broken(result):
        raise RuntimeError("fallo simulado")

    monkeypatch.setattr(a, "check_network", broken)
    monkeypatch.setattr(a, "check_protection", lambda result: None)   # evita consultas lentas
    monkeypatch.setattr(a, "check_updates", lambda result: None)
    result = a.run_audit([22])
    assert any("fallo simulado" in e for e in result.errors)
    assert result.system  # los demás módulos sí se ejecutaron


def test_auditoria_real_del_equipo_no_falla(monkeypatch):
    """Prueba de humo: ejecuta los módulos básicos sobre el equipo real."""
    monkeypatch.setattr(a, "check_protection", lambda result: None)
    monkeypatch.setattr(a, "check_updates", lambda result: None)
    result = a.run_audit([21, 22, 23, 445, 3389])
    assert result.errors == []
    assert result.system["hostname"]
    assert 0 <= result.resources["cpu_percent"] <= 100
