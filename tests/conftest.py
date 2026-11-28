"""
Piezas compartidas por todos los tests.

La idea clave: los tests NO deben depender del equipo donde se ejecutan.
Por eso aquí se construye una auditoría «de mentira» con datos fijos, y
los tests que tocan el sistema real se limitan a comprobar que no falla.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta

import pytest

import main
from core.auditor import CRITICAL, INFO, OK, WARNING, AuditResult


@pytest.fixture
def cfg() -> dict:
    """Configuración por defecto, copiada para que ningún test la modifique."""
    return copy.deepcopy(main.DEFAULT_CONFIG)


@pytest.fixture
def fake_result() -> AuditResult:
    """Una auditoría completa con datos inventados y estables."""
    r = AuditResult(started_at=datetime(2026, 11, 28, 18, 40, 0), duration_s=1.23, is_admin=False)
    r.system = {
        "hostname": "PC-PRUEBA",
        "os": "Windows 11",
        "os_version": "10.0.26200",
        "architecture": "AMD64",
        "processor": "CPU de prueba",
        "python": "3.15.2",
        "boot_time": datetime(2026, 11, 27, 9, 0),
        "uptime": "1 d 9 h 40 min",
        "uptime_days": 1.4,
    }
    r.resources = {
        "cpu_percent": 12.5, "cpu_logical": 16, "cpu_physical": 8,
        "ram_total": 16 * 1024**3, "ram_used": 8 * 1024**3, "ram_percent": 50.0,
        "disks": [{"mount": "C:\\", "fstype": "NTFS", "total": 500 * 1024**3,
                   "used": 425 * 1024**3, "free": 75 * 1024**3, "percent": 85.0}],
    }
    r.interfaces = [{"name": "Ethernet", "is_up": True, "speed_mbps": 1000, "mac": "AA-BB-CC-DD-EE-FF",
                     "ipv4": ["192.168.1.10"], "ipv6": ["fe80::1"], "is_loopback": False}]
    r.ports = [
        {"proto": "TCP", "port": 445, "service": "SMB", "process": "System", "pid": 4,
         "addresses": ["0.0.0.0"], "exposure": "all", "sensitive": True, "severity": WARNING},
        {"proto": "TCP", "port": 6463, "service": "—", "process": "Discord.exe", "pid": 99,
         "addresses": ["127.0.0.1"], "exposure": "local", "sensitive": False, "severity": OK},
    ]
    r.users = [{"name": "alumno", "terminal": "—", "host": "local",
                "started": datetime(2026, 11, 28, 8, 0), "remote": False}]
    r.protection = [
        {"component": "Cortafuegos", "name": "Firewall de Windows · perfil Público", "active": True, "detail": ""},
        {"component": "Antivirus", "name": "Windows Defender", "active": False, "detail": "Desactivado"},
    ]
    r.updates = {
        "source": "Windows Update (prueba)", "available": True, "reboot_required": True,
        "last_patch": datetime.now() - timedelta(days=10), "last_patch_id": "KB0000001",
        "pending": [{"title": "Actualización acumulativa KB1", "kind": "Seguridad"},
                    {"title": "Firmas Defender", "kind": "Definiciones"}],
    }
    r.add(CRITICAL, "Protección", "Ningún antivirus activo", "Prueba.", "Activa Defender.")
    r.add(WARNING, "Puertos", "Puerto sensible 445/TCP (SMB) abierto", "Prueba.", "Cierra SMB.")
    r.add(INFO, "General", "Auditoría sin privilegios", "Prueba.", "Ejecuta como admin.")
    r.add(OK, "Sistema", "Reinicio reciente", "Prueba.")
    return r
