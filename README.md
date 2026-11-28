<h1 align="center">sentinel-audit</h1>

<p align="center">
  <img alt="author" src="https://img.shields.io/badge/dmmartin-%2F%2F%20sentinel--audit-D90429?style=for-the-badge&labelColor=0D1117">
  <img alt="version" src="https://img.shields.io/badge/versi%C3%B3n-1.2.0-0D1117?style=for-the-badge&labelColor=D90429">
  <img alt="python" src="https://img.shields.io/badge/python-3.10%2B-0D1117?style=for-the-badge&labelColor=D90429">
  <img alt="platform" src="https://img.shields.io/badge/windows%20%7C%20linux-0D1117?style=for-the-badge&labelColor=D90429">
  <img alt="license" src="https://img.shields.io/badge/licencia-MIT-0D1117?style=for-the-badge&labelColor=D90429">
</p>
<p align="center">
  <a href="https://github.com/dmmartin-asr/sentinel-audit/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/dmmartin-asr/sentinel-audit/actions/workflows/tests.yml/badge.svg"></a>
</p>

<p align="center"><b>Herramienta CLI de auditoría básica de seguridad para Windows y Linux.</b><br>
Resumen interactivo en terminal e informes ejecutivos en Word (.docx) y PDF con marca personalizable.</p>

```text
┏━ SENTINEL // HUD ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃  dmmartin  //  sentinel-audit                            ┏━━━━━━━┓  ┃
┃  Auditoría básica de seguridad · v1.2.0                  ┃  DMM  ┃  ┃
┃                                                          ┗━━━━━━━┛  ┃
┃  ● SO Windows 11   ENTIDAD dmmartin   FECHA 28/11/2026 18:40        ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
 [1]  Auditoría rápida del sistema    Resumen en pantalla, no guarda nada
 [2]  Auditoría completa + informe    Genera Word (.docx) y PDF en reports/
 [3]  Configurar identidad            Cambiar siglas, autor o entidad / cliente
 [4]  Guía de opciones                Qué analiza cada módulo y para qué sirve
 [0]  Salir
```

---

## ■ Qué analiza

| Módulo | Qué revisa | Cuándo avisa |
|---|---|---|
| **Sistema** | Equipo, SO, versión, último arranque y uptime | Más de 7 días sin reiniciar |
| **Recursos** | CPU, RAM y espacio en cada disco | CPU/RAM ≥ 85 %, disco ≥ 80 % (≥ 90 % crítico) |
| **Red** | Interfaces activas, IPv4, IPv6 y MAC | IP pública directa o 169.254.x.x (sin DHCP) |
| **Puertos** | TCP en escucha y UDP de servicios conocidos, con su proceso | Puertos sensibles (21, 22, 23, 445, 3389) según su exposición |
| **Usuarios** | Sesiones activas y su origen | Sesiones remotas |
| **Protección** | Cortafuegos (perfiles de Windows, ufw, firewalld, nftables) y antivirus (Centro de seguridad de Windows, ClamAV y otros en Linux) | Cortafuegos o antivirus desactivados, firmas desactualizadas |
| **Actualizaciones** | Parches pendientes (Windows Update, APT, DNF), fecha del último parche y reinicio pendiente | Parches críticos o de seguridad sin instalar, más de 40 días sin parchear (90 = crítico) |

Cada hallazgo se clasifica y lleva **una recomendación concreta**:

| Nivel | Significado |
|---|---|
| `CRÍTICO` | Riesgo claro: actuar cuanto antes (p. ej. FTP o Telnet abiertos a la red) |
| `ALERTA` | Conviene revisarlo (p. ej. SMB o RDP accesibles desde la red, disco casi lleno) |
| `INFO` | Dato útil sin riesgo directo |
| `OK` | Comprobación superada |

> Un mismo puerto no es igual de grave en todas partes: si escucha en `0.0.0.0` es accesible desde **toda la red**; si escucha en `127.0.0.1`, **solo desde el propio equipo**. sentinel-audit tiene en cuenta esa exposición.

## ■ Instalación

Requisitos: **Python 3.10 o superior**.

```bash
git clone https://github.com/dmmartin-asr/sentinel-audit.git
cd sentinel-audit
```

**Opción A · con entorno virtual (recomendada)**

```bash
python -m venv venv
```

| Sistema | Activar el entorno |
|---|---|
| Windows (PowerShell) | `.\venv\Scripts\Activate.ps1` |
| Linux / macOS | `source venv/bin/activate` |

```bash
pip install -r requirements.txt
```

**Opción B · sin entorno virtual**

```bash
python -m pip install -r requirements.txt
```

> En Windows, si `python` abre la Microsoft Store, usa el lanzador `py` (`py -m pip ...`, `py main.py`).

## ■ Uso

```bash
python main.py
```

Para un análisis completo (todos los procesos y sesiones), ejecuta la terminal **como administrador** en Windows o usa `sudo` en Linux. Sin privilegios funciona igual, pero algunos datos pueden salir incompletos y el informe lo indica.

### Informes

La opción `[2]` genera dos archivos en `reports/`:

```text
reports/sentinel-audit_<EQUIPO>_<AAAAMMDD-HHMMSS>.docx
reports/sentinel-audit_<EQUIPO>_<AAAAMMDD-HHMMSS>.pdf
```

Ambos incluyen insignia tipográfica en la esquina superior derecha, datos de la auditoría, resumen ejecutivo, hallazgos con recomendación, detalle técnico por módulo y el pie **Audited by &lt;autor&gt;**. La insignia se genera por código: no hay imágenes en el proyecto.

## ■ Personalización

La identidad visual vive fuera del código y se resuelve en tres capas:

```text
valores por defecto  ←  config.json  ←  config.local.json
     (código)          (repositorio)     (privado, ignorado por git)
```

- **`config.json`**: marca por defecto del proyecto (`DMM` / `dmmartin`).
- **`config.local.json`**: la crea la opción `[3]` al configurar un cliente. **No se sube a GitHub.**

| Clave | Descripción | Validación |
|---|---|---|
| `brand.badge` | Siglas de la insignia | 1-5 letras o números |
| `brand.author` | Autor («Audited by …») | Máx. 60 caracteres, sin caracteres de control |
| `brand.entity` | Entidad o cliente auditado | Máx. 60 caracteres, sin caracteres de control |
| `theme.background` / `theme.accent` | Colores de marca | Formato `#RRGGBB` |
| `report.output_dir` | Carpeta de informes | Relativa y dentro del proyecto |
| `audit.sensitive_ports` | Puertos que se vigilan | Enteros 1-65535 |

Cualquier valor inválido se sustituye por el valor por defecto: un `config.json` roto nunca impide arrancar.

## ■ Seguridad y privacidad

- **Solo lectura**: no modifica el sistema ni abre conexiones de red.
- **Consultas externas mínimas y seguras**: PowerShell en Windows (Centro de seguridad y Windows Update en modo **sin conexión**) y `systemctl is-active`, `apt-get -s` (simulación) o `dnf -C` (solo caché) en Linux. Siempre con argumentos fijos, sin shell, con ruta absoluta a PowerShell y con tiempo máximo.
- **Informes fuera del repo**: `reports/`, `*.docx`, `*.pdf` y `config.local.json` están en `.gitignore`.
- **Configuración validada**: `json.load` (nunca `eval`), carpeta de salida confinada al proyecto (sin `../` ni rutas absolutas).
- **Datos del sistema tratados como no confiables**: nombres de procesos, interfaces y usuarios se muestran sin interpretar *markup* y se limpian de caracteres de control antes de escribirlos en Word/PDF.
- **Permisos restrictivos** en Linux/macOS: informes `600` y carpeta `700`.
- **Escritura atómica** de `config.local.json`.

> ⚠️ Usa sentinel-audit solo en equipos propios o con **autorización expresa** de su responsable.

## ■ Tests

Más de 100 tests con `pytest` comprueban la lógica de cada módulo con datos simulados (los resultados no dependen del equipo), las protecciones de seguridad de la configuración y la validez de los informes Word y PDF.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

En cada `push`, **GitHub Actions** los ejecuta automáticamente en **Windows y Linux** con Python 3.10 y la versión más reciente.

## ■ Estructura

```text
sentinel-audit/
├── main.py              # Interfaz: cabecera HUD, menú, opciones 1-4
├── config.json          # Marca por defecto
├── requirements.txt     # Dependencias de la herramienta
├── requirements-dev.txt # + pytest
├── core/
│   ├── auditor.py       # Motor de auditoría (solo datos, sin presentación)
│   └── reporter.py      # Generación de Word y PDF
├── tests/               # Tests con pytest
├── .github/workflows/   # Integración continua (GitHub Actions)
└── reports/             # Informes generados (ignorada por git)
```

## ■ Hoja de ruta

- [x] Hito 1: estructura, menú interactivo y guía
- [x] Hito 2: motor de auditoría (`core/auditor.py`)
- [x] Hito 3: informes Word y PDF (`core/reporter.py`)
- [x] Hito 4: personalización, revisión de seguridad y pulido final
- [x] v1.1: estado del cortafuegos y del antivirus
- [x] v1.2: actualizaciones pendientes del sistema
- [x] Tests automáticos con `pytest` e integración continua en Windows y Linux

## ■ Licencia

Distribuido bajo licencia [MIT](LICENSE).

---

<p align="center"><sub>Audited by <b>dmmartin</b> · sentinel-audit</sub></p>
