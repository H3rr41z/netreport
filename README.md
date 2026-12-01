<p align="center">
  <img src="docs/assets/logo.svg" alt="netreport" width="96" height="96">
</p>

<h1 align="center">netreport</h1>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/tests-72%20passing-brightgreen" alt="72 tests passing">
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" alt="MIT license">
</p>

Pipeline de reconocimiento sobre una máquina (o una red entera) de
laboratorio autorizada: **Nmap** (inventario de puertos/servicios/SO) →
**Nuclei** (búsqueda activa de vulnerabilidades, con CWE/CVE/CVSS
verificados) → resumen con IA (Groq, con Gemini y un modo offline como
fallback) → dos informes en **PDF** (ejecutivo y técnico), más exportación
a JSON y a un XML heredado.

Tres formas de usarlo sobre el mismo pipeline: **CLI** (una pasada y listo),
**TUI** de terminal con progreso en vivo, y **GUI web** local con historial
de escaneos y configuración editable.

> Proyecto de laboratorio. Solo para escanear objetivos propios y
> autorizados — ver [docs/security.md](docs/security.md).

## Contenido

- [Instalación rápida](#instalación-rápida-kalidebian)
- [Tres formas de usarlo](#tres-formas-de-usarlo) — CLI, TUI, GUI web
- [Programar la ejecución diaria](#programar-la-ejecución-diaria)
- [Qué genera cada ejecución](#qué-genera-cada-ejecución)
- [Por qué existe](#por-qué-existe)
- [Documentación](#documentación)
- [Desarrollo](#desarrollo)

## Instalación rápida (Kali/Debian)

```bash
./scripts/install.sh
source .venv/bin/activate
cp config/config.example.yaml config/config.yaml   # ajusta allowed_targets
cp .env.example .env                               # añade GROQ_API_KEY
netreport doctor
```

`netreport doctor` comprueba que `nmap`, `nuclei`, los permisos y al menos
una clave de IA estén en orden antes de lanzar nada — ejecútalo una vez
después de instalar, y cada vez que algo falle de forma rara.

`netreport run`/`tui`/`web` necesitan privilegios de root (por `-sU`/`-O`
de Nmap), y `sudo` no hereda el `PATH` del venv activado, así que
`sudo netreport ...` falla con "command not found": usa
`sudo .venv/bin/netreport ...` en todos los comandos de abajo.

## Tres formas de usarlo

### CLI — una pasada y listo

```bash
sudo .venv/bin/netreport run --target 192.168.7.5

# También admite un rango CIDR completo, no solo un host:
sudo .venv/bin/netreport run --target 192.168.7.0/24
```

### TUI — progreso en vivo en la terminal

Formulario + barra de progreso + contador de hallazgos por severidad +
log técnico en vivo (stdout/stderr real de Nmap/Nuclei), sin salir de la
terminal.

```bash
sudo .venv/bin/netreport tui
```

### GUI web — panel completo en el navegador

Lo mismo que la TUI, más historial de escaneos pasados, configuración
editable (`allowed_targets`, severidad de Nuclei, proveedores de IA) y una
tabla de hallazgos con el resumen ejecutivo, todo en el navegador.

```bash
sudo .venv/bin/netreport web
```

(`./scripts/install.sh` ya instala las dependencias de la web junto al
resto; si instalaste manualmente con solo `pip install -e .`, añade
`pip install -e ".[web]"` para habilitar este comando.)

Por defecto solo escucha en `127.0.0.1` — no la expongas en red sin
añadir autenticación (ver [docs/security.md](docs/security.md)).

## Programar la ejecución diaria

```bash
sudo .venv/bin/netreport schedule install --at 19:00 --target 192.168.7.5
sudo .venv/bin/netreport schedule remove
```

## Qué genera cada ejecución

En `output/` (configurable en `renderer.output_dir`):

- `AAAA-MM-DDTHH-MM-SS-ejecutivo.pdf` — riesgo global, impacto, prioridades.
- `AAAA-MM-DDTHH-MM-SS-tecnico.pdf` — puertos/servicios, hallazgos con CWE/CVE/CVSS,
  explicación y remediación, metodología.
- `AAAA-MM-DDTHH-MM-SS.json` — volcado completo, útil para comparar ejecuciones.
- `AAAA-MM-DDTHH-MM-SS.xml` — formato heredado de la práctica original.

El nombre incluye la hora exacta para que dos ejecuciones el mismo día no
se pisen entre sí. Ninguno de estos archivos se sube al repo (ver
`.gitignore`): contienen IPs y hallazgos reales de tu laboratorio — salvo
los de [`examples/`](examples/), que son un informe real de ejemplo para
poder ver el resultado sin ejecutar el pipeline.

Ver [docs/usage.md](docs/usage.md) y [docs/report-format.md](docs/report-format.md).

## Por qué existe

Sustituye a un script previo (`legacy/execute.py`) que mandaba el XML de
Nmap en crudo a un LLM local (Ollama) y escribía un `.txt`. Este proyecto
separa claramente los datos (modelo de dominio propio, con los CWE/CVE que
ya trae Nuclei) de la narrativa (la IA explica y prioriza, pero no inventa
identificadores ni tablas). Ver [docs/architecture.md](docs/architecture.md)
para el porqué de cada decisión.

## Documentación

- [docs/architecture.md](docs/architecture.md) — patrones de diseño y por qué.
- [docs/roadmap.md](docs/roadmap.md) — fases de desarrollo.
- [docs/setup.md](docs/setup.md) — instalación detallada.
- [docs/usage.md](docs/usage.md) — CLI, TUI y GUI web con ejemplos.
- [docs/security.md](docs/security.md) — alcance, autorización y el matiz
  de `allowed_targets` editable desde la web.
- [docs/report-format.md](docs/report-format.md) — qué contiene cada PDF.
- [examples/](examples/) — informe real de ejemplo (PDF ejecutivo y técnico,
  JSON y XML) para ver el resultado sin instalar ni ejecutar nada.

## Desarrollo

```bash
pip install -e ".[dev,web]"
ruff check .
pytest
```
