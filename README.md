# netreport

Pipeline de reconocimiento sobre una máquina de laboratorio autorizada:
**Nmap** (inventario de puertos/servicios/SO) → **Nuclei** (búsqueda activa
de vulnerabilidades, con CWE/CVE/CVSS verificados) → resumen con IA (Groq,
con Gemini y un modo offline como fallback) → dos informes en **PDF**
(ejecutivo y técnico), más exportación a JSON y a un XML heredado.

> Proyecto de laboratorio. Solo para escanear objetivos propios y
> autorizados — ver [docs/security.md](docs/security.md).

## Por qué existe

Sustituye a un script previo (`legacy/execute.py`) que mandaba el XML de
Nmap en crudo a un LLM local (Ollama) y escribía un `.txt`. Este proyecto
separa claramente los datos (modelo de dominio propio, con los CWE/CVE que
ya trae Nuclei) de la narrativa (la IA explica y prioriza, pero no inventa
identificadores ni tablas). Ver [docs/architecture.md](docs/architecture.md)
para el porqué de cada decisión.

## Instalación rápida (Kali/Debian)

```bash
./scripts/install.sh
source .venv/bin/activate
cp config/config.example.yaml config/config.yaml   # ajusta allowed_targets
cp .env.example .env                               # añade GROQ_API_KEY
netreport doctor
```

## Uso

```bash
# Una ejecución manual
netreport run --target 192.168.7.5

# Programar la ejecución diaria con cron (necesita sudo para -sU/-O de Nmap)
sudo netreport schedule install --at 19:00 --target 192.168.7.5

# Quitar la tarea de cron
sudo netreport schedule remove
```

`netreport run` necesita privilegios de root (por `-sU`/`-O` de Nmap), y
`sudo` no hereda el `PATH` del venv activado, así que `sudo netreport ...`
falla con "command not found". Usa `sudo .venv/bin/netreport ...`, o el
atajo `./scan.sh`:

```bash
./scan.sh 192.168.7.5        # un host
./scan.sh 192.168.7.0/24     # un rango CIDR completo (ver docs/usage.md)
```

Cada ejecución genera, en `output/`:

- `AAAA-MM-DD-ejecutivo.pdf`
- `AAAA-MM-DD-tecnico.pdf`
- `AAAA-MM-DD.json`
- `AAAA-MM-DD.xml` (formato heredado de la práctica original)

Ver [docs/usage.md](docs/usage.md) y [docs/report-format.md](docs/report-format.md).

## Documentación

- [docs/architecture.md](docs/architecture.md) — patrones de diseño y por qué.
- [docs/roadmap.md](docs/roadmap.md) — fases de desarrollo.
- [docs/setup.md](docs/setup.md) — instalación detallada.
- [docs/usage.md](docs/usage.md) — comandos del CLI.
- [docs/security.md](docs/security.md) — alcance y autorización.
- [docs/report-format.md](docs/report-format.md) — qué contiene cada PDF.

## Desarrollo

```bash
pip install -e ".[dev]"
ruff check .
pytest
```
