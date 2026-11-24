# Roadmap de netreport

Orden pensado para que cada fase deje algo ejecutable y testeado antes de
añadir la siguiente pieza. Ver [architecture.md](architecture.md) para el
porqué de cada decisión.

## Fase 0 — Base del repo

- `git init` (repo privado en GitHub).
- Estructura de carpetas (`src/netreport/`, `tests/`, `docs/`, `scripts/`).
- `pyproject.toml` (dependencias, `ruff`, `pytest`).
- `.gitignore` (`.env`, `output/`, `logs/`, `*.pdf`, `*.xml` salvo fixtures).
- `.env.example`, `config/config.example.yaml`.
- `README.md` inicial y CI vacía (`ruff` + `pytest` en cada push).
- `execute.py` se mueve a `legacy/execute.py` (o se elimina una vez migrado
  todo) — no convive indefinidamente con el nuevo CLI para no confundir qué
  es la fuente de verdad.

**Hecho cuando:** `pytest` corre (sin tests todavía) y el CI pasa en verde.

## Fase 1 — Dominio + Stage Nmap

- Modelos de dominio (`domain/models.py`): `Host`, `Port`, `Finding`,
  `ScanResult`, `Severity`.
- Interfaces (`ports.py`): `Stage`, `Summarizer`, `Renderer`, `Exporter`.
- `stages/nmap.py`: migra `ejecutar_escaneos()` — misma lista de 5 escaneos
  que ya tienes (`-PR`, `--top-ports -r`, `-p 21-25,80,443`, `-sU`, `-O -v`),
  ahora parseando cada XML a `Host`/`Port` en vez de concatenar árboles XML.
- `pipeline.py` mínimo: una sola `Stage`, sin summarizer ni renderer todavía
  (se exporta el `ScanResult` a JSON para verlo).
- Tests con fixtures de Nmap reales (anonimizados).

**Hecho cuando:** `netreport run --target <ip>` ejecuta los 5 escaneos y
produce un `ScanResult` en JSON, con tests sobre el parser.

## Fase 2 — Stage Nuclei

- `stages/nuclei.py`: actualización de plantillas (`nuclei -ut`), construye
  objetivos `ip:puerto` desde los puertos abiertos del `ScanResult`, ejecuta
  y parsea JSONL a `Finding(source="nuclei")`.
- `netreport doctor` detecta si el binario instalado usa `-json` o `-jsonl`
  y lo fija en config.
- Límites de carga (`-severity`, `-rl`, timeout) configurables.
- Tests con fixture de JSONL de Nuclei.

**Hecho cuando:** el pipeline encadena Nmap → Nuclei y el `ScanResult` final
tiene `findings` de ambas fuentes.

## Fase 3 — Summarizer (Groq + fallback Gemini + offline)

- `summarizers/digest.py`: construye el resumen compacto que se manda al
  LLM (puertos, servicios, hallazgos con su CWE/CVE/CVSS ya adjunto) — nunca
  el XML/JSONL crudo.
- `summarizers/groq.py`: adaptador principal. JSON exigido con
  `ReportBundle { executive, technical }` → validación con pydantic →
  reintento si el esquema no cumple → se descarta cualquier `finding_id`
  que no exista ya en los datos reales.
- `summarizers/gemini.py`: mismo contrato, como fallback si Groq falla
  (cuota, red, sin clave). Groq se eligió como principal porque su nivel
  gratuito es más predecible que el de Gemini, que ha reportado saturación.
- `summarizers/offline.py`: resumen por reglas simples, sin red, para
  cuando fallan ambas APIs.
- `GROQ_API_KEY` y `GEMINI_API_KEY` vía `.env` + `pydantic-settings`.
- Tests con los clientes HTTP simulados (sin llamadas reales en CI).

**Hecho cuando:** el pipeline completo (Nmap → Nuclei → resumen) funciona
con Groq, degradando a Gemini y luego a offline según qué claves haya
configuradas, sin que el proceso falle en ningún caso.

## Fase 4 — Renderer PDF + Exporters

- Dos plantillas Jinja2 (`templates/executive.html.j2` y
  `templates/technical.html.j2`) + `base.css` compartido.
- `renderers/pdf.py` con WeasyPrint: genera **dos PDF separados** por
  ejecución (ejecutivo y técnico) — no uno solo con secciones.
- Regla fija en ambas plantillas: todo dato tabular/identificador (puertos,
  severidad, CWE, CVE, CVSS) viene de `ScanResult`/`Finding`, nunca del
  texto del LLM.
- `exporters/json_exporter.py` (dump completo) y `exporters/xml_legacy.py`
  (regenera el formato `AAAA-M-D.xml` de la práctica original, a partir del
  modelo de dominio ya unificado, no del XML crudo de Nmap).
- Prueba de humo: los PDF se generan y no están vacíos.

**Hecho cuando:** `netreport run --target <ip>` produce
`AAAA-M-D-ejecutivo.pdf`, `AAAA-M-D-tecnico.pdf`, `AAAA-M-D.json` y
`AAAA-M-D.xml` en una sola ejecución.

## Fase 5 — CLI + cron + logging

- `cli.py` con typer: `run`, `schedule install/remove`, `doctor`.
- `scheduling/cron.py`: migra `gestionar_cron()`, con tests (sin tocar el
  crontab real en CI — se testea la línea generada, no la instalación).
- Lock file para evitar solapamiento de dos ejecuciones.
- Logging a `logs/` con rotación, igual que `execute.log` pero gestionado
  por el `logging` estándar en vez de a mano.
- Allowlist de objetivos (`allowed_targets`): el pipeline rechaza cualquier
  target que no esté en la lista antes de lanzar nada.
- Mejora pendiente para `doctor`: consultar `GET /openai/v1/models` de Groq
  y avisar si el modelo configurado ya no está activo (los catálogos de
  modelos de los proveedores cambian con más frecuencia que esta config).

**Hecho cuando:** `netreport schedule install --at 19:00` deja el cron
funcionando de verdad en Kali, con los mismos permisos que necesitaba
`execute.py` para `-sU`/`-O`.

## Fase 6 — Documentación

- `docs/setup.md`: instalación en Kali (nmap, nuclei, WeasyPrint, clave de
  Gemini, cron).
- `docs/usage.md`: comandos del CLI con ejemplos.
- `docs/security.md`: alcance de laboratorio, autorización, qué datos se
  generan y por qué no se suben al repo.
- `docs/report-format.md`: qué contiene cada sección del PDF.
- Capturas del informe en el `README.md`.

**Hecho cuando:** alguien que no ha visto el proyecto puede clonarlo,
seguir `setup.md` y tener un informe generado sin preguntarte nada.

## Fase 7 — Opcional / fuera del alcance inicial

- Comparar con la ejecución del día anterior (puertos o hallazgos nuevos) —
  aporta mucho a un escaneo diario y es una extensión natural del
  `JsonExporter` ya existente.
- Envío del PDF por correo tras generarlo.
- `systemd timer` como alternativa a cron, documentado pero no
  implementado (la práctica pide cron explícitamente).

## Explícitamente fuera de alcance

Base de datos, interfaz web, microservicios, plugins dinámicos, Docker.
Si en algún momento parecen necesarios, es señal de que el proyecto está
creciendo más allá de lo que esto pretende ser — una herramienta de
laboratorio bien hecha, no una plataforma.
