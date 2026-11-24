# Arquitectura de netreport

## 1. Objetivo y alcance

`netreport` sustituye a `execute.py` (escaneo Nmap + informe vía Ollama) por un
pipeline modular que:

1. Ejecuta varios escaneos Nmap sobre un objetivo autorizado (inventario de
   puertos, servicios y SO — Nmap no verifica vulnerabilidades).
2. Lanza Nuclei contra los puertos abiertos que detectó Nmap — es Nuclei
   quien busca vulnerabilidades de forma activa (cada plantilla comprueba el
   fallo con una petición real, no por comparación de versión) y quien aporta
   CWE/CVE/CVSS, ya verificados, desde su propio campo `classification`.
3. Convierte todo a un modelo de dominio propio (nada de XML/JSON crudo
   circulando, y ningún CWE/CVE generado por una IA).
4. Pide a un LLM (Groq, API gratuita) un informe ejecutivo y un informe
   técnico, ambos en JSON validado — no texto libre — a partir de un resumen
   compacto del modelo de dominio, nunca del XML/JSONL en crudo.
5. Renderiza dos PDF separados (ejecutivo y técnico) con Jinja2 + WeasyPrint.
6. Exporta también JSON y un XML heredado (`AAAA-M-D.xml`, derivado del mismo
   modelo de dominio ya unificado) para mantener la compatibilidad con la
   práctica original.
7. Se programa con `cron`, no con `time.sleep` dentro del propio proceso.

Fuera de alcance deliberadamente: base de datos, interfaz web, microservicios,
Docker, plugins dinámicos. El valor está en una estructura limpia, documentada
y testeada — no en acumular piezas.

## 2. Vista general del pipeline

```
cron ──► CLI (typer) ──► Pipeline
                          │
        ┌─────────────────┼─────────────────────────────────────┐
        ▼                 ▼                                     ▼
  Stage Nmap ──► Stage Nuclei ──► ScanResult ──► Summarizer (Groq) ──► Renderer (PDF x2)
  (inventario:   (busca vulns      (modelo         (JSON validado:        (Jinja2 +
   puertos,       activamente,      de dominio,      executive +           WeasyPrint)
   servicios,     con CWE/CVE/      con CWE/CVE      technical;             → ejecutivo.pdf
   SO; sin CVE)   CVSS propios      ya adjunto a      Gemini como            → tecnico.pdf
                  de la plantilla)  cada Finding)     fallback, luego
                                                       offline)
                                        │
                                        └──► Exporters: JSON, XML legacy (AAAA-M-D.xml)
```

Cada etapa recibe el `ScanResult` acumulado hasta ese punto y devuelve una
versión enriquecida. Si una etapa falla, se anota el error y el pipeline
continúa con lo que tenga — nunca se pierde un informe entero por un único
escaneo que falló.

## 3. Patrones de diseño y por qué

### 3.1 Pipeline (cadena de etapas)

Cada herramienta externa (Nmap, Nuclei) es una `Stage` con la misma forma:
recibe el contexto de ejecución y el resultado acumulado, y devuelve el
resultado enriquecido.

```python
class Stage(Protocol):
    name: str
    def run(self, ctx: RunContext, result: ScanResult) -> ScanResult: ...
```

Por qué: Nuclei necesita los puertos que descubrió Nmap. Con una lista
ordenada de `Stage` ejecutadas en secuencia, esa dependencia queda explícita
en `build_pipeline()` sin que Nuclei conozca los detalles internos de Nmap —
solo lee `result.hosts[*].ports`.

### 3.2 Puertos y adaptadores (Strategy / Adapter)

`Summarizer` y `Renderer` son interfaces (puertos). `GeminiSummarizer` y
`PdfRenderer` son una implementación concreta (adaptador) entre varias
posibles.

```python
class Summarizer(Protocol):
    def summarize(self, result: ScanResult) -> ReportSummary: ...

class Renderer(Protocol):
    def render(self, result: ScanResult, summary: ReportSummary, out: Path) -> Path: ...
```

Por qué: cambiar de Gemini a otro proveedor, o de WeasyPrint a otra forma de
generar el PDF, es añadir un adaptador nuevo y cambiar una línea de
configuración — no tocar el pipeline, el CLI ni los tests de las demás
piezas.

### 3.3 Inyección de dependencias manual

Una única función monta todo el grafo de objetos a partir de la
configuración:

```python
def build_pipeline(config: Settings) -> Pipeline:
    stages = [NmapStage(config.nmap), NucleiStage(config.nuclei)]
    summarizer = GeminiSummarizer(config.gemini) if config.gemini.api_key else OfflineSummarizer()
    renderer = PdfRenderer(config.renderer)
    exporters = [JsonExporter(), XmlLegacyExporter()]
    return Pipeline(stages, summarizer, renderer, exporters)
```

Sin framework de DI: para un proyecto de este tamaño añadiría una dependencia
y una capa de indirección que no aporta nada sobre una función explícita.

### 3.4 Objeto de valor / modelo de dominio (pydantic)

Nmap y Nuclei se parsean inmediatamente a objetos propios:

```python
class Severity(str, Enum):
    INFO = "info"; LOW = "low"; MEDIUM = "medium"; HIGH = "high"; CRITICAL = "critical"

class Port(BaseModel):
    number: int
    protocol: Literal["tcp", "udp"]
    state: str
    service: str | None = None
    version: str | None = None

class Host(BaseModel):
    address: str
    os_guess: str | None = None
    ports: list[Port] = []

class Finding(BaseModel):
    source: Literal["nmap", "nuclei"]
    id: str
    title: str
    severity: Severity
    target: str                   # "192.168.7.5:80"
    evidence: str | None = None
    references: list[str] = []
    # Solo Nuclei los rellena, tomados de info.classification de la plantilla
    # que confirmó el fallo. Nunca los genera el LLM.
    cwe_ids: list[str] = []        # p. ej. ["CWE-22"]
    cve_ids: list[str] = []        # p. ej. ["CVE-2021-41773"]
    cvss_score: float | None = None
    cvss_vector: str | None = None

class ScanResult(BaseModel):
    target: str
    started_at: datetime
    hosts: list[Host] = []
    findings: list[Finding] = []
    errors: list[str] = []        # fallos de etapas, no excepciones
```

Por qué: ni la plantilla del informe ni el summarizer tocan XML/JSONL crudo
de las herramientas. Un cambio de formato de salida de Nuclei (ya ha pasado:
`-json` vs `-jsonl`) se absorbe en un único parser, sin tocar el resto.

El reparto de responsabilidades entre herramientas queda así, y es clave
para entender por qué solo Nuclei rellena `cwe_ids`/`cve_ids`:

| | Nmap | Nuclei |
|---|---|---|
| Responde a | "¿Qué hay abierto y qué es?" | "¿Alguna plantilla logró explotar algo ahí?" |
| Cómo decide | Inventario (banner, puerto, SO) | Petición activa real + verificación del resultado |
| Cobertura | Todo lo escaneado | Solo donde existe plantilla y esta confirma el fallo |
| CWE/CVE/CVSS | No (ver nota) | Sí, desde `info.classification` de la plantilla |

Nota: existe `nmap --script vulners`, que cruza el banner de versión contra
una base de datos de CVEs conocidos — pero no verifica nada activamente
(más falsos positivos que Nuclei) y añade un formato de salida más a
parsear. Se deja fuera de las fases 1-4 por eso; ver roadmap, fase 7.

## 4. Las etapas

### 4.1 Stage Nmap (`stages/nmap.py`)

Migra `ejecutar_escaneos()` de `execute.py`. Los 5 escaneos de la práctica
(`-PR --top-ports`, `--top-ports -r`, `-p 21-25,80,443`, `-sU --top-ports`,
`-O -v --top-ports`) se quedan como una lista de comandos configurable en
`config.yaml`, cada uno con salida a un XML temporal con `-oX` y `-T4`
siempre añadido. Diferencias respecto al original:

- Cada escaneo se parsea con `xml.etree.ElementTree` directamente a `Host` /
  `Port`, no se concatenan los XML crudos en un único árbol.
- Un escaneo que falla o agota el timeout se registra en
  `result.errors` y el pipeline sigue — igual que ya hacía el script
  original (`continue`), pero ahora es visible en el informe final
  ("este escaneo no se pudo completar") en vez de desaparecer en el log.
- `-sU` y `-O` necesitan root: `netreport doctor` lo comprueba antes de
  lanzar nada, en vez de descubrirlo a mitad de un cron a las 19:00.

### 4.2 Stage Nuclei (`stages/nuclei.py`)

Nuevo respecto al script original.

- Antes del escaneo: `nuclei -ut` actualiza las plantillas (con un timeout y
  sin bloquear si no hay red).
- Objetivos: se construyen a partir de `result.hosts[*].ports` con estado
  `open` — `ip:puerto`, no solo la IP.
- Salida: JSONL. El flag exacto (`-jsonl`, `-json` o `-j` según versión) se
  detecta una vez en `netreport doctor` ejecutando `nuclei -h` y se fija en
  config, para no romperse con una actualización de la herramienta.
- Control de carga: `-severity`, `-rl` (rate limit) y un timeout del propio
  proceso Python, configurables, para que un escaneo nocturno no se eternice.
- Cada línea JSONL se parsea a un `Finding` con `source="nuclei"`.

### 4.3 Summarizer (`summarizers/groq.py`, `summarizers/gemini.py`, `summarizers/offline.py`)

Sustituye el `generar_informe()` que llamaba a Ollama. Cadena de adaptadores
con degradación en orden: Groq → Gemini → offline.

- **Entrada**: un resumen compacto de `ScanResult` (puertos, servicios, y
  hallazgos con severidad + CWE/CVE/CVSS ya adjuntos desde Nuclei) — nunca
  el XML/JSONL crudo. Más barato en tokens, más robusto (el LLM no parsea
  XML) y reduce aún más el riesgo de saturación/timeout de la API.
- **Salida exigida**: no un informe, sino dos — `ReportBundle { executive,
  technical }` — en JSON validado con pydantic. El LLM nunca produce
  identificadores CWE/CVE nuevos: solo puede referenciar los que ya existen
  en los `Finding` recibidos (el prompt se lo exige explícitamente, y la
  validación descarta cualquier identificador que no estuviera ya en los
  datos de entrada). Si el JSON no cumple el esquema, un reintento con el
  error de validación incluido en el prompt.

  ```python
  class ExecutiveSummary(BaseModel):
      overall_risk: Severity
      business_impact: str
      top_priorities: list[str]       # lenguaje no técnico
      next_steps: list[str]

  class TechnicalFindingNarrative(BaseModel):
      finding_id: str                 # debe existir en ScanResult.findings
      explanation: str
      remediation: str

  class TechnicalReport(BaseModel):
      methodology_notes: str
      findings: list[TechnicalFindingNarrative]
      risk_rationale: str

  class ReportBundle(BaseModel):
      executive: ExecutiveSummary
      technical: TechnicalReport
  ```

- **Por qué Groq como principal y no Gemini**: la cuota gratuita de Gemini
  (especialmente en los modelos `pro`) sufre saturación y errores 503 en
  horas de carga alta, según lo reportado por varios usuarios. Groq tiene un
  nivel gratuito con límites más predecibles y mucha menor latencia
  (hardware LPU), y soporta salida JSON estructurada igual que Gemini.
  Gemini se mantiene como adaptador de fallback (mismo `Summarizer`,
  configuración distinta) porque el patrón de puertos/adaptadores ya lo
  permite sin coste adicional — no hace falta elegir uno para siempre.
- `OfflineSummarizer`: no llama a ningún LLM, genera un resumen básico por
  reglas simples sobre `result.findings` (conteo por severidad, puertos
  inesperados abiertos). Garantiza que ambos PDF siempre se generan, incluso
  sin red o sin cuota en ninguna de las dos APIs, con una nota indicando que
  el resumen automático no estuvo disponible.
- El nombre del modelo (`openai/gpt-oss-120b` en Groq, a fecha de este
  documento — reemplazo oficial de `llama-3.3-70b-versatile`, retirado el
  2026-08-16) es un valor de configuración, no una constante en código: los
  catálogos de modelos cambian, y `doctor` debería avisar si el modelo
  configurado ya no existe (ver roadmap, mejora pendiente).

### 4.4 Renderer (`renderers/pdf.py`)

Sustituye la escritura directa del `.txt`. Genera **dos PDF separados**, con
dos plantillas Jinja2 + el mismo CSS base, ambos con WeasyPrint:

- **`AAAA-M-D-ejecutivo.pdf`** (`templates/executive.html.j2`): portada
  (objetivo, fecha, alcance autorizado), nivel de riesgo global, impacto de
  negocio, prioridades y próximos pasos — todo en lenguaje no técnico, del
  `ExecutiveSummary`. Sin tablas de puertos ni detalle técnico.
- **`AAAA-M-D-tecnico.pdf`** (`templates/technical.html.j2`): tabla de
  puertos/servicios/SO (de `ScanResult`, no del LLM), hallazgos ordenados
  por severidad con su CWE/CVE/CVSS (de `Finding`, no del LLM) y, junto a
  cada uno, la explicación y remediación que redactó el LLM
  (`TechnicalFindingNarrative`, enlazada por `finding_id`), un gráfico
  simple de conteo por severidad, anexo de metodología (comandos Nmap/Nuclei
  ejecutados tal cual se registraron), y un aviso de que parte del texto lo
  generó un modelo de IA.
- **Regla fija en ambas plantillas**: cualquier dato tabular o identificador
  (puertos, severidades, CWE, CVE, CVSS) viene siempre de `ScanResult` /
  `Finding`, nunca del JSON del LLM. El LLM solo aporta prosa — resumen,
  explicación, priorización, remediación — nunca el dato estructurado en sí.
  Así el formato de ambos informes es estable aunque el modelo cambie de
  redacción entre ejecuciones, y no hay forma de que un CWE "inventado" por
  la IA llegue al PDF.

### 4.5 Exporters (`exporters/json_exporter.py`, `exporters/xml_legacy.py`)

- `JsonExporter`: vuelca `ScanResult` + `ReportBundle` completos a JSON, útil
  para comparar ejecuciones o depurar sin abrir el PDF.
- `XmlLegacyExporter`: regenera el `AAAA-M-D.xml` con el formato de la
  práctica original, pero como una **exportación completa**, no un resumen
  parcial — lleva lo mismo que ve el PDF: puertos/servicios, cada hallazgo
  con CWE/CVE/CVSS/evidencia/referencias, la narrativa de la IA
  (explicación/remediación por hallazgo), el resumen ejecutivo completo
  (riesgo, impacto, prioridades, próximos pasos), la metodología con los
  comandos reales ejecutados, y las incidencias de la ejecución. Se
  mantiene por compatibilidad con el enunciado de la práctica, no como
  formato principal — pero no por eso es un formato de segunda.

## 5. CLI (`cli.py`, con typer)

Sustituye los flags de `execute.py` por subcomandos:

| Comando | Equivalente en `execute.py` | Notas |
|---|---|---|
| `netreport run --target <ip>` | ejecución manual (`python execute.py`) | una pasada completa del pipeline |
| `netreport schedule install --at 19:00` | `--instalar-cron` | escribe la línea de cron de forma testeada |
| `netreport schedule remove` | `--quitar-cron` | |
| `netreport doctor` | (no existía) | comprueba nmap, nuclei, WeasyPrint, clave de Gemini, permisos root si hacen falta `-sU`/`-O`, y el flag JSONL correcto de nuclei |

Se elimina `--auto` con `time.sleep`: la repetición periódica es
responsabilidad de `cron`, no del propio proceso — evita procesos huérfanos
tras un reinicio y es lo que pide la práctica.

También se elimina `relanzar_oculto()` (ocultar ventana/consola): tiene
sentido en un script de un único usuario en su propia máquina, pero no en
una herramienta pensada para ejecutarse por cron con logging propio en
`logs/`.

## 6. Configuración y seguridad

- `config.yaml` (con `config.example.yaml` en el repo): objetivo(s),
  escaneos Nmap a ejecutar, severidades mínimas de Nuclei, modelo de Gemini,
  hora de cron.
- `.env` (nunca en el repo): `GEMINI_API_KEY`. Cargado con
  `pydantic-settings`.
- **Lista de objetivos permitidos** (`allowed_targets` en config): el
  programa se niega a escanear cualquier IP/host que no esté en esa lista.
  Es la protección mínima frente a un error de tecleo o un cron mal copiado
  a otra máquina.
- `.gitignore` excluye `.env`, `output/`, `logs/`, informes generados
  (`*.pdf`, `*.xml` salvo los de `tests/fixtures/`).
- Los informes y el XML heredado contienen IPs y hallazgos reales: no se
  suben ni a un repo privado, por eso van en `.gitignore` y no en el
  historial.
- `docs/security.md` deja constancia de que el proyecto es solo para
  laboratorio y con autorización explícita sobre el objetivo.

## 7. Testing y CI

- `tests/fixtures/`: un XML de Nmap y un JSONL de Nuclei de ejemplo,
  capturados una vez de ejecuciones reales y anonimizados.
- Parsers de Nmap y Nuclei: tests unitarios contra esos fixtures.
- `GeminiSummarizer`: test con el cliente HTTP simulado (nunca llamadas
  reales en CI).
- `PdfRenderer`: prueba de humo (el PDF se genera y no está vacío), no se
  compara pixel a pixel.
- Los escaneos reales de Nmap/Nuclei no se ejecutan en tests — son
  deterministas solo en el sentido de "no fallan", no de "dan siempre el
  mismo resultado".
- GitHub Actions: `ruff` + `pytest` en cada push. Sin red hacia objetivos
  reales desde CI.

## 8. Correspondencia con `execute.py`

| `execute.py` | `netreport` |
|---|---|
| `TARGET_IP`, `NMAP_SCANS`, `TOP_PORTS` | `config.yaml` → `nmap.scans`, `nmap.top_ports` |
| `ejecutar_escaneos()` | `stages/nmap.py::NmapStage` |
| (no existía) | `stages/nuclei.py::NucleiStage` |
| `generar_informe()` (Ollama) | `summarizers/gemini.py::GeminiSummarizer` (+ `offline.py` como fallback) |
| Escritura de `AAAA-M-D.txt` | `renderers/pdf.py::PdfRenderer` + `exporters/xml_legacy.py` para el XML |
| `gestionar_cron()` | `scheduling/cron.py` |
| `configurar_log()` | `logging` estándar configurado en `cli.py`, mismo directorio `logs/` |
| `relanzar_oculto()`, `--auto` + `time.sleep` | eliminados: cron se encarga de la periodicidad |
