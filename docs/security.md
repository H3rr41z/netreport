# Seguridad y alcance

## Alcance

Este proyecto es una herramienta de **laboratorio**, para escanear máquinas
propias y autorizadas (p. ej. una VM de prácticas). No está pensado, ni es
legal, usarlo contra sistemas de terceros sin autorización explícita y por
escrito. Escanear redes o hosts que no son tuyos, sin permiso, puede
constituir un delito según la legislación aplicable.

## Lista de objetivos permitidos

`config.yaml` define `allowed_targets`. El pipeline comprueba ese valor
antes de ejecutar nada:

```python
if not config.app.is_target_allowed(target):
    raise TargetNotAllowedError(...)
```

Esto no es una medida de seguridad contra un atacante — es una protección
contra errores propios: un `--target` mal tecleado, un cron copiado a otra
máquina, una IP de laboratorio que cambió sin actualizar la config.

## `netreport web`: allowed_targets editable desde el navegador

La pantalla de Configuración de la GUI web permite editar `allowed_targets`
sin tocar `config.yaml` a mano. Esto es cómodo, pero cambia el modelo de
amenaza: la allowlist deja de ser una barrera *fuera* del alcance de la
propia aplicación — cualquiera con acceso a esa página puede autorizarse a
sí mismo cualquier IP.

Para un único usuario en su propia máquina (`127.0.0.1`, el valor por
defecto de `--host`) esto es aceptable: si ya tienes acceso al proceso,
también tendrías acceso a editar `config.yaml` directamente. **No lances
`netreport web --host 0.0.0.0`** (exponerlo a la red) sin añadir
autenticación antes — ahora mismo no la tiene.

## Datos generados

Cada ejecución produce PDF, JSON y XML con IPs, puertos, servicios y
hallazgos reales del objetivo escaneado. Por eso:

- `output/`, `logs/`, `*.pdf`, `*.xml` (salvo `tests/fixtures/`) están en
  `.gitignore`.
- No se suben a un repositorio, ni siquiera privado, salvo que
  explícitamente decidas archivar un informe concreto a propósito.

## Secretos

- `.env` nunca se sube (está en `.gitignore`). Contiene `GROQ_API_KEY` y,
  opcionalmente, `GEMINI_API_KEY`.
- Recomendado: `chmod 600 .env`.
- Antes de cada commit, revisa que no haya claves pegadas por error en
  `config.yaml` o en algún archivo de prueba.

## Qué parte del informe genera una IA

Los PDF incluyen un aviso explícito: el resumen ejecutivo y la explicación
de cada hallazgo técnico están redactados con asistencia de un modelo de
lenguaje (Groq, o Gemini/offline como fallback). Los datos estructurados
—puertos, severidades, CWE, CVE, CVSS— provienen siempre de Nmap/Nuclei, y
el pipeline descarta activamente cualquier identificador que el modelo
mencione sin que exista ya en los datos reales (ver
`_drop_unknown_finding_ids` en `summarizers/groq.py`).

## Privacidad frente a los proveedores de IA

Al nivel gratuito de Groq/Gemini, los datos enviados en el prompt pueden
usarse por el proveedor para mejorar sus modelos, según sus términos de
servicio vigentes en cada momento. Para un laboratorio propio no supone un
problema, pero si en algún momento se usa este pipeline contra datos
sensibles de un tercero autorizado, considera anonimizar IPs/hostnames
antes de mandarlos al summarizer, o usar solo `OfflineSummarizer`.
