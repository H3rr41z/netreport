# Formato de los informes

Dos PDF separados por ejecución. La regla de diseño en ambos: **cualquier
dato tabular o identificador viene del modelo de dominio (Nmap/Nuclei),
nunca del texto de la IA** — el LLM solo aporta prosa (resumen, explicación,
remediación, priorización).

## Informe ejecutivo (`AAAA-MM-DDTHH-MM-SS-ejecutivo.pdf`)

Para una audiencia no técnica.

1. **Portada**: objetivo, fecha, alcance autorizado.
2. **Nivel de riesgo global**: `info` / `low` / `medium` / `high` / `critical`,
   calculado a partir de la severidad más alta entre los hallazgos reales
   (no "decidido" libremente por el LLM).
3. **Impacto en el negocio**: redactado por la IA, en lenguaje no técnico.
4. **Prioridades**: lista corta de qué atender primero.
5. **Próximos pasos**: recomendaciones de alto nivel.
6. **Aviso de contenido generado por IA**.

## Informe técnico (`AAAA-MM-DDTHH-MM-SS-tecnico.pdf`)

Para el equipo técnico.

1. **Portada**: igual que el ejecutivo.
2. **Resumen de hallazgos por severidad**: conteo (de los datos reales).
3. **Inventario de puertos y servicios (Nmap)**: tabla por host — puerto,
   protocolo, estado, servicio, versión, SO detectado. Sin CWE/CVE (Nmap no
   los aporta — ver [architecture.md](architecture.md#4.1)).
4. **Hallazgos (Nuclei)**: uno por bloque, ordenados por severidad, cada uno
   con:
   - Título y severidad (de Nuclei).
   - CWE / CVE / CVSS, cuando la plantilla los declara (de Nuclei, nunca
     inventados).
   - Explicación y remediación (redactadas por la IA, referenciando el
     hallazgo por su `id` — cualquier referencia a un `id` que no exista en
     los datos reales se descarta antes de llegar aquí).
5. **Fundamento del riesgo**: por qué se valoró así (de la IA).
6. **Anexo de metodología**: comandos exactos de Nmap/Nuclei ejecutados, tal
   cual se registraron durante la ejecución — reproducible.
7. **Incidencias durante la ejecución**: si algún escaneo falló o dio
   timeout, aparece aquí en vez de desaparecer silenciosamente en un log.
8. **Aviso de contenido generado por IA**.

## Por qué dos PDF y no uno

Audiencias distintas (dirección vs. equipo técnico) con necesidades de
detalle distintas; cada uno se puede compartir por separado sin filtrar al
destinatario equivocado información que no necesita (o que no sabría
interpretar).
