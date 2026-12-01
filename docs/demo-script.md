# Guion de presentación (5-7 min)

Pensado para enseñar el proyecto en vivo. No es documentación del
proyecto en sí — es solo un recordatorio para seguir durante la demo.

## 0. Antes de empezar (preparación, no se enseña)

- Ten `config/config.yaml` con `allowed_targets` incluyendo la IP de tu VM
  de laboratorio.
- Ten ya generado al menos un PDF reciente en `output/` como backup, por
  si el escaneo en vivo no termina a tiempo (Nuclei con el catálogo
  completo puede tardar varios minutos).
- Abre el repo en GitHub en una pestaña, y una terminal lista en la
  carpeta del proyecto con el venv activado.

## 1. El "por qué" (1 min)

No empieces por el código. Di en dos frases:

> "Esto parte de una práctica de clase: un script que lanzaba Nmap y
> mandaba el XML en crudo a un LLM local para que escribiera un
> informe en texto. Lo rehice como un pipeline donde los datos
> verificados (puertos, CVE, CVSS) nunca los toca la IA — solo los
> explica. La IA no puede inventarse una vulnerabilidad que Nuclei no
> haya confirmado."

Esa frase es tu argumento técnico más fuerte: señálala si preguntan
"¿y si la IA alucina?".

## 2. El README en GitHub (1 min)

Enséñalo, no lo leas en voz alta. Deja que el profesor vea mientras
hablas:

- El logo y los badges (primera impresión de cuidado).
- La tabla de contenidos.
- La frase clave: "tres formas de usarlo sobre el mismo pipeline".

## 3. Arquitectura en una frase (1 min)

> "Nmap descubre puertos y servicios. Nuclei, con esos puertos,
> dispara peticiones reales contra plantillas de vulnerabilidades
> conocidas — y cada hallazgo ya trae su CVE/CVSS verificado. Un LLM
> (Groq, con Gemini y un modo offline de reserva) solo redacta la
> explicación y la prioridad, nunca el dato."

Si preguntan por el patrón de diseño: "Pipeline + puertos y adaptadores
— cada etapa (Nmap, Nuclei, el resumen, el PDF) es intercambiable sin
tocar las demás." (está en `docs/architecture.md` si quieren detalle).

## 4. Los tres modos, de menos a más completo (3 min)

**CLI** — una línea, una pasada:
```bash
sudo .venv/bin/netreport run --target <IP>
```
"Para automatizarlo por cron, o cuando solo quieres el resultado."

**TUI** — mismo pipeline, con progreso en vivo en terminal:
```bash
sudo .venv/bin/netreport tui
```
Señala mientras corre: la barra de progreso, los contadores de
severidad subiendo en vivo, el log con el stdout real de Nmap/Nuclei
línea a línea — "no es un spinner genérico, es la salida real de la
herramienta mientras trabaja".

**GUI web** — lo mismo pero en el navegador, con más:
```bash
sudo .venv/bin/netreport web
```
Aquí es donde más impresiona: enseña el formulario, lanza un escaneo
(o retoma uno que ya tengas corriendo) y mientras progresa, cambia a
las pestañas de **Historial** y **Configuración** para mostrar que no
es solo "lanzar y esperar" — hay memoria de escaneos pasados y la app
se puede reconfigurar sin tocar archivos a mano.

Si el escaneo en vivo tarda: "Nuclei prueba cada plantilla con una
petición real, no por comparación de versión — por eso tarda más que
un escáner de versiones. Aquí tengo uno ya terminado de antes" (saca el
PDF de backup).

## 5. El PDF final (1 min)

Abre el informe **técnico**, no el ejecutivo (tiene más que enseñar):
tabla de puertos, hallazgos con CVE/CVSS reales, explicación generada
por IA junto a cada uno, y el aviso explícito de qué parte escribió la
IA y cuál no.

> "Esta frase de abajo de cada informe es importante: dice exactamente
> qué redactó el modelo y qué viene de Nmap/Nuclei. Es la misma
> separación de la que hablé al principio, pero visible para quien lea
> el informe, no solo en el código."

## 6. Cierre (30 s)

> "El objetivo no era solo automatizar el escaneo, sino que el informe
> final sea algo que alguien no técnico también pueda leer — por eso
> hay un informe ejecutivo separado del técnico."

## Preguntas que probablemente te hagan

- **"¿Es legal esto?"** → `allowed_targets` en config, rechaza cualquier
  IP no autorizada explícitamente; `docs/security.md` lo documenta.
- **"¿Por qué tres interfaces y no una sola?"** → Mismo pipeline, capa de
  eventos de progreso común (`progress.py`) — CLI/TUI/web son solo
  adaptadores distintos sobre el mismo núcleo, no tres implementaciones.
- **"¿Qué pasa si falla la IA?"** → Cadena de fallback: Groq → Gemini →
  modo offline por reglas, sin red. El PDF siempre se genera.
- **"¿Por qué tarda tanto Nuclei?"** → Cada plantilla hace una petición
  real contra el objetivo (no compara versiones), y el catálogo
  completo son ~14.000 plantillas filtradas solo por severidad.
