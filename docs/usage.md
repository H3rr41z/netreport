# Uso del CLI

## `netreport run`

Ejecuta una pasada completa del pipeline: Nmap → Nuclei → resumen IA → PDF
(ejecutivo + técnico) → JSON → XML heredado.

```bash
netreport run --target 192.168.7.5 [--config config/config.yaml]
```

`netreport run` necesita privilegios de root (por `-sU`/`-O` de Nmap).
`sudo` no hereda el `PATH` de un venv activado, así que `sudo netreport ...`
suele fallar con "command not found": usa `sudo .venv/bin/netreport ...`.

El objetivo debe estar en `allowed_targets` de `config.yaml`, o el comando
se niega a ejecutar nada. `--target` también admite un rango CIDR
(`192.168.7.0/24`) si ese rango — o uno que lo contenga — está en
`allowed_targets`; en ese caso Nmap escanea toda la red y el informe agrupa
el inventario de puertos y los hallazgos por cada host detectado.

```bash
netreport run --target 192.168.7.0/24
```

Escanear un rango completo tarda mucho más que un host único (Nmap hace
descubrimiento de host más 5 perfiles por cada IP activa, y Nuclei repite su
análisis por cada host con puertos abiertos), así que resérvalo para redes
pequeñas y de las que tengas autorización explícita para escanear por
completo, no solo tu propio equipo.

## `netreport tui`

Interfaz interactiva de terminal (Textual): formulario para elegir objetivo
y activar/desactivar Nuclei, barra de progreso con el paso actual, contador
de hallazgos por severidad en vivo y un log técnico con el stdout/stderr
real de Nmap/Nuclei mientras corren.

```bash
sudo .venv/bin/netreport tui
```

Mismo pipeline que `netreport run`, misma necesidad de `sudo`. Útil cuando
quieres ver el progreso de un escaneo largo sin esperar al final en
silencio.

## `netreport web`

GUI web local (FastAPI + WebSocket): mismo formulario y progreso en vivo
que la TUI, pero en el navegador, más tres pantallas adicionales:

- **Historial**: cada escaneo completado queda indexado con su objetivo,
  fecha, conteo de hallazgos por severidad y enlaces de descarga.
- **Configuración**: edita `allowed_targets`, la severidad mínima de
  Nuclei, el límite de peticiones/segundo y el orden de proveedores de IA
  directamente desde el navegador (persiste en `config.yaml`).
- Al completar un escaneo, una tabla de hallazgos y un resumen ejecutivo
  en pantalla, además de los PDF descargables.

```bash
pip install -e ".[web]"          # fastapi + uvicorn, solo si vas a usar la web
sudo .venv/bin/netreport web     # abre el navegador en http://127.0.0.1:8765
```

Opciones: `--host`/`--port` para cambiar dónde escucha (por defecto solo
`127.0.0.1`, nunca lo expongas en red sin añadir autenticación — ver
[docs/security.md](security.md)), `--no-open-browser` si no quieres que
abra la pestaña automáticamente.

## `netreport schedule install`

Instala la ejecución diaria en el crontab (necesita `sudo` por los permisos
que requieren `-sU`/`-O` de Nmap).

```bash
sudo netreport schedule install --at 19:00 --target 192.168.7.5
```

## `netreport schedule remove`

```bash
sudo netreport schedule remove
```

## `netreport doctor`

Comprueba que todo lo necesario está instalado y configurado antes de
programar o ejecutar nada. Pensado para correr una vez después de instalar,
y cada vez que algo falle de forma rara.

```bash
netreport doctor
```

## Salida de cada ejecución

En `output/` (configurable en `renderer.output_dir`):

| Archivo | Contenido |
|---|---|
| `AAAA-MM-DDTHH-MM-SS-ejecutivo.pdf` | Resumen para no técnicos: riesgo global, impacto, prioridades |
| `AAAA-MM-DDTHH-MM-SS-tecnico.pdf` | Puertos/servicios, hallazgos con CWE/CVE/CVSS, explicación y remediación, metodología |
| `AAAA-MM-DDTHH-MM-SS.json` | Volcado completo (`ScanResult` + `ReportBundle`), útil para comparar ejecuciones o depurar |
| `AAAA-MM-DDTHH-MM-SS.xml` | Formato heredado de la práctica original, derivado del mismo modelo de dominio |

El nombre incluye la hora exacta para que dos ejecuciones el mismo día no
se pisen entre sí.

Ninguno de estos archivos se sube al repo (ver `.gitignore`): contienen IPs
y hallazgos reales de tu laboratorio.
