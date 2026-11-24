# Uso del CLI

## `netreport run`

Ejecuta una pasada completa del pipeline: Nmap → Nuclei → resumen IA → PDF
(ejecutivo + técnico) → JSON → XML heredado.

```bash
netreport run --target 192.168.7.5 [--config config/config.yaml]
```

`netreport run` necesita privilegios de root (por `-sU`/`-O` de Nmap).
`sudo` no hereda el `PATH` de un venv activado, así que `sudo netreport ...`
suele fallar con "command not found"; usa `sudo .venv/bin/netreport ...`, o
el atajo `./scan.sh <target>` (equivalente, sin tener que recordar la ruta).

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
| `AAAA-MM-DD-ejecutivo.pdf` | Resumen para no técnicos: riesgo global, impacto, prioridades |
| `AAAA-MM-DD-tecnico.pdf` | Puertos/servicios, hallazgos con CWE/CVE/CVSS, explicación y remediación, metodología |
| `AAAA-MM-DD.json` | Volcado completo (`ScanResult` + `ReportBundle`), útil para comparar ejecuciones o depurar |
| `AAAA-MM-DD.xml` | Formato heredado de la práctica original, derivado del mismo modelo de dominio |

Ninguno de estos archivos se sube al repo (ver `.gitignore`): contienen IPs
y hallazgos reales de tu laboratorio.
