# Uso del CLI

## `netreport run`

Ejecuta una pasada completa del pipeline: Nmap → Nuclei → resumen IA → PDF
(ejecutivo + técnico) → JSON → XML heredado.

```bash
netreport run --target 192.168.7.5 [--config config/config.yaml]
```

El objetivo debe estar en `allowed_targets` de `config.yaml`, o el comando
se niega a ejecutar nada.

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
