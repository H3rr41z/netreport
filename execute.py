#!/usr/bin/env python3
"""
execute.py - Práctica Nmap + Ollama (ejecución INVISIBLE, sin preguntas)

1. Ejecuta 5 escaneos Nmap (todos con -T4) sobre la IP de la máquina virtual.
2. Une los resultados en un único XML:  AAAA-M-D.xml
3. Envía el XML a un LLM (vía Ollama) que actúa como agente analista
   y genera el informe:                   AAAA-M-D.txt
Todo se guarda en  Escritorio\\nMap  (incluido el registro execute.log).

El script no abre ventanas ni pide nada al usuario: toda la configuración
está en la sección CONFIGURACIÓN y todo lo que ocurre se anota en execute.log.

Uso:
  python execute.py                -> MANUAL: una ejecución ahora mismo (oculta)
  python execute.py --auto         -> AUTOMÁTICO: repite cada 24 h (oculto)
  python execute.py --ip 10.0.0.5  -> usa otra IP sin editar el script
  python execute.py --debug        -> visible, con salida por consola

Requisitos: Python 3, Nmap en el PATH, Ollama en ejecución.
Debe ejecutarse con permisos de administrador (-sU y -O lo necesitan en Windows).
Para que sea totalmente automático, programarlo en el Programador de tareas
con "Ejecutar con los privilegios más altos".
"""

import argparse
import json
import logging
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

# ----------------------------- CONFIGURACIÓN -----------------------------
TARGET_IP = "192.168.7.5"           # <-- IP de la máquina virtual (CÁMBIALA)
OLLAMA_URL = "http://localhost:11434/api/chat"
OLLAMA_MODEL = "glm-4.6:cloud"       # Cambia por el modelo que tengas en Ollama
MAX_XML_CHARS = 60000                # Límite de XML enviado al modelo
TOP_PORTS = 20                       # Puertos más usados en los escaneos (máximo 20, para que sea rápido)
HORA_CRON = "19:00"                  # Hora diaria del crontab (formato HH:MM)
DIR_XML = "xml"                      # Carpeta de los XML (relativa a nMap o ruta absoluta)
DIR_LOGS = "logs"                    # Carpeta de los logs (relativa a nMap o ruta absoluta)
CARPETA_SALIDA = "/home/jherraiz/Desktop/nMap"                  # Vacío = ~/Desktop/nMap. En Kali con cron: "/home/kali/Desktop/nMap"

# Los 5 comandos de Nmap vistos en clase. -T4 se añade a todos automáticamente.
NMAP_SCANS = [
    (f"Descubrimiento de host por ARP (-PR), {TOP_PORTS} puertos",
     ["-PR", "--top-ports", str(TOP_PORTS)]),
    (f"Puertos más usados en orden (--top-ports {TOP_PORTS} -r)",
     ["--top-ports", str(TOP_PORTS), "-r"]),
    ("Puertos concretos y rangos (-p), 8 puertos",
     ["-p", "21-25,80,443"]),
    (f"Escaneo UDP de los {TOP_PORTS} puertos más usados (-sU)",
     ["-sU", "--top-ports", str(TOP_PORTS)]),
    (f"Detección de sistema operativo, verboso (-O -v), {TOP_PORTS} puertos",
     ["-O", "-v", "--top-ports", str(TOP_PORTS)]),
]
# -------------------------------------------------------------------------

SYSTEM_PROMPT = (
    "Eres un agente analista de ciberseguridad. Recibirás el resultado en XML "
    "de varios escaneos Nmap sobre una máquina virtual de laboratorio. "
    "Redacta un informe en español, en texto plano (sin Markdown), con estas "
    "secciones: 1) Resumen ejecutivo, 2) Host analizado, 3) Puertos y servicios "
    "abiertos (con versión), 4) Sistema operativo detectado, 5) Hallazgos y "
    "riesgos por nivel (alto/medio/bajo), 6) Recomendaciones de mitigación. "
    "Basa todo únicamente en los datos del XML; si algo no aparece, indícalo."
)

# En Windows: evita que cualquier subproceso abra una ventana de consola
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DETACHED = getattr(subprocess, "DETACHED_PROCESS", 0)


class ErrorPractica(Exception):
    """Error controlado: se anota en el log, nunca se muestra al usuario."""


def nombre_base() -> str:
    hoy = date.today()
    return f"{hoy.year}-{hoy.month}-{hoy.day}"      # p. ej. 2026-11-4


def carpeta_salida() -> Path:
    if CARPETA_SALIDA:
        carpeta = Path(CARPETA_SALIDA).expanduser()
    else:
        home = Path.home()
        # Con sudo, usar el escritorio del usuario real y no el de root
        sudo_user = os.environ.get("SUDO_USER")
        if os.name == "posix" and sudo_user and sudo_user != "root":
            import pwd
            try:
                home = Path(pwd.getpwnam(sudo_user).pw_dir)
            except KeyError:
                pass
        carpeta = home / "Desktop" / "nMap"
    carpeta.mkdir(parents=True, exist_ok=True)
    return carpeta


def subcarpeta(nombre: str) -> Path:
    """Carpeta relativa a la de salida (o ruta absoluta si se indica una)."""
    ruta = Path(nombre).expanduser()
    if not ruta.is_absolute():
        ruta = carpeta_salida() / ruta
    ruta.mkdir(parents=True, exist_ok=True)
    return ruta


def relanzar_oculto():
    """Si se lanzó con python.exe en Windows, se relanza con pythonw.exe
    (sin ventana) y este proceso termina. En Linux, si se lanzó desde una
    terminal, se desacopla y la terminal queda libre; desde cron (sin
    terminal) se ejecuta directamente."""
    if os.name == "posix":
        if sys.stdin is not None and sys.stdin.isatty():
            subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True,
            )
            sys.exit(0)
        return
    if Path(sys.executable).name.lower() == "pythonw.exe":
        return
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if not pythonw.exists():
        return
    subprocess.Popen(
        [str(pythonw), str(Path(__file__).resolve()), *sys.argv[1:]],
        creationflags=DETACHED | NO_WINDOW,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    sys.exit(0)


def ejecutar_escaneos(ip: str, carpeta: Path, base: str) -> Path:
    if shutil.which("nmap") is None:
        raise ErrorPractica("No se encuentra 'nmap' en el PATH.")

    raiz = ET.Element("escaneos_nmap", objetivo=ip, fecha=str(date.today()))
    temporales = []
    dir_xml = subcarpeta(DIR_XML)

    for i, (titulo, args) in enumerate(NMAP_SCANS, start=1):
        tmp = dir_xml / f"_tmp_{i}.xml"
        temporales.append(tmp)
        cmd = ["nmap", *args, "-T4", "-oX", str(tmp), ip]
        logging.info("[%d/%d] %s: %s", i, len(NMAP_SCANS), titulo, " ".join(cmd))

        try:
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=1800,
                stdin=subprocess.DEVNULL, creationflags=NO_WINDOW,
            )
        except subprocess.TimeoutExpired:
            logging.warning("Tiempo agotado, se omite este escaneo.")
            continue

        if res.returncode != 0 or not tmp.exists():
            logging.warning("Error en el escaneo: %s", res.stderr.strip() or "sin salida")
            continue

        try:
            nodo = ET.SubElement(raiz, "escaneo", id=str(i), titulo=titulo,
                                 comando=" ".join(cmd))
            nodo.append(ET.parse(tmp).getroot())
        except ET.ParseError as e:
            logging.warning("XML no válido: %s", e)

    if len(raiz) == 0:
        raise ErrorPractica("Ningún escaneo produjo resultados (¿IP correcta? ¿permisos de administrador?).")

    ruta_xml = dir_xml / f"{base}.xml"
    ET.indent(raiz)
    ET.ElementTree(raiz).write(ruta_xml, encoding="utf-8", xml_declaration=True)

    for t in temporales:
        t.unlink(missing_ok=True)

    logging.info("XML generado: %s", ruta_xml)
    return ruta_xml


def generar_informe(ruta_xml: Path, carpeta: Path, base: str) -> Path:
    contenido = ruta_xml.read_text(encoding="utf-8")
    if len(contenido) > MAX_XML_CHARS:
        contenido = contenido[:MAX_XML_CHARS] + "\n<!-- XML truncado -->"

    payload = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Analiza este XML de Nmap:\n\n{contenido}"},
        ],
    }
    req = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )

    logging.info("Enviando XML a Ollama (%s)...", OLLAMA_MODEL)
    try:
        with urllib.request.urlopen(req, timeout=900) as r:
            informe = json.loads(r.read())["message"]["content"]
    except Exception as e:
        raise ErrorPractica(
            f"Fallo al contactar con Ollama ({e}). ¿Está en marcha y existe el modelo '{OLLAMA_MODEL}'?"
        )

    ruta_txt = carpeta / f"{base}.txt"
    ruta_txt.write_text(informe, encoding="utf-8")
    logging.info("Informe generado: %s", ruta_txt)
    return ruta_txt


def ejecutar_una_vez(ip: str):
    """Un ciclo completo: escaneos -> XML -> informe TXT. Nunca lanza excepciones."""
    try:
        carpeta = carpeta_salida()
        base = nombre_base()
        ruta_xml = ejecutar_escaneos(ip, carpeta, base)
        generar_informe(ruta_xml, carpeta, base)
        logging.info("Ciclo completado.")
    except ErrorPractica as e:
        logging.error("%s", e)
    except Exception:
        logging.exception("Error inesperado")


def configurar_log(debug: bool):
    manejadores = [logging.FileHandler(subcarpeta(DIR_LOGS) / "execute.log", encoding="utf-8")]
    if debug:
        manejadores.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=manejadores,
    )


MARCA_CRON = "# nmap-informe"


def gestionar_cron(args):
    """Instala o quita la tarea diaria en el crontab de root (solo Linux)."""
    if os.name != "posix" or shutil.which("crontab") is None:
        print("ERROR: esta opción solo funciona en Linux con crontab.")
        return
    if os.geteuid() != 0:
        print("ERROR: ejecuta con sudo para usar el crontab de root "
              "(-sU y -O necesitan root).")
        return

    actual = subprocess.run(["crontab", "-l"], capture_output=True, text=True).stdout
    lineas = [l for l in actual.splitlines() if MARCA_CRON not in l]

    if args.instalar_cron:
        try:
            hora, minuto = (int(x) for x in args.instalar_cron.split(":"))
            assert 0 <= hora < 24 and 0 <= minuto < 60
        except (ValueError, AssertionError):
            print("ERROR: formato de hora no válido. Usa HH:MM, por ejemplo 09:00.")
            return
        carpeta = carpeta_salida()   # con sudo resuelve el escritorio del usuario real
        comando = (f"{shlex.quote(sys.executable)} "
                   f"{shlex.quote(str(Path(__file__).resolve()))} "
                   f"--ip {shlex.quote(args.ip)} --salida {shlex.quote(str(carpeta))}")
        lineas.append(f"{minuto} {hora} * * * {comando} >/dev/null 2>&1 {MARCA_CRON}")
        accion = f"Tarea diaria instalada a las {hora:02d}:{minuto:02d}"
    else:
        accion = "Tarea diaria eliminada"

    subprocess.run(["crontab", "-"], input="\n".join(lineas) + "\n", text=True, check=True)
    print(f"{accion}. Comprueba con: sudo crontab -l")


def main():
    global CARPETA_SALIDA
    parser = argparse.ArgumentParser(
        description="Escaneo Nmap + informe con Ollama (manual o automático cada 24 h)")
    parser.add_argument("--ip", default=TARGET_IP, help="IP de la máquina virtual")
    parser.add_argument("--auto", action="store_true",
                        help="Modo automático: repite el ciclo cada 24 horas")
    parser.add_argument("--intervalo-horas", type=float, default=24,
                        help="Horas entre ejecuciones en modo automático (por defecto 24)")
    parser.add_argument("--debug", action="store_true",
                        help="Modo visible con salida por consola (sin ocultar)")
    parser.add_argument("--salida", default=None,
                        help="Carpeta de salida (por defecto ~/Desktop/nMap)")
    parser.add_argument("--instalar-cron", nargs="?", const=HORA_CRON, metavar="HH:MM",
                        help=f"Instala la ejecución diaria en el crontab de root (por defecto {HORA_CRON})")
    parser.add_argument("--quitar-cron", action="store_true",
                        help="Elimina la ejecución diaria del crontab")
    args = parser.parse_args()

    if args.salida:
        CARPETA_SALIDA = args.salida

    if args.instalar_cron or args.quitar_cron:
        gestionar_cron(args)
        return

    if not args.debug:
        relanzar_oculto()
    configurar_log(args.debug)

    if not args.ip:
        logging.error("No hay IP configurada (TARGET_IP o --ip).")
        return

    # --- MODO MANUAL (por defecto): una sola ejecución, ahora mismo ---
    if not args.auto:
        logging.info("Modo MANUAL: ejecución única sobre %s.", args.ip)
        ejecutar_una_vez(args.ip)
        return

    # --- MODO AUTOMÁTICO: ciclo cada 24 h (o el intervalo indicado) ---
    logging.info("Modo AUTOMÁTICO sobre %s: cada %s h.", args.ip, args.intervalo_horas)
    segundos = int(args.intervalo_horas * 3600)
    while True:
        logging.info("=== Inicio de ciclo ===")
        ejecutar_una_vez(args.ip)
        logging.info("Próxima ejecución en %s h.", args.intervalo_horas)
        time.sleep(segundos)


if __name__ == "__main__":
    main()