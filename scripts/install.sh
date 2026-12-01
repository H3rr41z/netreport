#!/usr/bin/env bash
# Instala las dependencias de sistema y el paquete Python en Kali/Debian.
set -euo pipefail

echo "== Dependencias de sistema =="
sudo apt-get update
sudo apt-get install -y nmap python3-pip python3-venv \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0

if ! command -v nuclei >/dev/null 2>&1; then
    echo "== Nuclei no encontrado: instálalo desde https://github.com/projectdiscovery/nuclei =="
fi

echo "== Entorno virtual + paquete =="
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
# [dev]: pytest/ruff. [web]: fastapi/uvicorn, solo necesarios para la GUI
# web (`netreport web`); el CLI y la TUI (`netreport tui`) funcionan sin
# ellos.
.venv/bin/pip install -e ".[dev,web]"

if [ ! -f config/config.yaml ]; then
    cp config/config.example.yaml config/config.yaml
    echo "Creado config/config.yaml a partir del ejemplo. Edítalo con tu IP autorizada."
fi

if [ ! -f .env ]; then
    cp .env.example .env
    chmod 600 .env
    echo "Creado .env. Añade tu GROQ_API_KEY (y opcionalmente GEMINI_API_KEY)."
fi

echo "Listo. Activa el entorno con: source .venv/bin/activate"
echo "Luego: netreport doctor"
