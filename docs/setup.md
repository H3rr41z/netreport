# Instalación

Pensado para Kali Linux, pero funciona en cualquier Debian/Ubuntu.

## 1. Dependencias de sistema

```bash
sudo apt-get update
sudo apt-get install -y nmap python3-pip python3-venv \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0
```

Las librerías `libpango`/`libgdk-pixbuf` las necesita WeasyPrint para
renderizar los PDF — sin ellas falla al generar el informe, no al instalar
el paquete Python.

## 2. Nuclei

No va por `apt`. Instalación oficial:

```bash
# Ver la versión actual en https://github.com/projectdiscovery/nuclei/releases
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
# o descarga el binario precompilado de la release y ponlo en el PATH
nuclei -ut   # descarga las plantillas la primera vez
```

## 3. El proyecto

```bash
git clone <tu-repo-privado>
cd netreport
./scripts/install.sh
source .venv/bin/activate
```

O manualmente:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## 4. Configuración

```bash
cp config/config.example.yaml config/config.yaml
```

Edita `config/config.yaml`:
- `allowed_targets`: tu IP/host autorizado. **Obligatorio** — sin esto el
  pipeline rechaza cualquier escaneo.
- Ajusta `nmap.scans`, `nuclei.severity`, etc. si lo necesitas.

```bash
cp .env.example .env
chmod 600 .env
```

Añade a `.env`:
- `GROQ_API_KEY`: crea una clave gratuita en https://console.groq.com/keys
- `GEMINI_API_KEY` (opcional, fallback): https://aistudio.google.com/app/apikey

## 5. Comprobación

```bash
netreport doctor
```

Comprueba: `nmap`, `nuclei`, `crontab` en el PATH; que `config.yaml` tenga
al menos un target permitido; que haya alguna clave de IA configurada; y si
el proceso corre como root (necesario para `-sU`/`-O` de Nmap y para
instalar el cron de root).

## 6. Primera ejecución

```bash
sudo netreport run --target 192.168.7.5
```

(`sudo` solo es necesario por los escaneos `-sU`/`-O`; sin privilegios de
administrador esos dos escaneos concretos fallarán pero el resto del
pipeline sigue adelante y lo deja anotado en el informe).
