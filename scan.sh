#!/usr/bin/env bash
# Atajo para "sudo .venv/bin/netreport run --target <IP o CIDR>".
# sudo no hereda el PATH de un venv activado, así que netreport-con-sudo
# necesita la ruta completa al binario; este script evita tener que
# escribirla cada vez.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$#" -lt 1 ]; then
    echo "Uso: $0 <IP o CIDR> [-- argumentos extra de 'netreport run']" >&2
    echo "Ejemplo: $0 10.0.205.0/24" >&2
    exit 1
fi

TARGET="$1"
shift

exec sudo "$DIR/.venv/bin/netreport" run --target "$TARGET" "$@"
