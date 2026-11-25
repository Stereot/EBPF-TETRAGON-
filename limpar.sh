#!/usr/bin/env bash
# Remove o cluster do laboratorio (nao desinstala Docker, kubectl, kind nem Helm).
set -euo pipefail
read -rp "Apagar o cluster kind 'lab' e tudo dentro dele? [s/N] " r
[[ "$r" =~ ^[sSyY]$ ]] || { echo "Cancelado."; exit 0; }
docker rm -f falco >/dev/null 2>&1 || true
kind delete cluster --name lab
echo "Pronto. Para recriar: ./instalar.sh"
