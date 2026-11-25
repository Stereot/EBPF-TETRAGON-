#!/bin/bash
# DEMO RAPIDA (~10 s) - KubeArmor Block por pod. Pre-requisito: ./prep-ka.sh rodado antes.
. "$(dirname "$0")/lib.sh"
echo "== 1. Pod api (sem politica) e pod outro (com Block), mesmo segredo:"
le_segredo api
le_segredo outro
echo
echo "== 2. O pod outro continua lendo outros arquivos:"
echo "  /etc/hostname -> $(timeout 30 kubectl -n $NS exec outro -- cat /etc/hostname 2>&1)"
echo
echo "== 3. Tentativas de burla no pod outro (symlink, cp, /proc):"
timeout 40 kubectl -n $NS exec outro -- sh -c '
for t in "ln -sf /run/secrets/token /tmp/a; cat /tmp/a" "cp /run/secrets/token /tmp/c; cat /tmp/c" "cat /proc/self/root/run/secrets/token"; do
  if sh -c "$t" 2>/dev/null | grep -q token-api; then echo "  VAZOU    : $t"; else echo "  bloqueado: $t"; fi
done'
