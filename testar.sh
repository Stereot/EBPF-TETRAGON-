#!/usr/bin/env bash
# Roda as demonstracoes. Uso:
#   ./testar.sh            todas, em sequencia
#   ./testar.sh ka         so KubeArmor (bloqueio por pod, ~10 s)
#   ./testar.sh tetragon   so Tetragon (Sigkill x Override x gancho LSM, ~1 min)
#   ./testar.sh custo      so o teste de custo (criar processo x abrir arquivo)
set -uo pipefail
cd "$(dirname "$0")/demo"
kubectl config use-context kind-lab >/dev/null 2>&1 || true
kubectl -n pagamentos get pod api outro >/dev/null 2>&1 || { echo "Pods de teste nao encontrados. Rode ./instalar.sh primeiro."; exit 1; }
t_ka()  { echo -e "\n\033[1m######## KubeArmor: bloqueio por pod ########\033[0m"; ./prep-ka.sh && ./demo-ka.sh; }
t_tet() { echo -e "\n\033[1m######## Tetragon: tres acoes e gancho LSM ########\033[0m"; ./prep-tetragon.sh && ./demo-tetragon.sh; }
t_cus() { echo -e "\n\033[1m######## Custo: criar processo x abrir arquivo ########\033[0m"; ./demo-custo.sh; }
case "${1:-todas}" in
  ka) t_ka;;
  tetragon) t_tet;;
  custo) t_cus;;
  todas) t_ka; read -rp $'\n[Enter para a demo do Tetragon] ' _; t_tet; read -rp $'\n[Enter para o teste de custo] ' _; t_cus;;
  *) echo "Opcoes: ka | tetragon | custo | (vazio = todas)"; exit 1;;
esac
