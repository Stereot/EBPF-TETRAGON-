#!/usr/bin/env bash
# Roda as demonstracoes. Uso:
#   ./testar.sh            principais em sequencia (ka, tetragon, pareadas, custo)
#   ./testar.sh ka         so KubeArmor (bloqueio basico por pod, ~10 s)
#   ./testar.sh tetragon   so Tetragon (Sigkill x Override x gancho LSM, ~1 min)
#   ./testar.sh pareadas   KubeArmor x Tetragon LSM sob as mesmas politicas (arquivo+binario, processo, rede)
#   ./testar.sh custo      custo (sem politica, com politica ativa, HTTP p50/p95/p99 e CPU no no da carga)
#   ./testar.sh isolado    recria o cluster e mede Sem agente, So Tetragon e So KubeArmor separadamente
#   ./testar.sh bpftool    prova no kernel com bpftool (tempo e chamadas por programa eBPF; usa sudo)
set -uo pipefail
if [ "${1:-}" = "isolado" ]; then
  shift
  exec "$(dirname "$0")/bateria-isolada.sh" "$@"
fi
cd "$(dirname "$0")/demo"
kubectl config use-context kind-lab >/dev/null 2>&1 || true
kubectl -n pagamentos get pod api outro >/dev/null 2>&1 || { echo "Pods de teste nao encontrados. Rode ./instalar.sh primeiro."; exit 1; }
t_ka()  { echo -e "\n\033[1m######## KubeArmor: bloqueio por pod ########\033[0m"; ./prep-ka.sh && ./demo-ka.sh; }
t_tet() { echo -e "\n\033[1m######## Tetragon: tres acoes e gancho LSM ########\033[0m"; ./prep-tetragon.sh && ./demo-tetragon.sh; }
t_par() { echo -e "\n\033[1m######## Politicas pareadas: KubeArmor x Tetragon LSM ########\033[0m"; ./demo-pareadas.sh; }
t_cus() { echo -e "\n\033[1m######## Custo: open x exec, politica ativa e HTTP ########\033[0m"; ./demo-custo.sh; }
t_bpf() { echo -e "\n\033[1m######## Prova no kernel: estatisticas eBPF (bpftool) ########\033[0m"; ./demo-bpftool.sh; }
case "${1:-todas}" in
  ka) t_ka;;
  tetragon) t_tet;;
  pareadas) t_par;;
  custo) t_cus;;
  bpftool) t_bpf;;
  todas)
    t_ka
    read -rp $'\n[Enter para a demo do Tetragon] ' _
    t_tet
    read -rp $'\n[Enter para a demo das politicas pareadas] ' _
    t_par
    read -rp $'\n[Enter para o teste de custo e HTTP] ' _
    t_cus
    echo -e "\nPara medir os programas eBPF direto no kernel (usa sudo): ./testar.sh bpftool"
    ;;
  *) echo "Opcoes: ka | tetragon | pareadas | custo | isolado | bpftool | (vazio = todas)"; exit 1;;
esac
