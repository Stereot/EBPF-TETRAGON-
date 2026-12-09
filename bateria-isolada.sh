#!/usr/bin/env bash
# Mede Sem agente, So Tetragon e So KubeArmor de forma realmente isolada:
#   1/3 apaga o cluster e cria um novo do zero -> mede SEM AGENTE
#   2/3 instala APENAS o Tetragon nesse cluster -> testa politicas pareadas + mede SO TETRAGON
#   3/3 apaga o cluster, cria outro do zero e instala APENAS o KubeArmor -> testa pareadas + mede SO KUBEARMOR
# No fim grava os logs individuais e uma tabela comparativa em results/isolado-resumo.txt.
#
# Uso:
#   ./bateria-isolada.sh                  (padrao: 500 iteracoes, 200 req HTTP; pede confirmacao)
#   ./bateria-isolada.sh 1000 200         (1000 iteracoes, 200 req HTTP)
#   SIM=1 ./bateria-isolada.sh 500 200    (sem pergunta de confirmacao)
set -euo pipefail
cd "$(dirname "$0")"

verde()  { echo -e "\033[32m[ok]\033[0m $*"; }
amarelo(){ echo -e "\033[33m[!!]\033[0m $*"; }
passo()  { echo; echo -e "\033[1m========================================================\n$*\n========================================================\033[0m"; }

# Garante acesso ao socket do Docker mesmo se o usuario ainda nao relogou apos instalar.sh
if ! docker info >/dev/null 2>&1; then
  if [ -z "${TETRAGON_LAB_SG:-}" ]; then
    export TETRAGON_LAB_SG=1
    exec sg docker -c "$(printf '%q ' "$0" "$@")"
  fi
  echo "Sem acesso ao Docker. Faca logout/login e tente novamente."; exit 1
fi

N="${1:-500}"
N_HTTP="${2:-200}"

if [ "${SIM:-0}" != "1" ]; then
  echo "Este script vai APAGAR e RECRIAR o cluster kind 'lab' para medir separadamente:"
  echo "  1) Sem nenhum agente"
  echo "  2) So o Tetragon (cluster sem KubeArmor)"
  echo "  3) So o KubeArmor (cluster recriado sem Tetragon)"
  echo "Iteracoes: N=$N | Requisicoes HTTP: N_HTTP=$N_HTTP (tempo estimado: 10 a 20 min)."
  read -rp "Continuar? [s/N] " r
  [[ "$r" =~ ^[sSyY]$ ]] || { echo "Cancelado."; exit 0; }
fi

mkdir -p results
ARQ_BASE="results/isolado-1-sem-agente.txt"
ARQ_TET="results/isolado-2-so-tetragon.txt"
ARQ_KA="results/isolado-3-so-kubearmor.txt"
ARQ_RES="results/isolado-resumo.txt"

recria_cluster_limpo() {
  docker rm -f falco >/dev/null 2>&1 || true
  if kind get clusters 2>/dev/null | grep -qx lab; then
    echo "Apagando cluster 'lab' anterior..."
    kind delete cluster --name lab
  fi
  echo "Criando cluster 'lab' limpo (3 nos)..."
  kind create cluster --name lab --config install/kind-lab.yaml --wait 300s
  kubectl config use-context kind-lab >/dev/null
  kubectl apply -f install/pods-de-teste.yaml
  kubectl -n pagamentos wait --for=condition=Ready pod/api pod/outro --timeout=300s
  # Aquecimento curto para estabilizar cache do container antes de cronometrar
  kubectl -n pagamentos exec outro -- sh -c 'i=0; while [ $i -lt 30 ]; do /bin/true; i=$((i+1)); done' >/dev/null 2>&1 || true
  verde "Cluster limpo pronto (pods api e outro ativos)."
}

helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo add kubearmor https://kubearmor.github.io/charts >/dev/null 2>&1 || true
helm repo update >/dev/null

# ------------------------------------------------------------------------------
passo "1/3  CLUSTER LIMPO — SEM NENHUM AGENTE"
recria_cluster_limpo
./demo/demo-custo.sh "$N" "$N_HTTP" | tee "$ARQ_BASE"

# ------------------------------------------------------------------------------
passo "2/3  SO O TETRAGON (sem KubeArmor no cluster)"
helm upgrade --install tetragon cilium/tetragon --version 1.7.0 -n kube-system \
  --set 'tetragon.extraArgs.disable-kprobe-multi=true' --wait --timeout 600s 2>&1 | tail -3
kubectl rollout status -n kube-system ds/tetragon --timeout=300s
sleep 5
verde "Tetragon pronto (KubeArmor ausente)."
./demo/demo-pareadas.sh tetragon
AGENTE=tetragon ./demo/demo-custo.sh "$N" "$N_HTTP" | tee "$ARQ_TET"

# ------------------------------------------------------------------------------
passo "3/3  SO O KUBEARMOR (cluster recriado do zero, sem Tetragon)"
recria_cluster_limpo
helm upgrade --install kubearmor-operator kubearmor/kubearmor-operator -n kubearmor --create-namespace --wait --timeout 600s 2>&1 | tail -3
kubectl apply -f install/kubearmor-config.yaml
echo "Esperando agentes BPF do KubeArmor subirem nos workers (ate 10 min)..."
for i in $(seq 1 60); do
  ESP=$(kubectl -n kubearmor get ds -o jsonpath='{.items[0].status.desiredNumberScheduled}' 2>/dev/null || echo 0)
  PRO=$(kubectl -n kubearmor get ds -o jsonpath='{.items[0].status.numberReady}' 2>/dev/null || echo 0)
  [ "${ESP:-0}" -ge 1 ] && [ "${PRO:-0}" = "${ESP:-0}" ] && break
  sleep 10
done
sleep 5
verde "KubeArmor pronto (Tetragon ausente)."
./demo/demo-pareadas.sh ka
AGENTE=ka ./demo/demo-custo.sh "$N" "$N_HTTP" | tee "$ARQ_KA"

# ------------------------------------------------------------------------------
passo "RESUMO COMPARATIVO (ISOLADO: 1 AGENTE POR VEZ)"
# o heredoc precisa ficar no python3 (antes do pipe); no tee ele gravaria o programa em vez da tabela
python3 - "$ARQ_BASE" "$ARQ_TET" "$ARQ_KA" "$N" "$N_HTTP" <<'PY' | tee "$ARQ_RES"
import re, sys

arq_base, arq_tet, arq_ka, n_iter, n_http = sys.argv[1:6]

def le(caminho):
    txt = open(caminho, encoding="utf-8", errors="replace").read()
    d = {}
    m = re.search(r"Tetragon ativo.*RSS neste no:\s*(\d+\s*MB)", txt)
    d["rss_tet"] = m.group(1) if m else "-"
    m = re.search(r"KubeArmor ativo.*RSS neste no:\s*(\d+\s*MB)", txt)
    d["rss_ka"] = m.group(1) if m else "-"
    m = re.search(r"Tetragon ~([\d.]+%) \| KubeArmor ~([\d.]+%)", txt)
    d["cpu_tet"] = m.group(1) if m else "-"
    d["cpu_ka"] = m.group(2) if m else "-"
    for cod in ["A)", "B)", "C)", "A2)", "B2)", "C2)"]:
        pad = re.escape(cod) + r".*?\s+([\d.]+\s*s\s*\([\d.]+\s*ms/iter\))"
        m = re.search(pad, txt)
        d[cod] = m.group(1) if m else "-"
    m = re.search(r"HTTP sem politica\s+(.*)", txt)
    d["http_sem"] = m.group(1).strip() if m else "-"
    m = re.search(r"HTTP c/ politica.*?\)\s+(.*)", txt)
    d["http_com"] = m.group(1).strip() if m else "-"
    return d

b, t, k = le(arq_base), le(arq_tet), le(arq_ka)

def http_curto(s):
    m = re.search(r"([\d.]+\s*req/s)\s*\|\s*(p50=[\d.]+\s*ms)\s+(p95=[\d.]+\s*ms)", s)
    return f"{m.group(1)} ({m.group(2)}, {m.group(3)})" if m else s

linhas = [
    ("RSS do agente no no da carga",       "-",                t["rss_tet"],              k["rss_ka"]),
    ("CPU do agente no no (Parte 1)",      "-",                t["cpu_tet"],              k["cpu_ka"]),
    ("A)  open comum s/ politica",         b["A)"],            t["A)"],                   k["A)"]),
    ("B)  criar processo (/bin/true)",     b["B)"],            t["B)"],                   k["B)"]),
    ("C)  cat /etc/hostname s/ pol.",      b["C)"],            t["C)"],                   k["C)"]),
    ("A2) open permitido c/ pol. ativa",   "-",                t["A2)"],                  k["A2)"]),
    ("B2) open bloqueado c/ pol. ativa",   "-",                t["B2)"],                  k["B2)"]),
    ("C2) cat /etc/hostname c/ pol.",      "-",                t["C2)"],                  k["C2)"]),
    ("HTTP s/ politica",                   http_curto(b["http_sem"]), http_curto(t["http_sem"]), http_curto(k["http_sem"])),
    ("HTTP c/ politica ativa",             "-",                http_curto(t["http_com"]), http_curto(k["http_com"])),
]

print(f"Comparacao isolada (N={n_iter} iteracoes, N_HTTP={n_http} requisicoes, 1 agente por cluster)\n")
print(f"{'Metrica':<34} | {'Sem agente':<26} | {'So Tetragon (LSM)':<26} | {'So KubeArmor (Block)':<26}")
print("-" * 121)
for nome, vb, vt, vk in linhas:
    print(f"{nome:<34} | {vb:<26} | {vt:<26} | {vk:<26}")
PY

echo
verde "Arquivos gravados em:"
echo "  - $ARQ_BASE"
echo "  - $ARQ_TET"
echo "  - $ARQ_KA"
echo "  - $ARQ_RES"
echo
amarelo "Nota: o cluster ficou apenas com o KubeArmor instalado (da etapa 3/3)."
echo "Se quiser voltar ao modo de demonstracao com os dois agentes juntos, basta rodar: ./instalar.sh"
