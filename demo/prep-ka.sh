#!/usr/bin/env bash
# Prepara a demo do KubeArmor (1 a 3 min): espera os agentes e aplica a politica Block no pod "outro".
. "$(dirname "$0")/lib.sh"
echo "esperando os agentes do KubeArmor..."
for i in $(seq 1 60); do
  esp=$(kubectl -n kubearmor get ds -o jsonpath='{.items[0].status.desiredNumberScheduled}' 2>/dev/null)
  pro=$(kubectl -n kubearmor get ds -o jsonpath='{.items[0].status.numberReady}' 2>/dev/null)
  [ "${esp:-0}" -ge 1 ] && [ "${pro:-0}" = "${esp:-0}" ] && break
  sleep 5
done
echo "agentes KubeArmor prontos: ${pro:-0} de ${esp:-0}"
limpa_pol; sleep 3
kubectl apply -f "$(dirname "$0")/../policies/kubearmor-block.yaml" >/dev/null
echo "esperando a politica valer..."
espera_acao && echo "PRONTO: politica Block ativa." || echo "ATENCAO: a politica nao ficou ativa (veja o README, secao Problemas)."
