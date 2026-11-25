#!/usr/bin/env bash
# Prepara a demo do Tetragon: remove politicas anteriores (inclusive a do KubeArmor) e espera os agentes.
. "$(dirname "$0")/lib.sh"
limpa_pol
echo "esperando os agentes do Tetragon..."
for i in $(seq 1 60); do
  esp=$(kubectl -n kube-system get ds tetragon -o jsonpath='{.status.desiredNumberScheduled}' 2>/dev/null)
  pro=$(kubectl -n kube-system get ds tetragon -o jsonpath='{.status.numberReady}' 2>/dev/null)
  [ "${esp:-0}" -ge 1 ] && [ "${pro:-0}" = "${esp:-0}" ] && break
  sleep 5
done
echo "PRONTO: agentes do Tetragon: ${pro:-0} de ${esp:-0}."
