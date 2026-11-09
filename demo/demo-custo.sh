#!/usr/bin/env bash
# Mostra de onde vem o custo dos agentes: criar processo (exec) x abrir arquivo (open).
# Roda 500 iteracoes de cada carga no pod "outro" e imprime o tempo. Compare rodando com e sem agentes
# (ex.: com o Tetragon e o KubeArmor ligados, e depois com so um deles).
. "$(dirname "$0")/lib.sh"
N=${1:-500}
limpa_pol
kubectl -n "$NS" exec outro -- /bin/true || { echo "falha ao executar no pod outro"; exit 1; }
TIMEFORMAT='%R'
carga() { # $1 rotulo ; $2 comando de uma iteracao
  local t
  t=$( { time kubectl -n "$NS" exec outro -- sh -c "i=0; while [ \$i -lt $N ]; do $2; i=\$((i+1)); done"; } 2>&1 | tail -1 )
  printf "  %-46s %8s s  (%s ms por iteracao)\n" "$1" "$t" "$(awk -v t="$t" -v n="$N" 'BEGIN{printf "%.1f", t*1000/n}')"
}
echo "Agentes ativos neste momento:"
echo "  Tetragon : $(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -c '^tetragon-[a-z0-9]\{5\} .*Running') pods"
echo "  KubeArmor: $(kubectl -n kubearmor get pods --no-headers 2>/dev/null | grep -c 'bpf-containerd.*Running') agentes"
echo
echo "$N iteracoes de cada carga:"
carga "A) so abrir um arquivo (sem criar processo)" 'read x < /etc/hostname'
carga "B) so criar um processo (/bin/true)" '/bin/true'
carga "C) criar processo e abrir arquivo (cat)" 'cat /etc/hostname >/dev/null'
echo
echo "Esperado (nos nossos testes): A fica igual com ou sem agentes; B e C dobram com Tetragon e KubeArmor;"
echo "o Falco nao atrasa B nem C. O custo dos agentes vem de criar processos, nao de abrir arquivos."
