#!/usr/bin/env bash
# Mede o custo dos agentes em tres partes:
#   1) sem politica: abrir arquivo (open) x criar processo (exec), isolando CPU/RSS apenas no no do pod "outro"
#   2) com politica equivalente ativa (ka-completa e/ou tet-completa): custo no open permitido, no open bloqueado e no cat
#   3) servico HTTP continuo (sem exec por requisicao): vazao (req/s) e latencia p50 / p95 / p99
# Uso: ./demo-custo.sh [N_ITER=500] [N_HTTP=200]   (opcional: AGENTE=tetragon ou AGENTE=ka)
. "$(dirname "$0")/lib.sh"
DIR_POL="$(dirname "$0")/../policies"
N=${1:-500}
N_HTTP=${2:-200}

limpa_tudo() {
  limpa_pol
  kubectl -n "$NS" exec outro -- sh -c 'killall httpd 2>/dev/null || true; rm -rf /tmp/www' >/dev/null 2>&1 || true
}
trap limpa_tudo EXIT

limpa_pol
espera_liberar >/dev/null 2>&1 || true
kubectl -n "$NS" exec outro -- /bin/true || { echo "falha ao executar no pod outro"; exit 1; }

NO=$(no_do_pod outro)
TIMEFORMAT='%R'

carga() { # $1 rotulo ; $2 comando de uma iteracao
  local t
  t=$( { time kubectl -n "$NS" exec outro -- sh -c "i=0; while [ \$i -lt $N ]; do $2; i=\$((i+1)); done"; } 2>&1 | tail -1 )
  printf "  %-50s %8s s  (%s ms/iter)\n" "$1" "$t" "$(awk -v t="$t" -v n="$N" 'BEGIN{printf "%.1f", t*1000/n}')"
}

roda_no_docker() { # executa comando no container do no kind mesmo se a sessao ainda nao recarregou o grupo docker
  if docker info >/dev/null 2>&1; then
    docker exec "$NO" sh -c "$1"
  else
    sg docker -c "docker exec $NO sh -c $(printf '%q' "$1")"
  fi
}

mede_http() { # $1 rotulo -> roda N_HTTP requisicoes contra httpd no pod outro e calcula req/s, p50, p95, p99
  local ip arq cmd_curl
  ip=$(kubectl -n "$NS" get pod outro -o jsonpath='{.status.podIP}')
  arq=/tmp/latencias-http-$$.txt
  rm -f "$arq"
  cmd_curl="LC_ALL=C; i=0; while [ \$i -lt $N_HTTP ]; do curl -fsS -o /dev/null -w '%{time_total}\n' http://$ip:8080/index.html; i=\$((i+1)); done"
  if curl -fsS --max-time 2 "http://$ip:8080/index.html" >/dev/null 2>&1; then
    sh -c "$cmd_curl" > "$arq"
  elif command -v docker >/dev/null 2>&1 && roda_no_docker "curl -fsS --max-time 2 http://$ip:8080/index.html >/dev/null" 2>/dev/null; then
    roda_no_docker "$cmd_curl" > "$arq"
  else
    local t_tot
    t_tot=$( { time kubectl -n "$NS" exec api -- sh -c "i=0; while [ \$i -lt $N_HTTP ]; do wget -qO /dev/null http://$ip:8080/index.html; i=\$((i+1)); done"; } 2>&1 | tail -1 )
    printf "  %-50s total=%ss  (%s req/s)\n" "$1" "$t_tot" "$(awk -v t="$t_tot" -v n="$N_HTTP" 'BEGIN{printf "%.1f", (t>0 ? n/t : 0)}')"
    return 0
  fi
  sort -n "$arq" | awk -v rot="$1" '
    { a[++n] = $1 * 1000; soma += $1 }
    END {
      if (n == 0) { printf "  %-50s falha na coleta HTTP\n", rot; exit }
      i50 = int(n * 0.50); if (i50 < 1) i50 = 1
      i95 = int(n * 0.95); if (i95 < 1) i95 = 1
      i99 = int(n * 0.99); if (i99 < 1) i99 = 1
      rps = (soma > 0) ? n / soma : 0
      printf "  %-50s %6.1f req/s | p50=%.2f ms  p95=%.2f ms  p99=%.2f ms\n", rot, rps, a[i50], a[i95], a[i99]
    }'
  rm -f "$arq"
}

mede_bloco_politica() { # $1 = ka|tetragon
  local pol_comp nome_pol
  if [ "$1" = "ka" ]; then
    pol_comp="$DIR_POL/pareadas/ka-completa.yaml"
    nome_pol="KubeArmor (ka-completa.yaml)"
  else
    pol_comp="$DIR_POL/pareadas/tet-completa.yaml"
    nome_pol="Tetragon LSM (tet-completa.yaml)"
  fi
  echo "== Parte 2 ($1): Com politica completa ativa — $nome_pol =="
  limpa_pol; espera_liberar >/dev/null 2>&1 || true
  kubectl apply -f "$pol_comp" >/dev/null
  if espera_acao; then
    sleep 2
    carga "A2) abrir arquivo permitido c/ politica (sem exec)" 'read x < /etc/hostname'
    carga "B2) abrir segredo bloqueado c/ politica (sem exec)" '{ read x < /run/secrets/token; } 2>/dev/null || true'
    carga "C2) criar processo + abrir arquivo c/ politica" 'cat /etc/hostname >/dev/null'
  else
    echo "  ATENCAO: politica nao ficou ativa a tempo; pulando Parte 2 ($1)."
  fi
  limpa_pol; espera_liberar >/dev/null 2>&1 || true
  echo
}

mede_http_politica() { # $1 = ka|tetragon
  local p1 p2
  if [ "$1" = "ka" ]; then
    p1="$DIR_POL/kubearmor-block.yaml"; p2="$DIR_POL/pareadas/ka-processo.yaml"
  else
    p1="$DIR_POL/tetragon-lsm.yaml"; p2="$DIR_POL/pareadas/tet-processo.yaml"
  fi
  limpa_pol; espera_liberar >/dev/null 2>&1 || true
  kubectl apply -f "$p1" -f "$p2" >/dev/null
  if espera_acao; then
    sleep 1
    mede_http "HTTP c/ politica de arquivo + processo ($1)"
  fi
  limpa_pol; espera_liberar >/dev/null 2>&1 || true
}

tet_pods=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -c '^tetragon-[a-z0-9]\{5\} .*Running' || true)
ka_pods=$(kubectl -n kubearmor get pods --no-headers 2>/dev/null | grep -c 'bpf-containerd.*Running' || true)

echo "Contexto da medicao:"
echo "  No do pod 'outro' : ${NO:-desconhecido}  (CPU e RSS abaixo medidos SOMENTE neste no)"
echo "  Tetragon ativo    : $tet_pods pod(s) no cluster | RSS neste no: $(rss_mb_agente_no "$NO" tetragon) MB"
echo "  KubeArmor ativo   : $ka_pods agente(s) no cluster | RSS neste no: $(rss_mb_agente_no "$NO" ka) MB"
echo

echo "== Parte 1: Sem politica ativa ($N iteracoes no pod 'outro') =="
t0=$(python3 -c 'import time; print(time.time())')
tet_c0=$(ticks_cpu_agente_no "$NO" tetragon)
ka_c0=$(ticks_cpu_agente_no "$NO" ka)

carga "A) so abrir arquivo comum (read < /etc/hostname)" 'read x < /etc/hostname'
carga "B) so criar processo (/bin/true)" '/bin/true'
carga "C) criar processo e abrir arquivo (cat)" 'cat /etc/hostname >/dev/null'

t1=$(python3 -c 'import time; print(time.time())')
tet_c1=$(ticks_cpu_agente_no "$NO" tetragon)
ka_c1=$(ticks_cpu_agente_no "$NO" ka)
awk -v no="$NO" -v t0="$t0" -v t1="$t1" -v tc0="$tet_c0" -v tc1="$tet_c1" -v kc0="$ka_c0" -v kc1="$ka_c1" '
  BEGIN {
    dt = t1 - t0; if (dt <= 0) dt = 1
    tp = ((tc1 - tc0) / 100.0) * 100.0 / dt
    kp = ((kc1 - kc0) / 100.0) * 100.0 / dt
    printf "  CPU dos agentes no no \x27%s\x27 durante a Parte 1 (%.1fs): Tetragon ~%.1f%% | KubeArmor ~%.1f%%\n", no, dt, tp, kp
  }'
echo

# Define lista de agentes a testar: se AGENTE nao foi fixado, testa todos os que estiverem ativos!
LISTA_AG=()
if [ "${AGENTE:-}" = "ka" ]; then
  LISTA_AG=("ka")
elif [ "${AGENTE:-}" = "tetragon" ]; then
  LISTA_AG=("tetragon")
else
  [ "${ka_pods:-0}" -ge 1 ]  && LISTA_AG+=("ka")
  [ "${tet_pods:-0}" -ge 1 ] && LISTA_AG+=("tetragon")
fi

for ag in "${LISTA_AG[@]}"; do
  mede_bloco_politica "$ag"
done

echo "== Parte 3: Carga HTTP continua ($N_HTTP requisicoes ao pod 'outro', sem criar processo por requisicao) =="
kubectl -n "$NS" exec outro -- sh -c 'killall httpd 2>/dev/null || true; mkdir -p /tmp/www && echo resposta-ok > /tmp/www/index.html && httpd -p 8080 -h /tmp/www'
sleep 1
mede_http "HTTP sem politica"
for ag in "${LISTA_AG[@]}"; do
  mede_http_politica "$ag"
done
