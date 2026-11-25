NS=pagamentos
le_segredo() { # $1 = pod
  local out rc
  out=$(timeout 30 kubectl -n $NS exec "$1" -- cat /run/secrets/token 2>&1); rc=$?
  if echo "$out" | grep -q "token-api"; then echo "  pod $1: LEU o segredo      -> leitura permitida/vazou [$out]"
  else echo "  pod $1: NAO leu o segredo  -> BLOQUEADO            [exit=$rc: $(echo "$out" | head -1 | cut -c1-60)]"; fi
}
limpa_pol() { kubectl -n $NS delete tracingpolicynamespaced,kubearmorpolicy --all --ignore-not-found >/dev/null 2>&1; }
espera_acao() { # espera a politica valer: a leitura do "outro" passa a falhar (max 60 s)
  for i in $(seq 1 60); do
    timeout 20 kubectl -n $NS exec outro -- cat /run/secrets/token >/dev/null 2>&1 || return 0
    sleep 1
  done; return 1
}
espera_liberar() { # espera a limpeza valer: o pod "outro" volta a ler o segredo (max 30 s)
  for i in $(seq 1 30); do
    timeout 20 kubectl -n $NS exec outro -- cat /run/secrets/token 2>/dev/null | grep -q "token-api" && return 0
    sleep 1
  done; return 1
}
no_do_pod() { # retorna o no onde o pod ($1, padrao "outro") esta rodando
  kubectl -n "$NS" get pod "${1:-outro}" -o jsonpath='{.spec.nodeName}' 2>/dev/null
}
pod_tetragon_no() { # retorna o pod do Tetragon que roda no no $1
  kubectl -n kube-system get pods --field-selector "spec.nodeName=$1" -l app.kubernetes.io/name=tetragon -o jsonpath='{.items[0].metadata.name}' 2>/dev/null
}
pod_kubearmor_no() { # retorna o pod do agente KubeArmor que roda no no $1
  kubectl -n kubearmor get pods --field-selector "spec.nodeName=$1" -l kubearmor-app=kubearmor -o jsonpath='{.items[0].metadata.name}' 2>/dev/null
}
ticks_cpu_agente_no() { # $1 = no ; $2 = tetragon|ka -> centesimos de segundo de CPU (utime+stime de /proc/1/stat)
  local p
  if [ "$2" = "tetragon" ]; then
    p=$(pod_tetragon_no "$1"); [ -n "$p" ] || { echo 0; return; }
    kubectl -n kube-system exec "$p" -c tetragon -- awk '{print $14+$15}' /proc/1/stat 2>/dev/null || echo 0
  else
    p=$(pod_kubearmor_no "$1"); [ -n "$p" ] || { echo 0; return; }
    kubectl -n kubearmor exec "$p" -c kubearmor -- awk '{print $14+$15}' /proc/1/stat 2>/dev/null || echo 0
  fi
}
rss_mb_agente_no() { # $1 = no ; $2 = tetragon|ka -> RSS em MB lido de /proc/1/status (funciona em kind e cluster real)
  local p
  if [ "$2" = "tetragon" ]; then
    p=$(pod_tetragon_no "$1"); [ -n "$p" ] || { echo 0; return; }
    kubectl -n kube-system exec "$p" -c tetragon -- awk '/VmRSS:/ {printf "%.0f", $2/1024}' /proc/1/status 2>/dev/null || echo 0
  else
    p=$(pod_kubearmor_no "$1"); [ -n "$p" ] || { echo 0; return; }
    kubectl -n kubearmor exec "$p" -c kubearmor -- awk '/VmRSS:/ {printf "%.0f", $2/1024}' /proc/1/status 2>/dev/null || echo 0
  fi
}
