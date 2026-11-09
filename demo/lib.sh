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
