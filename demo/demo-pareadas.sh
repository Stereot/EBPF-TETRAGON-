#!/usr/bin/env bash
# Demonstra as politicas pareadas (KubeArmor Block x Tetragon LSM) sob as mesmas regras:
#   1) politica completa: arquivo (/run/secrets) + processo (/tmp/bin-proibido) + rede (TCP)
#   2) granularidade por binario no mesmo pod: /tmp/app/cat le o segredo, mas /bin/cat comum e bloqueado
# Uso: ./demo-pareadas.sh [ambos|ka|tetragon]
. "$(dirname "$0")/lib.sh"
DIR_POL="$(dirname "$0")/../policies/pareadas"
ALVO="${1:-ambos}"

limpa_ambiente() {
  limpa_pol
  kubectl -n "$NS" exec outro -- rm -rf /tmp/app /tmp/bin-proibido >/dev/null 2>&1 || true
  kubectl -n "$NS" exec api -- sh -c 'killall httpd 2>/dev/null || true; rm -rf /tmp/www' >/dev/null 2>&1 || true
}
trap limpa_ambiente EXIT

echo "Preparando binarios de teste no pod 'outro' e servidor HTTP no pod 'api'..."
limpa_pol
espera_liberar >/dev/null 2>&1 || true
# No BusyBox o nome do arquivo define o applet; /tmp/app/cat mantem o nome 'cat' num caminho proprio da aplicacao
kubectl -n "$NS" exec outro -- sh -c 'mkdir -p /tmp/app && cp -f /bin/cat /tmp/app/cat && cp -f /bin/true /tmp/bin-proibido'
kubectl -n "$NS" exec api -- sh -c 'killall httpd 2>/dev/null || true; mkdir -p /tmp/www && echo ok-api > /tmp/www/index.html && httpd -p 8080 -h /tmp/www'
IP_API=$(kubectl -n "$NS" get pod api -o jsonpath='{.status.podIP}')

testa_completa() { # $1 = nome ; $2 = yaml
  echo
  echo "== [$1] Politica completa (arquivo + processo + rede): $(basename "$2")"
  limpa_pol; espera_liberar >/dev/null
  kubectl apply -f "$2" >/dev/null
  if ! espera_acao; then
    echo "  ATENCAO: a politica $(basename "$2") nao ficou ativa a tempo."
    return 1
  fi
  sleep 3   # aguarda os demais ganchos LSM (processo e rede) terminarem de anexar no no
  echo "  1) Arquivo (/run/secrets/token):"
  echo -n "  "; le_segredo api
  echo -n "  "; le_segredo outro

  echo "  2) Processo (/tmp/bin-proibido vs /bin/true):"
  if timeout 15 kubectl -n "$NS" exec outro -- /tmp/bin-proibido >/dev/null 2>&1; then
    echo "    /tmp/bin-proibido -> VAZOU (executou)"
  else
    echo "    /tmp/bin-proibido -> BLOQUEADO"
  fi
  if timeout 15 kubectl -n "$NS" exec outro -- /bin/true >/dev/null 2>&1; then
    echo "    /bin/true         -> permitido (controle)"
  fi

  echo "  3) Rede TCP (pod outro -> http://$IP_API:8080):"
  if timeout 15 kubectl -n "$NS" exec outro -- wget -T 3 -qO- "http://$IP_API:8080/index.html" >/dev/null 2>&1; then
    echo "    wget TCP no pod outro -> VAZOU (conectou)"
  else
    echo "    wget TCP no pod outro -> BLOQUEADO"
  fi
  out_api=$(timeout 15 kubectl -n "$NS" exec api -- wget -T 3 -qO- "http://127.0.0.1:8080/index.html" 2>/dev/null || true)
  echo "    HTTP no proprio api   -> permitido [$out_api]"
}

testa_binario() { # $1 = nome ; $2 = yaml
  echo
  echo "== [$1] Regra por binario no mesmo pod 'outro': $(basename "$2")"
  limpa_pol; espera_liberar >/dev/null
  kubectl apply -f "$2" >/dev/null
  if ! espera_acao; then
    echo "  ATENCAO: a politica $(basename "$2") nao ficou ativa a tempo."
    return 1
  fi
  if timeout 15 kubectl -n "$NS" exec outro -- /bin/cat /run/secrets/token 2>/dev/null | grep -q "token-api"; then
    echo "  cat comum (/bin/cat)                 -> VAZOU"
  else
    echo "  cat comum (/bin/cat)                 -> BLOQUEADO"
  fi
  out_aut=$(timeout 15 kubectl -n "$NS" exec outro -- /tmp/app/cat /run/secrets/token 2>&1 || true)
  if echo "$out_aut" | grep -q "token-api"; then
    echo "  binario da app (/tmp/app/cat)        -> PERMITIDO [$out_aut]"
  else
    echo "  binario da app (/tmp/app/cat)        -> BLOQUEADO [$out_aut]"
  fi
}

ka_ativos=$(kubectl -n kubearmor get pods --no-headers 2>/dev/null | grep -c 'bpf-containerd.*Running' || true)
tet_ativos=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -c '^tetragon-[a-z0-9]\{5\} .*Running' || true)

if [ "$ALVO" = "ambos" ] || [ "$ALVO" = "ka" ]; then
  if [ "${ka_ativos:-0}" -ge 1 ]; then
    testa_completa "KubeArmor" "$DIR_POL/ka-completa.yaml"
    testa_binario  "KubeArmor" "$DIR_POL/ka-arquivo-binario.yaml"
  else
    echo "KubeArmor sem agentes ativos; pulando bloco KubeArmor."
  fi
fi

if [ "$ALVO" = "ambos" ] || [ "$ALVO" = "tetragon" ]; then
  if [ "${tet_ativos:-0}" -ge 1 ]; then
    testa_completa "Tetragon LSM" "$DIR_POL/tet-completa.yaml"
    testa_binario  "Tetragon LSM" "$DIR_POL/tet-arquivo-binario.yaml"
  else
    echo "Tetragon sem agentes ativos; pulando bloco Tetragon."
  fi
fi

limpa_pol
espera_liberar >/dev/null 2>&1 || true
echo
echo "== Resumo da demonstracao pareada =="
[ "${ka_ativos:-0}" -ge 1 ]  && ( [ "$ALVO" = "ambos" ] || [ "$ALVO" = "ka" ] )       && echo "  - KubeArmor    (ka-completa + ka-arquivo-binario)  : TESTADO (role para cima para ver o bloco 1)"
[ "${tet_ativos:-0}" -ge 1 ] && ( [ "$ALVO" = "ambos" ] || [ "$ALVO" = "tetragon" ] ) && echo "  - Tetragon LSM (tet-completa + tet-arquivo-binario): TESTADO (bloco 2 acima)"
