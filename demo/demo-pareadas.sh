#!/usr/bin/env bash
# Demonstra as politicas pareadas (KubeArmor Block x Tetragon LSM) sob as mesmas regras:
#   1) politica completa: arquivo (/run/secrets) + processo (/tmp/proibido/true, /bin/wget) + rede (TCP)
#   2) lista de permitidos por binario no mesmo pod: so /tmp/app/cat le o segredo; cat, head, grep e sh sao negados
# Antes de aplicar qualquer politica, o script confere que tudo funciona SEM politica (controle);
# so assim um "BLOQUEADO" depois prova que foi a politica.
# Uso: ./demo-pareadas.sh [ambos|ka|tetragon]
. "$(dirname "$0")/lib.sh"
DIR_POL="$(dirname "$0")/../policies/pareadas"
ALVO="${1:-ambos}"

limpa_ambiente() {
  limpa_pol
  kubectl -n "$NS" exec api -- sh -c 'killall httpd 2>/dev/null || true' >/dev/null 2>&1 || true
}
trap limpa_ambiente EXIT

roda() { # $@ = comando no pod outro; imprime "rc|primeira linha da saida"
  local out rc
  out=$(timeout 20 kubectl -n "$NS" exec outro -- "$@" 2>&1); rc=$?
  echo "$rc|$(echo "$out" | head -1 | cut -c1-60)"
}
linha() { # $1 rotulo ; $2 "rc|saida" ; $3 texto se rc=0 ; $4 texto se rc!=0
  local rc="${2%%|*}" out="${2#*|}"
  if [ "$rc" = 0 ]; then printf "    %-36s -> %s\n" "$1" "$3"
  else printf "    %-36s -> %s  [rc=%s: %s]\n" "$1" "$4" "$rc" "$out"; fi
}
TUDO_OK=1
confere() { # $1 rotulo ; $2 "rc|saida" ; $3 0 = deve passar, 1 = deve falhar
  local rc="${2%%|*}"
  if { [ "$3" = 0 ] && [ "$rc" != 0 ]; } || { [ "$3" = 1 ] && [ "$rc" = 0 ]; }; then
    echo "    ATENCAO: resultado inesperado em '$1'"; TUDO_OK=0
  fi
}

echo "Preparando binarios de teste no pod 'outro' e servidor HTTP no pod 'api'..."
limpa_pol
espera_liberar >/dev/null 2>&1 || true
# No busybox o NOME do arquivo escolhe o applet: /tmp/app/cat age como cat e /tmp/proibido/true como true.
kubectl -n "$NS" exec outro -- sh -c 'mkdir -p /tmp/app /tmp/proibido && cp -f /bin/busybox /tmp/app/cat && cp -f /bin/busybox /tmp/proibido/true'
kubectl -n "$NS" exec api -- sh -c 'killall httpd 2>/dev/null || true; mkdir -p /tmp/www && echo ok-api > /tmp/www/index.html && httpd -p 8080 -h /tmp/www'
IP_API=$(kubectl -n "$NS" get pod api -o jsonpath='{.status.podIP}')
URL="http://$IP_API:8080/index.html"

echo
echo "== Controle SEM politica (tudo deve funcionar)"
r=$(roda /tmp/proibido/true);                linha "/tmp/proibido/true" "$r" "executou" "FALHOU"; confere "controle /tmp/proibido/true" "$r" 0
r=$(roda /bin/wget -T 3 -qO- "$URL");        linha "/bin/wget" "$r" "executou e conectou" "FALHOU"; confere "controle /bin/wget" "$r" 0
r=$(roda busybox wget -T 3 -qO- "$URL");     linha "rede TCP (busybox wget)" "$r" "conectou" "FALHOU"; confere "controle rede" "$r" 0
r=$(roda head -1 /run/secrets/token);        linha "head do segredo" "$r" "leu" "FALHOU"; confere "controle head" "$r" 0

testa_completa() { # $1 = nome ; $2 = yaml
  echo
  echo "== [$1] Politica completa (arquivo + processo + rede): $(basename "$2")"
  limpa_pol; espera_liberar >/dev/null
  kubectl apply -f "$2" >/dev/null
  if ! espera_acao; then
    echo "  ATENCAO: a politica $(basename "$2") nao ficou ativa a tempo."
    TUDO_OK=0; return 1
  fi
  sleep 3   # aguarda os demais ganchos LSM (processo e rede) terminarem de anexar no no
  echo "  1) Arquivo (/run/secrets/token):"
  echo -n "  "; le_segredo api
  echo -n "  "; le_segredo outro
  echo "  2) Processo:"
  r=$(roda /tmp/proibido/true);              linha "/tmp/proibido/true" "$r" "VAZOU (executou)" "BLOQUEADO"; confere "/tmp/proibido/true" "$r" 1
  r=$(roda /bin/wget -T 3 -qO- "$URL");      linha "/bin/wget" "$r" "VAZOU (executou)" "BLOQUEADO"; confere "/bin/wget" "$r" 1
  r=$(roda /bin/true);                       linha "/bin/true (controle)" "$r" "permitido" "FALHOU"; confere "/bin/true" "$r" 0
  # wget chamado pelo /bin/busybox: o caminho executado e /bin/busybox, entao so a regra de REDE pode barrar.
  echo "  3) Rede TCP (pod outro -> $URL):"
  r=$(roda busybox wget -T 3 -qO- "$URL");   linha "busybox wget" "$r" "VAZOU (conectou)" "BLOQUEADO"; confere "rede" "$r" 1
  out_api=$(timeout 15 kubectl -n "$NS" exec api -- wget -T 3 -qO- "http://127.0.0.1:8080/index.html" 2>/dev/null || true)
  echo "    HTTP no proprio api                  -> [${out_api:-FALHOU}]"
}

testa_binario() { # $1 = nome ; $2 = yaml
  echo
  echo "== [$1] Lista de permitidos por binario no mesmo pod 'outro': $(basename "$2")"
  limpa_pol; espera_liberar >/dev/null
  kubectl apply -f "$2" >/dev/null
  if ! espera_acao; then
    echo "  ATENCAO: a politica $(basename "$2") nao ficou ativa a tempo."
    TUDO_OK=0; return 1
  fi
  sleep 2
  r=$(roda cat /run/secrets/token);          linha "cat" "$r" "VAZOU" "BLOQUEADO"; confere "cat" "$r" 1
  r=$(roda head -1 /run/secrets/token);      linha "head" "$r" "VAZOU" "BLOQUEADO"; confere "head" "$r" 1
  r=$(roda grep . /run/secrets/token);       linha "grep" "$r" "VAZOU" "BLOQUEADO"; confere "grep" "$r" 1
  r=$(roda sh -c 'read x < /run/secrets/token && echo "$x"')
                                             linha "sh (read < arquivo)" "$r" "VAZOU" "BLOQUEADO"; confere "sh" "$r" 1
  r=$(roda /tmp/app/cat /run/secrets/token); linha "binario da app (/tmp/app/cat)" "$r" "PERMITIDO [${r#*|}]" "BLOQUEADO"; confere "/tmp/app/cat" "$r" 0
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
if [ "$TUDO_OK" = 1 ]; then
  echo "== Resumo: tudo como esperado (o controle passou sem politica e as politicas bloquearam)."
else
  echo "== Resumo: houve resultado inesperado (procure ATENCAO acima)."
fi
echo "   Lembrete: o bloqueio de processo e por CAMINHO; 'busybox wget' passa pela regra de processo"
echo "   (por isso ele foi usado no teste de rede)."
