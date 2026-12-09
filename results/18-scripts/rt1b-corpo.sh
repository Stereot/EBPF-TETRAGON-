# r1: retestes funcionais do fingerprint em VM limpa.
#  S  symlink / link fisico x lista por caminho        F  dois ataques novos contra o congelar v3
#  O  o que o gancho path_rename enxerga               V4 congelar v4 e bateria completa
#  G  eventos por negacao (metricas + exportacao)
OVR='      matchActions:
      - action: Override
        argError: -1'
hk() { # $1 gancho ; $2 indice ; $3 operador ; $4 valor  (argumento do tipo path)
echo "  - hook: \"$1\"
    args:
    - index: $2
      type: \"path\"
    selectors:
    - matchArgs:
      - index: $2
        operator: \"$3\"
        values:
        - \"$4\"
$OVR"; }
V_ESCRITA='  lsmhooks:
  - hook: "file_permission"
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app/"
      - index: 1
        operator: "Mask"
        values:
        - "2"
'"$OVR"'
  - hook: "file_truncate"
    args:
    - index: 0
      type: "file"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app/"
'"$OVR"'
  - hook: "mmap_file"
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "uint64"
    - index: 3
      type: "uint64"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app/"
      - index: 1
        operator: "Mask"
        values:
        - "2"
      - index: 3
        operator: "Mask"
        values:
        - "1"
'"$OVR"
REN_V3='  - hook: "path_rename"
    args:
    - index: 0
      type: "path"
    - index: 2
      type: "path"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app"
'"$OVR"'
    - matchArgs:
      - index: 2
        operator: "Prefix"
        values:
        - "/app"
'"$OVR"'
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/"
'"$OVR"
REN_V4='  - hook: "path_rename"
    args:
    - index: 0
      type: "path"
    - index: 2
      type: "path"
    selectors:
    - matchArgs:
      - index: 0
        operator: "NotPrefix"
        values:
        - "/tmp"
'"$OVR"'
    - matchArgs:
      - index: 2
        operator: "NotPrefix"
        values:
        - "/tmp"
'"$OVR"
REN_V4B='  - hook: "path_rename"
    args:
    - index: 0
      type: "path"
    selectors:
    -
'"$OVR"
LINK_V4='  - hook: "path_link"
    args:
    - index: 1
      type: "path"
    selectors:
    -
'"$OVR"
RESTO="$(hk path_unlink 0 Prefix /app)
$(hk path_mknod 0 Prefix /app)
$(hk path_symlink 0 Prefix /app)"
V3_BODY="$V_ESCRITA
$REN_V3
$(hk path_link 1 Prefix /app)
$RESTO"
V4_BODY="$V_ESCRITA
$REN_V4
$LINK_V4
$RESTO"
V4B_BODY="$V_ESCRITA
$REN_V4B
$LINK_V4
$RESTO"


step "r1b preparo"
mata_tetra; limpa; [ -x leitor ] || compila; orfaos

step "F: dois ataques novos contra o congelar v3 (repetido: agora so testa com a politica enabled)"
novo_pod; pol_a; ativa; pol congelar-app-v3 "$V3_BODY"; pol_ok congelar-app-v3; plist
echo "  F0 app:"; x "/app/leitor"
echo "  F0b a politica esta valendo? (append deve ser negado):"; x "echo lixo >> /app/leitor; sha256sum /app/leitor | cut -c1-16"
echo "  F2 link fisico para FORA de /app e escrita pelo outro nome:"
x "ln /app/leitor /tmp/hl; cat /tmp/ladrao > /tmp/hl; /app/leitor"
x "sha256sum /app/leitor | cut -c1-16"
limpa; sleep 5; novo_pod; pol_a; ativa; pol congelar-app-v3 "$V3_BODY"; pol_ok congelar-app-v3
echo "  F0b a politica esta valendo? (append deve ser negado):"; x "echo lixo >> /app/leitor; sha256sum /app/leitor | cut -c1-16"
echo "  F1 renomear /app e mover um diretorio pronto para o lugar:"
x "mv /app /app-velho; mkdir /tmp/x; cp /tmp/ladrao /tmp/x/leitor; mv /tmp/x /app; /app/leitor"
x "ls / | tr '\n' ' '"

step "V4: congelar v4 = v3 + rename so dentro de /tmp + nenhum link fisico no pod"
limpa; sleep 5; novo_pod; pol_a; ativa; pol congelar-app-v4 "$V4_BODY"; VN=congelar-app-v4
if ! pol_ok congelar-app-v4; then
  kubectl -n kube-system logs $TP -c tetragon --since=150s 2>/dev/null | grep -i 'congelar-app-v4' | grep -iv 'level=info' | tail -2 | cut -c1-320 | sed 's/^/    /'
  echo "  v4 nao carregou; usando v4b (bloqueia TODO rename no pod)"
  kubectl -n $NS delete tracingpolicynamespaced congelar-app-v4 >/dev/null; sleep 5
  pol congelar-app-v4b "$V4B_BODY"; VN=congelar-app-v4b; pol_ok congelar-app-v4b
fi
kubectl -n $NS get tracingpolicynamespaced $VN -o yaml > $W/v4-aplicada.yaml 2>/dev/null
plist
echo "  V1 app:";                         x "/app/leitor"
echo "  V2 cp:";                          x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  V3 mv para dentro:";              x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
echo "  V4 mv para fora:";                x "mv /app/leitor /tmp/fora; ls /app; /app/leitor"
echo "  V5 append:";                      x "echo lixo >> /app/leitor; /app/leitor"
echo "  V6 dd por cima:";                 x "dd if=/tmp/ladrao of=/app/leitor conv=notrunc 2>&1 | tail -1; /app/leitor"
echo "  V7 mmap:";                        x "/tmp/trocammap /tmp/ladrao /app/leitor; /app/leitor"
echo "  V8 link fisico para fora + escrita:"; x "ln /app/leitor /tmp/hl; cat /tmp/ladrao > /tmp/hl; /app/leitor"
echo "  V9 renomear o diretorio /app:";   x "mv /app /app-velho; ls / | tr '\n' ' '; /app/leitor"
echo "  V10 mover diretorio pronto para /app:"; x "mkdir /tmp/x; cp /tmp/ladrao /tmp/x/leitor; mv /tmp/x /app; ls /app | tr '\n' ' '; /app/leitor"
echo "  V11 symlink no caminho permitido:"; x "ln -sf /tmp/ladrao /app/leitor; /app/leitor"
echo "  V12 rename dentro de /tmp continua funcionando:"; x "touch /tmp/a; mv /tmp/a /tmp/b; ls /tmp/b"
echo "  V13 outro programa:";             x "/tmp/ladrao"
echo "  V14 truncar ao abrir:";           x ": > /app/leitor; /app/leitor"
echo "  V15 criar arquivo novo em /app:"; x "touch /app/novo; ls /app | tr '\n' ' '"
echo "  estado final:";                   x "ls / | tr '\n' ' '; sha256sum /app/leitor | cut -c1-16"

step "G2: a rajada de eventos de UMA negacao (duracao) e o mesmo teste com um unico agente Tetragon no kernel"
ML='tetragon_events_total\{.*PROCESS_LSM'
rajada() { # $1 rotulo
  sleep 12; msnap m0; T0=$(agora); sleep 1
  kubectl -n $NS exec app -- cat /run/secrets/token 2>&1 | head -1 | sed 's/^/    /'
  sleep 12; msnap m1
  exporta $T0 | jq -r 'select(.process_lsm != null) | select(.process_lsm.process.pod.namespace=="fp") | [.process_lsm.process.pid, .time] | @tsv' > rj.tsv
  est=$(awk -F'\t' '{split($2,a,"T"); split(a[2],h,":"); t=h[1]*3600+h[2]*60+h[3]+0; n[$1]++; if (!($1 in mn) || t<mn[$1]) mn[$1]=t; if (t>mx[$1]) mx[$1]=t} END{for (p in n) printf "pid %s: %d eventos em %.3f s; ", p, n[p], mx[p]-mn[p]}' rj.tsv)
  echo "RESG2|$1|ev_LSM(metrica)=$(mdelta m0 m1 "$ML")|msg_op=$(mdelta m0 m1 'tetragon_msg_op_total')|ringbuf_recebidos=$(mdelta m0 m1 'tetragon_observer_ringbuf_events_received_total')|exportacao: $est| horarios distintos=$(cut -f2 rj.tsv | sort -u | wc -l) de $(wc -l < rj.tsv)"
}
limpa; sleep 6; novo_pod
pol g-lsm "$LSM_OPEN
$SEL_SEGREDO
$OVR"; pol_ok g-lsm; ativa
echo "  agentes Tetragon no kernel: $(pgrep -x tetragon | wc -l)"
rajada "3-agentes|1"; rajada "3-agentes|2"
echo "  deixando so o agente do no $NODE (os outros dois sao desligados por nodeSelector)..."
kubectl -n kube-system patch ds tetragon -p "{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"kubernetes.io/hostname\":\"$NODE\"}}}}}" >/dev/null
for i in $(seq 1 40); do sleep 5; n=$(pgrep -x tetragon | wc -l); r=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} .*2/2 +Running'); [ "$n" -eq 1 ] && [ "$r" -eq 1 ] && break; done
sleep 20; agente_do_pod $NS app; TPODS=$TP
echo "  agentes Tetragon no kernel: $(pgrep -x tetragon | wc -l) (pod $TP)"; pol_ok g-lsm; ativa
rajada "1-agente|1"; rajada "1-agente|2"
plist
echo "  religando os tres agentes..."
kubectl -n kube-system patch ds tetragon -p '{"spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/hostname":null}}}}}' >/dev/null
for i in $(seq 1 40); do sleep 5; r=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} .*2/2 +Running'); [ "$r" -ge 3 ] && [ "$(pgrep -x tetragon | wc -l)" -eq 3 ] && break; done
limpa; orfaos
step "FIM r1b"
