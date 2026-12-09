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

step "r1 preparo (VM reiniciada; sem leitores orfaos)"
mata_tetra; limpa; kubectl -n pagamentos delete tracingpolicynamespaced,kubearmorpolicy --all >/dev/null 2>&1
compila; novo_pod; echo "  pod no no $NODE, agente $TP"; orfaos
x "/app/leitor"; x "/tmp/ladrao"

step "S: symlink, link fisico e caminho relativo x lista por caminho (politica A + coleta de hash)"
pol_a; ativa; pol_hash true; pol_ok hash-de-quem-executa; pol_ok so-o-app-le-o-segredo
T0=$(agora)
echo "  S0 app legitimo:";                                              x "/app/leitor"
echo "  S1 caminho relativo:";                                          x "cd /app; ./leitor"
echo "  S2 atalho em OUTRO caminho apontando para o binario permitido:"; x "ln -s /app/leitor /tmp/atalho-ok; /tmp/atalho-ok"
echo "  S3 link fisico do binario permitido em outro caminho:";         x "ln /app/leitor /tmp/leitor-hl; /tmp/leitor-hl"
echo "  S4 outro programa:";                                            x "/tmp/ladrao"
echo "  S5 o caminho permitido vira um symlink para o binario do atacante:"
x "ln -sf /tmp/ladrao /app/leitor; ls -l /app/leitor | cut -c40-95; /app/leitor"
sleep 6
echo "  o que o Tetragon registrou em cada exec (vezes | caminho no evento | hash):"
exporta $T0 | jq -r 'select(.process_lsm != null) | .process_lsm | select(.function_name=="bprm_check_security") | select(.process.pod.namespace=="fp") | [(.args[0].linux_binprm_arg.path // "?"), (.ima_hash // "sem-hash")[0:23]] | @tsv' | grep -E 'leitor|atalho|ladrao' | sort | uniq -c | sed 's/^/      /'
echo "  campo process.binary dos mesmos processos (exec):"
exporta $T0 | jq -r 'select(.process_exec != null) | .process_exec.process | select(.pod.namespace=="fp") | .binary' | grep -E 'leitor|atalho|ladrao' | sort | uniq -c | sed 's/^/      /'

step "F: dois ataques novos contra a politica de congelar v3 (a de 07/12)"
limpa; sleep 5; novo_pod; pol_a; ativa; pol congelar-app-v3 "$V3_BODY"; pol_ok congelar-app-v3
echo "  F0 app:"; x "/app/leitor"
echo "  F2 link fisico para FORA de /app e escrita pelo outro nome:"
x "ln /app/leitor /tmp/hl; cat /tmp/ladrao > /tmp/hl; /app/leitor"
x "sha256sum /app/leitor | cut -c1-16; ls -li /app/leitor /tmp/hl | cut -c1-70"
limpa; sleep 5; novo_pod; pol_a; ativa; pol congelar-app-v3 "$V3_BODY"; pol_ok congelar-app-v3
echo "  F1 renomear /app e mover um diretorio pronto para o lugar:"
x "mv /app /app-velho; mkdir /tmp/x; cp /tmp/ladrao /tmp/x/leitor; mv /tmp/x /app; /app/leitor"
x "ls / | tr '\n' ' '"

step "O: o que o gancho path_rename enxerga (por que 'Equal /' nao casou em 07/12)"
limpa; sleep 5; novo_pod
pol ver-rename '  lsmhooks:
  - hook: "path_rename"
    args:
    - index: 0
      type: "path"
    - index: 2
      type: "path"
    selectors:
    - matchActions:
      - action: Post'
pol_ok ver-rename; T0=$(agora)
x "mv /app /app-x; mv /app-x /app; touch /tmp/a; mv /tmp/a /tmp/b; mkdir /tmp/d; mv /tmp/d /app2; ls / | tr '\n' ' '"
sleep 6
exporta $T0 | jq -c 'select(.process_lsm != null) | .process_lsm | select(.function_name=="path_rename") | select(.process.pod.namespace=="fp") | [.process.arguments, .args]' | sort | uniq -c | cut -c1-280 | sed 's/^/      /'

step "V4: congelar v4 = v3 + rename so dentro de /tmp + nenhum link fisico no pod"
limpa; sleep 5; novo_pod; pol_a; ativa; pol congelar-app-v4 "$V4_BODY"; VN=congelar-app-v4
if ! pol_ok congelar-app-v4; then
  kubectl -n kube-system logs $TP -c tetragon --since=90s 2>/dev/null | grep -i 'congelar-app-v4' | tail -2 | cut -c1-320 | sed 's/^/    /'
  echo "  v4 nao carregou; usando v4b (bloqueia TODO rename no pod)"
  kubectl -n $NS delete tracingpolicynamespaced congelar-app-v4 >/dev/null; sleep 5
  pol congelar-app-v4b "$V4B_BODY"; VN=congelar-app-v4b
  if ! pol_ok congelar-app-v4b; then kubectl -n kube-system logs $TP -c tetragon --since=90s 2>/dev/null | grep -i 'congelar-app-v4b' | tail -2 | cut -c1-320 | sed 's/^/    /'; fi
fi
kubectl -n $NS get tracingpolicynamespaced $VN -o yaml > $W/v4-aplicada.yaml 2>/dev/null
plist
echo "  V1 app:";                         x "/app/leitor"
echo "  V2 cp:";                          x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  V3 mv para dentro:";              x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
echo "  V4 mv para fora:";                x "mv /app/leitor /tmp/fora; ls /app"
echo "  V5 append:";                      x "echo lixo >> /app/leitor; /app/leitor"
echo "  V6 dd por cima:";                 x "dd if=/tmp/ladrao of=/app/leitor conv=notrunc 2>&1 | tail -1; /app/leitor"
echo "  V7 mmap:";                        x "/tmp/trocammap /tmp/ladrao /app/leitor; /app/leitor"
echo "  V8 link fisico para fora + escrita:"; x "ln /app/leitor /tmp/hl; cat /tmp/ladrao > /tmp/hl; /app/leitor"
echo "  V9 renomear o diretorio /app:";   x "mv /app /app-velho; ls / | tr '\n' ' '; /app/leitor"
echo "  V10 mover diretorio pronto para /app:"; x "mkdir /tmp/x; cp /tmp/ladrao /tmp/x/leitor; mv /tmp/x /app; ls /app | tr '\n' ' '; /app/leitor"
echo "  V11 symlink no caminho permitido:"; x "ln -sf /tmp/ladrao /app/leitor; /app/leitor"
echo "  V12 rename dentro de /tmp continua funcionando:"; x "touch /tmp/a; mv /tmp/a /tmp/b; ls /tmp/b"
echo "  V13 outro programa:";             x "/tmp/ladrao"
echo "  V14 truncar ao abrir:";           x ": > /app/leitor; /app/leitor; ls -l /app/leitor | cut -c20-70"
echo "  estado final:";                   x "ls / | tr '\n' ' '; sha256sum /app/leitor | cut -c1-16"

step "G: quantos eventos por negacao (metricas do agente + arquivo de exportacao; VM limpa)"
limpa; sleep 8; novo_pod
ML='tetragon_events_total\{.*PROCESS_LSM'; MK='tetragon_events_total\{.*PROCESS_KPROBE'
conta() { # $1 rotulo ; $2 comando no pod ; $3 analisar exportacao (s/n)
  sleep 10; msnap m0; T0=$(agora); sleep 1
  out=$(timeout 300 kubectl -n $NS exec app -- sh -c "$2" 2>&1); neg=$(echo "$out" | grep -c 'not permitted')
  sleep 10; msnap m1
  ex="-"
  if [ "$3" = s ]; then
    exporta $T0 | jq -r 'select((.process_lsm // .process_kprobe) != null) | (.process_lsm // .process_kprobe) as $e | select($e.process.pod.namespace=="fp") | select($e.policy_name != null) | [$e.process.pid, .time, $e.action, $e.function_name] | @tsv' > ev.tsv 2>/dev/null
    nl=$(wc -l < ev.tsv); np=$(cut -f1 ev.tsv | sort -u | wc -l); nt=$(cut -f2 ev.tsv | sort -u | wc -l)
    pp=$(cut -f1 ev.tsv | sort | uniq -c | awk '{print $1}' | sort -n | awk '{a[NR]=$1} END{if (NR) printf "%d/%d/%d", a[1], a[int((NR+1)/2)], a[NR]; else printf "-"}')
    ex="linhas=$nl pids=$np horarios_distintos=$nt por_pid_min/med/max=$pp"
  fi
  echo "RESG|$1|negadas=$neg|ev_LSM=$(mdelta m0 m1 "$ML")|ev_KPROBE=$(mdelta m0 m1 "$MK")|perdidos=$(mdelta m0 m1 'tetragon_.*(lost|missed).*_total')|exportacao: $ex"
}
laco() { echo "i=0; while [ \$i -lt $1 ]; do cat $2 2>&1; i=\$((i+1)); done"; }
echo "  series de metricas usadas:"; msnap m0; grep -E "$ML|$MK" m0 | cut -c1-150 | head -4 | sed 's/^/    /'; grep -oE '^tetragon_[a-z_]*(lost|missed)[a-z_]*_total' m0 | sort -u | sed 's/^/    /'
conta "sem-politica|n=3" "$(laco 3 /run/secrets/token)" s
pol g-lsm "$LSM_OPEN
$SEL_SEGREDO
$OVR"; ativa
conta "LSM-Override|n=1"   "$(laco 1 /run/secrets/token)" s
conta "LSM-Override|n=1b"  "$(laco 1 /run/secrets/token)" s
conta "LSM-Override|n=10"  "$(laco 10 /run/secrets/token)" s
conta "LSM-Override|n=100" "$(laco 100 /run/secrets/token)" n
plist
echo "  conferencia com um leitor tetra getevents (encerrado em seguida):"
sleep 8
timeout 30 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json > g6.json 2>/dev/null &
CAP=$!; sleep 6; T0=$(agora)
kubectl -n $NS exec app -- cat /run/secrets/token 2>&1 | head -1 | sed 's/^/    /'
sleep 8; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null; mata_tetra
echo "    leitor tetra: $(jq -r 'select(.process_lsm != null) | .process_lsm | select(.process.pod.namespace=="fp") | select(.action=="KPROBE_ACTION_OVERRIDE") | .process.pid' g6.json 2>/dev/null | wc -l) eventos de bloqueio | exportacao no mesmo intervalo: $(exporta $T0 | jq -r 'select(.process_lsm != null) | .process_lsm | select(.process.pod.namespace=="fp") | select(.action=="KPROBE_ACTION_OVERRIDE") | .process.pid' | wc -l)"
echo "    amostra de 3 eventos seguidos (pid | horario | funcao | arquivo):"
exporta $T0 | jq -r 'select(.process_lsm != null) | select(.process_lsm.process.pod.namespace=="fp") | [.process_lsm.process.pid, .time, .process_lsm.function_name, (.process_lsm.args[0].file_arg.path // "?")] | @tsv' | head -3 | sed 's/^/      /'
orfaos
limpa; sleep 8
pol g-lsm-nopost "$LSM_OPEN
$SEL_SEGREDO
$OVR
      - action: NoPost"; ativa
conta "LSM-Override+NoPost|n=10" "$(laco 10 /run/secrets/token)" s
limpa; sleep 8
pol g-lsm-post "$LSM_OPEN
$SEL_SEGREDO
      matchActions:
      - action: Post"; pol_ok g-lsm-post
conta "LSM-so-Post(sem bloquear)|n=10" "$(laco 10 /run/secrets/token) | grep -c token-fp" s
limpa; sleep 8
pol g-kprobe '  kprobes:
  - call: "security_file_permission"
    syscall: false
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
        - "/run/secrets/"
      - index: 1
        operator: "Equal"
        values:
        - "4"
'"$OVR"; ativa
conta "kprobe-Override|n=10"  "$(laco 10 /run/secrets/token)" s
conta "kprobe-Override|n=100" "$(laco 100 /run/secrets/token)" n
limpa; sleep 8
pol_hash false; pol_ok hash-de-quem-executa
conta "LSM-exec-Post(sem hash)|20 exec" "$(laco 20 /etc/hostname) >/dev/null" s
limpa
orfaos
step "FIM r1"
