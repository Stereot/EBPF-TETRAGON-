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


REN_V5='  - hook: "path_rename"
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
        - "/tmp"
      - index: 2
        operator: "Prefix"
        values:
        - "/tmp"
      matchActions:
      - action: NoPost
    -
'"$OVR"
V5_BODY="$V_ESCRITA
$REN_V5
$LINK_V4
$RESTO"
step "r1c preparo: esperando os 3 agentes Tetragon"
for i in $(seq 1 40); do r=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} .*2/2 +Running'); t=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} '); [ "$r" -eq 3 ] && [ "$t" -eq 3 ] && [ "$(pgrep -x tetragon | wc -l)" -eq 3 ] && break; sleep 5; done
sleep 15; TPODS=$(kubectl -n kube-system get pods -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | cut -d/ -f2 | tr '\n' ' ')
mata_tetra; limpa; orfaos

step "V5: congelar v5 = escrita/truncar/mmap/apagar/criar/symlink em /app + NENHUM link fisico + rename negado por padrao (liberado so de /tmp para /tmp)"
novo_pod; pol_a; ativa; pol congelar-app-v5 "$V5_BODY"
if ! pol_ok congelar-app-v5; then kubectl -n kube-system logs $TP -c tetragon --since=150s 2>/dev/null | grep -i 'congelar-app-v5' | grep -iv 'level=info' | tail -2 | cut -c1-320 | sed 's/^/    /'; fi
kubectl -n $NS get tracingpolicynamespaced congelar-app-v5 -o yaml > $W/v5-aplicada.yaml 2>/dev/null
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
echo "  V10b mover diretorio pronto para outro nome na raiz:"; x "mv /tmp/x /app2; ls / | tr '\n' ' '"
echo "  V11 symlink no caminho permitido:"; x "ln -sf /tmp/ladrao /app/leitor; /app/leitor"
echo "  V12 rename dentro de /tmp continua funcionando:"; x "touch /tmp/a; mv /tmp/a /tmp/b; ls /tmp/b"
echo "  V12b rename fora de /tmp (efeito colateral esperado: negado):"; x "touch /home/a; mv /home/a /home/b; ls /home"
echo "  V13 outro programa:";             x "/tmp/ladrao"
echo "  V14 truncar ao abrir:";           x ": > /app/leitor; /app/leitor"
echo "  V15 criar arquivo novo em /app:"; x "touch /app/novo; ls /app | tr '\n' ' '"
echo "  V16 copia do binario permitido executada de outro caminho:"; x "/tmp/copia"
echo "  estado final:";                   x "ls / | tr '\n' ' '; sha256sum /app/leitor | cut -c1-16"
plist
limpa; orfaos
step "FIM r1c"
