# r3: a MESMA regra no Tetragon e no KubeArmor, refeita com as condicoes INTERCALADAS (quadrado latino 5x5),
#     os dois agentes ligados o tempo todo, VM limpa. Corrige o efeito de ordem do resultado 17.
#     Condicoes: S sem politica | T Tetragon LSM file_open+Override (policies/tetragon-lsm.yaml) | TN o mesmo + NoPost
#                K KubeArmor Block (policies/kubearmor-block.yaml) | KP Tetragon kprobe security_file_permission+Override (sem Sigkill; nao equivalente)
ML='tetragon_events_total\{.*PROCESS_LSM'; MK='tetragon_events_total\{.*PROCESS_KPROBE'
P=pagamentos
step "r3 preparo"
espera_agentes
mata_tetra; limpa; kubectl -n $P delete tracingpolicynamespaced,kubearmorpolicy --all >/dev/null 2>&1
n=$(kubectl -n $P get pods --no-headers 2>/dev/null | grep -c ' Running')
[ "$n" -ge 2 ] || { kubectl apply -f ~/tvk/install/pods-de-teste.yaml >/dev/null; kubectl -n $P wait --for=condition=Ready pod/api pod/outro --timeout=240s >/dev/null; }
kubectl -n $P get pods -o wide --no-headers | awk '{print "  " $1, $3, $7}'
orfaos
NO=100000; NE=1000
LC="i=0; f=0; while [ \$i -lt $NO ]; do x=; read x < /run/secrets/token; [ -n \"\$x\" ] || f=\$((f+1)); i=\$((i+1)); done 2>/dev/null; echo falhas=\$f"
LD="i=0; f=0; while [ \$i -lt $NE ]; do cat /etc/hostname >/dev/null 2>&1 || f=\$((f+1)); i=\$((i+1)); done; echo falhas=\$f"
LE="i=0; f=0; while [ \$i -lt $NE ]; do cat /run/secrets/token >/dev/null 2>&1 || f=\$((f+1)); i=\$((i+1)); done; echo falhas=\$f"
tp() { # $1 nome ; $2 corpo
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: $1
  namespace: $P
spec:
  podSelector:
    matchLabels:
      app: outro
$2
EOF
}
LSMB='  lsmhooks:
  - hook: "file_open"
    args:
    - index: 0
      type: "file"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/run/secrets/"
      matchActions:
      - action: Override
        argError: -1'
aplica() { case $1 in
  S) ;;
  T)  tp bloquear-segredo-outro-lsm "$LSMB";;
  TN) tp bloquear-segredo-outro-lsm "$LSMB
      - action: NoPost";;
  KP) tp bloquear-segredo-outro-kprobe '  kprobes:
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
      matchActions:
      - action: Override
        argError: -1';;
  K) kubectl apply -f - >/dev/null <<EOF
apiVersion: security.kubearmor.com/v1
kind: KubeArmorPolicy
metadata:
  name: bloquear-segredo-outro
  namespace: $P
spec:
  selector:
    matchLabels:
      app: outro
  file:
    matchDirectories:
    - dir: /run/secrets/
      recursive: true
  action: Block
EOF
  ;;
esac; }
remove() { kubectl -n $P delete tracingpolicynamespaced,kubearmorpolicy --all >/dev/null 2>&1; }
le() { timeout 30 kubectl -n $P exec $1 -- cat /run/secrets/token 2>&1; }
espera_estado() { # S: ate o outro voltar a ler ; demais: ate o outro deixar de ler
  for i in $(seq 1 40); do
    out=$(le outro); rc=$?
    if [ "$1" = S ]; then [ $rc -eq 0 ] && break; else [ $rc -ne 0 ] && break; fi
    sleep 3
  done
  a=$(le api | head -1 | cut -c1-12); h=$(timeout 30 kubectl -n $P exec outro -- cat /etc/hostname 2>&1 | head -1)
  echo "CHK|$1|ciclo$2|outro exit=$rc ($(echo "$out" | head -1 | cut -c1-60)) | api leu: $a | outro le hostname: $h | apos ~$((i*3))s"
}
medir() { # $1 cond ; $2 ciclo
  for ln in LC LD LE; do
    eval "w=\$$ln"
    sleep 8; espera_carga 8; l0=$(load1); msnap m0; ct0=$(ticks tetragon); ck0=$(ticks kubearmor)
    out=$( { time timeout 900 kubectl -n $P exec outro -- sh -c "$w"; } 2>&1 )
    ct1=$(ticks tetragon); ck1=$(ticks kubearmor); msnap m1
    t=$(echo "$out" | tail -1); f=$(echo "$out" | grep -o 'falhas=[0-9]*' | tail -1)
    echo "RES17|$1|$ln|ciclo$2|tempo_s=$t|${f:-falhas=?}|cpu_tetragon_s=$(awk -v a=$ct0 -v b=$ct1 'BEGIN{printf "%.2f",(b-a)/100}')|cpu_kubearmor_s=$(awk -v a=$ck0 -v b=$ck1 'BEGIN{printf "%.2f",(b-a)/100}')|ev_LSM=$(mdelta m0 m1 "$ML")|ev_KPROBE=$(mdelta m0 m1 "$MK")|msg_kernel=$(mdelta m0 m1 "$MOP")|perdidos=$(mdelta m0 m1 'tetragon_.*(lost|missed).*_total')|load_antes=$l0"
  done
}
c=0
for ordem in "S T KP TN K" "T TN S K KP" "TN K T KP S" "K KP TN S T" "KP S K T TN"; do
  c=$((c+1)); step "ciclo $c: $ordem"
  for cond in $ordem; do
    remove; sleep 6; aplica $cond; espera_estado $cond $c; sleep 8
    medir $cond $c
  done
done
remove; orfaos
step "FIM r3"
