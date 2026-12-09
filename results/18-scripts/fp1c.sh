# fp1c: quantos eventos o Tetragon emite por abertura negada (LSM file_open + Override)?
NS=fp; W=/tmp/fp; cd $W
step() { echo; echo "STEP|$(date +%T)|$*"; }
NODE=$(kubectl -n $NS get pod app -o jsonpath='{.spec.nodeName}')
TP=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2)
conta() { # $1 rotulo
  timeout 40 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json > $W/ev-$1.json 2>/dev/null &
  CAP=$!; sleep 6; T0=$(date -u +%Y-%m-%dT%H:%M:%S)
  kubectl -n $NS exec app -- /tmp/copia 2>&1 | head -1 | sed 's/^/    /'
  sleep 2
  kubectl -n $NS exec app -- cat /run/secrets/token 2>&1 | head -1 | sed 's/^/    /'
  sleep 5; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
  echo "  eventos de bloqueio (a partir de $T0), por binario:"
  jq -r --arg t "$T0" 'select(.process_lsm != null) | select(.time >= $t) | .process_lsm | select(.action=="KPROBE_ACTION_OVERRIDE") | [.process.binary, .process.pid] | @tsv' $W/ev-$1.json | sort | uniq -c | sed 's/^/      /'
  echo "  horarios distintos: $(jq -r --arg t "$T0" 'select(.process_lsm != null) | select(.time >= $t) | select(.process_lsm.action=="KPROBE_ACTION_OVERRIDE") | .time' $W/ev-$1.json | sort -u | wc -l)"
  kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list | awk 'NR>1{print "      " $2, "NPOST=" $(NF-2), "NENFORCE=" $(NF-1)}'
}
step "C1: so a politica de bloqueio (sem a politica de hash)"
kubectl -n $NS delete tracingpolicynamespaced hash-de-quem-executa --ignore-not-found >/dev/null; sleep 15
conta c1
step "C2: de novo, mesma condicao"
conta c2
step "C3: com a politica de hash junto"
kubectl apply -f - >/dev/null <<EOF2
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: hash-de-quem-executa
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: app
  lsmhooks:
  - hook: "bprm_check_security"
    args:
    - index: 0
      type: "linux_binprm"
    selectors:
    - matchActions:
      - action: Post
        imaHash: true
EOF2
sleep 20
conta c3
step "C4: politica do repositorio (pagamentos, pod outro, LSM + Override, sem matchBinaries)"
kubectl apply -f ~/tvk/policies/tetragon-lsm.yaml >/dev/null; sleep 20
NODE2=$(kubectl -n pagamentos get pod outro -o jsonpath='{.spec.nodeName}')
TP2=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE2 -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2)
timeout 40 kubectl -n kube-system exec $TP2 -c tetragon -- tetra getevents -o json > $W/ev-c4.json 2>/dev/null &
CAP=$!; sleep 6; T0=$(date -u +%Y-%m-%dT%H:%M:%S)
kubectl -n pagamentos exec outro -- cat /run/secrets/token 2>&1 | head -1 | sed 's/^/    /'
sleep 5; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
jq -r --arg t "$T0" 'select(.process_lsm != null) | select(.time >= $t) | .process_lsm | select(.action=="KPROBE_ACTION_OVERRIDE") | [.process.binary, .process.pid, .process.pod.name] | @tsv' $W/ev-c4.json | sort | uniq -c | sed 's/^/      /'
kubectl -n pagamentos delete tracingpolicynamespaced --all >/dev/null
step "FIM fp1c"
