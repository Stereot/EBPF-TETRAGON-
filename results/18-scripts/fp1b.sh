# fp1: fingerprint (identidade do binario) no Tetragon: caminho x hash do conteudo
# Fases: 0 sem politica; A lista de permitidos por CAMINHO (matchBinaries); B coleta de HASH (imaHash).
NS=fp; W=/tmp/fp; mkdir -p $W; cd $W
step() { echo; echo "STEP|$(date +%T)|$*"; }
x() { # roda no pod app; mostra exit e as 2 primeiras linhas
  out=$(timeout 30 kubectl -n $NS exec app -- sh -c "$1" 2>&1); rc=$?
  printf '  [exit %s] %-58s -> %s\n' "$rc" "$1" "$(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-120)"
}
put() { kubectl -n $NS exec -i app -- sh -c "cat > $2 && chmod 755 $2" < $1; }

NODE=$(kubectl -n $NS get pod app -o jsonpath='{.spec.nodeName}')
TP=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2)
echo "  pod app no no $NODE; agente Tetragon desse no: $TP"
put leitor /app/leitor
step "FASE B: coleta do hash de cada binario executado (bprm_check_security + Post imaHash)"
kubectl apply -f - >/dev/null <<EOF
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
EOF
sleep 20
kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list 2>&1 | cut -c1-150 | sed 's/^/    /'
cap() { # $1 rotulo ; $2 comando no pod
  timeout 60 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json > $W/ev-$1.json 2>/dev/null &
  CAP=$!; sleep 6
  x "$2"
  sleep 5; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
  jq -r 'select(.process_lsm != null) | .process_lsm | select(.process.pod.namespace=="fp") | [(.args[0].linux_binprm_arg.path // "?"), (.ima_hash // "SEM-HASH"), .action] | @tsv' $W/ev-$1.json | sort | uniq -c | sed 's/^/      evento: /'
}
echo "  B1 app legitimo:";                 cap b1 "/app/leitor"
echo "  B2 copia identica, outro caminho:"; cap b2 "/tmp/copia"
echo "  B3 binario do atacante:";           cap b3 "/tmp/ladrao"
echo "  B4 TROCA no caminho permitido:";    cap b4 "cp /tmp/ladrao /app/leitor; /app/leitor"
put leitor /app/leitor
echo "  B5 depois de restaurar:";           cap b5 "/app/leitor"
echo "  B6 utilitarios do busybox (cat, head, sh):"; cap b6 "cat /etc/hostname; head -1 /etc/hostname; sh -c 'echo oi'"
echo "  B7 script (interpretador x script):"
kubectl -n $NS exec app -- sh -c 'printf "#!/bin/sh\necho script rodou\n" > /tmp/s.sh; chmod +x /tmp/s.sh; sha256sum /tmp/s.sh' | sed 's/^/    /'
cap b7 "/tmp/s.sh; sh /tmp/s.sh"
echo "  exemplo de evento bruto (B4):"
jq -c 'select(.process_lsm != null) | .process_lsm | select(.process.pod.namespace=="fp") | {binario_que_chamou: .process.binary, pod: .process.pod.name, funcao: .function_name, politica: .policy_name, caminho: .args[0].linux_binprm_arg.path, ima_hash, acao: .action}' $W/ev-b4.json | grep leitor | tail -1 | cut -c1-600 | sed 's/^/    /'
step "FIM fp1b (politicas e pod fp ficam no lugar para a fase seguinte)"
kubectl -n $NS get tracingpolicynamespaced --no-headers | awk '{print "  " $1}'
cut -d' ' -f1-3 /proc/loadavg
