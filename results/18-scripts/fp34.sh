# fp4: (H) custo de coletar o hash a cada execucao; (K) o mesmo problema no KubeArmor (fromSource);
#      (R) reacao a hash desconhecido por um vigia fora do kernel (por ultimo: apaga o pod).
NS=fp; W=/tmp/fp; cd $W
step() { echo; echo "STEP|$(date +%T)|$*"; }
x() { out=$(timeout 30 kubectl -n $NS exec app -- sh -c "$1" 2>&1); rc=$?
  printf '  [exit %s] %-62s -> %s\n' "$rc" "$1" "$(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-130)"; }
put() { kubectl -n $NS exec -i app -- sh -c "cat > $2 && chmod 755 $2" < $1; }
procs() { for n in $1; do ps -C $n -o comm=,pid=,cputimes=,rss= ; done; }
TIMEFORMAT='%R'
ativa() { for i in $(seq 1 12); do timeout 20 kubectl -n $NS exec app -- cat /run/secrets/token >/dev/null 2>&1 || break; sleep 5; done; }
novo_pod() {
  kubectl -n $NS delete pod app --grace-period=5 --wait=true >/dev/null 2>&1
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: app, namespace: $NS, labels: {app: app}}
spec:
  containers:
  - name: main
    image: busybox:1.37
    command: ["sleep", "1000000"]
    volumeMounts: [{name: segredo, mountPath: /run/secrets, readOnly: true}]
  volumes:
  - name: segredo
    secret: {secretName: api-token}
EOF
  kubectl -n $NS wait --for=condition=Ready pod/app --timeout=180s >/dev/null
  NODE=$(kubectl -n $NS get pod app -o jsonpath='{.spec.nodeName}')
  TP=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2)
  kubectl -n $NS exec app -- mkdir -p /app
  put leitor /app/leitor; put ladrao /tmp/ladrao
}
plist() { kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list 2>&1 | awk 'NR>1{print "    " $2, $3, $6}'; }
pol_a() { kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: so-o-app-le-o-segredo
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: app
  lsmhooks:
  - hook: "file_open"
    args:
    - index: 0
      type: "file"
    selectors:
    - matchBinaries:
      - operator: "NotIn"
        values:
        - "/app/leitor"
      matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/run/secrets/"
      matchActions:
      - action: Override
        argError: -1
      - action: NoPost
EOF
}
pol_hash() { # $1 = true|false (imaHash)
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
        imaHash: $1
EOF
}
limpa() { kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null 2>&1; kubectl -n $NS delete kubearmorpolicy --all >/dev/null 2>&1; }

step "preparo: pod novo, sem politicas"
limpa; sleep 8; novo_pod; echo "  pod no no $NODE, agente $TP"
echo "  agentes vivos: kubearmor=$(pgrep -x kubearmor | wc -l) tetragon=$(pgrep -x tetragon | wc -l)"

step "FASE D-obs: o que o gancho path_rename enxerga quando se renomeia o proprio /app"
put trocammap /tmp/trocammap
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: ver-rename
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: app
  lsmhooks:
  - hook: "path_rename"
    args:
    - index: 0
      type: "path"
    - index: 2
      type: "path"
EOF
sleep 20; plist
timeout 40 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json > $W/ev-ren.json 2>/dev/null &
CAP=$!; sleep 6
x "mv /app /app-x; mv /app-x /app; ls /app"
sleep 5; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
jq -c 'select(.process_lsm != null) | .process_lsm | select(.process.pod.namespace=="fp") | select(.function_name=="path_rename") | .args' $W/ev-ren.json | sort | uniq -c | cut -c1-300 | sed 's/^/    /'
kubectl -n $NS delete tracingpolicynamespaced ver-rename >/dev/null; sleep 8

step "FASE D-v3: v1 + bloquear criar arquivo, link fisico e symlink dentro de /app"
pol_a; ativa
kubectl apply -f - 2>&1 <<EOF | sed 's/^/  /'
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: congelar-app-v3
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: app
  lsmhooks:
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
      matchActions:
      - action: Override
        argError: -1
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
      matchActions:
      - action: Override
        argError: -1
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
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_rename"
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
      matchActions:
      - action: Override
        argError: -1
    - matchArgs:
      - index: 2
        operator: "Prefix"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_unlink"
    args:
    - index: 0
      type: "path"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_link"
    args:
    - index: 1
      type: "path"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_mknod"
    args:
    - index: 0
      type: "path"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_symlink"
    args:
    - index: 0
      type: "path"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
EOF
sleep 30; plist
kubectl -n kube-system logs $TP -c tetragon --since=90s 2>/dev/null | grep -i 'congelar-app-v3' | grep -i -E 'error|fail|warn' | tail -2 | cut -c1-400
echo "  E1 app:";                      x "/app/leitor"
echo "  E2 cp:";                       x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  E3 mv para dentro:";           x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
echo "  E4 mv para fora:";             x "mv /app/leitor /tmp/fora; ls /app"
echo "  E5 append:";                   x "echo lixo >> /app/leitor; /app/leitor"
echo "  E6 mmap:";                     x "/tmp/trocammap /tmp/ladrao /app/leitor; /app/leitor"
echo "  E7 renomear o diretorio + link fisico:"; x "mv /app /app-velho; mkdir /app; ln /tmp/ladrao /app/leitor; /app/leitor"
echo "  E7b ... + copiar:";            x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  E7c ... + symlink:";           x "ln -s /tmp/ladrao /app/leitor; /app/leitor"
echo "  E7d ... + mover para dentro:"; x "cp /tmp/ladrao /tmp/l3; mv /tmp/l3 /app/leitor; /app/leitor"
echo "  E8 outro programa:";           x "/tmp/ladrao"
echo "  estado final:";                x "ls / | tr '\n' ' '; echo '| /app:'; ls /app /app-velho 2>&1 | tr '\n' ' '"
limpa; sleep 8; novo_pod

step "FASE H: custo do hash por execucao (500 x cat /etc/hostname; 3 ciclos intercalados)"
WL="i=0; while [ \$i -lt 500 ]; do cat /etc/hostname >/dev/null; i=\$((i+1)); done"
med() { # $1 rotulo
  sleep 12; procs tetragon > /tmp/p0.txt
  t=$( { time timeout 400 kubectl -n $NS exec app -- sh -c "$WL"; } 2>&1 | tail -1 )
  procs tetragon > /tmp/p1.txt
  cpu=$(awk 'NR==FNR{c0[$2]=$3; next} {tot+=$3-c0[$2]} END{print tot}' /tmp/p0.txt /tmp/p1.txt)
  echo "RESH|$1|tempo_s=$t|cpu_tetragon_s=$cpu|cpu_pct=$(awk -v c=$cpu -v w=$t 'BEGIN{printf "%.0f", c/w*100}')|load1=$(cut -d' ' -f1 /proc/loadavg)"
}
for r in 1 2 3; do
  limpa; med "sem-politica|ciclo$r"
  pol_hash false; med "Post-sem-hash|ciclo$r"
  limpa; sleep 5; pol_hash true; med "Post-com-hash|ciclo$r"
done
plist; limpa; sleep 8

step "FASE K: KubeArmor - so /app/leitor pode ler /run/secrets (Block geral + Allow fromSource)"
kubectl apply -f - 2>&1 <<EOF | sed 's/^/  /'
apiVersion: security.kubearmor.com/v1
kind: KubeArmorPolicy
metadata:
  name: so-o-app-le-o-segredo
  namespace: $NS
spec:
  selector:
    matchLabels:
      app: app
  file:
    matchDirectories:
    - dir: /run/secrets/
      recursive: true
      action: Block
    - dir: /run/secrets/
      recursive: true
      fromSource:
      - path: /app/leitor
      action: Allow
  action: Block
EOF
for i in $(seq 1 18); do timeout 20 kubectl -n $NS exec app -- cat /run/secrets/token >/dev/null 2>&1 || break; sleep 5; done
echo "  politica ativa apos ~$((i*5))s (18 = nao ficou ativa)"
kubectl -n $NS exec app -- cp /app/leitor /tmp/copia
echo "  K1 app legitimo:";                         x "/app/leitor"
echo "  K2 outros programas:";                     x "cat /run/secrets/token"; x "head -c 30 /run/secrets/token"
echo "  K3 copia identica em outro caminho:";      x "/tmp/copia"
echo "  K4 binario do atacante em outro caminho:"; x "/tmp/ladrao"
echo "  K5 TROCA no caminho permitido (cp):";      x "cp /tmp/ladrao /app/leitor; /app/leitor"
put leitor /app/leitor
echo "  K6 TROCA por mv:";                         x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
put leitor /app/leitor
echo "  K7 outro arquivo continua legivel:";       x "cat /etc/hostname"
kubectl -n $NS delete kubearmorpolicy --all >/dev/null; sleep 15
x "cat /run/secrets/token"

step "FASE R: vigia fora do kernel - reage a hash fora da lista (alerta e apaga o pod)"
novo_pod; pol_a; ativa; pol_hash true; sleep 20; plist
HL=sha256:$(sha256sum leitor | cut -d' ' -f1)
HB=sha256:$(kubectl -n $NS exec app -- sha256sum /bin/busybox | cut -d' ' -f1)
echo "  lista de hashes permitidos: leitor ${HL:0:23}... busybox ${HB:0:23}..."
( timeout 90 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json 2>/dev/null \
  | jq --unbuffered -r 'select(.process_lsm != null) | .process_lsm | select(.process.pod.namespace=="fp") | select(.ima_hash != null) | [.ima_hash, (.args[0].linux_binprm_arg.path // "?"), .process.pod.name] | @tsv' \
  | while IFS=$'\t' read h p pod; do
      case " $HL $HB " in *" $h "*) ;; *)
        echo "ALERTA|$(date +%s.%N | cut -c1-14)|hash desconhecido em $p|${h:0:23}..."
        kubectl -n $NS delete pod $pod --grace-period=0 --force >/dev/null 2>&1
        echo "CONTIDO|$(date +%s.%N | cut -c1-14)|pod $pod apagado"; break;; esac
    done ) > $W/vigia.log 2>&1 &
sleep 10
x "/app/leitor"
echo "ATAQUE|$(date +%s.%N | cut -c1-14)|cp /tmp/ladrao /app/leitor; /app/leitor"
x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "SAIDA|$(date +%s.%N | cut -c1-14)|comando do atacante terminou"
sleep 20; sed 's/^/  /' $W/vigia.log
kubectl -n $NS get pod app --no-headers 2>&1 | cut -c1-80 | sed 's/^/  pod depois: /'
limpa
step "FIM fp4"
