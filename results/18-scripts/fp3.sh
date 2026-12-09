# fp2: (D) fechar a troca do binario com o proprio Tetragon ("congelar" /app) e
#      (G) quantos eventos por negacao em cada tipo de gancho, e se rateLimit ajuda.
NS=fp; W=/tmp/fp; cd $W
step() { echo; echo "STEP|$(date +%T)|$*"; }
x() { out=$(timeout 30 kubectl -n $NS exec app -- sh -c "$1" 2>&1); rc=$?
  printf '  [exit %s] %-62s -> %s\n' "$rc" "$1" "$(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-130)"; }
put() { kubectl -n $NS exec -i app -- sh -c "cat > $2 && chmod 755 $2" < $1; }
NODE=$(kubectl -n $NS get pod app -o jsonpath='{.spec.nodeName}')
TP=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2)
plist() { kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list 2>&1 | awk 'NR>1{print "    " $2, $3, $6, $8}'; }

procs() { for n in $1; do ps -C $n -o comm=,pid=,cputimes=,rss= ; done; }
TIMEFORMAT='%R'
ativa() { for i in $(seq 1 12); do timeout 20 kubectl -n $NS exec app -- cat /run/secrets/token >/dev/null 2>&1 || break; sleep 5; done; }
novo_pod() { # pod limpo, sem sobras dos testes anteriores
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
  put leitor /app/leitor; put ladrao /tmp/ladrao; put trocammap /tmp/trocammap
}
step "pod novo + politica A (so /app/leitor abre o segredo)"
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null 2>&1; sleep 8
novo_pod; echo "  pod no no $NODE, agente $TP"
kubectl apply -f - >/dev/null <<EOF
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
EOF
ativa; x "/app/leitor"; x "/tmp/ladrao"

step "FASE D-v1 (repeticao): o furo da politica v1 - renomear /app e criar outro com link fisico"
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: congelar-app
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
EOF
sleep 25; plist
x "mv /app /app-velho; mkdir /app; ln /tmp/ladrao /app/leitor; /app/leitor"
x "ls / | tr '\n' ' '"

step "FASE D-v2: pod novo; congelar /app pelo nome do arquivo (dentry) em renomear, apagar, link, criar"
kubectl -n $NS delete tracingpolicynamespaced congelar-app >/dev/null; sleep 8
novo_pod; ativa
kubectl apply -f - 2>&1 <<EOF | sed 's/^/  /'
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: congelar-app-v2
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
    - index: 1
      type: "dentry"
    - index: 3
      type: "dentry"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "/app/"
      matchActions:
      - action: Override
        argError: -1
    - matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
    - matchArgs:
      - index: 3
        operator: "Prefix"
        values:
        - "/app/"
      matchActions:
      - action: Override
        argError: -1
    - matchArgs:
      - index: 3
        operator: "Equal"
        values:
        - "/app"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_unlink"
    args:
    - index: 1
      type: "dentry"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "/app/"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_link"
    args:
    - index: 2
      type: "dentry"
    selectors:
    - matchArgs:
      - index: 2
        operator: "Prefix"
        values:
        - "/app/"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_mknod"
    args:
    - index: 1
      type: "dentry"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "/app/"
      matchActions:
      - action: Override
        argError: -1
  - hook: "path_symlink"
    args:
    - index: 1
      type: "dentry"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "/app/"
      matchActions:
      - action: Override
        argError: -1
EOF
sleep 30; plist
kubectl -n $NS get tracingpolicynamespaced congelar-app-v2 -o json | jq -c '.status // "sem status"' | cut -c1-400
kubectl -n kube-system logs $TP -c tetragon --since=90s 2>/dev/null | grep -i -E 'congelar-app-v2' | grep -i -E 'error|fail|warn' | tail -3 | cut -c1-500
echo "  E1 app:";                      x "/app/leitor"
echo "  E2 cp:";                       x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  E3 mv para dentro:";           x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
echo "  E4 mv para fora:";             x "mv /app/leitor /tmp/fora; ls /app"
echo "  E5 append:";                   x "echo lixo >> /app/leitor; /app/leitor"
echo "  E6 mmap:";                     x "/tmp/trocammap /tmp/ladrao /app/leitor; /app/leitor"
echo "  E7 renomear o diretorio:";     x "mv /app /app-velho; mkdir /app; ln /tmp/ladrao /app/leitor; /app/leitor"
echo "  E8 link fisico dentro de /app:"; x "ln /tmp/ladrao /app/outro; ls /app"
echo "  E9 criar arquivo em /app:";    x "touch /app/novo; ls /app"
echo "  E10 outro programa:";          x "/tmp/ladrao"
echo "  estado final:";                x "ls / | tr '\n' ' '; ls /app | tr '\n' ' '; sha256sum /app/leitor | cut -c1-16"
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 10

step "FASE G2: rateLimit na acao Override - a politica carrega e bloqueia?"
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: g-lsm-rl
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
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/run/secrets/"
      matchActions:
      - action: Override
        argError: -1
        rateLimit: "1m"
EOF
sleep 30; plist
x "cat /run/secrets/token"
kubectl -n $NS get tracingpolicynamespaced g-lsm-rl -o json | jq -c '.status // "sem status"' | cut -c1-300
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 10

step "FASE G3: CPU do Tetragon com 100000 negacoes: LSM Override x LSM Override + NoPost (intercalado, 3 rodadas)"
LC="i=0; f=0; while [ \$i -lt 100000 ]; do x=; read x < /run/secrets/token; [ -n \"\$x\" ] || f=\$((f+1)); i=\$((i+1)); done 2>/dev/null; echo falhas=\$f"
med() { # $1 rotulo
  ativa; sleep 5; procs tetragon > /tmp/p0.txt
  out=$( { time timeout 300 kubectl -n $NS exec app -- sh -c "$LC"; } 2>&1 ); t=$(echo "$out" | tail -1)
  procs tetragon > /tmp/p1.txt
  cpu=$(awk 'NR==FNR{c0[$2]=$3; next} {tot+=$3-c0[$2]} END{print tot}' /tmp/p0.txt /tmp/p1.txt)
  echo "RESG3|$1|tempo_s=$t|$(echo "$out" | grep -o 'falhas=[0-9]*')|cpu_tetragon_s=$cpu|cpu_pct=$(awk -v c=$cpu -v w=$t 'BEGIN{printf "%.0f", c/w*100}')|load1=$(cut -d' ' -f1 /proc/loadavg)"
}
for r in 1 2 3; do
  kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: g-lsm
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
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/run/secrets/"
      matchActions:
      - action: Override
        argError: -1
EOF
  med "LSM-Override|rodada$r"
  kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 8
  kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: g-lsm-nopost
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
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/run/secrets/"
      matchActions:
      - action: Override
        argError: -1
      - action: NoPost
EOF
  med "LSM-Override+NoPost|rodada$r"
  kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 8
done
step "FIM fp3"
