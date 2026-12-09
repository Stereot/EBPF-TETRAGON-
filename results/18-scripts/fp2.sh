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
H0=82fe7aa0b1b747b77927ae8333cf1bb4d76397e6f441ca24468177cb487670a3

step "preparo: binario do atacante que troca o conteudo por mmap (sem write)"
cat > trocammap.c <<'EOF'
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
int main(int c, char **v) { /* uso: trocammap origem destino (mesmo tamanho) */
  int s = open(v[1], O_RDONLY), d = open(v[2], O_RDWR); struct stat st;
  if (s < 0 || d < 0) { perror("trocammap: open"); return 1; }
  fstat(s, &st);
  char *ps = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, s, 0);
  char *pd = mmap(0, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, d, 0);
  if (ps == MAP_FAILED || pd == MAP_FAILED) { perror("trocammap: mmap"); return 1; }
  memcpy(pd, ps, st.st_size); msync(pd, st.st_size, MS_SYNC);
  printf("trocammap: %ld bytes copiados por mmap\n", (long)st.st_size); return 0;
}
EOF
gcc -static -O1 -o trocammap trocammap.c || { echo "ERRO gcc"; exit 1; }
put leitor /app/leitor; put trocammap /tmp/trocammap
x "sha256sum /app/leitor | cut -c1-16"
echo "  sem a politica de congelar, a troca por mmap funciona?"
x "/tmp/trocammap /tmp/ladrao /app/leitor; /app/leitor"
put leitor /app/leitor
x "/app/leitor"

step "FASE D: politica 'congelar /app' (ganchos LSM de escrita, truncar, renomear, apagar, mmap)"
kubectl apply -f - <<EOF 2>&1 | sed 's/^/  /'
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
sleep 25
plist
kubectl -n $NS get tracingpolicynamespaced congelar-app -o jsonpath='{.status}' 2>/dev/null | cut -c1-300; echo
echo "  D1 o app continua funcionando:";          x "/app/leitor"
echo "  D2 sobrescrever com cp:";                 x "cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  D3 trocar com mv:";                       x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
echo "  D4 apagar e recriar:";                    x "rm -f /app/leitor; cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  D5 acrescentar bytes:";                   x "echo lixo >> /app/leitor; /app/leitor"
echo "  D6 trocar por mmap:";                     x "/tmp/trocammap /tmp/ladrao /app/leitor; /app/leitor"
echo "  D7 renomear o diretorio e criar outro /app:"; x "mv /app /app-velho; mkdir /app; cp /tmp/ladrao /app/leitor; /app/leitor"
echo "  D8 outro programa continua negado:";      x "/tmp/ladrao"
echo "  estado final do binario:";                x "ls -l /app/ | cut -c1-80; sha256sum /app/leitor | cut -c1-16"
kubectl -n $NS delete tracingpolicynamespaced congelar-app >/dev/null; sleep 10
put leitor /app/leitor
kubectl -n $NS exec app -- sh -c 'sha256sum /app/leitor | cut -c1-16; ls /' | tr '\n' ' ' | sed 's/^/  apos remover a politica: /'; echo

step "FASE G: eventos por negacao, por tipo de gancho (1 cat negado em cada caso)"
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 10
conta() { # $1 rotulo
  timeout 40 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json > $W/ev-$1.json 2>/dev/null &
  CAP=$!; sleep 6; T0=$(date -u +%Y-%m-%dT%H:%M:%S)
  kubectl -n $NS exec app -- cat /run/secrets/token 2>&1 | head -1 | cut -c1-80 | sed 's/^/    /'
  sleep 6; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
  n=$(jq -r --arg t "$T0" 'select(.time >= $t) | (.process_lsm // .process_kprobe) | select(. != null) | select(.process.pod.namespace=="fp") | select(.action=="KPROBE_ACTION_OVERRIDE" or .action=="KPROBE_ACTION_SIGKILL") | .action' $W/ev-$1.json | wc -l)
  echo "  RESG|$1|eventos_de_bloqueio=$n"
}
pol() { # $1 nome ; $2 corpo do spec apos podSelector
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: $1
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: app
$2
EOF
for i in $(seq 1 12); do timeout 20 kubectl -n $NS exec app -- cat /run/secrets/token >/dev/null 2>&1 || break; sleep 5; done
}
LSM='  lsmhooks:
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
pol g-lsm "$LSM"; conta lsm-override; conta lsm-override-2
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 10
pol g-lsm-rl "$LSM
        rateLimit: \"1m\""; conta lsm-override-ratelimit
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 10
pol g-lsm-nopost "$LSM
      - action: NoPost"; conta lsm-override-nopost
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null; sleep 10
KP='  kprobes:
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
        argError: -1'
pol g-kprobe "$KP"; conta kprobe-override; conta kprobe-override-2
kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null
step "FIM fp2"
