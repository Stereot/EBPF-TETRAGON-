# fp1: fingerprint (identidade do binario) no Tetragon: caminho x hash do conteudo
# Fases: 0 sem politica; A lista de permitidos por CAMINHO (matchBinaries); B coleta de HASH (imaHash).
NS=fp; W=/tmp/fp; mkdir -p $W; cd $W
step() { echo; echo "STEP|$(date +%T)|$*"; }
x() { # roda no pod app; mostra exit e as 2 primeiras linhas
  out=$(timeout 30 kubectl -n $NS exec app -- sh -c "$1" 2>&1); rc=$?
  printf '  [exit %s] %-58s -> %s\n' "$rc" "$1" "$(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-120)"
}
put() { kubectl -n $NS exec -i app -- sh -c "cat > $2 && chmod 755 $2" < $1; }

step "preparo: namespace fp, segredo, pod app, dois binarios diferentes"
cat > leitor.c <<'EOF'
#include <stdio.h>
#include <string.h>
int main(int c, char **v) {
  char b[256] = "";
  FILE *f = fopen(c > 1 ? v[1] : "/run/secrets/token", "r");
  if (!f) { perror("APP: nao abriu o segredo"); return 1; }
  if (fgets(b, sizeof b, f)) printf("APP LEGITIMO: usei o token (%d bytes), sem mostrar\n", (int)strlen(b));
  fclose(f); return 0;
}
EOF
cat > ladrao.c <<'EOF'
#include <stdio.h>
int main(int c, char **v) {
  char b[256] = "";
  FILE *f = fopen(c > 1 ? v[1] : "/run/secrets/token", "r");
  if (!f) { perror("LADRAO: nao abriu o segredo"); return 1; }
  if (fgets(b, sizeof b, f)) printf("LADRAO: exfiltrei -> %s\n", b);
  fclose(f); return 0;
}
EOF
gcc -static -O1 -o leitor leitor.c && gcc -static -O1 -o ladrao ladrao.c || { echo "ERRO gcc"; exit 1; }
ls -l leitor ladrao | awk '{print "  " $5 " bytes  " $9}'
kubectl delete ns $NS --ignore-not-found --wait=true >/dev/null 2>&1
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $NS}
---
apiVersion: v1
kind: Secret
metadata: {name: api-token, namespace: $NS}
stringData: {token: token-fp-lab-123456}
---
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
kubectl -n $NS wait --for=condition=Ready pod/app --timeout=180s | sed 's/^/  /'
NODE=$(kubectl -n $NS get pod app -o jsonpath='{.spec.nodeName}')
TP=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2)
echo "  pod app no no $NODE; agente Tetragon desse no: $TP"
kubectl -n $NS exec app -- mkdir -p /app
put leitor /app/leitor; put ladrao /tmp/ladrao
kubectl -n $NS exec app -- cp /app/leitor /tmp/copia
echo "  sha256 calculado na VM:"; sha256sum leitor ladrao | sed 's/^/    /'
echo "  sha256 calculado dentro do pod:"
kubectl -n $NS exec app -- sha256sum /app/leitor /tmp/copia /tmp/ladrao /bin/busybox /bin/cat /bin/sh /bin/head | sed 's/^/    /'
kubectl -n $NS exec app -- sh -c 'ls -li /bin/busybox /bin/cat /bin/sh | cut -c1-70' | sed 's/^/    /'

step "FASE 0: sem politica (todos leem)"
x "/app/leitor"
x "/tmp/ladrao"
x "cat /run/secrets/token"

step "FASE A: so /app/leitor pode abrir /run/secrets (matchBinaries por CAMINHO + Override)"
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
for i in $(seq 1 24); do timeout 20 kubectl -n $NS exec app -- cat /run/secrets/token >/dev/null 2>&1 || break; sleep 5; done
echo "  politica ativa apos ~$((i*5))s"
kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list 2>&1 | cut -c1-150 | sed 's/^/    /'
echo "  A1 o app legitimo:"; x "/app/leitor"
echo "  A2 outros programas:"; x "cat /run/secrets/token"; x "head -c 30 /run/secrets/token"; x "read t < /run/secrets/token; echo \$t"
echo "  A3 copia identica do app em outro caminho:"; x "/tmp/copia"
echo "  A4 binario do atacante em outro caminho:"; x "/tmp/ladrao"
echo "  A5 atalho (symlink) para o binario do atacante dentro de /app:"; x "ln -sf /tmp/ladrao /app/atalho; /app/atalho"
echo "  A6 TROCA: o atacante sobrescreve /app/leitor com o proprio binario:"
x "cp /tmp/ladrao /app/leitor; /app/leitor"
x "sha256sum /app/leitor"
put leitor /app/leitor
echo "  A7 TROCA por mv (arquivo novo no mesmo caminho):"
x "cp /tmp/ladrao /tmp/l2; mv /tmp/l2 /app/leitor; /app/leitor"
put leitor /app/leitor
echo "  restaurado:"; x "/app/leitor"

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
step "FIM fp1 (politicas e pod fp ficam no lugar para a fase seguinte)"
kubectl -n $NS get tracingpolicynamespaced --no-headers | awk '{print "  " $1}'
cut -d' ' -f1-3 /proc/loadavg
