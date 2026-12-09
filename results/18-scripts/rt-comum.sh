# rcommon: funcoes comuns da bateria de reteste (08/12). Nenhum leitor de eventos fica orfao:
# a contagem de eventos vem das metricas do Tetragon e do arquivo de exportacao (export-stdout).
NS=fp; W=$HOME/fpw; mkdir -p $W; cd $W
TIMEFORMAT='%R'
NOS="lab-control-plane lab-worker lab-worker2"
step() { echo; echo "STEP|$(date +%T)|$*"; }
x() { out=$(timeout 40 kubectl -n $NS exec app -- sh -c "$1" 2>&1); rc=$?
  printf '  [exit %s] %-72s -> %s\n' "$rc" "$1" "$(echo "$out" | head -3 | tr '\n' ' ' | cut -c1-170)"; }
put() { kubectl -n $NS exec -i app -- sh -c "cat > $2 && chmod 755 $2" < $1; }
ticks() { t=0; for p in $(pgrep -x $1); do v=$(awk '{print $14+$15}' /proc/$p/stat 2>/dev/null); t=$((t+${v:-0})); done; echo $t; }
load1() { cut -d' ' -f1 /proc/loadavg; }
espera_carga() { lim=${1:-3}; for i in $(seq 1 4); do awk -v l="$(load1)" -v m="$lim" 'BEGIN{exit !(l < m)}' && break; sleep 5; done; }
mata_tetra() { for n in $NOS; do docker exec $n pkill -9 -x tetra >/dev/null 2>&1; done; }
orfaos() { echo "  leitores tetra vivos: $(pgrep -x tetra | wc -l) | agentes: tetragon=$(pgrep -x tetragon | wc -l) kubearmor=$(pgrep -x kubearmor | wc -l) | load1=$(load1)"; }
TPODS=$(kubectl -n kube-system get pods -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | cut -d/ -f2 | tr '\n' ' ')
msnap() { : > $1; for p in $TPODS; do kubectl get --raw /api/v1/namespaces/kube-system/pods/$p:2112/proxy/metrics 2>/dev/null | grep '^tetragon_' >> $1; done; }
mget() { grep -E "$2" $1 | awk '{s+=$NF} END{printf "%d\n", s}'; }
mdelta() { echo $(( $(mget $2 "$3") - $(mget $1 "$3") )); }
agente_do_pod() { # $1 ns ; $2 pod  -> define NODE e TP
  NODE=$(kubectl -n $1 get pod $2 -o jsonpath='{.spec.nodeName}')
  TP=$(kubectl -n kube-system get pods --field-selector spec.nodeName=$NODE -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | head -1 | cut -d/ -f2); }
plist() { kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list 2>&1 | awk 'NR>1{print "    " $2, $3, "NPOST=" $(NF-2), "NENFORCE=" $(NF-1)}'; }
pol_ok() { # $1 nome: espera a politica ficar enabled (ou load_error) no agente do pod
  s=; for i in $(seq 1 40); do s=$(kubectl -n kube-system exec $TP -c tetragon -- tetra tracingpolicy list 2>/dev/null | awk -v n="$1" '$2==n{print $3}'); case "$s" in enabled|load_error|error) break;; esac; sleep 3; done
  echo "    politica $1: ${s:-nao apareceu} (apos ~$((i*3))s)"; sleep 4; [ "$s" = "enabled" ]; }
exporta() { # $1 = instante inicial (RFC3339) -> linhas JSON do arquivo de exportacao do agente do pod
  kubectl -n kube-system logs $TP -c export-stdout --since-time="$1" 2>/dev/null; }
agora() { date -u +%Y-%m-%dT%H:%M:%SZ; }
ativa() { for i in $(seq 1 24); do timeout 20 kubectl -n $NS exec app -- cat /run/secrets/token >/dev/null 2>&1 || break; sleep 3; done; }
limpa() { kubectl -n $NS delete tracingpolicynamespaced --all >/dev/null 2>&1; kubectl -n $NS delete kubearmorpolicy --all >/dev/null 2>&1; }
novo_pod() {
  kubectl -n $NS delete pod app --grace-period=5 --wait=true >/dev/null 2>&1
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
  kubectl -n $NS wait --for=condition=Ready pod/app --timeout=240s >/dev/null
  agente_do_pod $NS app
  kubectl -n $NS exec app -- mkdir -p /app
  put leitor /app/leitor; put ladrao /tmp/ladrao; put leitor /tmp/copia; put trocammap /tmp/trocammap
}
compila() {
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
  gcc -static -O1 -o leitor leitor.c && gcc -static -O1 -o ladrao ladrao.c && gcc -static -O1 -o trocammap trocammap.c || { echo "ERRO gcc"; exit 1; }
  HL=$(sha256sum leitor | cut -d' ' -f1); HA=$(sha256sum ladrao | cut -d' ' -f1)
  echo "  leitor sha256=${HL:0:16} ($([ $HL = 82fe7aa0b1b747b77927ae8333cf1bb4d76397e6f441ca24468177cb487670a3 ] && echo igual || echo DIFERENTE) ao de 07/12)"
  echo "  ladrao sha256=${HA:0:16} ($([ $HA = f6d6010fb559b1b62cb694be32981f1023e1555cfee487e32140ba364388e9cb ] && echo igual || echo DIFERENTE) ao de 07/12)"
}
pol() { # $1 nome ; $2 corpo do spec depois do podSelector
kubectl apply -f - 2>&1 <<EOF | grep -v 'created\|configured' | sed 's/^/    /'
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
}
SEL_SEGREDO='    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/run/secrets/"'
LSM_OPEN='  lsmhooks:
  - hook: "file_open"
    args:
    - index: 0
      type: "file"
    selectors:'
A_BODY="$LSM_OPEN
    - matchBinaries:
      - operator: \"NotIn\"
        values:
        - \"/app/leitor\"
      matchArgs:
      - index: 0
        operator: \"Prefix\"
        values:
        - \"/run/secrets/\"
      matchActions:
      - action: Override
        argError: -1
      - action: NoPost"
pol_a() { pol so-o-app-le-o-segredo "$A_BODY"; }
pol_hash() { pol hash-de-quem-executa "  lsmhooks:
  - hook: \"bprm_check_security\"
    args:
    - index: 0
      type: \"linux_binprm\"
    selectors:
    - matchActions:
      - action: Post
        imaHash: $1"; }
espera_agentes() { # os 3 agentes Tetragon e os 2 KubeArmor prontos; atualiza TPODS
  for i in $(seq 1 60); do r=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} .*2/2 +Running'); t=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} '); [ "$r" -eq 3 ] && [ "$t" -eq 3 ] && [ "$(pgrep -x tetragon | wc -l)" -eq 3 ] && [ "$(pgrep -x kubearmor | wc -l)" -eq 2 ] && break; sleep 5; done
  TPODS=$(kubectl -n kube-system get pods -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$' | cut -d/ -f2 | tr '
' ' '); }
MOP='tetragon_msg_op_total'
