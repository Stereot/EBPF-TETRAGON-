N=1000
TIMEFORMAT='%R'
step() { echo "STEP|$(date +%T)|$*"; }
espera_carga() {
  for i in 1 2 3 4 5 6; do
    l=$(cut -d' ' -f1 /proc/loadavg)
    awk -v l="$l" 'BEGIN{exit !(l < 5.5)}' && break
    sleep 5
  done
  echo "carga antes: $(cut -d' ' -f1 /proc/loadavg)"
}
procs() { for n in $1; do ps -C $n -o comm=,pid=,cputimes=,rss= ; done; }
medir() { # $1 condicao, $2 nomes ps dos agentes (pode ser vazio), $3 rodadas
  espera_carga
  procs "$2" > /tmp/p0.txt
  w0=0
  for i in $(seq 1 $3); do
    t=$( { time timeout 400 kubectl -n pagamentos exec outro -- sh -c "i=0; while [ \$i -lt $N ]; do cat /etc/hostname >/dev/null; i=\$((i+1)); done"; } 2>&1 | tail -1 )
    echo "RES|$1|rodada$i|$t"
    w0=$(awk -v a="$w0" -v b="$t" 'BEGIN{print a+b}')
  done
  procs "$2" > /tmp/p1.txt
  awk -v cond="$1" -v wall="$w0" 'NR==FNR{c0[$2]=$3; next} {d=$3-c0[$2]; tot[$1]+=d; if (d>mx[$1]) mx[$1]=d; rss[$1]+=$4; if ($4>mr[$1]) mr[$1]=$4} END{for (n in tot) printf "CPU|%s|%s|cpu_total_s=%d|cpu_max_agente_s=%d|rss_total_kb=%d|rss_max_kb=%d|relogio_s=%.1f|cpu_pct_total=%.0f|cpu_pct_max_agente=%.0f\n", cond, n, tot[n], mx[n], rss[n], mr[n], wall, tot[n]/wall*100, mx[n]/wall*100}' /tmp/p0.txt /tmp/p1.txt
  echo "CARGA|$1|load1_fim=$(cut -d' ' -f1 /proc/loadavg)"
}
ka_ds() { kubectl -n kubearmor get ds -o name | head -1; }
ka_on()  { kubectl -n kubearmor patch $(ka_ds) -p '{"spec":{"template":{"spec":{"nodeSelector":{"desligado":null}}}}}' >/dev/null; kubectl -n kubearmor scale deploy --all --replicas=1 >/dev/null; }
ka_off() { kubectl -n kubearmor scale deploy --all --replicas=0 >/dev/null; kubectl -n kubearmor patch $(ka_ds) -p '{"spec":{"template":{"spec":{"nodeSelector":{"desligado":"sim"}}}}}' >/dev/null
  for i in $(seq 1 20); do n=$(timeout 15 kubectl -n kubearmor get pods --no-headers 2>/dev/null | grep -c 'bpf-containerd'); [ "$n" -eq 0 ] && break; sleep 5; done; }
t_on()  { kubectl -n kube-system patch ds tetragon -p '{"spec":{"template":{"spec":{"nodeSelector":{"desligado":null}}}}}' >/dev/null
  for i in $(seq 1 24); do n=$(timeout 15 kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} .*2/2 +Running'); [ "$n" -ge 3 ] && break; sleep 5; done; sleep 10; }
t_off() { kubectl -n kube-system patch ds tetragon -p '{"spec":{"template":{"spec":{"nodeSelector":{"desligado":"sim"}}}}}' >/dev/null
  for i in $(seq 1 20); do n=$(timeout 15 kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cE '^tetragon-[a-z0-9]{5} '); [ "$n" -eq 0 ] && break; sleep 5; done; }
limpa_pol() { kubectl -n pagamentos delete tracingpolicynamespaced --all --ignore-not-found >/dev/null 2>&1; kubectl -n pagamentos delete kubearmorpolicy --all --ignore-not-found >/dev/null 2>&1; }
aplica_ka() { kubectl apply -f - >/dev/null <<EOF
apiVersion: security.kubearmor.com/v1
kind: KubeArmorPolicy
metadata:
  name: bloquear-segredo-outro
  namespace: pagamentos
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
}
aplica_t() { kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: bloquear-segredo-outro
  namespace: pagamentos
spec:
  podSelector:
    matchLabels:
      app: outro
  kprobes:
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
      - action: Sigkill
      - action: Override
        argError: -1
EOF
}
espera_ativa() { # a politica vale quando a leitura do segredo pelo outro nao mostra o token e falha
  for i in $(seq 1 30); do
    sleep 5
    out=$(timeout 30 kubectl -n pagamentos exec outro -- cat /run/secrets/token 2>&1); rc=$?
    if ! echo "$out" | grep -q "token-api" && [ $rc -ne 0 ]; then echo "politica ativa apos ~$((i*5))s (exit=$rc)"; return 0; fi
  done
  echo "ATENCAO: politica nao ficou ativa"; return 1
}

falco_on() {
  docker rm -f falco >/dev/null 2>&1
  docker run -d --name falco --privileged -v /var/run/docker.sock:/host/var/run/docker.sock -v /proc:/host/proc:ro -v /etc:/host/etc:ro -v $HOME/falco-rules/lab.yaml:/etc/falco/rules.d/lab.yaml falcosecurity/falco:latest >/dev/null
  for i in $(seq 1 15); do sleep 5; docker logs falco 2>&1 | grep -q "Loaded event sources" && break; done
  sleep 5
}
falco_off() { docker rm -f falco >/dev/null 2>&1; }
alerta() { # $1 rotulo
  n0=$(docker logs falco 2>&1 | grep -c 'SEGREDO lido')
  timeout 30 kubectl -n pagamentos exec outro -- cat /run/secrets/token >/dev/null 2>&1
  timeout 30 kubectl -n pagamentos exec api -- cat /run/secrets/token >/dev/null 2>&1
  sleep 6
  n1=$(docker logs falco 2>&1 | grep -c 'SEGREDO lido')
  echo "ALERTAS|$1|novos=$((n1-n0))"
  docker logs falco 2>&1 | grep 'SEGREDO lido' | tail -2 | cut -c1-230 | sed "s/^/ALERTAS|$1|amostra: /"
}
lsm_teste() {
  for pod in outro api; do
    out=$(timeout 30 kubectl -n pagamentos exec $pod -- cat /run/secrets/token 2>&1); rc=$?
    echo "LSM|$pod exit=$rc saida=$(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-100)"
  done
  echo "LSM|outro_hostname=$(timeout 30 kubectl -n pagamentos exec outro -- cat /etc/hostname 2>&1 | head -1)"
}
aplica_lsm() { kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: bloquear-segredo-outro-lsm
  namespace: pagamentos
spec:
  podSelector:
    matchLabels:
      app: outro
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
}
ka_espera() { for i in $(seq 1 60); do n=$(timeout 15 kubectl -n kubearmor get pods --no-headers 2>/dev/null | grep -c 'bpf-containerd.* Running'); [ "$n" -ge 2 ] && break; sleep 5; done; echo "KubeArmor agentes prontos: $n"; }
# d8: custo da REGRA no caminho em que ela e avaliada (feedback: medir o Tetragon com a mesma politica do KubeArmor)
# Cargas "open" (sem criar processo, NO iteracoes) e cargas "exec" (cat, NE iteracoes).
NO=100000; NE=1000; RO=5; RE=3
L0="i=0; while [ \$i -lt $NO ]; do i=\$((i+1)); done; echo falhas=0"
LA="i=0; f=0; while [ \$i -lt $NO ]; do x=; read x < /run/secrets/token; [ -n \"\$x\" ] || f=\$((f+1)); i=\$((i+1)); done 2>/dev/null; echo falhas=\$f"
LB="i=0; f=0; while [ \$i -lt $NO ]; do x=; read x < /etc/hostname; [ -n \"\$x\" ] || f=\$((f+1)); i=\$((i+1)); done 2>/dev/null; echo falhas=\$f"
LC="$LA"
LD="i=0; f=0; while [ \$i -lt $NE ]; do cat /etc/hostname >/dev/null 2>&1 || f=\$((f+1)); i=\$((i+1)); done; echo falhas=\$f"
LE="i=0; f=0; while [ \$i -lt $NE ]; do cat /run/secrets/token >/dev/null 2>&1 || f=\$((f+1)); i=\$((i+1)); done; echo falhas=\$f"
# rotulo ; pod ; rodadas
desc() { case $1 in
  L0) echo "outro;$RO;laco vazio (referencia)";;
  LA) echo "api;$RO;open do segredo, pod FORA da regra";;
  LB) echo "outro;$RO;open de /etc/hostname, pod na regra, caminho fora";;
  LC) echo "outro;$RO;open do segredo, pod e caminho NA regra";;
  LD) echo "outro;$RE;cat /etc/hostname (exec + open fora da regra)";;
  LE) echo "outro;$RE;cat do segredo (exec + open NA regra)";;
esac; }
medirp() { # $1 cond ; $2 agentes ps ; $3 cargas a pular (ex.: "LC")
  for ln in L0 LA LB LC LD LE; do
    case " $3 " in *" $ln "*) echo "RES|$1|$ln|pulada"; continue;; esac
    d=$(desc $ln); pod=${d%%;*}; r=${d#*;}; r=${r%%;*}
    eval "w=\$$ln"
    espera_carga >/dev/null
    procs "$2" > /tmp/p0.txt
    w0=0
    for i in $(seq 1 $r); do
      out=$( { time timeout 600 kubectl -n pagamentos exec $pod -- sh -c "$w"; } 2>&1 )
      t=$(echo "$out" | tail -1); f=$(echo "$out" | grep -o 'falhas=[0-9]*' | tail -1)
      echo "RES|$1|$ln|rodada$i|$t|${f:-falhas=?}"
      w0=$(awk -v a="$w0" -v b="$t" 'BEGIN{print a+b}')
    done
    procs "$2" > /tmp/p1.txt
    awk -v cond="$1|$ln" -v wall="$w0" 'NR==FNR{c0[$2]=$3; next} {d=$3-c0[$2]; tot[$1]+=d} END{for (n in tot) printf "CPU|%s|%s|cpu_total_s=%d|relogio_s=%.1f|cpu_pct_total=%.0f\n", cond, n, tot[n], wall, tot[n]/wall*100}' /tmp/p0.txt /tmp/p1.txt
  done
  echo "CARGA|$1|load1_fim=$(cut -d' ' -f1 /proc/loadavg)"
}
verifica() { # $1 cond
  for pod in outro api; do
    out=$(timeout 30 kubectl -n pagamentos exec $pod -- cat /run/secrets/token 2>&1); rc=$?
    echo "CHK|$1|$pod exit=$rc saida=$(echo "$out" | head -1 | cut -c1-90)"
  done
  echo "CHK|$1|outro_hostname=$(timeout 30 kubectl -n pagamentos exec outro -- cat /etc/hostname 2>&1 | head -1)"
}
step "d8 inicio: aguardando o cluster"
for i in $(seq 1 90); do
  n=$(timeout 15 kubectl get nodes --no-headers 2>/dev/null | grep -c ' Ready')
  p=$(timeout 15 kubectl -n pagamentos get pods --no-headers 2>/dev/null | grep -c ' Running')
  [ "$n" -ge 3 ] && [ "$p" -ge 2 ] && break
  sleep 6
done
limpa_pol; t_off
echo "AGENTES_VIVOS|kubearmor=$(pgrep -x kubearmor | wc -l) tetragon=$(pgrep -x tetragon | wc -l) falco=$(pgrep -x falco | wc -l)"
sleep 30
step "1 baseline (sem agentes)"
verifica "baseline"
medirp "baseline" "" ""
step "2 Tetragon sem politica"
t_on
medirp "Tetragon-sem-politica" "tetragon" ""
step "3 Tetragon LSM file_open + Override (equivalente ao Block)"
aplica_lsm; espera_ativa
verifica "Tetragon-LSM"
medirp "Tetragon-LSM" "tetragon" ""
step "4 Tetragon kprobe Override+Sigkill (LC pulada: mataria o shell da medicao)"
limpa_pol; sleep 10
aplica_t; espera_ativa
verifica "Tetragon-kprobe"
medirp "Tetragon-kprobe" "tetragon" "LC"
step "5 troca: Tetragon desligado, KubeArmor ligado, sem politica"
limpa_pol; t_off
ka_on; ka_espera
sleep 60
echo "AGENTES_VIVOS|kubearmor=$(pgrep -x kubearmor | wc -l) tetragon=$(pgrep -x tetragon | wc -l)"
medirp "KubeArmor-sem-politica" "kubearmor" ""
step "6 KubeArmor Block"
aplica_ka; espera_ativa
verifica "KubeArmor-Block"
medirp "KubeArmor-Block" "kubearmor" ""
limpa_pol
step "FIM"
