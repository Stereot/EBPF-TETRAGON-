# r2: (H) custo de coletar o hash, refeito em VM limpa, ordem balanceada, 6 ciclos, dois tamanhos de binario;
#     (R) vigia fora do kernel, 5 execucoes, com o horario do evento do kernel e a morte real do processo.
ML='tetragon_events_total\{.*PROCESS_LSM'
step "r2 preparo"
espera_agentes
mata_tetra; limpa; kubectl -n pagamentos delete tracingpolicynamespaced,kubearmorpolicy --all >/dev/null 2>&1
[ -x leitor ] || compila
novo_pod; echo "  pod no no $NODE, agente $TP"; orfaos
head -c 20000000 /dev/urandom > pad.bin; cat leitor pad.bin > grande; chmod 755 grande
kubectl -n $NS exec -i app -- sh -c "cat > /tmp/grande && chmod 755 /tmp/grande" < grande
x "ls -l /bin/busybox /tmp/grande | cut -c24-70 | tr '\n' ' '; /tmp/grande /etc/hostname"

step "H: custo do hash por execucao (WP = 500 x cat, binario de 1 MB; WG = 100 x binario de 21 MB; 6 ciclos, ordem balanceada)"
WP="i=0; while [ \$i -lt 500 ]; do cat /etc/hostname >/dev/null; i=\$((i+1)); done"
WG="i=0; while [ \$i -lt 100 ]; do /tmp/grande /etc/hostname >/dev/null; i=\$((i+1)); done"
med() { # $1 condicao (N sem politica, P Post sem hash, H Post com hash) ; $2 ciclo
  limpa; sleep 4
  case $1 in P) pol_hash false; pol_ok hash-de-quem-executa >/dev/null || echo "ATENCAO: politica nao ficou enabled";;
             H) pol_hash true;  pol_ok hash-de-quem-executa >/dev/null || echo "ATENCAO: politica nao ficou enabled";; esac
  sleep 8
  for wl in WP WG; do
    eval "cmd=\$$wl"
    sleep 8; espera_carga 8; l0=$(load1); msnap m0; c0=$(ticks tetragon)
    t=$( { time timeout 900 kubectl -n $NS exec app -- sh -c "$cmd" >/dev/null; } 2>&1 | tail -1 )
    c1=$(ticks tetragon); msnap m1
    echo "RESH|$1|$wl|ciclo$2|tempo_s=$t|cpu_tetragon_s=$(awk -v a=$c0 -v b=$c1 'BEGIN{printf "%.2f",(b-a)/100}')|ev_LSM=$(mdelta m0 m1 "$ML")|msg_kernel=$(mdelta m0 m1 "$MOP")|load_antes=$l0"
  done
}
c=0
for ordem in "N P H" "P H N" "H N P" "N H P" "H P N" "P N H"; do
  c=$((c+1)); for cond in $ordem; do med $cond $c; done
done
limpa; orfaos

step "R: vigia fora do kernel - alerta e apaga o pod quando o hash executado nao esta na lista (5 execucoes)"
HL=sha256:$(sha256sum leitor | cut -d' ' -f1)
dif() { awk -v a="$1" -v b="$2" 'BEGIN{if (a==""||b=="") print "?"; else printf "%.2f", b-a}'; }
for r in 1 2 3 4 5; do
  limpa; sleep 5; novo_pod; pol_a; ativa; pol_hash true; pol_ok hash-de-quem-executa >/dev/null
  HB=sha256:$(kubectl -n $NS exec app -- sha256sum /bin/busybox | cut -d' ' -f1)
  U1=$(kubectl -n $NS get pod app -o jsonpath='{.metadata.uid}'); U2=${U1//-/_}
  PIDP=$(for p in $(pgrep -x sleep); do grep -qE "$U1|$U2" /proc/$p/cgroup 2>/dev/null && echo $p; done | head -1)
  rm -f vigia.log morto.txt
  ( timeout 70 kubectl -n kube-system exec $TP -c tetragon -- tetra getevents -o json 2>/dev/null \
    | jq --unbuffered -r 'select(.process_lsm != null) | select(.process_lsm.process.pod.namespace=="fp") | select(.process_lsm.ima_hash != null) | [.process_lsm.ima_hash, (.process_lsm.args[0].linux_binprm_arg.path // "?"), .process_lsm.process.pod.name, .time] | @tsv' \
    | while IFS=$'\t' read h p pod tev; do
        case " $HL $HB " in *" $h "*) ;; *)
          ta=$(date +%s.%N)
          kubectl -n $NS delete pod $pod --grace-period=0 --force >/dev/null 2>&1
          echo "$tev $ta $(date +%s.%N) $p ${h:0:23}"; break;; esac
      done ) > vigia.log 2>&1 &
  sleep 12
  if [ -n "$PIDP" ]; then ( while [ -d /proc/$PIDP ]; do sleep 0.05; done; date +%s.%N > morto.txt ) & WATCH=$!; else WATCH=; fi
  okl=$(timeout 30 kubectl -n $NS exec app -- /app/leitor 2>&1 | grep -c LEGITIMO)
  sleep 3
  t0=$(date +%s.%N)
  out=$(timeout 40 kubectl -n $NS exec app -- sh -c "cp /tmp/ladrao /app/leitor; /app/leitor" 2>&1 | head -1)
  t1=$(date +%s.%N)
  sleep 25; [ -n "$WATCH" ] && kill $WATCH 2>/dev/null
  tev=; ta=; td=; p=; h=
  [ -s vigia.log ] && read tev ta td p h < vigia.log
  tevs=; [ -n "$tev" ] && tevs=$(date -d "$tev" +%s.%N 2>/dev/null)
  tm=; [ -s morto.txt ] && tm=$(cat morto.txt)
  echo "RESR|rodada$r|app_ok_antes=$okl|vazou=$(echo "$out" | grep -c exfiltrei)|comando_do_atacante_s=$(dif $t0 $t1)|exec->alerta_s=$(dif "$tevs" "$ta")|exec->delete_aceito_s=$(dif "$tevs" "$td")|exec->processo_do_pod_morto_s=$(dif "$tevs" "$tm")|inicio_do_comando->exec_s=$(dif $t0 "$tevs")|alvo=$p $h"
  mata_tetra
done
limpa; orfaos
step "FIM r2"
