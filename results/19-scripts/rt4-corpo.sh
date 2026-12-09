# q9: a politica LSM do repositorio (T) gera eventos/custo em aberturas que NAO casam com a regra? E mexe com o pod api?
ML='tetragon_events_total\{.*PROCESS_LSM'
P=pagamentos
step "q9 preparo"
espera_agentes; mata_tetra
kubectl -n $P delete tracingpolicynamespaced,kubearmorpolicy --all >/dev/null 2>&1
agente_do_pod $P outro; echo "  pod outro no no $NODE, agente $TP"; orfaos
fase() { # $1 rotulo ; $2 pod ; $3 comando
  sleep 6; msnap m0; t0=$(agora)
  t=$( { time timeout 300 kubectl -n $P exec $2 -- sh -c "$3" >/dev/null 2>&1; } 2>&1 | tail -1 )
  sleep 5; msnap m1
  exporta $t0 > exp.json
  n=$(grep -c '"process_lsm"' exp.json)
  top=$(grep '"process_lsm"' exp.json | jq -r '[.process_lsm.process.pod.name, (.process_lsm.process.binary|split("/")|last), (.process_lsm.args[0].file_arg.path // "?" | sub("\.\.[0-9_.]+";".."))] | join(" ")' 2>/dev/null | sort | uniq -c | sort -rn | head -3 | awk '{printf "[%s x %s %s %s] ", $1, $2, $3, $4}')
  echo "RESQ9|$1|pod=$2|tempo_s=$t|msg_kernel=$(mdelta m0 m1 "$MOP")|ev_LSM=$(mdelta m0 m1 "$ML")|export_lsm=$n|$top"
}
H200='i=0; while [ $i -lt 200 ]; do cat /etc/hostname >/dev/null; i=$((i+1)); done'
step "sem politica"
fase "sem-politica: 200 cat hostname" outro "$H200"
step "politica T (policies/tetragon-lsm.yaml: file_open, Prefix /run/secrets/, Override)"
kubectl apply -f - >/dev/null <<EOF2
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: bloquear-segredo-outro-lsm
  namespace: $P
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
EOF2
pol_ok bloquear-segredo-outro-lsm
fase "T, antes de qualquer negacao: 200 cat hostname" outro "$H200"
fase "T: parado 20 s (sleep 20)" outro "sleep 20"
fase "T: 1 cat do segredo (negado)" outro "cat /run/secrets/token"
fase "T, depois da negacao: 200 cat hostname" outro "$H200"
fase "T: parado 20 s (sleep 20)" outro "sleep 20"
fase "T: 200 cat hostname no pod api (fora da regra)" api "$H200"
ok=0; for i in 1 2 3 4 5 6 7 8 9 10; do timeout 30 kubectl -n $P exec api -- cat /run/secrets/token 2>/dev/null | grep -q token-api && ok=$((ok+1)); done
echo "RESQ9|T: pod api leu o proprio segredo em $ok de 10 tentativas"
plist
kubectl -n $P delete tracingpolicynamespaced --all >/dev/null 2>&1
sleep 5; orfaos
step "FIM q9"
