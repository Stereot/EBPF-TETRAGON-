. ~/pr-pedro/demo/lib.sh
K="kubectl -n pagamentos"
P=~/pr-pedro/policies/pareadas
ta(){ # rotulo, cmd no pod outro
  o=$(timeout 25 $K exec outro -- sh -c "$2" 2>&1); r=$?; printf "  %-44s rc=%-3s %s\n" "$1" "$r" "$(echo "$o"|head -1|cut -c1-60)"; }
IP=$($K get pod api -o jsonpath='{.status.podIP}')
$K exec api -- sh -c 'mkdir -p /tmp/www; echo ok-api >/tmp/www/index.html; killall httpd 2>/dev/null; httpd -p 8080 -h /tmp/www'
$K exec outro -- sh -c 'mkdir -p /tmp/app; cp -f /bin/cat /tmp/app/cat; cp -f /bin/true /tmp/bin-proibido; cp -f /bin/busybox /tmp/outro-nome'
limpa_pol; espera_liberar
echo "== A0 controle sem politica"
ta "bin-proibido" /tmp/bin-proibido; ta "wget" "wget -T 3 -qO- http://$IP:8080/index.html"; ta "where wget" "ls -l /usr/bin/wget /bin/wget"
for f in ka tet; do
  for y in arquivo-binario processo rede; do
    limpa_pol; espera_liberar
    $K apply -f $P/$f-$y.yaml >/dev/null; echo "== A $f-$y"
    if [ $y = arquivo-binario ]; then espera_acao || echo NAO_VALEU
      for b in "cat /run/secrets/token" "head -1 /run/secrets/token" "/bin/head -1 /run/secrets/token" "grep . /run/secrets/token" "/tmp/app/cat /run/secrets/token"; do
        o=$(timeout 25 $K exec outro -- $b 2>&1); printf "  %-44s rc=%-3s %s\n" "$b" $? "$(echo "$o"|head -1|cut -c1-60)"; done
    else sleep 12
      ta "bin-proibido" /tmp/bin-proibido; ta "wget" "wget -T 3 -qO- http://$IP:8080/index.html"; ta "udp nslookup" "nslookup -timeout=3 kubernetes.default.svc.cluster.local"; fi
    $K get tracingpolicynamespaced -o wide 2>/dev/null | tail -1
  done
done
limpa_pol
echo "== B papeis"
cat <<'Y' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata: {name: papeis, namespace: pagamentos, labels: {app: papeis}}
spec:
  nodeName: lab-worker2
  containers:
  - name: main
    image: busybox:1.37
    command: ["sh","-c","adduser -D -u 2001 admin; adduser -D -u 2002 dev; adduser -D -u 2003 convidado; mkdir -p /srv; echo config-do-app > /srv/config.txt; chmod 644 /srv/config.txt; echo segredo-do-admin > /srv/dono.txt; chown admin /srv/dono.txt; chmod 644 /srv/dono.txt; sleep 1000000"]
    volumeMounts: [{name: s, mountPath: /run/secrets, readOnly: true}]
  volumes: [{name: s, secret: {secretName: api-token}}]
Y
$K wait --for=condition=Ready pod/papeis --timeout=120s; sleep 3
matriz(){ echo "  -- $1"; for u in root admin dev convidado; do l="    $(printf %-10s $u)"; for a in /run/secrets/token /srv/config.txt /srv/dono.txt /etc/hostname; do
  o=$(timeout 25 $K exec papeis -- su $u -s /bin/sh -c "cat $a" 2>&1); r=$?; [ $r = 0 ] && l="$l | $a LE" || l="$l | $a NEGA($r)"; done; echo "$l"; done; }
matriz "sem politica"
pol_lsm(){ cat <<'Y'
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata: {name: papeis-lsm, namespace: pagamentos}
spec:
  podSelector: {matchLabels: {app: papeis}}
  lsmhooks:
  - hook: "file_open"
    args:
    - {index: 0, type: "file"}
    - {index: 1, type: "int", source: "current_task", resolve: "cred.uid.val"}
    selectors:
    - matchArgs:
      - {index: 0, operator: "Prefix", values: ["/run/secrets/"]}
      - {index: 1, operator: "NotEqual", values: ["2001"]}
      matchActions: [{action: Override, argError: -1}]
    - matchArgs:
      - {index: 0, operator: "Equal", values: ["/srv/config.txt"]}
      - {index: 1, operator: "Equal", values: ["2003"]}
      matchActions: [{action: Override, argError: -1}]
Y
}
pol_kp(){ cat <<'Y'
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata: {name: papeis-kp, namespace: pagamentos}
spec:
  podSelector: {matchLabels: {app: papeis}}
  kprobes:
  - call: "security_file_open"
    syscall: false
    args:
    - {index: 0, type: "file"}
    data:
    - {index: 0, type: "int", source: "current_task", resolve: "cred.uid.val"}
    selectors:
    - matchArgs:
      - {index: 0, operator: "Prefix", values: ["/run/secrets/"]}
      matchData:
      - {index: 0, operator: "NotEqual", values: ["2001"]}
      matchActions: [{action: Override, argError: -1}]
    - matchArgs:
      - {index: 0, operator: "Equal", values: ["/srv/config.txt"]}
      matchData:
      - {index: 0, operator: "Equal", values: ["2003"]}
      matchActions: [{action: Override, argError: -1}]
Y
}
T=$(pod_tetragon_no lab-worker2)
for v in lsm kp; do limpa_pol; sleep 4; pol_$v | kubectl apply -f -; sleep 15
  kubectl -n kube-system exec $T -c tetragon -- tetra tp list 2>&1 | cut -c1-160
  kubectl -n kube-system exec $T -c tetragon -- tetra tp list -o json 2>/dev/null | tr ',' '\n' | grep -i '"error"' | head -3
  matriz "Tetragon $v"; done
limpa_pol; sleep 4
for act in Block Allow; do cat <<Y | kubectl apply -f -
apiVersion: security.kubearmor.com/v1
kind: KubeArmorPolicy
metadata: {name: papeis-ka, namespace: pagamentos}
spec:
  selector: {matchLabels: {app: papeis}}
  file:
    matchPaths:
    - path: /srv/dono.txt
      ownerOnly: true
  action: $act
Y
sleep 20; matriz "KubeArmor ownerOnly $act"; limpa_pol; sleep 8; done
matriz "apos limpar"
echo FIM; uptime
