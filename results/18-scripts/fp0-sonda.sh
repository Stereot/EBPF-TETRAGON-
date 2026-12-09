# fp0: sonda do ambiente para o experimento de fingerprint (hash do binario)
echo "== kernel / LSM / IMA"
uname -r; cat /sys/kernel/security/lsm; echo
grep -E '^CONFIG_(IMA|INTEGRITY)=' /boot/config-$(uname -r)
ls /sys/kernel/security/ima/ 2>&1 | tr '\n' ' '; echo
cat /proc/cmdline
echo "== cluster"
kubectl get nodes --no-headers | awk '{print $1, $2}'
kubectl -n kube-system get pods -o wide --no-headers | grep tetragon | awk '{print $1, $2, $3, $7}'
kubectl -n kubearmor get pods --no-headers | awk '{print $1, $2, $3}'
kubectl -n pagamentos get pods -o wide --no-headers | awk '{print $1, $2, $3, $7}'
kubectl get tracingpolicy,tracingpolicynamespaced,kubearmorpolicy -A --no-headers 2>&1 | head
echo "== tetragon: opcoes ligadas a hash/ima"
TP=$(kubectl -n kube-system get pods --no-headers | grep -E '^tetragon-[a-z0-9]{5} ' | head -1 | awk '{print $1}')
kubectl -n kube-system exec $TP -c tetragon -- tetragon --help 2>&1 | grep -i -E 'ima|hash' | head
kubectl -n kube-system exec $TP -c tetragon -- tetra getevents --help 2>&1 | grep -i -E 'ima|hash|event-types|-e,' | head
echo "== CRD: campos dos seletores e das acoes"
kubectl explain tracingpolicynamespaced.spec.lsmhooks.selectors 2>&1 | grep -E '^  [a-zA-Z]+' | awk '{print $1}' | tr '\n' ' '; echo
kubectl explain tracingpolicynamespaced.spec.lsmhooks.selectors.matchActions 2>&1 | grep -E '^  [a-zA-Z]+' | awk '{print $1}' | tr '\n' ' '; echo
kubectl explain tracingpolicynamespaced.spec.lsmhooks.selectors.matchBinaries 2>&1 | grep -E '^  [a-zA-Z]+' | awk '{print $1}' | tr '\n' ' '; echo
echo "== ferramentas"
which jq python3 gcc 2>&1 | tr '\n' ' '; echo
cut -d' ' -f1-3 /proc/loadavg; free -m | sed -n 2p
