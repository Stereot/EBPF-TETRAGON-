#!/bin/bash
# DEMO RAPIDA (~40 s) - Tetragon: Sigkill sozinho vaza; Override+Sigkill e gancho LSM bloqueiam. Pre-requisito: ./prep-tetragon.sh
. "$(dirname "$0")/lib.sh"
base() { cat <<YAML
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: demo
  namespace: pagamentos
spec:
  podSelector:
    matchLabels:
      app: outro
YAML
}
kp() { cat <<YAML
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
YAML
}
roda() { # $1 titulo ; stdin = politica
  echo "== $1"; kubectl apply -f - >/dev/null
  sleep 6   # carga da politica
  le_segredo outro; le_segredo api; limpa_pol; sleep 3; echo
}
{ base; kp; echo "      - action: Sigkill"; } | roda "1. So Sigkill (o processo morre, mas o segredo ja saiu)"
{ base; kp; printf '      - action: Sigkill\n      - action: Override\n        argError: -1\n'; } | roda "2. Override + Sigkill"
{ base; cat <<'YAML'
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
YAML
} | roda "3. Gancho LSM (file_open) + Override"
