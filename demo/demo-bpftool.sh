#!/usr/bin/env bash
# Prova no kernel por que criar processo (execve) custa mais que abrir arquivo (open):
# liga kernel.bpf_stats_enabled=1 temporariamente e mede quantas vezes cada programa eBPF
# rodou (run_cnt) e quanto tempo gastou no kernel (run_time_ns) com bpftool.
# Uso: ./demo-bpftool.sh [N=300]
set -uo pipefail
. "$(dirname "$0")/lib.sh"
export PATH="$PATH:/usr/sbin:/sbin"
N=${1:-300}

command -v bpftool >/dev/null 2>&1 || { echo "bpftool nao encontrado (/usr/sbin/bpftool)."; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 nao encontrado."; exit 1; }
kubectl -n "$NS" exec outro -- /bin/true 2>/dev/null || { echo "Pod 'outro' nao encontrado. Rode ./instalar.sh primeiro."; exit 1; }

echo "Ativando estatisticas de eBPF no kernel (pede sudo se necessario)..."
sudo sysctl -q -w kernel.bpf_stats_enabled=1 || { echo "Falha ao ativar kernel.bpf_stats_enabled."; exit 1; }
restaura() {
  sudo sysctl -q -w kernel.bpf_stats_enabled=0 >/dev/null 2>&1 || true
  rm -f /tmp/bpf-antes-$$.json /tmp/bpf-depois-$$.json
}
trap restaura EXIT

compara_bpf() { # $1 = titulo ; $2 = comando dentro do laco no pod outro
  local a=/tmp/bpf-antes-$$.json b=/tmp/bpf-depois-$$.json
  echo
  echo "== $1 ($N iteracoes no pod 'outro') =="
  sudo bpftool -j prog show > "$a"
  kubectl -n "$NS" exec outro -- sh -c "i=0; while [ \$i -lt $N ]; do $2; i=\$((i+1)); done"
  sudo bpftool -j prog show > "$b"

  python3 - "$a" "$b" <<'PY'
import json, sys

antes = {p["id"]: p for p in json.load(open(sys.argv[1]))}
depois = {p["id"]: p for p in json.load(open(sys.argv[2]))}
linhas = []
for pid, p in depois.items():
    a = antes.get(pid, {})
    dc = p.get("run_cnt", 0) - a.get("run_cnt", 0)
    dt = p.get("run_time_ns", 0) - a.get("run_time_ns", 0)
    if dc <= 0 and dt <= 0:
        continue
    donos = ",".join(sorted({x.get("comm", "?") for x in p.get("pids", [])})) or "-"
    media_us = (dt / 1000.0 / dc) if dc > 0 else 0.0
    linhas.append((dt, pid, p.get("type", "?"), p.get("name", "-"), donos, dc, dt / 1e6, media_us))

linhas.sort(reverse=True)
print(f"  {'ID':>5}  {'TIPO':<15} {'PROGRAMA':<24} {'PROCESSO':<14} {'CHAMADAS':>10} {'TOTAL(ms)':>10} {'MEDIA(us)':>10}")
for _, pid, tipo, nome, donos, dc, ms, us in linhas[:10]:
    print(f"  {pid:>5}  {tipo:<15} {nome[:24]:<24} {donos[:14]:<14} {dc:>10} {ms:>10.2f} {us:>10.2f}")
if not linhas:
    print("  (nenhum programa eBPF contabilizou chamadas no periodo)")
PY
}

compara_bpf "Carga 1: so abrir arquivo (sem execve)" 'read x < /etc/hostname'
compara_bpf "Carga 2: criar processo (/bin/true -> execve)" '/bin/true'
echo
echo "Interpretacao: compare CHAMADAS e TOTAL(ms) entre Carga 1 e Carga 2."
echo "Os programas ligados a execve/bprm/processo disparam pesado na Carga 2, explicando a diferenca de tempo."
