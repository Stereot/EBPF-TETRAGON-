"""Resume as linhas RES17 do reteste intercalado (rt3). Uso: python parse-rt3.py <log>"""
import re
import statistics as st
import sys
from collections import defaultdict

d = defaultdict(list)
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    if not line.startswith("RES17|"):
        continue
    p = line.strip().split("|")
    cond, load, ciclo = p[1], p[2], p[3]
    kv = dict(x.split("=", 1) for x in p[4:] if "=" in x)
    d[(cond, load)].append({k: float(v) for k, v in kv.items() if re.fullmatch(r"-?[\d.]+", v)} | {"ciclo": ciclo})


def med(xs):
    return st.median(xs)


for load in ("LC", "LD", "LE"):
    print(f"\n== {load} ==")
    print("cond  n  tempo mediana (min-max)       cpuT med (min-max)      cpuK med (min-max)     %T   %K   evLSM med  evKP med  msg med  perdidos med")
    for cond in ("S", "T", "TN", "K", "KP"):
        r = d.get((cond, load), [])
        if not r:
            continue
        t = [x["tempo_s"] for x in r]
        ct = [x["cpu_tetragon_s"] for x in r]
        ck = [x["cpu_kubearmor_s"] for x in r]
        pt = [100 * a / b for a, b in zip(ct, t)]
        pk = [100 * a / b for a, b in zip(ck, t)]
        print(
            f"{cond:4} {len(r):2}  {med(t):6.1f} ({min(t):5.1f}-{max(t):5.1f})   "
            f"{med(ct):6.2f} ({min(ct):5.2f}-{max(ct):5.2f})   {med(ck):6.2f} ({min(ck):5.2f}-{max(ck):5.2f})  "
            f"{med(pt):4.0f} {med(pk):4.0f}   {med([x['ev_LSM'] for x in r]):8.0f} {med([x['ev_KPROBE'] for x in r]):8.0f} "
            f"{med([x['msg_kernel'] for x in r]):8.0f} {med([x['perdidos'] for x in r]):8.0f}"
        )
        print("       tempos por ciclo:", " ".join(f"{x['ciclo'][-1]}:{x['tempo_s']:.1f}" for x in r))

# comparacoes pareadas por ciclo
print("\n== diferencas pareadas por ciclo (segundos) ==")
for load in ("LC", "LD", "LE"):
    for a, b in (("T", "K"), ("T", "TN"), ("TN", "K"), ("T", "S"), ("K", "S"), ("TN", "S"), ("KP", "S")):
        ra = {x["ciclo"]: x["tempo_s"] for x in d.get((a, load), [])}
        rb = {x["ciclo"]: x["tempo_s"] for x in d.get((b, load), [])}
        ks = sorted(set(ra) & set(rb))
        if not ks:
            continue
        df = [ra[k] - rb[k] for k in ks]
        print(f"{load} {a:>2}-{b:<2}: " + " ".join(f"{x:+6.1f}" for x in df) + f"   mediana {med(df):+.1f}   {a} maior em {sum(x > 0 for x in df)} de {len(df)}")
