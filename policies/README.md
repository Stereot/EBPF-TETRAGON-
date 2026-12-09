# Políticas do laboratório: Tetragon x KubeArmor (e Falco)

Este diretório reúne as políticas usadas nas demonstrações e nas medições de desempenho. Elas estão divididas em dois grupos:

1. **Políticas base (`policies/*.yaml`)** — mostram a diferença entre as três formas de reação no Tetragon (`Sigkill`, `Override + Sigkill` e gancho `LSM`) e o `Block` básico do KubeArmor.
2. **Políticas pareadas (`policies/pareadas/*.yaml`)** — colocam **Tetragon e KubeArmor sob exatamente as mesmas regras** (arquivo por binário, execução de processo, rede TCP e política combinada), ambas usando **BPF LSM** sem matar o processo.

---

## 1. Onde cada ferramenta atua no caminho do kernel

Quando um processo tenta ler `/run/secrets/token`, a chamada passa por pontos diferentes do kernel:

```
processo chama openat("/run/secrets/token")
   │
   ├─► [1] Gancho BPF LSM: file_open
   │       • KubeArmor (action: Block)        ──► retorna EACCES/EPERM antes de abrir (segredo não sai)
   │       • Tetragon (lsmhooks + Override)   ──► retorna EPERM (-1) antes de abrir (segredo não sai)
   │
   ├─► [2] Kprobe: security_file_permission (na leitura)
   │       • Tetragon (Override + Sigkill)    ──► nega o read (-1) e mata o processo (exit 137)
   │       • Tetragon (só Sigkill)            ──► read() entrega os bytes ANTES do sinal chegar (VAZA!)
   │
   └─► [3] Ring buffer -> espaço de usuário
           • Falco (regra em falco/)          ──► não bloqueia; gera alerta depois do evento
```

Por isso, para comparar **Tetragon e KubeArmor em condições iguais**, o par justo é **KubeArmor `Block` x Tetragon `lsmhooks` + `Override`** (ambos no ponto `[1]`, sem `Sigkill`).

---

## 2. Comparação lado a lado: a mesma regra nas três ferramentas

### Bloquear leitura de `/run/secrets/` no pod `app=outro`

**KubeArmor** (`kubearmor-block.yaml` — declarativo, orientado ao workload):

```yaml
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
```

**Tetragon com BPF LSM** (`tetragon-lsm.yaml` — explícito no gancho do kernel):

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: bloquear-segredo-outro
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
        argError: -1          # -1 = -EPERM (Operation not permitted)
```

**Falco** (`../falco/regra-segredo.yaml` — somente detecção/alerta):

```yaml
- rule: Leitura de segredo do lab
  desc: Leitura de arquivos em /run/secrets dentro de conteiner
  condition: >
    evt.type in (open, openat, openat2) and evt.is_open_read=true and
    fd.name startswith /run/secrets/
  output: "SEGREDO lido (uid=%user.uid proc=%proc.name file=%fd.name container=%container.name)"
  priority: WARNING
```

### O que significam os números nas políticas do Tetragon

No KubeArmor você escreve `recursive: true`, `process` ou `protocol: tcp`. No Tetragon você conversa direto com a assinatura das funções C do kernel Linux:

| Política Tetragon | Gancho no kernel | Argumentos e constantes | Significado |
|---|---|---|---|
| `tetragon-override-sigkill.yaml` | `security_file_permission(file, mask)` | `index 1 Equal "4"` | `MAY_READ` (`4` no kernel): filtra leituras |
| `tetragon-lsm.yaml` | `file_open(file)` | `argError: -1` | Retorna `-EPERM` (`Operation not permitted`) |
| `pareadas/tet-processo.yaml` | `bprm_check_security(bprm)` | `type: "linux_binprm"` | Caminho real do executável chamado no `execve` |
| `pareadas/tet-rede.yaml` | `socket_create(family, type, ...)` | `index 0: "2","10"` e `index 1: "1"` | `AF_INET` (`2`) / `AF_INET6` (`10`) + `SOCK_STREAM` (`1` = TCP) |

---

## 3. Políticas pareadas (`policies/pareadas/`)

Para diminuir a simplicidade de testar só `cat /run/secrets/token` e medir os dois agentes com o mesmo peso de regras, criamos quatro pares equivalentes:

| Superfície | KubeArmor | Tetragon (BPF LSM) | O que faz no pod `outro` |
|---|---|---|---|
| **1. Arquivo + binário** | `ka-arquivo-binario.yaml` | `tet-arquivo-binario.yaml` | Lista de **permitidos**: só o binário da aplicação (`/tmp/app/cat`) lê `/run/secrets/` e `/var/run/secrets/`; qualquer outro programa do pod (`cat`, `head`, `grep`, `sh`...) é negado |
| **2. Processo (`exec`)** | `ka-processo.yaml` | `tet-processo.yaml` | Impede executar `/tmp/proibido/true`, `/bin/wget`, `/bin/nc` e `/usr/bin/curl` (no busybox, `wget` e `nc` ficam em `/bin`) |
| **3. Rede (TCP)** | `ka-rede.yaml` | `tet-rede.yaml` | Bloqueia abertura de sockets TCP (impede exfiltração ou conexão lateral) |
| **4. Completa (1+2+3)** | `ka-completa.yaml` | `tet-completa.yaml` | Reúne **arquivo + processo + rede** num único manifesto para teste integrado e benchmark justo |

Para testar todos os pares automaticamente:

```bash
./testar.sh pareadas
```

---

## 4. Duas diferenças técnicas importantes na prática

1. **Lista de bloqueados não protege o segredo; use lista de permitidos.**
   A primeira versão dos pares listava os binários bloqueados (`/bin/cat`, `/bin/sh`, `/bin/cp`, `/bin/busybox`, `curl`, `wget`). No teste, `head` e `grep` (outros nomes do mesmo busybox, cada um com o seu caminho, como `/bin/head`) leram o segredo nas duas ferramentas. Por isso os pares agora liberam só o binário da aplicação:
   - Tetragon: `matchBinaries` com `operator: "NotIn"` e `/tmp/app/cat`.
   - KubeArmor: `Block` no diretório inteiro mais uma regra `Allow` com `fromSource: /tmp/app/cat` (as duas regras na mesma política; não precisa mudar a postura padrão do pod).
   Nas duas ferramentas a identidade do programa é o **caminho**: quem conseguir trocar o conteúdo de `/tmp/app/cat` lê o segredo (ver `results/18-vm-fingerprint.txt`).
2. **Bloqueio de processo também é por caminho.**
   No busybox, `wget` é o arquivo `/bin/wget`, mas `busybox wget` executa `/bin/busybox` e passa pela regra de processo nas duas ferramentas. A demonstração usa justamente `busybox wget` no teste de rede, para que só a regra de rede possa barrá-lo. O binário proibido de teste é uma cópia do busybox chamada `/tmp/proibido/true` (o nome escolhe o applet; com outro nome, como `bin-proibido`, ele falha mesmo sem política e o teste não prova nada).
