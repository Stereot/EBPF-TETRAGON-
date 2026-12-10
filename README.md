# Tetragon x KubeArmor: protegendo um segredo por pod (laboratório)

Laboratório para comparar **Cilium Tetragon** e **KubeArmor** (com o **Falco** de apoio) na mesma tarefa: impedir que um pod leia um segredo montado em `/run/secrets`, enquanto outro pod do mesmo namespace continua lendo.

**Relatório de experimentos:** [RELATORIO.md](RELATORIO.md) (também em [PDF](RELATORIO.pdf)), com método, resultados, análise e limitações.

**Slides da apresentação final:** [SLIDES.pdf](SLIDES.pdf).

Tudo roda em um cluster **kind** (Kubernetes dentro do Docker) numa máquina Linux ou VM. Em poucos comandos você instala o ambiente e roda demonstrações de 10 segundos a 1 minuto.

## O que você vai ver

| Demonstração | O que mostra | Tempo |
|---|---|---|
| `ka` | KubeArmor com política **Block**: o pod `outro` não lê o segredo, o pod `api` lê, e 3 tentativas de burla (symlink, cópia, `/proc`) falham | ~10 s |
| `tetragon` | Tetragon: só **Sigkill** deixa o segredo **vazar**; **Override + Sigkill** e o **gancho LSM** bloqueiam | ~1 min |
| `pareadas` | **Tetragon LSM x KubeArmor sob as mesmas políticas**: arquivo + processo + rede juntos (`ka-completa` x `tet-completa`) e regra por binário no mesmo pod | ~1 min |
| `custo` | Custo sem e com política ativa (`open` permitido, `open` bloqueado e `exec`), carga **HTTP** (`req/s`, `p50/p95/p99`) e CPU/RSS isolados no nó da carga | ~2 min |
| `bpftool` | Prova no kernel (`bpftool prog show`): quantas vezes cada programa eBPF roda e quanto tempo gasta no `open` vs no `execve` | ~30 s |

## Requisitos

- **Ubuntu 22.04 ou 24.04**, x86_64 (máquina física ou VM). Testado no Ubuntu 24.04, kernel 6.8.
- **4 CPUs e 6 GB de RAM** (menos funciona, mas devagar), **20 GB de disco livre**.
- Kernel com **BTF** (`ls /sys/kernel/btf/vmlinux` deve existir; é o padrão do Ubuntu).
- Acesso à internet (baixa Docker, Helm, kind e imagens dos agentes, algumas centenas de MB).
- Um usuário com `sudo`.

> **Dica para VM:** se for usar VirtualBox, VMware ou Hyper-V, dê 4 CPUs e 6 GB. Em VM aninhada (dentro do Windows) tudo fica mais lento; as medições deste repositório foram feitas assim.

## Instalação (3 passos)

```bash
git clone https://github.com/Stereot/EBPF-TETRAGON-.git
cd EBPF-TETRAGON-
./instalar.sh
```

O `instalar.sh` faz tudo sozinho e pode ser rodado de novo sem problema (pula o que já está pronto):

1. confere os requisitos (arquitetura, BTF, memória);
2. liga o **BPF LSM** no kernel. **Na primeira vez ele pede um reinício**; depois do reboot, rode `./instalar.sh` de novo;
3. instala Docker, kubectl, kind e Helm;
4. cria o cluster kind `lab` (1 nó de controle + 2 de trabalho);
5. instala **Tetragon 1.7.0** e **KubeArmor** (operador);
6. cria o namespace `pagamentos` com dois pods, `api` e `outro`, que montam o mesmo segredo em `/run/secrets/token`.

Leva de 10 a 25 minutos, quase todo o tempo baixando imagens. No fim aparece **"Tudo pronto"**.

## Testar

```bash
./testar.sh            # demonstrações principais, em sequência
./testar.sh ka         # só o KubeArmor
./testar.sh tetragon   # só o Tetragon
./testar.sh pareadas   # KubeArmor x Tetragon LSM com as mesmas políticas (arquivo, processo e rede)
./testar.sh custo      # custo no cluster atual (open x exec, política ativa, HTTP p50/p95/p99 e CPU no nó)
./testar.sh isolado    # recria o cluster e mede Sem agente, Só Tetragon e Só KubeArmor separadamente
./testar.sh bpftool    # estatísticas dos programas eBPF no kernel (pede sudo)
```

### Saída esperada da demonstração `ka`

```
== 1. Pod api (sem politica) e pod outro (com Block), mesmo segredo:
  pod api: LEU o segredo      -> leitura permitida/vazou [token-api-lab-abcdef]
  pod outro: NAO leu o segredo  -> BLOQUEADO  [exit=1: cat: can't open '/run/secrets/token': Permission denied]

== 2. O pod outro continua lendo outros arquivos:
  /etc/hostname -> outro

== 3. Tentativas de burla no pod outro (symlink, cp, /proc):
  bloqueado: ln -sf /run/secrets/token /tmp/a; cat /tmp/a
  bloqueado: cp /run/secrets/token /tmp/c; cat /tmp/c
  bloqueado: cat /proc/self/root/run/secrets/token
```

### Saída esperada da demonstração `tetragon`

```
== 1. So Sigkill (o processo morre, mas o segredo ja saiu)
  pod outro: LEU o segredo      -> leitura permitida/vazou [token-api-lab-abcdef]     <- vazou!
== 2. Override + Sigkill
  pod outro: NAO leu o segredo  -> BLOQUEADO  [exit=137: ...]
== 3. Gancho LSM (file_open) + Override
  pod outro: NAO leu o segredo  -> BLOQUEADO  [exit=1: cat: can't open '/run/secrets/token': Operation not permitted]
```
Em todos os casos o pod `api` continua lendo o segredo.

## Testar na mão (para entender o que acontece)

```bash
# 1. sem política, os dois pods leem
kubectl -n pagamentos exec api   -- cat /run/secrets/token
kubectl -n pagamentos exec outro -- cat /run/secrets/token

# 2. KubeArmor: bloquear só o pod "outro" (leva de 5 a 45 s para valer)
kubectl apply -f policies/kubearmor-block.yaml
kubectl -n pagamentos exec outro -- cat /run/secrets/token     # Permission denied
kubectl -n pagamentos exec api   -- cat /run/secrets/token     # continua lendo
kubectl -n pagamentos delete kubearmorpolicy --all

# 3. Tetragon: a mesma regra de três jeitos
kubectl apply -f policies/tetragon-so-sigkill.yaml             # o segredo VAZA, o processo morre (exit 137)
kubectl -n pagamentos delete tracingpolicynamespaced --all
kubectl apply -f policies/tetragon-override-sigkill.yaml       # bloqueia
kubectl -n pagamentos delete tracingpolicynamespaced --all
kubectl apply -f policies/tetragon-lsm.yaml                    # bloqueia, via gancho LSM
kubectl -n pagamentos delete tracingpolicynamespaced --all
```

### Detecção com o Falco (opcional)

O Falco só detecta (não bloqueia). Para ver alertas quando o segredo é lido:

```bash
docker run -d --name falco --privileged \
  -v /var/run/docker.sock:/host/var/run/docker.sock -v /proc:/host/proc:ro -v /etc:/host/etc:ro \
  -v "$PWD/falco/regra-segredo.yaml":/etc/falco/rules.d/regra-segredo.yaml \
  falcosecurity/falco:latest
sleep 20
kubectl -n pagamentos exec outro -- cat /run/secrets/token
docker logs falco 2>&1 | grep "SEGREDO lido"
docker rm -f falco       # quando terminar
```

## Resultados que obtivemos

Todos na VM descrita acima, 1000 execuções de `cat /etc/hostname` dentro do pod `outro`, mediana de 5 rodadas.
Percentuais são relativos à linha de base sem agente.

| Condição | Tempo (05/11) | Tempo (09/11) | CPU dos agentes |
|---|---|---|---|
| Sem agente | 18,0 s | 15,5 s | - |
| Falco sozinho | 21,0 s (+17%) | 16,3 s (+5%) | ~12% |
| Tetragon sem política | 39,2 s (+118%) | 29,6 s (+91%) | ~80% |
| Tetragon com política | 41,6 s (+131%) | 31,3 s (+102%) | ~80% |
| Tetragon com gancho LSM | 36,2 s (+101%) | 30,7 s (+98%) | 51 a 76% |
| Tetragon + Falco | 38,7 s (+115%) | 35,1 s (+126%) | 77 a 83% |
| KubeArmor sem política | 43,5 s (+141%) | 36,4 s (+135%) | ~45% |
| KubeArmor Block | 44,2 s (+145%) | 37,0 s (+138%) | ~44% |

Conclusões (detalhes em [`results/`](results/)):

- **Os dois bloqueiam por pod** e resistem a 11 de 11 técnicas de burla testadas.
- **Tetragon: Sigkill sozinho vaza o segredo**; é preciso combinar com Override (ou usar o gancho LSM).
- **Tetragon + Falco x KubeArmor:** tempo parecido (Tetragon + Falco até 12% mais rápido), mas **cerca de 1,7 a 1,9 vez mais CPU** e dois componentes para operar em vez de um.
- **O custo é de criar processos, não de abrir arquivos:** abrir arquivo sem criar processo não muda nada (0,9 s em todas as condições). O Falco gasta CPU, mas não atrasa a criação de processos; Tetragon e KubeArmor atrasam cerca de 18 ms por processo. O mecanismo exato não foi provado.
- O custo está no agente, não na regra: o KubeArmor sem política custa o mesmo que com Block.
- Os números mudam entre execuções (a linha de base foi 18,0 s e 15,5 s); trate-os como ordem de grandeza.

### A mesma regra nas duas ferramentas (25/11)

Para comparar de igual para igual, medimos as duas com a **mesma regra**: negar a abertura de `/run/secrets/` só no pod `outro`, **sem matar o processo**.

| | KubeArmor | Tetragon |
|---|---|---|
| Arquivo | [`policies/kubearmor-block.yaml`](policies/kubearmor-block.yaml) | [`policies/tetragon-lsm.yaml`](policies/tetragon-lsm.yaml) |
| Pod alvo | `selector: app=outro` | `podSelector: app=outro` |
| Caminho | `matchDirectories: /run/secrets/` (recursivo) | `file_open` com `Prefix /run/secrets/` |
| Ação | `Block` | `Override` (erro -1) |
| O que o pod vê | `Permission denied`, exit 1 | `Operation not permitted`, exit 1 |

A política `tetragon-override-sigkill.yaml` **não** é equivalente: ela mata o processo (exit 137).

**Primeira medição (resultado 17).** Cada agente sozinho, condições medidas em sequência. Mediana de 3 rodadas (cargas com `cat`) e de 5 rodadas (aberturas sem criar processo):

| Carga no pod `outro` | Sem agentes | Tetragon LSM | KubeArmor Block |
|---|---|---|---|
| 1000 `cat` do segredo (todos negados) | 18,2 s | 47,0 s (+158%) | 51,8 s (+184%) |
| 1000 `cat /etc/hostname` (fora da regra) | 19,3 s | 41,0 s (+112%) | 50,7 s (+163%) |
| 100 000 aberturas de `/etc/hostname`, sem criar processo | 5,8 s | 6,6 s | 7,5 s |
| 100 000 aberturas do segredo, sem criar processo (todas negadas) | 8,5 s | 9,4 s | 8,9 s |
| CPU do agente nos 1000 `cat` do segredo | - | 85% | 48% |
| CPU do agente nos 1000 `cat /etc/hostname` | - | 57% | 43% |
| CPU do agente nas 100 000 negações | - | 94% | 19% |

Nessa medição o KubeArmor foi sempre o último, e a carga da VM subiu de 3,6 para 24 ao longo da bateria. Por isso ela foi **refeita com as condições intercaladas** (resultado 19).

**Medição intercalada (resultado 19).** Os dois agentes ligados o tempo todo; só a regra muda. Cinco condições, cinco ciclos, cada condição uma vez em cada posição da ordem. Mediana de 5 ciclos, em segundos:

| Carga no pod `outro` | Sem política | Tetragon LSM | Tetragon LSM + `NoPost` | KubeArmor Block |
|---|---|---|---|---|
| 1000 `cat` do segredo (todos negados) | 83,3 | 118,9 | 85,9 | 87,2 |
| 1000 `cat /etc/hostname` (fora da regra) | 85,9 | 95,6 | 82,2 | 84,0 |
| CPU do agente nas 100 000 negações (fração de 1 CPU) | - | 47% | 10% | 19% |

- **A afirmação do resultado 17 de que o Tetragon seria de 9% a 19% mais rápido não se repetiu.** Com as condições intercaladas, a política LSM do Tetragon, como está no repositório, foi **mais lenta** que o Block do KubeArmor **nos 5 ciclos**: cerca de 36% nas 1000 negações e 11% nos `cat` fora da regra.
- **A causa é o evento de cada negação.** Com `action: NoPost` (bloqueia sem registrar), o Tetragon **empata** com o KubeArmor e a CPU cai para o nível de não ter política. O KubeArmor limita os alertas a 10 por segundo; o Tetragon não limita e, nesse volume, perde a maior parte dos eventos no caminho.
- **Escolha prática:** Tetragon com evento registra quem tentou, mas custa caro. Com `NoPost` custa o mesmo que o KubeArmor, mas não registra nada. O KubeArmor bloqueia e registra, com limite de alertas.
- Os tempos absolutos são altos porque os dois agentes estavam ligados. A comparação de cada agente sozinho está em "Medição isolada" abaixo.
- Limites: VM aninhada, uma sessão, variação alta em alguns pontos (Tetragon LSM nas negações: de 108 a 165 s).

Detalhes: [`results/17-vm-regra-equivalente.txt`](results/17-vm-regra-equivalente.txt) e [`results/19-vm-regra-equivalente-intercalada.txt`](results/19-vm-regra-equivalente-intercalada.txt), com logs brutos e scripts ao lado.

### Medição isolada: uma ferramenta ligada por vez

Medição do `bateria-isolada.sh` (`./testar.sh isolado`), rodada na VM em 09/12/2026. Uma rodada de 500 iterações em cada situação:

| No pod `outro` | Sem agente | Só Tetragon | Só KubeArmor |
|---|---|---|---|
| 500 processos (`/bin/true`) | 8,3 s | 16,1 s | 18,5 s |
| 500 `cat /etc/hostname`, sem política | 8,6 s | 17,1 s | 15,9 s |
| 500 `cat /etc/hostname`, com política ativa | - | 16,1 s | 14,9 s |
| Memória do agente no nó | - | 83 MB | 280 MB |
| HTTP, requisições por segundo | 209 | 93 | 59 |

- Com qualquer um dos dois agentes, criar processo custa **cerca do dobro**; entre Tetragon e KubeArmor a diferença troca de lado de uma linha para outra, então é **empate**.
- As políticas pareadas bloquearam tudo como esperado com cada ferramenta sozinha.
- O HTTP mostrou diferença grande, mas foi uma rodada só e precisa de repetição.
- Na nossa VM o cluster **não** foi apagado entre as fases (derrubar o agente do KubeArmor com a VM ligada já a travou); cada ferramenta foi desligada sem apagar o cluster. Detalhes e incidente: [`results/isolado-resumo.txt`](results/isolado-resumo.txt).

## Identidade do programa: caminho x hash (resultado 18)

Pergunta: dentro do pod, só o programa certo pode ler o segredo? As duas ferramentas reconhecem o programa pelo **caminho** do arquivo, não pelo conteúdo.

- Lista de permitidos por programa funciona nas duas ([`policies/pareadas/`](policies/pareadas/)), mas quem troca o conteúdo do programa permitido, mantendo o caminho, lê o segredo nas duas.
- O Tetragon calcula o **hash** (sha256) do programa e o coloca no evento, mas **não bloqueia por hash**: serve para detectar, não para impedir.
- Uma política do Tetragon que "congela" a pasta do programa (8 ganchos LSM, [`fingerprint/tetragon-congelar-app.yaml`](fingerprint/tetragon-congelar-app.yaml)) barrou as 16 tentativas de troca feitas.

Detalhes, ataques tentados e custo do hash: [`results/18-vm-fingerprint.txt`](results/18-vm-fingerprint.txt).

## Papéis: usuários diferentes no mesmo pod (resultado 20)

O Tetragon consegue dar regras diferentes para usuários Linux diferentes **no mesmo pod**, combinando caminho e uid na mesma regra ([`policies/papeis/tetragon-papeis.yaml`](policies/papeis/tetragon-papeis.yaml)):

| Usuário | Segredo | Configuração |
|---|---|---|
| admin (uid 2001) | lê | lê |
| dev (uid 2002) | negado | lê |
| convidado (uid 2003) | negado | negado |
| root | negado | lê |

O KubeArmor 1.7.6 **não tem regra por usuário**: separa por pod e por programa, mas não por uid. Limite: quem é root no contêiner pode trocar de usuário; o pod precisa rodar sem root. Detalhes: [`results/20-vm-papeis-por-usuario.txt`](results/20-vm-papeis-por-usuario.txt).

## Problemas comuns

| Sintoma | O que fazer |
|---|---|
| `instalar.sh` pede reinício | Normal na primeira vez (liga o BPF LSM). Reinicie e rode `./instalar.sh` de novo. |
| "Kernel sem BTF" | Use Ubuntu 22.04+ com o kernel padrão (não kernels mínimos ou de nuvem sem BTF). |
| Política do KubeArmor não fica ativa | Espere até 1 minuto e rode `kubectl -n kubearmor get pods`; os agentes (`kubearmor-bpf-...`) precisam estar `1/1 Running`. Confira o enforcer: `kubectl get nodes -L kubearmor.io/enforcer` (deve ser `bpf`). |
| Política do Tetragon com `load_error` | Confirme `kubectl get ds -n kube-system tetragon -o yaml \| grep kprobe-multi` (o instalador já passa `disable-kprobe-multi=true`). |
| Tudo muito lento ou comandos travando | A VM está sem CPU: dê 4 CPUs e 6 GB e feche outros programas. Em VM aninhada isso é comum. |
| Imagens demoram a baixar | Normal na primeira vez; o instalador espera até 10 minutos pelos agentes. |

> **Cuidado:** não desligue nem escale para zero os agentes do KubeArmor com o cluster em uso. Nos nossos testes o processo do agente ficou preso e travou a VM inteira. Para parar tudo, use `./limpar.sh` (apaga o cluster).

## Limpeza

```bash
./limpar.sh      # apaga o cluster kind "lab" (mantém Docker, kubectl, kind e Helm)
```

## Estrutura do repositório

```
instalar.sh            instala tudo (requisitos, BPF LSM, Docker, kind, Helm, cluster, agentes, pods)
testar.sh              roda as demonstrações (ka, tetragon, pareadas, custo, isolado, bpftool)
bateria-isolada.sh     mede Sem agente, Só Tetragon e Só KubeArmor recriando o cluster entre eles
limpar.sh              apaga o cluster
install/               cluster kind, configuração do KubeArmor, pods de teste
policies/              políticas base, guia explicativo (README.md) e pares equivalentes (pareadas/)
falco/                 regra do Falco para detectar leitura do segredo
demo/                  scripts das demonstrações e medições
results/               resultados completos (testes no WSL e na VM, com métodos e rodadas)
```

## Versões usadas

Ubuntu 24.04.4 (kernel 6.8), VirtualBox 7.2, kind com Kubernetes 1.37, Docker 29.9, **Tetragon 1.7.0**, **KubeArmor 1.7.6** (enforcer `bpf`, runtime containerd), Falco 0.45.1.
