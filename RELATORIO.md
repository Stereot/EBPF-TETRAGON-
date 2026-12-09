# Relatório de experimentos: proteção de segredos por pod com Tetragon e KubeArmor

09/12/2026 · Matheus e Pedro Vitor · Laboratório de Pesquisa I, IFES Serra

## Introdução

O Tetragon e o KubeArmor conseguem impedir que um pod leia um segredo que outro pod do mesmo namespace lê normalmente, e com a mesma regra os dois bloqueiam o mesmo. A diferença entre eles está no que cada um oferece além disso e no custo de registrar cada bloqueio.

No Kubernetes, um segredo montado no pod (por exemplo, `/run/secrets/token`) pode ser lido por qualquer processo desse pod. Se um invasor entra no contêiner, lê o segredo com `cat`. O projeto, da disciplina Laboratório de Pesquisa I (Redes programáveis com eBPF, IFES Serra), usa eBPF para restringir essa leitura por pod, por programa e por usuário.

Perguntas que os experimentos respondem:

1. O Tetragon consegue bloquear a leitura do segredo só no pod que não deve ler, sem afetar os outros?
2. Com a mesma regra, o KubeArmor bloqueia o mesmo? E as técnicas de burla passam em algum dos dois?
3. O que cada ferramenta faz quando usa tudo o que oferece: lista de permitidos por programa, identidade por hash, papéis por usuário?
4. Quanto cada uma custa em tempo, processador e memória, e de onde vem esse custo?

Ferramentas comparadas: **Cilium Tetragon 1.7.0** (eBPF, observa e bloqueia), **KubeArmor 1.7.6** (bloqueio por LSM, aqui com o enforcer BPF) e **Falco 0.45** (eBPF, só detecta). O Falco entra como complemento de detecção do Tetragon.

## Ambiente e método

Todos os resultados deste relatório vêm de uma VM com um cluster Kubernetes de teste, montada a partir de 23/10/2026. Os primeiros testes (resultados 00 a 11) rodaram no WSL com ContainerLab e serviram para escolher as ações do Tetragon.

| Item | Configuração |
| --- | --- |
| VM | VirtualBox dentro do Windows, Ubuntu 24.04, kernel 6.8, 4 vCPU, 6 GB |
| LSM | BPF LSM ligado no boot (`lsm=...,bpf`), necessário para os ganchos LSM do Tetragon e o enforcer BPF do KubeArmor |
| Cluster | kind com 3 nós (1 de controle, 2 de trabalho) |
| Ferramentas | Tetragon 1.7.0 (Helm, com `disable-kprobe-multi`), KubeArmor 1.7.6 (operador, enforcer `bpf`), Falco 0.45 |
| Pods de teste | namespace `pagamentos`: `api` (deve ler o segredo) e `outro` (não deve), ambos `busybox:1.37` |
| Segredo | `api-token`, montado em `/run/secrets/token` nos dois pods |

**Testes de bloqueio.** Cada teste roda primeiro sem política, como controle: o que deve ser bloqueado precisa funcionar sem regra. Depois a política é aplicada e o script espera ela valer. Em cada caso confere-se que o pod `outro` foi barrado e que o pod `api` continua lendo.

**Medidas de custo.** O script repete uma carga dentro do pod `outro` (por exemplo, 1000 `cat /etc/hostname`) e mede:

- o tempo de relógio da carga inteira;
- o tempo de processador dos agentes no nó da carga, lido em `/proc`;
- a memória residente (RSS) dos agentes.

As cargas separam duas coisas: abrir arquivo sem criar processo (`read x < arquivo` no mesmo shell) e criar processo (`/bin/true`, `cat`). Cada condição roda de 3 a 5 vezes e o relatório usa a mediana.

**Cuidados contra ruído.** A VM aninhada tem carga de base de 7 a 13 só com o cluster parado. Por isso:

- os scripts esperam a carga baixar antes de cada medida;
- a medição principal (resultado 19) intercala as condições em quadrado latino, cada uma uma vez em cada posição;
- as comparações são feitas dentro do mesmo ciclo, com minutos de distância.

## Bloqueio por pod e técnicas de burla

As duas ferramentas bloqueiam a leitura do segredo só no pod `outro`, e nenhuma das 11 técnicas de burla testadas passou em nenhuma delas. No Tetragon, a ação escolhida importa: matar o processo sozinho deixa o segredo vazar.

**Ações do Tetragon** (pod `outro`, `cat /run/secrets/token`):

| Ação | Resultado | O segredo vazou? |
| --- | --- | --- |
| `Sigkill` sozinho | processo morto (exit 137) depois de imprimir | sim |
| `Override` (erro -1) em kprobe | "Operation not permitted", exit 1 | não |
| `Override` + `Sigkill` | processo morto, nada impresso | não |
| Gancho LSM `file_open` + `Override` | "Operation not permitted", exit 1 | não |
| KubeArmor `Block` (para comparação) | "Permission denied", exit 1 | não |

O `Sigkill` age depois que a leitura já aconteceu, por isso não protege sozinho. O `Override` faz a chamada falhar antes de devolver o conteúdo. O gancho LSM é o ponto de decisão do kernel sobre abrir o arquivo, e é o que o KubeArmor também usa.

**Burla** (resultado 13). Cada técnica rodou sem política (todas vazaram) e depois com a política de cada ferramenta (todas bloqueadas):

- leitura direta, caminho relativo e link simbólico;
- caminhos por `/proc/self/root` e `/proc/1/root`;
- cópia com `cp`, `dd`, `tail -c` e redirecionamento `<`;
- os caminhos internos do volume de segredo (`..data` e o diretório `..2*` com data).

O controle (ler outro arquivo) continuou liberado nas duas. Hardlink e `od` foram descartados: o hardlink falha mesmo sem proteção, e a saída do `od` quebra o detector de vazamento.

**Falco.** O Falco só detecta, não bloqueia. Ligado junto com o Tetragon, ele alertou as tentativas de leitura do pod `outro`, com o nome do contêiner e do processo, mesmo com o Tetragon bloqueando (resultado 15).

## Comparação em paridade: a mesma regra nas duas

Com a mesma regra escrita em cada ferramenta, Tetragon e KubeArmor bloquearam exatamente as mesmas coisas em todas as rodadas. Muda só a mensagem de erro: "Operation not permitted" no Tetragon e "Permission denied" no KubeArmor.

Para a paridade, o Tetragon usa ganchos LSM (o mesmo ponto do kernel do KubeArmor) e a ação `Override`, que nega sem matar o processo. Os pares estão em `policies/` e `policies/pareadas/` no repositório.

| Regra no pod `outro` | KubeArmor | Tetragon | Resultado nas duas |
| --- | --- | --- | --- |
| Negar a abertura de `/run/secrets/` | `kubearmor-block.yaml` (`Block` no diretório) | `tetragon-lsm.yaml` (`file_open` + `Override`) | negado no `outro`; o `api` lê |
| Só o programa da aplicação lê o segredo | `ka-arquivo-binario.yaml` (`Block` + `Allow` com `fromSource`) | `tet-arquivo-binario.yaml` (`matchBinaries NotIn`) | `cat`, `head`, `grep` e `sh` negados; `/tmp/app/cat` lê |
| Impedir executar programas | `ka-processo.yaml` | `tet-processo.yaml` (`bprm_check_security`) | `/tmp/proibido/true` e `/bin/wget` negados; `/bin/true` roda |
| Impedir conexão TCP | `ka-rede.yaml` | `tet-rede.yaml` (`socket_create`) | `wget` negado; DNS por UDP continua |
| As três juntas | `ka-completa.yaml` | `tet-completa.yaml` | tudo acima ao mesmo tempo |

Os pares foram conferidos com as duas ferramentas ligadas (3 rodadas, 09/12/2026) e com cada uma ligada sozinha (medição isolada, 09/12/2026). Antes de cada política, o script confirma que o que vai ser bloqueado funciona sem regra.

Dois achados valem para as duas ferramentas:

1. **Lista de bloqueio não protege o segredo.** Uma primeira versão negava só o `cat`, e `head` e `grep` leram o segredo nas duas. A versão final é uma lista de permitidos: só o programa da aplicação lê.
2. **O programa é reconhecido pelo caminho.** `busybox wget` executa `/bin/busybox`, não `/bin/wget`, e passa pela regra de processo nas duas. A regra de rede, que olha a conexão e não o programa, bloqueia esse caso.

## Comparação total: cada ferramenta com tudo o que oferece

Usando tudo o que oferece, o Tetragon vai mais longe: separa papéis por usuário, calcula o hash do programa e tem mais ações. O KubeArmor faz o essencial com regras mais curtas, um componente só e um limite de alertas embutido.

| Capacidade | Tetragon 1.7.0 | KubeArmor 1.7.6 | Evidência |
| --- | --- | --- | --- |
| Papéis por usuário no mesmo pod | sim: caminho + uid na mesma regra | não: não há campo de usuário nas regras de arquivo | resultado 20 |
| Identidade do programa | caminho; calcula o hash sha256 e o põe no evento, mas não bloqueia por hash | caminho (`fromSource`) | resultado 18 |
| Proteger a pasta do programa contra troca | política com 8 ganchos LSM barrou as 16 tentativas feitas | não testado | resultado 18 |
| Ações | registrar (`Post`), negar sem registrar (`NoPost`), negar (`Override`), matar (`Sigkill`), sinal, modo monitor | permitir, auditar, bloquear | resultados 03 a 08 e documentação |
| Registro de cada bloqueio | um evento por negação, sem limite; em volume, perde eventos | alertas limitados a 10 por segundo | resultado 19 |
| Detecção com contexto | com o Falco ao lado (2 componentes) | embutida (1 componente) | resultados 14 e 15 |

Tamanho das regras, sem comentários: negar o segredo leva 14 linhas no KubeArmor e 23 no Tetragon; a política completa (arquivo, processo e rede) leva 25 e 60.

**Papéis (resultado 20).** No mesmo pod, o Tetragon deu a cada usuário Linux um acesso diferente:

| Usuário | Segredo | Configuração |
| --- | --- | --- |
| admin (uid 2001) | lê | lê |
| dev (uid 2002) | negado | lê |
| convidado (uid 2003) | negado | negado |
| root | negado | lê |

O uid vem do gancho LSM (`source: current_task`, `resolve: cred.uid.val`). O limite: quem é root no contêiner pode trocar de usuário, então o pod precisa rodar sem root.

**Identidade por hash (resultado 18).** Nas duas ferramentas, quem troca o conteúdo do programa permitido, mantendo o caminho, lê o segredo. O Tetragon registra o hash certo no evento. Uma vigia que apaga o pod ao ver um hash estranho alertou em cerca de 2,3 s e apagou o pod em 3,6 s, mas o segredo já tinha vazado. Hash serve para detectar, não para impedir.

**Registro x custo (resultado 19).** Com evento em cada negação, o Tetragon gerou de 29 a 37 mil eventos para 1000 negações. Com `NoPost` ele bloqueia sem registrar e custa o mesmo que o KubeArmor, mas a tentativa não aparece em lugar nenhum.

## Custo de desempenho

O custo grande é do agente, não da regra: com Tetragon ou KubeArmor ligado, criar processo leva cerca do dobro do tempo, e abrir arquivo quase não muda. Com a mesma regra, o Tetragon só fica mais caro que o KubeArmor quando registra cada negação.

**Cada agente sozinho** (medição isolada, 09/12/2026, uma rodada de 500 iterações no pod `outro`):

| Medida | Sem agente | Só Tetragon | Só KubeArmor |
| --- | --- | --- | --- |
| 500 processos (`/bin/true`) | 8,3 s | 16,1 s | 18,5 s |
| 500 `cat /etc/hostname`, sem política | 8,6 s | 17,1 s | 15,9 s |
| 500 `cat /etc/hostname`, com política completa | - | 16,1 s | 14,9 s |
| 500 aberturas de arquivo, sem criar processo | 0,9 s | 0,6 s | 1,0 s |
| Memória do agente no nó da carga | - | 83 MB | 280 MB |
| HTTP, requisições por segundo | 209 | 93 | 59 |

Entre Tetragon e KubeArmor a vantagem troca de lado de uma linha para outra: é empate. O HTTP mostrou diferença grande, mas veio de uma rodada só e precisa de repetição.

**De onde vem o custo** (resultado 16). Abrir arquivo sem criar processo levou 0,9 s em todas as condições. Criar processo custou cerca de 18 ms a mais por execução com o Tetragon ou o KubeArmor ligado; com o Falco, quase nada.

**A mesma regra, com as condições intercaladas** (resultado 19). Os dois agentes ficaram ligados e só a regra mudava:

Mediana de 5 ciclos em quadrado latino, 1000 `cat` do segredo no pod `outro`, todos negados (08/12/2026, `results/19-vm-regra-equivalente-intercalada.txt`):

| Condição | Mediana (mín. a máx.) | vs. sem política |
| --- | --- | --- |
| Sem política | 83,3 s (76,3 a 89,1) | - |
| KubeArmor `Block` | 87,2 s (84,1 a 90,5) | +5% |
| Tetragon LSM + `NoPost` | 85,9 s (80,0 a 130,9) | +3% |
| Tetragon LSM com evento | 118,9 s (107,8 a 165,3) | +43% |

Tetragon com evento contra KubeArmor: +31,7 s na mediana (+36%).

O Tetragon com evento foi mais lento que o KubeArmor nos 5 ciclos. Com `NoPost` (nega sem registrar), foi mais rápido em 4 de 5: empate. Nas 100 000 negações sem criar processo, o agente do Tetragon usou 47% de um processador, o do KubeArmor 19% e o Tetragon com `NoPost` 10%.

**Correção de uma medição anterior.** O resultado 17, medido em sequência, indicava o Tetragon de 9% a 19% mais rápido. Lá o KubeArmor rodou sempre por último e a carga da VM subiu de 3,6 para 24; a medição intercalada não repetiu esse resultado.

## Limitações

Os resultados de bloqueio são firmes; os de tempo valem como comparação dentro da mesma VM, não como números para um cluster real.

- **VM aninhada.** O cluster roda num VirtualBox dentro do Windows, com carga de base de 7 a 13. Os tempos absolutos são altos e variam: o Tetragon com evento foi de 108 a 165 s na mesma condição.
- **Poucas rodadas.** A medição intercalada teve 5 ciclos; a isolada, uma rodada. Diferenças menores que a variação entre rodadas não foram lidas como vantagem.
- **Isolamento sem recriar o cluster.** Na medição isolada, a ferramenta desligada continuou instalada, sem agente rodando. Derrubar o agente do KubeArmor com a VM ligada já travou a máquina, e a VM reiniciou sozinha uma vez durante essa medição.
- **Identidade por caminho.** As listas de permitidos e as regras de processo reconhecem o programa pelo caminho; quem troca o conteúdo mantendo o caminho passa.
- **Papéis.** Testados em uma rodada, num pod; quem é root no contêiner pode trocar de usuário.
- **Versões.** Tetragon 1.7.0 e KubeArmor 1.7.6; o que falta numa delas pode existir em versão mais nova.

## Conclusões

Para proteger um segredo por pod, as duas ferramentas funcionam e, em paridade, empatam em proteção e em custo. A escolha depende do que se quer além do bloqueio.

1. **Proteção:** com a mesma regra, Tetragon (gancho LSM + `Override`) e KubeArmor (`Block`) bloquearam o mesmo, incluindo 11 técnicas de burla. No Tetragon, `Sigkill` sozinho deixa vazar.
2. **Lista de permitidos:** negar programas um a um não protege; só a lista de permitidos por programa protegeu nas duas.
3. **Custo:** o custo vem de ter o agente ligado (cerca do dobro do tempo para criar processo), igual nas duas. A regra em si custa pouco, exceto no Tetragon quando ele registra cada negação.
4. **Além da paridade:** o Tetragon separa papéis por usuário e registra o hash do programa; o KubeArmor não faz nenhum dos dois. O KubeArmor tem regras menores, um componente só e limite de alertas.

Na prática: o KubeArmor atende bem quem quer bloquear por pod com pouca configuração. O Tetragon atende quem precisa de papéis por usuário ou de registro detalhado, aceitando regras maiores e escolhendo entre registrar (mais caro) ou não (`NoPost`).

**Trabalhos futuros:**

- repetir a medição isolada com mais rodadas, intercalada, e investigar a diferença no HTTP;
- testar o KubeArmor com postura padrão de bloqueio, onde `Allow` vira lista de permitidos geral;
- medir num cluster que não seja VM aninhada;
- investigar o reinício da VM e o excesso de eventos do gancho LSM do Tetragon.

## Reprodutibilidade

Tudo o que está neste relatório pode ser refeito a partir do repositório [Stereot/EBPF-TETRAGON-](https://github.com/Stereot/EBPF-TETRAGON-), numa máquina Ubuntu 22.04 ou mais nova com 4 CPUs e 6 GB.

```bash
./instalar.sh            # requisitos, BPF LSM, Docker, kind, Helm, cluster, agentes e pods de teste
./testar.sh pareadas     # políticas pareadas nas duas ferramentas
./testar.sh custo        # custo: abrir arquivo, criar processo, HTTP
./testar.sh isolado      # mede sem agente, só Tetragon e só KubeArmor
./limpar.sh              # apaga o cluster
```

| Resultado | Arquivo em `results/` |
| --- | --- |
| Burla nas duas ferramentas | `13-vm-burla-e-desempenho.txt` |
| Bateria de custo com 5 rodadas | `15-vm-bateria-completa-5-rodadas.txt` |
| Causa do custo (criar processo) | `16-vm-repeticao-e-causa-do-custo.txt` |
| Mesma regra, em sequência | `17-vm-regra-equivalente.txt` |
| Identidade por caminho e hash | `18-vm-fingerprint.txt` |
| Mesma regra, intercalada | `19-vm-regra-equivalente-intercalada.txt` |
| Papéis por usuário | `20-vm-papeis-por-usuario.txt` |
| Medição isolada | `isolado-resumo.txt` |

Cada arquivo traz o método, as rodadas, as verificações e os limites; os logs brutos e os scripts ficam ao lado. A medição isolada foi rodada sem apagar o cluster, como explica `isolado-resumo.txt`.
