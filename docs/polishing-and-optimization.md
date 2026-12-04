# Polimento e otimização

A [auditoria de desempenho](performance-audit.md) reúne as medições após a divisão do backend perf e do MCP.

## Orçamento de tokens

Em uma captura WSL2 com 34 atributos de `sched`, syscalls de abertura e `cpu-clock:u`, o catálogo completo de `describe` para `events` retornou **3.416 tokens** somando Markdown e dados estruturados. A descoberta compacta com `describe` para `perf.metrics`, seguida de `query` com `filter.text: "cpu-clock"`, somou **502 tokens** na mesma métrica em `o200k_base`. A ação da linha encontrada abriu o ranking de CPU. Até a inspeção do primeiro hotspot, as cinco respostas usadas pela investigação somaram **1.011 tokens de Markdown**.

A enumeração completa da mesma captura com `max_bytes: 900` e `max_tokens: 350` retornou dez páginas. Cada Markdown respeitou o teto em bytes e coincidiu com seu arquivo publicado. Com `include_rows`, os 34 atributos e IDs concatenados coincidiram com o catálogo completo e os nomes, na ordem, com o `perf evlist`. A página filtrada produziu o mesmo Markdown na CLI do Windows, na CLI do WSL2 e no MCP, descontado o caminho do artefato. O orçamento limita o Markdown. Os atributos estruturados são opcionais e correspondem às linhas publicadas.

Para repetir a coleta no WSL2, use o executável `etl2md_perf_workload` gerado pelo CMake e um caminho de saída novo.

```sh
perf record -e 'sched:*' -e 'syscalls:sys_enter_open*' -e 'syscalls:sys_exit_open*' \
  -e cpu-clock:u -o catalog.perf.data -- ./etl2md_perf_workload workload.dat
perf evlist -i catalog.perf.data
etl2md query catalog.perf.data --view perf.metrics --text cpu-clock --limit 5 --max-bytes 900
```

O catálogo MCP passou a listar em `export` os filtros da view `events` e em `compare` os filtros comuns às duas capturas. Os seletores de instância da comparação continuam nos argumentos específicos de cada lado. O enum de métricas da comparação acompanha o escopo dessa operação.

Com `o200k_base` e `tiktoken` 0.12.0, o resultado JSON de `tools/list` caiu de 3.721 para 3.273 tokens, e a resposta JSON-RPC de 13.626 para 12.120 bytes. `export` caiu de 730 para 599 tokens e `compare` de 1.015 para 698. Os valores foram estáveis em três sessões por versão.

```powershell
python benchmarks/token_budget.py build/github-actions-local/etl2md.exe build --catalog-only --repeats 3
```

As 135 chamadas do corpus de validação devolveram as mesmas páginas ou os mesmos erros de orçamento nas duas versões, descontados os identificadores da sessão. Em 102 páginas aceitas, a maior ultrapassagem foi de 44 tokens numa timeline com orçamento de 1.400. Na captura do próprio MCP, `cpu.functions` devolveu 1.085 tokens e cinco linhas para um orçamento de 1.400. A view `events` usou 2.513 tokens para um orçamento de 2.500.

### Custo de uma investigação MCP

O benchmark `token_budget.py --investigation` mede o percurso desde `initialize` e `tools/list` até fechar o handle. Os cenários abrem uma captura real, descobrem a view, consultam um ranking e executam as ações `inspect` devolvidas pelo servidor. O cenário USB também consulta a transferência de maior duração. Cada resposta com artefato é conferida byte a byte com o arquivo e cada página com `max_bytes` é verificada contra o teto.

As medianas abaixo usam cinco sessões independentes por cenário, com `tiktoken` 0.12.0 e `o200k_base`. O cenário de CPU usou uma captura `cpu-clock:u` do WSL2. O cenário USB usou os sete segundos de visualização do Hantek 1008C no LibreScope Qt Quick.

| Investigação | Chamadas | Argumentos (tokens) | Markdown (tokens) | structuredContent (tokens) | Enviado (bytes) | Recebido (bytes) | Tempo de transporte e servidor |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CPU | 7 | 92 | 1.037 | 374 | 1.020 | 18.443 | 27,0 ms |
| USB | 9 | 180 | 3.132 | 589 | 1.455 | 24.633 | 50,3 ms |
| USB com linhas estruturadas no ranking | 9 | 180 | 3.126 | 710 | 1.454 | 25.022 | 51,0 ms |

O catálogo retornado por `tools/list` ocupou 3.573 tokens por sessão. `initialize` retornou zero tokens de instruções do servidor. O trecho dos três primeiros parágrafos do guia para agentes, medido separadamente com `--instructions`, ocupou 211 tokens. Esse arquivo é apenas uma entrada para o tokenizer e seus bytes ficam fora da coluna de stdio. As colunas de tokens contam os textos e objetos JSON compactos separadamente. Os bytes incluem os envelopes JSON-RPC e a notificação inicial. A medição inclui a abertura e a publicação de artefatos, com cache de arquivos já aquecido e sem contabilizar o tempo do tokenizer.

Os dois `inspect` do USB, para despacho e conclusão, somaram 1.823 tokens de Markdown. A opção `include_rows` acrescentou cerca de 124 tokens de metadados ao ranking de dois pipes. Pequenas variações nos caminhos de artefato temporários afetam a contagem de tokens e bytes entre sessões.

```powershell
$exe = 'build/github-actions-local/etl2md.exe'
Get-Content docs/agent-guide.md -TotalCount 8 | Set-Content -Encoding utf8 build/instructions-bench.md
python benchmarks/token_budget.py $exe build --investigation cpu --capture perf-work/cpu.perf.data --instructions build/instructions-bench.md --repeats 5
python benchmarks/token_budget.py $exe build --investigation usb --capture perf-work/hantek-open-preview-xcckaxte/preview.etl --instructions build/instructions-bench.md --repeats 5
```

Aponte `--capture` para o caminho da captura equivalente, relativo à raiz de entrada. Para medir as linhas estruturadas, acrescente `--include-rows` à segunda execução. Cada linha JSON mede uma chamada ou a notificação inicial, e `repeat` identifica a sessão.

`benchmarks/triage_mcp.py --encoding o200k_base` mede as mesmas categorias nos replays da rotação do Hantek e do perfil do próprio etl2md. A opção `--instructions` conta um arquivo de instruções do cliente à parte. Os replays conferem as operações, os atalhos, as evidências e o Markdown publicado. `measurements.json` conserva os valores por chamada.

| Replay | Argumentos (tokens) | Markdown (tokens) | structuredContent (tokens) | Catálogo (tokens) | Bytes enviados | Bytes recebidos |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Gravação do Hantek | 485 | 3.999 | 1.424 | 3.731 | 2.629 | 30.669 |
| Perfil do etl2md | 125 | 2.124 | 495 | 3.731 | 1.300 | 22.882 |

O trecho de oito linhas do guia para agentes teve **141 tokens**, medidos separadamente no replay do Hantek. O servidor retornou zero tokens de instruções em `initialize`. O ranking de sincronização caiu de **397 para 266 tokens estruturados** ao oferecer a operação e seus eventos diretamente quando a faixa contém uma única sincronização. O replay ainda recuperou a pilha de rotação e o bloqueio de **21,295 ms**. Para o ranking USB, pedir as linhas estruturadas elevou a resposta de **137 para 261 tokens estruturados** em uma repetição, com cerca de **400 tokens** de Markdown em ambos os modos.

### Estimativa por página

O orçamento de `max_tokens` usa uma varredura linear do Markdown em `query`, `inspect` e `compare`. A estimativa acumula o cabeçalho, o caminho do artefato, as linhas aceitas e o rodapé que corresponde àquela posição, incluindo o cursor. Cada linha é examinada uma vez e apenas o rodapé candidato é reestimado a cada tentativa. A estimativa usa aritmética inteira, sem alocações próprias, regex, vocabulário ou dependências adicionais. `max_bytes` continua sendo um teto rígido. Quando nenhuma linha completa cabe, o pedido retorna `BUDGET_EXCEEDED` antes de publicar o artefato. O cursor identifica a próxima posição da seleção original e permite mudar os orçamentos na página seguinte.

Na rodada do corpus de validação com orçamentos de **350 e 1.400**, o servidor aceitou **12 de 45** e **45 de 45** pedidos, respectivamente. As **57 páginas aceitas** ficaram dentro dos limites configurados quando recontadas com `o200k_base`. A contagem cobre apenas o Markdown, e o orçamento permanece aproximado.

O estimador diferencia sequências ASCII de letras, dígitos, espaços, quebras de linha e pontuação. Dígitos são contados em grupos de até três. Letras têm custo por sequência e por caractere, com um adicional para sequências acima de 16 caracteres. Bytes não ASCII usam um custo conservador de 0,75 token por byte. Os pesos incluem a margem escolhida na calibração. O cliente deve contabilizar schemas, `structuredContent` e demais metadados MCP à parte. A estimativa também pode variar para outros tokenizers ou textos com distribuições fora do corpus.

### Corpus e alternativas

Foram coletadas 39 páginas de calibração e 45 páginas de validação com limites de 4, 16 e 64 linhas. Na calibração entraram o SimpleAllocator com símbolos locais, `slowppt`, a captura DiskIo de dois containers e `jumplist`. Na validação ficaram as capturas de sistema e USB do Hantek e a fixture TDH com propriedades tipadas. O conjunto inclui pilhas, símbolos C++, caminhos Windows, GUIDs, endereços, timestamps, inteiros acima de 2⁵³, cursores e uma comparação com rótulo Unicode. As contagens de referência usam `o200k_base` do `tiktoken` 0.12.0 em Python, durante a validação.

| Método | Erro médio absoluto na calibração | Erro médio absoluto na validação | Mediana na validação | Subestimativa p95 / p99 na validação | Pior subestimativa na validação |
|---|---:|---:|---:|---:|---:|
| Quatro bytes por token | 38,2% | 34,1% | 34,0% | 52,0% / 55,8% | 55,8% |
| Três bytes por token | 20,4% | 18,2% | 17,9% | 36,0% / 41,0% | 41,0% |
| 2,5 bytes por token | 13,7% | 17,1% | 11,6% | 23,2% / 29,2% | 29,2% |
| Dois bytes por token | 24,5% | 32,9% | 31,7% | 4,0% / 11,6% | 11,6% |
| Três grupos por densidade | 10,2% | 11,6% | 7,5% | 15,4% / 22,1% | 22,1% |
| Varredura lexical escolhida | **8,5%** | **12,0%** | **10,2%** | **2,2% / 4,8%** | **4,8%** |

Os percentis de subestimativa usam o posto mais próximo e registram zero nas páginas que caberiam na estimativa. Os três grupos usaram as medianas da calibração de aproximadamente 3,42 bytes por token para visões gerais, 2,27 para tabelas numéricas e 2,45 para saídas mistas. Esse agrupamento alcançou o erro médio desejado, mas ainda apresentou subestimações grandes. Uma variante lexical específica para endereços hexadecimais também foi testada. Com margem de 10%, ela teve 11,9% de erro médio e 9,9% de pior subestimativa na validação. A variante escolhida usa as mesmas regras de letras e dígitos dentro dos endereços e teve uma cauda menor.

| Categoria | Calibração, erro médio | Validação, erro médio |
|---|---:|---:|
| `overview` | 27,0% | 28,3% |
| `events` | 2,3% | 3,4% |
| `cpu.hotspots` | 11,7% | 13,6% |
| `cpu.functions` | 13,6% | — |
| `cpu.calltree` | 8,5% | — |
| `scheduler.running` | 4,9% | — |
| `scheduler.ready` | 6,3% | 22,0% |
| `disk.io` | 4,7% | 4,3% |
| `file.io` | 6,0% | 6,7% |
| `usb.io` | — | 4,9% |
| `timeline` | 4,5% | 4,2% |
| `inspect` de evento | 9,8% | 12,3% |
| `inspect` de pilha | 5,4% | — |
| `compare` | — | 20,3% |

Das 45 páginas de validação, 38 tiveram superestimação, seis tiveram subestimação e uma coincidiu com a referência após arredondamento. As visões gerais e a comparação concentram as maiores superestimações. A amostra contém poucas capturas por categoria e alguns limites produzem a mesma página.

### Páginas reais do MCP

Para os orçamentos de 350, 700 e 1.400 tokens, cada seleção foi repetida três vezes com a captura aberta. Cada resposta foi conferida byte a byte com o arquivo publicado. O aproveitamento usa os tokens reais divididos pelo orçamento, entre respostas bem-sucedidas.

| Corpus e método | Páginas entregues | Erros de orçamento | Páginas acima do teto estimado | Aproveitamento mediano |
|---|---:|---:|---:|---:|
| Calibração, quatro bytes por token | 351 | 0 | 189 (53,8%) | 117,4% |
| Calibração, lexical | 279 | 72 | 3 (1,1%) | 81,1% |
| Validação, quatro bytes por token | 396 | 9 | 171 (43,2%) | 87,7% |
| Validação, lexical | 306 | 99 | 3 (1,0%) | 69,5% |

O maior excesso na execução final foi de 4,21% em uma `timeline` de calibração. Na validação, o maior excesso foi de 3,14%, também em `timeline`. As páginas de pilha pedidas com 350 tokens na calibração tiveram 299 a 300 tokens reais com o novo estimador. O aumento de `BUDGET_EXCEEDED` concentra-se em limites baixos, nos quais o cabeçalho mais uma linha completa excediam a estimativa. O teste de integração muda o orçamento entre páginas, confere a sequência de eventos com a CLI e verifica que um pedido rejeitado não publica arquivo.

A varredura isolada em Release obteve mediana de 707 MiB/s na calibração e 771 MiB/s na validação, com custo mediano de 2,54 µs e 1,85 µs por página, respectivamente. Em 225 pares MCP na validação, um pedido sem teto e um com teto suficientemente alto de 8.000 tokens produziram os mesmos registros e texto, descontando o nome do artefato. As medianas foram 3,395 e 3,399 ms, com diferença pareada mediana de aproximadamente 8 µs. A latência inclui stdio e publicação. A varredura isolada exclui disco e JSON.

## Código e diagnóstico

Uma rodada com Clang-Tidy 23.1.3 e a base de compilação Release do Windows examinou 39 unidades de produção. Foram 857 avisos exibidos, incluindo repetições de headers. A revisão do backend perf identificou que o destrutor do diretório temporário de símbolos podia construir novos caminhos durante a limpeza. Os caminhos agora são preparados antes de criar o diretório. Uma falha ao ajustar suas permissões no Linux também remove o diretório recém-criado. A fixture ELF verifica a remoção dos temporários após uma resolução válida e após rejeitar um Build ID divergente.

Na junção de hotspots, o grupo presente passa por referência, o que torna explícita a origem do nome do módulo para uma linha que exista em apenas uma das capturas. A revisão também explicitou as verificações de valores opcionais nas rotas de comparação, findings e inspeção. Os replays reais de RSS e `perf stat` preservaram valores e evidências na CLI e no MCP do Windows e do WSL2.

A segunda rodada examinou as oito unidades alteradas. O alerta do analisador sobre possível acesso nulo e o alerta de exceção no destrutor desapareceram, assim como os avisos de opcionais nessas unidades. Restaram 252 avisos, principalmente de operandos com sinal, tamanho de enums e alargamento de multiplicações. O CTest passou com 9/9 testes no Windows e 8/8 no WSL2.

O Clang-Tidy 23.1.3 examinou inicialmente 40 unidades de compilação Windows com a base do CMake. Foram exibidos 617 avisos, incluindo repetições de headers em várias unidades, sem diagnósticos do analisador estático. Os grupos predominantes eram tamanho de enum, multiplicação em tipo intermediário estreito, inicialização padrão de enum, operações bit a bit e cópias. A rodada final examinou as 42 unidades do CMake e, à parte, a fixture de símbolos e o backend de fallback. Exibiu 513 avisos e zero erros, sem ocorrências de `bugprone-suspicious-stringview-data-usage`. A configuração local do `.clang-tidy` foi preservada.

- A leitura de números e GUIDs mantém os limites explícitos ao chamar `from_chars`. A revisão das ocorrências de `string_view::data()` confirmou que os parsers recebem o fim do intervalo e que `WideCharToMultiByte` recebe um comprimento explícito, com verificação de que cabe no `int` exigido pela API. Os caminhos continuam sem cópias para acrescentar terminadores. [WideCharToMultiByte](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-widechartomultibyte)
- A decodificação de metadados ETW verifica a representação de `DataPtr` em `uintptr_t` antes de convertê-lo. O cast permanece necessário porque o SDK define esse campo de ponteiro como `ULONGLONG`. [EVENT_HEADER_EXTENDED_DATA_ITEM](https://learn.microsoft.com/windows/win32/api/evntcons/ns-evntcons-event_header_extended_data_item)
- A seleção de percentil calcula o posto sem multiplicar diretamente o tamanho inteiro da amostra. O teste inclui uma contagem próxima do limite de `size_t`. O deslocamento de uma página de E/S usa o tipo de diferença do iterador após limitar o índice ao intervalo. As transições e os tipos TDH ganharam um enumerador para o valor zero já usado pela inicialização, preservando os valores serializados dos demais.
- A etapa temporária do `.etli` guarda os caminhos antes de criar o diretório. O destrutor reutiliza os caminhos armazenados ao remover os temporários. O renderer de comparação ganhou uma unidade própria e compartilha formatação e orçamento com as consultas. Ambas as rotas reutilizam strings de linha, rodapé e cursor. O servidor MCP move o Markdown para o JSON e lê objetos de argumentos por referência enquanto o pedido permanece ativo.

Entre os avisos restantes estão tamanho de enum, inclusive em estruturas que cruzam API ou formatos persistentes, e operações de bitfield com constantes do SDK. Também aparecem produtos de constantes que cabem integralmente no tipo intermediário, buffers inicializados pelo produtor antes do consumo, opcionais protegidos por invariantes do plano e sugestões de passar `stop_token` por referência nas APIs. Os dois avisos restantes de estreitamento são no cálculo em `double` de taxas de um benchmark. A revisão manteve os layouts `.etli` e ETW e introduziu nomes para os novos limites com significado de protocolo.

## Medições de desempenho

Os testes locais em Windows usaram o Ryzen 9 5900X e builds Release. No benchmark por camada, cinco passagens após um aquecimento alternaram o executável de referência e o revisado. Cada passagem fez 30 consultas no índice SimpleAllocator. Os Markdown gerados foram iguais byte a byte, com os mesmos cursores.

| Caso | Renderização antes | Renderização depois | Consulta antes / depois |
|---|---:|---:|---:|
| 8 hotspots com TID filtrado | 13,00 µs | 10,90 µs | 171 / 171 µs |
| 50 hotspots sem filtro de TID | 29,20 µs | 17,50 µs | 848 / 838 µs |

As medianas de renderização caíram em cerca de 16% e 40% nesses recortes. O núcleo já mantém uma seleção paginada de eventos, usa busca binária no tempo e `partial_sort` para I/O ranqueado. A rodada preservou essas estratégias. A ingestão TDH já reutiliza buffers e retém os schemas em cache. A revisão identificou o custo potencial de chaves, conversões e cópias de payload, sem introduzir outro cache ou mudar o layout de retenção. No MCP, foi mantido o worker sequencial com leitura separada do stdio, que permite cancelar pedidos ativos e enfileirados.

| Abertura com cache de arquivos aquecido | Antes / depois | Pico de working set antes / depois | Pico de commit antes / depois |
|---|---:|---:|---:|
| SimpleAllocator `.etli`, memória | 173 / 169 ms | 87,45 / 87,47 MiB | 86,71 / 86,70 MiB |
| SimpleAllocator `.etl`, memória | 3.302 / 3.347 ms | 102,83 / 103,04 MiB | 122,52 / 122,28 MiB |
| Hantek sistema `.etli`, disco | 944 / 904 ms | 336,54 / 336,56 MiB | 68,88 / 68,86 MiB |

As medições de abertura alternaram processos novos das duas versões e conferiram a revisão e o total de eventos. Os intervalos do ETL se sobrepuseram e o consumo de memória ficou praticamente estável. Em um ensaio separado no mesmo processo, o benchmark de índice alternou nove vezes entre três formas de abrir o SimpleAllocator. As medianas foram 287,23 ms para o ETL, 166,55 ms para o ETLI sozinho e 175,00 ms para o ETLI com verificação do ETL de origem. Os três modos retornaram o mesmo relatório. A diferença de aproximadamente 8,45 ms entre as duas reaberturas inclui leitura e SHA-256 da fonte.

A compressão exploratória GZip nível 1 reduziu o índice SimpleAllocator de 50,34 MB para 6,30 MB, com medianas de 240 ms para comprimir e 88 ms para descomprimir e restauração byte a byte. Esse ensaio opera sobre o índice inteiro.

O binário UCRT do pacote portátil passou de 2.685.454 para 2.721.806 bytes, um aumento de aproximadamente 1,4%. O ZIP e seu SHA-256 foram conferidos e o executável extraído leu a fixture TDH com apenas os diretórios do Windows no `PATH`. A lista de importações contém DLLs do Windows e UCRT. O CTest passou em 6/6 com GCC e em 11/11 com Clang, incluindo as comparações com xperf e a captura com símbolos reais. O `clang-format --dry-run --Werror` passou nas fontes próprias.

### Compressão do ETLI por blocos

O benchmark compara o ETLI bruto mapeado em memória com blocos independentes de zlib nível 1. O tamanho comprimido inclui 16 bytes de diretório por bloco. Foram cinco varreduras com SHA-256 e 768 faixas pseudoaleatórias de cada largura, 4 KiB e 64 KiB, com cache aquecido. Cada faixa foi comparada byte a byte à fonte. A alocação de heap Python foi medida em uma passagem separada das latências. Ela exclui páginas mapeadas e memória nativa da biblioteca.

| Captura | Bruto → blocos de 64 KiB no Windows | Varredura SHA-256, bruto → comprimido | Faixa de 4 KiB, P50 bruto → comprimido |
|---|---:|---:|---:|
| SimpleAllocator ETW | 48,01 → 6,29 MiB | 40,9 → 84,5 ms | 6,8 → 80,4 µs |
| Hantek ETW e USB | 272,05 → 41,38 MiB | 203,1 → 519,1 ms | 6,7 → 98,3 µs |
| Captura perf de 60 mil amostras | 14,08 → 1,41 MiB | 12,4 → 20,9 ms | 6,6 → 65,0 µs |

No Hantek, blocos de 256 KiB reduziram o índice a 40,52 MiB e elevaram o P50 da faixa de 4 KiB a 317,2 µs. Com blocos de 1 MiB, foram 40,31 MiB e 1.463,1 µs. O pico de novas alocações de heap Python para essa faixa ficou em aproximadamente 230 KiB, 892 KiB e 2,69 MiB, respectivamente. Blocos de 64 KiB são o menor tamanho deste ensaio e tiveram o menor custo de leitura seletiva. O ganho de espaço ao aumentar os blocos foi pequeno para estas capturas.

No WSL2, os SHA-256 dos três ETLIs coincidiram com os do Windows. Os blocos de 64 KiB do Hantek também ocuparam 41,38 MiB. A varredura com SHA-256 passou de 172,5 ms no arquivo bruto para 605,2 ms com descompressão, e o P50 da faixa de 4 KiB passou de 6,7 para 87,7 µs. No WSL1, o mesmo bloco aplicado ao SimpleAllocator elevou a varredura de 34,7 para 96,6 ms e o P50 da faixa de 4 KiB de 7,1 para 88,6 µs. O ETLI de 60 mil amostras perf também reproduziu a identidade da fonte no WSL1. Cada ambiente usou arquivos temporários e fontes no próprio filesystem.

O leitor ETLI atual percorre e valida todo o arquivo e materializa os eventos antes da primeira consulta, inclusive em modo disco. O benchmark mede operações sobre bytes. Para reduzir a abertura com compressão, seria necessário medir um leitor que pule seções ou leia blocos sob demanda com verificação de integridade. O custo de descompressão medido desfavorece adicionar compressão ao caminho sequencial atual como otimização de latência.

```powershell
python benchmarks/index_blocks.py build/public-etl/SimpleAllocator-storage.etli build/hantek-usb-rotation/merged-usb.etli build/perf-work/ingest-phases-results/d8791f60/60k.etli --windows 768 --scans 5
```

### Consultas sobre capturas perf

O benchmark por camada roda no Windows e no Linux. Cada caso mede 30 consultas no núcleo, 30 processos CLI e 30 consultas em uma sessão MCP. A CLI e o MCP foram intercalados e verificaram o índice contra a fonte ao abrir a captura. O núcleo mede consulta e renderização separadamente. A abertura do MCP inclui inicialização, `tools/list` e `open_capture`. O cache do sistema de arquivos pôde aquecer durante os ensaios. Cada consulta passou pela comparação de Markdown, e os arquivos publicados pelo MCP foram conferidos com suas respostas. O CSV inclui P50, P95 e P99 por camada. Com 30 observações, o P99 corresponde à maior medição.

A captura maior usou `cpu-clock:u` a 2.999 Hz e frame pointers em 12 execuções do workload C++. O `perf script` contou 49.770 amostras. O `perf.data` ocupou 4.809.292 bytes e o `.etli`, 8.246.053 bytes. O ranking inteiro tinha 226 hotspots e cada página medida retornou os primeiros 50 em 3.620 bytes de Markdown. Os builds eram Release com GCC 16.2 no Windows e GCC 13.3 nos dois WSL. Cada WSL leu os mesmos arquivos em seu filesystem local.

| Ambiente | 30 consultas CLI | Sessão MCP com 30 consultas | P50 de consulta no núcleo | P50 de renderização |
|---|---:|---:|---:|---:|
| Windows | 2.525 ms | 348 ms | 3.480 µs | 23,3 µs |
| WSL1 | 2.015 ms | 228 ms | 2.916 µs | 20,9 µs |
| WSL2 | 1.852 ms | 219 ms | 3.475 µs | 19,8 µs |

Os casos menores incluíram uma captura de 695 amostras, uma timeline de escalonamento com 152 faixas de 10 ms e uma seleção de 20 operações de I/O com duração, agrupadas por FD e ordenadas por P99. No WSL2, as duas últimas consultas tiveram medianas de 36,2 e 10,7 µs no núcleo. Em 30 pedidos, as sessões MCP levaram 40,9 e 33,3 ms incluindo abertura. O mesmo benchmark continuou produzindo relatórios iguais no Windows com o ETL SimpleAllocator.

No perfil `cpu-clock:u` do benchmark executado no WSL2, `StackIndex::for_sample` respondeu por 26,73% do custo amostrado. O índice de pilhas passou a reaproveitar a posição entre buscas consecutivas na mesma consulta. A busca binária cobre saltos e IDs fora de ordem. A nova execução de profiling atribuiu 3,68% do custo amostrado à função. O perfil inclui a abertura e a renderização.

Cada medição A/B abaixo alternou duas builds Release, com uma passagem de aquecimento e sete medidas de 30 consultas por build. Os valores são medianas do tempo de consulta no núcleo. O núcleo produziu Markdown idêntico antes e depois em todas as execuções, incluindo evidências, contagens, ordem e cursores. Os testes abrangem lacunas, IDs repetidos e IDs fora de ordem.

| Ambiente | 49.770 amostras, 50 hotspots | TID filtrado, 8 hotspots |
|---|---:|---:|
| Windows | 3,454 → 2,330 ms | 0,583 → 0,480 ms |
| WSL1 | 2,937 → 1,758 ms | 0,559 → 0,479 ms |
| WSL2 | 3,284 → 1,942 ms | 0,626 → 0,505 ms |

No ETL SimpleAllocator, a página de 50 hotspots passou de 0,878 para 0,713 ms no Windows.

O ranking de hotspots passou a ordenar apenas os candidatos necessários para a página. Em páginas mais avançadas, `nth_element` separa os itens das páginas anteriores antes da ordenação parcial. Os critérios de desempate, os totais e os cursores continuam sendo os da seleção completa. O mesmo particionamento é usado nos rankings de I/O por bytes e duração.

Um ensaio A/B com 180.000 amostras sintéticas e 60.000 pares de thread e endereço mediu páginas de oito itens no núcleo, com o índice já aberto. Cada valor é a mediana de cinco rodadas alternadas por versão, com 30 consultas por rodada após uma passagem de aquecimento. O Markdown coincidiu byte a byte nas páginas inicial, intermediária e final.

| Página | Windows antes → depois | WSL2 antes → depois |
|---|---:|---:|
| Primeira | 23,38 → 20,41 ms | 25,05 → 22,48 ms |
| Após 30.000 itens | 23,00 → 21,11 ms | 31,44 → 29,06 ms |
| Última, após 59.997 itens | 23,43 → 20,39 ms | 23,55 → 22,96 ms |

Na captura real com 226 hotspots, a página de oito itens passou de 2,27 para 2,35 ms no Windows e de 1,97 para 2,10 ms no WSL2. Uma variante que mantinha a ordenação completa para rankings pequenos também apresentou essa diferença. As fixtures exercitam empates por contagem e período, continuidade das páginas na CLI e no MCP e desempate em I/O quando os bytes são desconhecidos. Para gerar a captura sintética, use `PYTHONPATH=tests python3 -c 'from perf_data import hotspot_fixture; open("60k.perf.data", "wb").write(hotspot_fixture(60000))'`.

Para reproduzir, configure `-DETL2MD_BUILD_BENCHMARKS=ON` e compile os alvos `etl2md` e `etl2md_query_layers_bench`. Gere o índice a partir da captura que será medida. Para CPU, use um TID com amostras no caso filtrado. Para I/O, use uma captura com entradas e saídas de syscalls e descritores. Para a timeline, use uma captura com `sched_switch`.

```bash
etl2md index cpu.perf.data --out cpu.etli
python3 benchmarks/query_layers.py ./build/etl2md ./build/etl2md_query_layers_bench cpu.perf.data cpu.etli "$TID"
python3 benchmarks/query_layers.py ./build/etl2md ./build/etl2md_query_layers_bench cpu.perf.data cpu.etli --scenario cpu-process
python3 benchmarks/query_layers.py ./build/etl2md ./build/etl2md_query_layers_bench file.perf.data file.etli --scenario file
python3 benchmarks/query_layers.py ./build/etl2md ./build/etl2md_query_layers_bench sched.perf.data sched.etli --scenario scheduler
```

O cenário `cpu-process` mede o ranking por processo com oito linhas e roda as chamadas CLI depois de fechar a sessão MCP. O CSV registra a primeira consulta e as séries de 10 e 30. `mcp_setup_ms` mede a inicialização do processo e a descoberta das ferramentas. `capture_open_ms` mede a chamada de abertura e verificação do índice. Com `--encoding o200k_base`, o CSV também separa definições das ferramentas, argumento JSON-RPC, Markdown e conteúdo estruturado.

As linhas `core` e `mcp` incluem o pico residente da abertura (`open_peak_resident_bytes`) e o pico cumulativo no fim da série indicada (`peak_resident_bytes`). No Windows, `open_peak_commit_bytes` e `peak_commit_bytes` registram também o pico de commit. São contadores do próprio processo em bytes, coletados fora da cronometragem das consultas.

### Evidências na comparação USB

`benchmarks/triage_mcp.py usb-compare` abre os índices em disco, descobre a métrica e mede quatro chamadas por investigação (comparação P99, cauda do candidato e inspeção dos dois eventos do maior par). Cada passagem mede a primeira investigação depois da abertura e mais 30 investigações na mesma sessão. O JSON registra bytes, tokens opcionais, latência por chamada e percentis da latência total. A captura pequena usa os dois índices USB de visualização e gravação do Hantek. A grande usa duas janelas do mesmo índice ETL mesclado de **285.262.697 bytes**, com **8.776 conclusões USB** na captura inteira.

Em Windows, três sessões por versão alternaram o pacote Release e o build Release com a mudança. A mediana das sessões está na tabela. A abertura foi medida com cache de arquivos aquecido e ficou em aproximadamente **30 ms** para os dois índices pequenos e **0,68 s** para o índice grande. A coluna de investigação começa com os handles abertos.

| Captura | P50 da investigação repetida | P95 | P99 | P50 somado das duas inspeções | Markdown por investigação |
|---|---:|---:|---:|---:|---:|
| USB isolado | 13,05 → 13,20 ms | 15,01 → 14,27 ms | 15,44 → 15,17 ms | 6,31 → 6,24 ms | 2.934 → 2.040 tokens |
| USB mesclado | 66,10 → 13,19 ms | 71,71 → 15,05 ms | 74,17 → 16,35 ms | 59,71 → 6,27 ms | 3.024 → 2.134 tokens |

Os atalhos USB passaram a enviar o timestamp junto do ID. `inspect` usa a seleção temporal indexada e confere o ID entre os eventos daquele instante. Também projeta as chaves do pareamento, bytes e status. No índice grande, a mediana das duas inspeções caiu quase dez vezes. O ensaio confirmou os mesmos IDs, timestamps, PID, TID e valores originais das propriedades projetadas. Com Markdown, argumentos e dados estruturados somados, o fluxo grande caiu de **4.228 para 3.638 tokens** em `o200k_base`. O tamanho da resposta no transporte passou de **11.730 para 10.335 bytes**. A primeira investigação no índice grande levou **70,18 → 13,80 ms** depois de abrir o handle.

O ZIP de **1.808.986 bytes** com a mudança ficou em `C:\Traces\builds\usb-evidence-20261204-124910`. O SHA-256 do CPack, o smoke USB e a suíte de fixtures `perf.data` passaram com o executável extraído e o `PATH` restrito ao Windows.

```powershell
$index = 'hantek-usb-rotation/merged-usb.etli'
python benchmarks/triage_mcp.py build/github-actions-local/etl2md.exe build build/usb-compare-benchmark . `
  --encoding o200k_base usb-compare $index $index `
  --baseline-scope 84101972513688 18446659971789432240 --candidate-scope 84101972513688 18446659971789432240 `
  --baseline-window 0 8000000000 --candidate-window 0 20000000000
```

### Localização dos ETLIs e relatórios no WSL

Em cada distribuição, três sessões por combinação abriram os mesmos dois ETLIs USB e repetiram o percurso de quatro chamadas. O SHA-256 conferiu após a cópia dos índices para o filesystem Linux. `benchmarks/triage_mcp.py --artifact-root` variou apenas a saída do servidor. O cliente sempre gravou suas medições no filesystem Linux. As comparações, páginas de detalhe e IDs de evidência coincidiram nos dois WSL, descontados o caminho do artefato e o prefixo do cursor.

| Ambiente | Entrada | Saída do MCP | Abertura dos dois ETLIs | P50 da investigação repetida |
|---|---|---|---:|---:|
| WSL1 | Linux | Linux | 34,0 ms | 6,0 ms |
| WSL1 | Windows | Linux | 34,6 ms | 5,6 ms |
| WSL1 | Linux | Windows | 33,2 ms | 7,4 ms |
| WSL1 | Windows | Windows | 42,4 ms | 7,5 ms |
| WSL2 | Linux | Linux | 36,0 ms | 2,8 ms |
| WSL2 | Windows | Linux | 184,3 ms | 2,7 ms |
| WSL2 | Linux | Windows | 34,3 ms | 298,4 ms |
| WSL2 | Windows | Windows | 167,3 ms | 307,4 ms |

No WSL2, o efeito da entrada em `/mnt/c` ficou concentrado na abertura. O custo da saída em `/mnt/c` apareceu nas consultas repetidas. O WSL2 usou ext4 para os diretórios Linux e o mount `9p` para `/mnt/c`. O WSL1 usou `wslfs` e `drvfs`, respectivamente. Os resultados ficam em `build/perf-work/wsl-storage-20261204/`.

## Reprodução

Os benchmarks Python são opcionais e leem as capturas locais listadas em `benchmarks/token_budget.py`. O coeficiente fixo usa `ceil(bytes / divisor)`. Para reproduzir a avaliação lexical isolada, grave o campo `markdown` das linhas JSON em arquivos UTF-8 sem BOM, passe-os a `etl2md_token_estimate_bench` e compare `estimated_tokens` com `tokens`. Faça medições de latência com a captura já aberta e separe a carga concorrente da análise de vazão. Para validar a integração sem o tokenizer, use o CTest.

```powershell
python benchmarks/token_budget.py build/github-actions-local/etl2md.exe build --split calibration > corpus-calibration.jsonl
python benchmarks/token_budget.py build/github-actions-local/etl2md.exe build --split validation --budgets 350 700 1400 --repeats 3 > validation-budget.jsonl
python benchmarks/token_budget.py build/github-actions-local/etl2md.exe build --split validation --budgets 8000 --include-unbounded --repeats 5 > validation-overhead.jsonl
cmake --build build/bench --target etl2md_token_estimate_bench etl2md_query_layers_bench etl2md_event_storage_bench etl2md_index_bench
build/bench/etl2md_token_estimate_bench.exe PAGE.md
build/bench/etl2md_query_layers_bench.exe build/public-etl/SimpleAllocator-dotnet6.etl build/public-etl/SimpleAllocator-storage.etli PAGE.md 50 all
build/bench/etl2md_event_storage_bench.exe build/hantek-physical-20261203-121327/system.etli disk
build/bench/etl2md_index_bench.exe build/public-etl/SimpleAllocator-dotnet6.etl NEW.etli
```

No GitHub Actions, a execução observada da branch `master` compilou o projeto e parou na fixture de `integration.mcp_cancel`. A correção local `e353177` drena os buffers ETW entre lotes, distingue as chamadas que podem falhar e confere os 2,2 milhões de eventos. A execução hospedada observada ainda usa o commit anterior à correção. [Execução Windows x64](https://github.com/Fabio3rs/etl2md-mcp/actions/runs/47149328041)
