# Auditoria de desempenho do etl2md

## Referência e coleta

A referência da branch `perf/otimizacoes` é `6c0bb0bb4561952bfa9ee7bc2af41571d816d0e6`. A árvore estava limpa antes dos ensaios. Os executáveis de referência foram compilados em Release com `-O3 -DNDEBUG -g1 -fno-omit-frame-pointer`, GCC 16.2 no Windows e GCC 14.2 no WSL2. Os builds usaram Ninja, com seis jobs no Windows e cinco no WSL2. Ambos rodaram no mesmo host com 12 CPUs lógicas. Os tempos de build iniciais, 82,15 s e 74,31 s, incluíram períodos de sobreposição. O build sem alterações do WSL2 levou 0,26 s. O CTest inicial passou em 9/9 no Windows e 5/5 no WSL2.

As medições brutas desta máquina ficam em `build/performance-audit-6c0bb0b/` e, no filesystem Linux do WSL2, em `~/etl2md-audit-6c0bb0b/`. Os hashes e tamanhos dos arquivos WSL2 usados na rodada estão em `hashes.txt`. O corpus inclui o SimpleAllocator de 50,3 MB em ETLI, o ETLI mesclado do Hantek de 285,3 MB, amostras de CPU sintéticas, uma captura real de RSS e uma captura de escalonamento. O `perf.data` sintético de maior volume contém 180 mil registros em 7.200.192 bytes.

O LibreScope1008C estava em execução com o Hantek físico conectado. O Logman registrou 12,06 s do provedor `Microsoft-Windows-USB-UCX`, máscara `0x41`, em modo circular de até 32 MiB, sem acionar controles do aplicativo. O xperf confirmou zero eventos e buffers perdidos. A CLI encontrou 5.646 conclusões UCX pareadas e zero falhas no ETL de 3.325.952 bytes. O ETLI correspondente tem 3.306.828 bytes. O perfil de CPU do WPR retornou `0xc5585011` e o xperf retornou `0x3ec` ao habilitar o logger de kernel. O perfil de CPU do próprio etl2md foi coletado no WSL2.

## Abertura e consultas

O benchmark `index_reopen.py` reinicia o servidor a cada repetição. Dentro do mesmo processo, fecha a captura após cada abertura, reabre o mesmo arquivo e abre uma cópia byte a byte. Confere o modo de abertura, a revisão, o Markdown de overview e o arquivo publicado fora do intervalo cronometrado. A leitura de cada entrada para o SHA-256 ocorre antes das medições, com cache de arquivos aquecido. A terceira abertura sempre sucede a segunda, de modo que o efeito da ordem também pode contribuir para a diferença entre as duas reaberturas.

| ETLI no filesystem Linux | Modo | Primeira abertura P50 / P95 (ms) | Mesmo caminho P50 / P95 (ms) | Outro caminho P50 / P95 (ms) |
|---|---|---:|---:|---:|
| SimpleAllocator, 50,3 MB | Memória | 176,01 / 205,23 | 109,63 / 127,99 | 94,78 / 113,05 |
| Hantek ao vivo, 3,3 MB | Disco | 25,82 / 27,69 | 10,93 / 13,05 | 6,83 / 9,18 |

Cada linha contém 21 sessões. A mediana de criação de processo e inicialização JSON-RPC foi de 3,80 e 3,67 ms, respectivamente. Os tempos de abertura acima começam no envio de `open_capture`. O cache do digest é identificado pelo SHA-256 verificado do índice. Cada abertura ainda lê e valida o ETLI e reconstrói o snapshot.

No perfil MCP do SimpleAllocator, 401 consultas agrupadas por processo tiveram mediana de 1,32 ms. A abertura amostrada levou 219,93 ms. Um segundo servidor etl2md confirmou os rankings e as evidências contra `perf script`. O construtor de `CaptureSnapshot` ficou com 48 das 123 amostras da janela de abertura, incluindo 45 atribuídas a `digest.hpp`. A lambda de consumo da consulta ficou com 53 das 268 amostras da janela persistente. O perfil inclui transporte, renderização e publicação.

O perfil de ingestão perf usou `cpu-clock:u` a 999 Hz, frame pointers e 60 processos CLI. Das 1.921 amostras retidas, o `perf report --no-children` atribuiu 37,38% ao construtor de `CaptureSnapshot`, 20,46% a `Decoder::read_records` e 7,91% a `Decoder::decode_sample`. As funções de leitura do stream, incluindo `File::read_bytes`, somaram 18,74%. O etl2md abriu o mesmo perfil, recuperou 1.921 amostras ligadas a stacks e recuperou a função líder nas instâncias resolvidas do executável.

## Leitura de registros perf em blocos

O leitor passou a consumir a seção de dados em blocos de até 64 KiB. Os decodificadores recebem uma visão do payload e continuam tratando a ordem de bytes de cada captura. Um teste cobre cabeçalho e payload atravessando blocos, um registro de tamanho máximo e um registro sem payload, nas duas ordens de bytes.

No WSL2, cada cenário teve seis pares alternados de `etl2md_index_bench --phases`, com 31 aberturas por modo e afinidade a uma CPU. A tabela mostra medianas dos seis P50. A variação pareada usa as diferenças percentuais calculadas dentro de cada par. Os ETLIs gerados pelas duas versões coincidiram byte a byte nos 24 pares.

| Captura | Leitura e decodificação (ms) | Variação pareada | Abertura nativa (ms) |
|---|---:|---:|---:|
| CPU sintética, 180 mil registros | 21,20 → 14,98 | −29,3% | 32,26 → 26,27 |
| RSS real, 17.733 registros | 8,78 → 8,06 | −6,0% | 13,26 → 12,49 |
| CPU com callchains, 49.770 amostras | 10,35 → 8,90 | −14,4% | 33,63 → 32,73 |
| Escalonamento, 333 amostras | 0,241 → 0,219 | −8,8% | 0,447 → 0,418 |

A vazão da fase de leitura e decodificação dos 180 mil registros passou de 8,49 para 12,01 milhões de registros/s, ou de 324 para 458 MiB/s de entrada. No novo perfil da mesma carga, a coleta encontrou 1.377 amostras e as funções de leitura do stream saíram das primeiras posições. A análise do perfil pelo próprio etl2md continuou apontando o digest do snapshot nas linhas mais amostradas. As aberturas ETLI verificadas e independentes usam outro leitor e serviram de controle.

## MCP e contexto

O `token_budget.py` executou 21 investigações Windows por captura, com `o200k_base`, artefatos conferidos byte a byte e projeção estruturada padrão. A tabela mostra a contagem da primeira investigação, incluindo descoberta, ranking, evidência e fechamento. Os caminhos e identificadores mudam entre sessões e podem alterar a tokenização. O cliente enviou uma notificação de inicialização em cada sessão, além das solicitações contadas abaixo. A resposta de inicialização teve zero tokens no campo `instructions`.

| Investigação | Solicitações JSON-RPC | Catálogo | Argumentos | Markdown | Estruturado | Total |
|---|---:|---:|---:|---:|---:|---:|
| USB, Hantek ao vivo | 9 | 4.336 | 322 | 2.280 | 791 | 7.729 |
| CPU, SimpleAllocator | 7 | 4.336 | 87 | 1.020 | 344 | 5.787 |

No Windows, as medianas de abertura e ranking foram 21,23 e 3,52 ms no Hantek, e 138,59 e 3,90 ms no SimpleAllocator. Os tempos incluem a publicação normal do MCP.

### Sessão de análise persistente

O `benchmarks/mcp_persistent.py` mantém dois ETLIs abertos. Cada rodada pagina eventos, ranqueia a CPU por processo, consulta uma timeline, diagnostica e compara USB e inspeciona um evento. A cada 12 rodadas exporta as conclusões UCX. O script também alterna, quando configurado, entre um filtro de eventos sem intervalo e outro com limite temporal. As medições por chamada começam com a captura aberta e separam o primeiro pedido, o primeiro terço das repetições e o último terço.

O limite de 1.024 artefatos foi alcançado durante a rodada 145 no Windows e no WSL2. Até ali, 144 rodadas completas produziram 1.180 arquivos físicos, incluindo partes das exportações, e cerca de 10,84 MB. O limite conta uma exportação multipartes como um artefato. O erro foi `BUDGET_EXCEEDED: session artifact limit reached`, antes do limite de 128 MiB. O fechamento das duas capturas continuou funcionando. Como a cota pertence ao servidor, fechar uma captura não libera a cota consumida pelos arquivos publicados.

Com filtro estável, o baseline teve pouca variação entre o primeiro e o último terço. No WSL2, a primeira página ficou em 0,58 e 0,61 ms e o ranking por processo em 3,88 e 3,93 ms. No Windows, as mesmas medições ficaram em 2,82 e 2,78 ms para eventos e 6,02 e 6,08 ms para o ranking. A memória residente do WSL2 estabilizou em aproximadamente 29 MiB e terminou em 16 MiB depois de fechar as capturas. No Windows, o working set ficou perto de 23 MiB antes do limite e caiu para 7,5 MiB após o fechamento. A memória privada observada passou de aproximadamente 19 para 4 MiB no baseline.

No baseline com filtros alternados, a primeira página de eventos sem intervalo ficou em 1,54 ms no último terço do WSL2, enquanto a segunda página ficou em 0,59 ms. O cache de seleção guardava apenas o filtro mais recente. Um perfil separado do trecho persistente atribuiu 16,59% das amostras à lambda de consumo de `QueryExecution::run`, 14,95% à montagem da chave em `group_key` e 5,84% a `CaptureSnapshot::perf_period`. O etl2md confirmou as duas funções líderes com evidência no mesmo perfil. O custo de uma consulta persistente depende do filtro e da agregação, mesmo com o snapshot pronto.

O cache agora pode reter as duas seleções mais recentes da mesma revisão. A soma dos candidatos continua limitada a 16.777.216. Quando as duas seleções excedem essa cota, só a mais recente fica em cache. Em três pares alternados no WSL2, o P50 da primeira página ampla no último terço caiu de 1,38 para 0,58 ms quando a consulta alternava filtros. Com filtro estável, ficou em 0,62 e 0,58 ms. A memória residente no limite permaneceu entre 29,2 e 29,4 MiB. Em dois pares Windows, a mesma consulta passou de 3,53 para 2,55 ms com filtros alternados e ficou em 2,70 e 2,66 ms com o filtro estável. Os executáveis finais Linux e Windows reproduziram os mesmos hashes após 144 rodadas, com limite na rodada 145 e P50 de 0,57 e 2,94 ms para a primeira página ampla, respectivamente. As comparações normalizaram o caminho do artefato e o identificador de sessão no cursor. O teste diferencial cobre filtros combinados, timestamps desconhecidos, ordenação e paginação de seleções intercaladas.

O benchmark por camada no WSL2 mediu 30 pedidos por cenário. No ranking CPU de 49.770 amostras, a mediana foi 3.297,7 µs de consulta no núcleo, 13,5 µs de renderização e 3.809,0 µs no MCP com a captura aberta. A timeline de escalonamento com 152 buckets teve 51,5 µs de consulta, 12,2 µs de renderização e 873,7 µs no MCP. O custo de formatar a página foi pequeno nos dois recortes. O benchmark conferiu o resultado no núcleo, CLI e MCP, incluindo os artefatos publicados.

### Agrupamento e cardinalidade

Foi testado o reaproveitamento do grupo anterior com `std::map`, primeiro para todas as dimensões e depois limitado ao agrupamento por processo. O ensaio fixou uma CPU do WSL2 e alternou sete pares de 30 consultas por build. O cenário `cpu-process` tem 14 grupos. O novo cenário `cpu-buckets` usa dimensões `time_bucket,cpu` e fixtures com 93, 3.000 e 60.000 grupos, geradas a partir de `tests/perf_fixtures/cpu.py`. Os arquivos Markdown das versões coincidiram, inclusive a ordenação e o cursor da primeira página.

Reutilizar o grupo anterior de forma geral acelerou a consulta por processo em 23,3% na mediana pareada. Na fixture de 3.000 grupos, elevou o tempo em 9,7%. Restringir a reutilização à dimensão processo reduziu a regressão em uma variante, mas a versão com caminho dedicado ainda mostrou custos em cardinalidades média e alta. A alteração foi revertida. O benchmark por cardinalidade permaneceu para medir futuras mudanças de agrupamento.

### Localização de entrada e saída no WSL2

O replay USB comparou dois recortes da mesma captura com uma sessão de 31 rodadas para cada combinação. Cada rodada repetida chama `compare`, segue o achado no P99 e inspeciona os dois eventos que sustentam a duração. O P99 foi de 374.900 ns nas quatro combinações, com os mesmos eventos de evidência. As medianas abaixo somam os quatro tempos JSON-RPC por rodada após a primeira. A abertura foi medida uma vez por combinação.

| Entrada | Saída | Abertura observada (ms) | Investigação P50 / P95 (ms) |
|---|---|---:|---:|
| Linux | Linux | 48,75 | 2,46 / 3,11 |
| Linux | `/mnt/c` | 26,63 | 209,39 / 223,04 |
| `/mnt/c` | Linux | 102,66 | 2,59 / 3,47 |
| `/mnt/c` | `/mnt/c` | 101,74 | 208,44 / 222,86 |

## Símbolos locais

Onze pares alternados abriram a captura em um processo novo, primeiro sem símbolos ou com resolução local verificada. Cada sessão executou nove rankings `cpu.functions`, conferindo a igualdade byte a byte entre resposta e artefato. Os números são medianas. A coluna de chamadas repetidas exclui a primeira consulta da sessão.

| Captura | Símbolos | Abertura (ms) | Primeira consulta (ms) | Consultas repetidas (ms) | Amostras com função |
|---|---|---:|---:|---:|---:|
| SimpleAllocator, Windows | Desativados | 140,52 | 4,69 | 4,77 | 0 / 5.496 |
| SimpleAllocator, Windows | PDB local | 312,45 | 5,48 | 5,27 | 581 / 5.496 |
| Self-profile MCP, WSL2 | Desativados | 1,23 | 0,79 | 0,71 | 0 / 399 |
| Self-profile MCP, WSL2 | ELF local | 112,10 | 0,90 | 0,77 | 324 / 399 |

O custo maior se concentra na abertura com símbolos, que carrega o índice de símbolos da captura. As consultas quentes reutilizam esse índice. Os denominadores são os mesmos com e sem resolução e identificam a cobertura parcial das ferramentas locais disponíveis.

## Ingestão ETL no Windows

O benchmark de fases mediu 31 aberturas alternadas por modo. A primeira leitura do SimpleAllocator levou 3.324,82 ms de ingestão e 62,81 ms de snapshot. Nas aberturas seguintes, os P50 foram 235,05 ms e 63,41 ms. Para o Hantek ao vivo, a primeira ingestão levou 29,04 ms e a mediana das seguintes foi 24,00 ms. O mesmo benchmark mediu 86,64 ms para abrir o ETLI do SimpleAllocator e 94,94 ms com verificação da fonte. Para o ETLI do Hantek, os valores foram 6,98 e 9,21 ms. A varredura sequencial de referência ficou em 3,46 e 1,00 ms para as duas fontes, respectivamente. Esses números apontam a decodificação ETW como custo importante no Windows. O perfil de CPU do kernel ficou indisponível nessa máquina.

## Compressão ETLI por blocos

O experimento executou `benchmarks/index_blocks.py` no Windows com zlib 1.3.1, LZ4 4.4.5 e Zstandard 0.25.0, blocos de 64, 256 e 1.024 KiB, 256 leituras seletivas por largura e três varreduras com SHA-256. O quadro mostra blocos de 64 KiB no ETLI mesclado do Hantek. Os tamanhos incluem o diretório de blocos. As varreduras verificaram o conteúdo descomprimido e os acessos compararam a fatia com os bytes originais.

| Codificação | Tamanho (MB) | Codificação (ms) | Varredura P50 (ms) | Janela de 4 KiB P95 (µs) |
|---|---:|---:|---:|---:|
| ETLI original | 285,26 | — | 233,80–244,96 | 6,8–10,1 |
| zlib, nível 1 | 43,46 | 1.429,88 | 486,31 | 150,4 |
| LZ4, fast | 65,24 | 253,20 | 210,52 | 43,6 |
| Zstandard, nível 1 | 36,23 | 454,71 | 334,49 | 105,7 |

Os blocos de 1 MiB elevaram o P95 da janela de 4 KiB para 667,8 µs no LZ4 e 1.235,8 µs no Zstandard. O protótipo opera sobre bytes e não mede o custo de integrar o formato a consultas reais. O ETLI de produção continua na versão existente. O custo de acesso seletivo e a ausência de medições sobre consultas pesaram na decisão de manter os codecs no benchmark.

## Compilação e organização do código

Uma árvore Linux configurada com GCC 13.3 e as opções do workflow de CI passou nos seis testes exigidos pelo workflow. A matriz usou Ninja com cinco jobs e tocou um arquivo por cenário em uma cópia local do código. Cada linha mede um build, incluindo recompilação e linkagem, quando aplicável. O tempo de CPU inclui os processos filhos e pode exceder o tempo de parede.

| Cenário | Unidades C++ recompiladas | Parede (s) | CPU de usuário (s) |
|---|---:|---:|---:|
| Build limpo | 89 | 63,17 | 273,66 |
| Sem alterações | 0 | 0,04 | <0,01 |
| Renderer USB | 1 | 2,81 | 1,74 |
| Decoder perf | 1 | 3,07 | 1,93 |
| Handler MCP de consulta | 1 | 6,24 | 4,83 |
| Header público `query.hpp` | 53 | 49,29 | 213,94 |
| Teste de consulta | 1 | 4,54 | 3,23 |
| Catálogo de métricas da timeline | 1 | 2,72 | 1,66 |

O catálogo de métricas da timeline passou para `src/query/timeline_metrics.cpp`. A mudança deixa travessia, acumulação e ranking em `timeline.cpp`. A consulta sobre os 152 buckets de escalonamento foi comparada com o baseline, incluindo o Markdown byte a byte, e conferida no núcleo, CLI e MCP.

No Windows, `-ftime-trace` com Clang 23.1.3 registrou 79 unidades. Os tempos de frontend acumulados de `responses/followups.cpp`, `validation.cpp` e `responses/compare.cpp` foram 35,54, 33,64 e 29,86 s. Os eventos inclusivos de parsing de `capture.hpp`, `query.hpp` e `nlohmann/json.hpp` somaram 419 s em 67 unidades, 244 s em 43 e 100 s em 23, respectivamente. Esses tempos incluem headers aninhados e se sobrepõem entre si e entre compilações paralelas.

O experimento de PCH usou `target_precompile_headers(etl2md PRIVATE <nlohmann/json.hpp>)` via arquivo CMake local carregado com `CMAKE_PROJECT_INCLUDE`. No GCC 13.3, o build limpo ficou em 58,27 s, o handler em 5,19 s e o build sem mudanças em 0,04 s. O PCH ocupou 109,6 MB, e a árvore de build passou de 19,7 para 129,2 MB. Os testes passaram com e sem PCH. A rodada manteve o build padrão sem PCH, dado o custo em disco e a ausência de medição equivalente em CI com Clang.

O build Windows com o MinGW 13.1 do Qt 6.7 levou 72,77 s para o executável sem GUI e mais 17,04 s após habilitar `ETL2MD_BUILD_GUI`. O executável Qt iniciou com o ETLI real do Hantek no backend `offscreen` e permaneceu ativo durante cinco segundos, sem mensagens em stderr. O ensaio carregou os runtimes do MinGW 13.1 antes dos binários Qt no `PATH`.

### Perfis da toolchain

Com GCC 13.3 no WSL2, os executáveis foram gerados pelas mesmas fontes e passaram por `strip --strip-all`. Foram 21 processos novos por variante, em ordem rotativa. O benchmark conferiu revisão e overview do SimpleAllocator em cada abertura. As consultas de overview em três capturas perf também coincidiram nas três variantes.

| Variante | ELF (bytes) | Primeira abertura P50 (ms) | Reabertura P50 (ms) |
|---|---:|---:|---:|
| `-O2` | 2.558.656 | 223,83 | 123,27 |
| `-O3` | 2.964.160 | 189,57 | 119,89 |
| `-O3`, `ETL2MD_RELEASE_IPO=ON` | 2.169.544 | 184,78 | 125,69 |

O IPO reduziu o executável em 26,8% frente ao `-O3`, com diferença de 4,8 ms na primeira abertura e de 5,8 ms na reabertura. O build padrão continua com IPO opcional. Os tempos de compilação dessas variantes coincidiram parcialmente com outras coletas e estão nos logs `final-linux/*.time`.

O PGO experimental do GCC 13.3 usou `-fprofile-generate` e `-fprofile-use`, com 76 arquivos de contadores. O treinamento incluiu ingestão perf de RSS, escalonamento e CPU sintética, além de 60 rodadas MCP com as capturas menores de CPU e USB. A validação usou outras capturas, a de CPU com callchains e o ETLI mesclado do Hantek. O PGO reduziu o ELF de 2.964.160 para 1.866.432 bytes, porém a primeira abertura da captura de CPU passou de 44,98 para 59,41 ms, e a reabertura de 33,74 para 45,52 ms, em 21 pares. Os rankings de CPU e USB coincidiram com `-O3`. O perfil de treinamento deixou unidades sem contagem. O PGO ficou fora da configuração entregue devido à maior latência no corpus de validação.

## Validação de memória e portabilidade

O Memcheck do Valgrind 3.22 executou a CLI sobre `large.perf.data` e `allocator.etli`, com Markdown idêntico no baseline e no build final. A captura perf registrou 60 alocações no baseline e 59 no candidato, somando 47.695.963 e 47.695.931 bytes. A abertura do ETLI registrou 132.126 alocações e 96.506.296 bytes em ambos. Os executáveis usaram versões distintas de GCC, de modo que a diferença de uma alocação na leitura perf é uma observação da execução completa. Os quatro processos terminaram com zero erros e zero blocos perdidos. Os números de alocação são cumulativos. Os picos de sessão foram medidos separadamente pelo sistema operacional.

O CTest do Windows passou em 9/9 e o comando local do workflow Linux passou em 6/6, incluindo os testes ELF e as duas ordens de bytes de `perf.data`. O ZIP do Windows tem 2.014.364 bytes e o binário extraído tem 4.588.558 bytes. O SHA-256 do ZIP conferiu com o CPack. O smoke USB, os testes de fronteiras, a suíte portátil `perf.data` e a resolução de símbolos ELF passaram com o `PATH` limitado ao Windows. A tabela de imports tem somente DLLs do Windows. O fluxo Windows mantém o provisionamento do GCC via llvmup. O `actionlint` aprovou os dois arquivos de workflow localmente.

O Clang-Tidy foi executado sobre as unidades C++ alteradas e os headers analisados por elas. A inicialização explícita do buffer perf e o tratamento de `optional` na descoberta de latência resolveram os diagnósticos nas novas unidades. Há diagnósticos preexistentes em headers e no motor de consulta. O Clang-Format foi aplicado aos recortes editados.

Os seis testes do Linux também passaram juntos sob AddressSanitizer e UndefinedBehaviorSanitizer, com GCC 14.2, `-O1`, detecção de vazamentos e interrupção no primeiro erro. A configuração usou `-fno-pie` e `-no-pie` para o ensaio no WSL2. O teste de símbolos ELF também exercitou a resolução offline de binário AArch64.

Os ensaios distinguem a primeira abertura do processo, o cache interno de seleção e o acesso aquecido aos arquivos. A rodada não força o descarte do cache do sistema de arquivos. A publicação MCP é medida até a resposta e a leitura do artefato ocorre fora do trecho cronometrado. A medição não exige `fsync` adicional. Os workflows foram verificados localmente, com ferramentas, perfis e hardware fora do CI.

Os caminhos existentes de seleção de atributo perf único, busca temporal, seleção parcial de rankings e cálculo exato de quantis continuaram ativos. Os perfis colocaram a seleção de atributo abaixo de 2% nas cargas medidas. A rodada manteve a resolução de símbolos e a inicialização dos índices derivadas do snapshot. A atribuição de CPU observou o digest e a decodificação como custos mais relevantes para a abertura. O renderer foi medido sem justificar mudanças no formato. A publicação em `/mnt/c` dominou os tempos de estresse do MCP nessa configuração.

## Reprodução dos primeiros ensaios

```sh
cmake -S . -B "$BUILD" -G Ninja -DCMAKE_CXX_COMPILER=g++-14 \
  -DCMAKE_BUILD_TYPE=Release '-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG -g1 -fno-omit-frame-pointer' \
  -DBUILD_TESTING=ON -DETL2MD_BUILD_BENCHMARKS=ON
cmake --build "$BUILD" -j 5
ctest --test-dir "$BUILD" --output-on-failure
cp "$CORPUS/allocator.etli" "$CORPUS/allocator-copy.etli"
python3 benchmarks/index_reopen.py "$CORPUS" allocator.etli allocator-copy.etli \
  "$BUILD/etl2md" --repeats 21
python3 benchmarks/self_source_profile.py record "$BUILD/etl2md" "$CORPUS/allocator.etli" "$PERF" "$PROFILE"
python3 benchmarks/self_source_profile.py replay "$BUILD/etl2md" "$PROFILE" "$REPLAY"
"$BUILD/etl2md_index_bench" "$CORPUS/large.perf.data" "$NEW_INDEX" --phases
python3 benchmarks/token_budget.py "$BUILD/etl2md" "$CORPUS" --investigation cpu \
  --capture allocator.etli --repeats 21
python3 benchmarks/mcp_persistent.py "$BUILD/etl2md" "$CORPUS" large-cpu.etli hantek-live.etli \
  --rounds 360 --alternate-to-ns 100000000 --export-every 12 --usb-event 27
python3 benchmarks/index_blocks.py "$CORPUS/hantek.etli" --codec zstd --windows 256 --scans 3
```
