# Polimento e otimização

## Orçamento de tokens

O orçamento de `max_tokens` usa uma varredura linear do Markdown em `query`, `inspect` e `compare`. A estimativa acumula o cabeçalho, o caminho do artefato, as linhas aceitas e o rodapé que corresponde àquela posição, incluindo o cursor. Cada linha é examinada uma vez e apenas o rodapé candidato é reestimado a cada tentativa. A estimativa usa aritmética inteira, sem alocações próprias, regex, vocabulário ou dependências adicionais. `max_bytes` continua sendo um teto rígido. Quando nenhuma linha completa cabe, o pedido retorna `BUDGET_EXCEEDED` antes de publicar o artefato. O cursor identifica a próxima posição da seleção original e permite mudar os orçamentos na página seguinte.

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

A compressão exploratória GZip nível 1 reduziu o índice SimpleAllocator de 50,34 MB para 6,30 MB, com medianas de 240 ms para comprimir e 88 ms para descomprimir e restauração byte a byte. Esse ensaio opera sobre o índice inteiro. Para justificar compressão no formato, ainda é necessário medir memória e consultas seletivas com blocos independentes.

O binário UCRT do pacote portátil passou de 2.685.454 para 2.721.806 bytes, um aumento de aproximadamente 1,4%. O ZIP e seu SHA-256 foram conferidos e o executável extraído leu a fixture TDH com apenas os diretórios do Windows no `PATH`. A lista de importações contém DLLs do Windows e UCRT. O CTest passou em 6/6 com GCC e em 11/11 com Clang, incluindo as comparações com xperf e a captura com símbolos reais. O `clang-format --dry-run --Werror` passou nas fontes próprias.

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
