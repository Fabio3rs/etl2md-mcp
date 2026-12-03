# Validação e desempenho

## Verificação da entrega

O teste de ponta a ponta com o SDK MCP 1.27.0 abriu o ETL real do SimpleAllocator, listou as capacidades, achou `memset_repmovs` com 38 amostras, inspecionou `E119801` e `S570` e percorreu a janela de 400 a 581,6 ms do TID 45728. Os 183 eventos de 19 páginas coincidiram em ordem com a seleção da CLI e as dez partes exportadas. O xperf confirmou os endereços e timestamps, com tolerância de 1 µs para a resolução do CSV. A verificação incluiu a igualdade de cada resposta MCP com o arquivo correspondente e o SHA-256 do ETL antes e depois da sessão.

| Requisito do design | Evidência verificada |
|---|---|
| Ingestão offline e preservação | `OpenTraceW` e `ProcessTrace` no ETL real, SHA-256 da fonte e contagens independentes do xperf. |
| Eventos e identidades | Rundown de processos e threads, intervalos de módulos e IDs de evidência conferidos com xperf. Fixtures cobrem reutilização de IDs e layouts parciais. |
| Seleção e agregação | `core.query`, integração do ETL e consulta real com filtros de tempo, thread, módulo e símbolo. TraceLogging testa propriedades e valores acima de 2⁵³. |
| Índices e reuso | Benchmarks de janela, seleção cacheada e amostras sobre snapshot aberto. O teste de integração verifica invalidação de cursor. |
| Markdown paginado | O cliente oficial concatena páginas e confere IDs, ordem, cobertura e bytes dos artefatos. |
| Exportação e relatório | Igualdade dos eventos da seleção, projeção, propriedades retidas, manifesto, links do relatório e publicação atômica com falhas e concorrência. |
| CPU e evidência | xperf compara amostras, ranking, imagens, frames inline e pilhas por chave. WPA Exporter confere os recortes por timestamp. O PDB local do CoreCLR permite validar um hotspot em código C++. |
| CLI e MCP locais | Testes em stdio conferem protocolo, equivalência dos resultados, cancelamento e continuidade da sessão. |
| Orçamentos e desempenho | Validação com 2,2 milhões de cabeçalhos em modo disco, cotas de resposta e benchmarks de leitura, TDH, índice, símbolos, renderização e exportação. |
| Dependências | Build C++23 com biblioteca JSON vendorizada. Resolução de símbolos por caminho local explícito. WPA e Python servem à validação. |

No Windows, as dez regressões de cada toolchain GCC e Clang passaram, com a comparação adicional de CPU executada em Release. No Ubuntu 24.04 via WSL2, a compilação Release com GCC 13.3 e CMake 3.28.3 passou nos três testes portáteis. A CLI retornou `BACKEND_UNAVAILABLE` ao tentar ler ETL no Linux. A ingestão ETL e a validação de PDB usam APIs nativas do Windows.

Os testes USB de transferências usam fixtures de esquema UCX e USBPORT. A validação USB com tráfego de hardware e a reconstrução de funções inline continuam fora da cobertura demonstrada. Eventos com metadados WPP ficam disponíveis como cabeçalhos opacos.

## Ingestão e MCP

- A fixture do CTest cria um ETL privado do Windows com 128 eventos próprios, distribuídos em quatro IDs de evento. O teste consulta 32 eventos de um ID, verifica o percurso de todas as páginas, compara o Markdown da CLI e do MCP e confirma a igualdade byte a byte com os arquivos. Também compara a seleção às partes exportadas e verifica falhas de entrada, cursor e transporte.
- Uma segunda captura privada intercala dois schemas TraceLogging com o mesmo provedor e descritor de evento. O teste confere strings UTF-16 e UTF-8, um campo inteiro assinado dentro de uma estrutura, um booleano e a distinção entre `9007199254740992` e `9007199254740993`. Também confere um payload truncado, projeção, escaping Markdown, invalidação de cursor após trocar a projeção e equivalência de CLI, MCP e exportação. O cliente oficial MCP consultou o campo aninhado e confirmou a igualdade do artefato.
- O xperf 10.0.26100.9457 contou os mesmos 128 eventos do provedor da fixture. O comando usado foi `xperf -i fixture.etl -o xperf.csv -a dumper`. A comparação cobre contagem de eventos do provedor.
- O cliente stdio do MCP Python SDK 1.27.0 negociou a revisão 2025-11-25, listou as ferramentas, abriu o ETL e consultou uma página cujo texto conferiu com o arquivo.
- O cancelamento usa uma fila de até 32 pedidos pendentes e uma thread de execução, enquanto a leitura de stdio continua. O teste com 2,2 milhões de eventos cancela a abertura depois de aparecer o primeiro mapeamento, cancela uma exportação que já escreveu em staging e retira um fechamento da fila. O cliente recebe o próximo `ping` sem resposta dos pedidos cancelados. O teste confirma a remoção dos temporários, a preservação da captura aberta e o reaproveitamento do número do próximo artefato. Nas execuções finais com GCC e Clang, o intervalo entre o envio da notificação e o retorno do `ping` ficou entre **0,74 e 0,79 ms** para a abertura e entre **1,51 e 9,97 ms** para a exportação. O SDK oficial também cancelou uma abertura ativa e reabriu a captura no handle `C1` na mesma sessão. [Cancelamento no MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation)
- Para CPU, o teste opcional comparou a captura pública do PerfView com o xperf. Os dois leitores contaram 5.496 amostras clássicas e produziram o mesmo ranking dos 50 primeiros pares TID/endereço, tanto no conjunto total quanto ao filtrar pelo TID 45728. O primeiro hotspot teve 373 amostras, e o cliente oficial MCP consultou o hotspot e o evento de evidência com igualdade byte a byte entre resposta e arquivos. [Captura do PerfView fixada por commit](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/src/TraceEvent/TraceEvent.Tests/inputs/AutomatedAnalysis/SimpleAllocator-dotnet6.etl.zip)
- O ETL descompactado tem SHA-256 `5876415dbc49e6b86bd96906e77a2237deced01a8841684644f3bd303a1cf812`. Configure `-DETL2MD_CPU_TEST_TRACE=C:/caminho/SimpleAllocator-dotnet6.etl` com Python e o `xperf` no `PATH` para habilitar o teste `integration.cpu_xperf`.
- O `wpr -start CPU -filemode` retornou `0xc5585011` ao habilitar a política de profiling nesta sessão. A captura pública permitiu validar amostras, instâncias, pilhas e símbolos com o PDB correspondente.

## Investigação com o cliente MCP

O SDK oficial abriu `SimpleAllocator-dotnet6.etl` com o PDB local e localizou `SimpleAllocator.exe` nas instâncias de processo. O hotspot bruto do processo apontou o TID 45728. Entre **400 e 581,6 ms**, o ranking dessa thread selecionou **183 amostras**, com pilha em **181** e função resolvida em **64**. O maior grupo foi o RVA `0x15ae58` do CoreCLR, com **43 amostras** e sem nome verificado pelo etl2md. A maior função resolvida no recorte, `memset_repmovs`, teve **38 amostras**.

O ranking de `memset_repmovs` escolheu `E119801`, que tem a pilha `S570`. A CLI e o MCP produziram a mesma inspeção desse evento, com o caminho de artefato acrescentado na resposta MCP. A inspeção da pilha paginou dentro do orçamento aproximado de `max_tokens`. Em um segundo recorte, de **550 a 561 ms**, os **11 eventos** de quatro páginas coincidiram em ordem com a exportação, sem duplicatas. O cliente conferiu os arquivos publicados com as respostas.

Com `max_tokens=350`, a página de pilha coube em **1.347 dos 1.400 bytes** permitidos pela aproximação, e o tokenizer `o200k_base` contou **581 tokens** no Markdown. O schema MCP descreve a aproximação em `query` e `inspect`. Com essa mudança, `tools/list` passou a retornar **6.120 bytes** no stdio, e a lista de ferramentas passou a ter **1.654 tokens** com o mesmo tokenizer do benchmark abaixo.

### Conferência da paginação no recorte de CPU

O SDK oficial 1.27.0 voltou ao recorte do TID 45728 entre 400 e 581,6 ms. O xperf confirmou os 183 endereços e timestamps de amostra, com tolerância de 1 µs para a resolução do CSV. O SDK recuperou os 183 eventos em 19 páginas de até 10 linhas. Os IDs, timestamps e endereços coincidiram em ordem com a seleção da CLI e com as 10 partes da exportação, sem lacunas ou duplicatas. Cada resposta Markdown conferiu byte a byte com o artefato publicado.

As páginas ocuparam de 1.130 a 2.399 bytes e de 483 a 1.157 tokens com `o200k_base`. A mediana foi de 3,40 ms por página com a captura já aberta em Release, incluindo stdio e escrita do Markdown. O ranking usou `E119801` como evidência, e a inspeção de `S570` passou a identificar `E117360` em `Reference sample`. Os dois eventos compartilham o mesmo caminho de pilha. Na versão com esse rótulo, a inspeção com `max_tokens=350` ocupou 1.344 bytes e 582 tokens.

## Relatório navegável

`report --out DIRECTORY` abre a captura uma vez e publica um diretório novo com `INDEX.md`, `METADATA.md`, um manifesto e páginas de consulta encadeadas por links relativos. As seções usam o renderer compartilhado. O índice lista a cobertura e os motivos de indisponibilidade para a seleção. Páginas com mais itens preservam o cursor do motor. A geração materializa evidências das primeiras linhas exibidas e da primeira função resolvida no ranking, quando presente.

O teste de integração verifica os links e tamanhos do manifesto, a primeira página de uma seleção com 32 eventos, o evento de evidência, o resumo avulso e o relatório USB reaberto do índice. Também verifica a limpeza do diretório temporário após falhas que ocorrem antes e depois de gravar páginas e a publicação concorrente para o mesmo destino.

No ETL público do SimpleAllocator, o relatório do TID 45728 entre 400 e 581,6 ms reuniu 14 documentos, incluindo 13 páginas analíticas. Cada página analítica coincidiu byte a byte com o comando CLI correspondente. O ETL bruto e o índice recém-criado produziram o mesmo relatório, incluindo o índice de navegação e o manifesto. O SDK oficial conferiu cinco páginas, entre eventos, rankings e evidências, e confirmou os bytes dos artefatos publicados pelo MCP.

```powershell
.\build\bench\etl2md.exe report .\build\public-etl\SimpleAllocator-dotnet6.etl --out .\build\cpu-report --sample-tid 45728 --from 400ms --to 581.6ms --limit 8 --symbol-root .\build\public-etl\coreclr-reference
```

Em três pares de execuções Release sobre o índice dessa captura, o comando único levou mediana de 0,407 s, com intervalo de 0,392 a 0,457 s. Gravar as mesmas 13 páginas com comandos individuais, reabrindo o índice e os símbolos a cada vez, levou mediana de 5,155 s, com intervalo de 5,104 a 5,239 s. Os tempos incluem abertura, consulta, renderização e gravação. A verificação de igualdade dos arquivos ficou fora da medição.

## Cobertura da captura USB

Uma captura local de 12,26 s habilitou `Default` e `HeadersBusTrace` com máscara `0x41` nos provedores USBHUB3, UCX e USBXHCI. O etl2md e o xperf leram os mesmos 49 registros, distribuídos em 34, 9 e 6 por provedor. Todos eram de inventário inicial (`rundown`). A validação de bytes, duração e status de I/O depende de um ETL com eventos de solicitação e conclusão de transferências. [Palavras-chave da captura USB no Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/how-to-capture-a-usb-event-trace)

`usb.io` reconhece os pares UCX 20/21, 23/24 e 26/27 e USBPORT 24/66, 25/67 e 26/70. Também lê as conclusões com dados UCX 22, 25, 28 e 29 e USBPORT 68, 69 e 71. As variantes com dados usam o comprimento da transferência registrado no URB. O tamanho da amostra de barramento tem um campo próprio. A v1 é aceita para as conclusões UCX de IDs 21, 24 e 27. [Análise de transferências USB com o xperf](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/analyzing-usb-performance-issues-by-using-xperf-and-netmon)

A correlação usa provedor, tipo, controlador, dispositivo, pipe, IRP e URB. Pedidos duplicados para a mesma chave ficam sem duração verificável. Bytes transferidos exigem `USBD_STATUS_SUCCESS`, um NTSTATUS sem bit de falha quando presente e um comprimento compatível quando há um pedido pareado. A janela seleciona o timestamp da conclusão. O índice reutiliza as propriedades decodificadas no formato existente. Recrie índices antigos com o ETL original para recompor campos posteriores aos arrays fixos. [TransferBufferLength na documentação do Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usb/ns-usb-_urb_bulk_or_interrupt_transfer)

A retenção analítica limita-se aos primeiros 65.536 candidatos, com contagem explícita dos posteriores à cota. O decodificador pula arrays escalares de tamanho fixo com limites verificados, preserva os campos seguintes e marca o payload como parcial. O teste UCX gera um ETL privado e cobre reuso de endereço, repetição ambígua de dispatch, falhas, truncamento e bordas sem par pela CLI, MCP e leitura do índice. O teste USBPORT entrega registros sintéticos ao TDH usando o manifesto do sistema e confere a consulta e o Markdown. Nesta conta, `EventRegister` rejeitou o registro de USBPORT com código 5.

Transferências isócronas usam os IDs UCX 30–33 v0 e USBPORT 27/72/73 v0. Os totais `Iso packets` e `Iso packet errors` vêm de `NumberOfPackets` e `ErrorCount` da URB. O tamanho transferido vem de `TransferBufferLength` na conclusão. Para alcançar campos que seguem os descritores de pacote, o TDH fornece a contagem registrada e o esquema de cada elemento. O leitor valida a extensão do array contra o payload antes de avançar. Os testes verificam uma conclusão UCX com dois descritores registrados para quatro pacotes do URB, um erro de pacote e 1.024 bytes transferidos. Também verificam contagem zero de descritores e truncamento antes de NTSTATUS. O xperf confirmou os comprimentos e sinalizou o evento truncado. [Estrutura de transferência isócrona no Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usb/ns-usb-_urb_isoch_transfer) · [Esquema dos campos TDH](https://learn.microsoft.com/en-us/windows/win32/api/tdh/ns-tdh-event_property_info)

O teste isócrono de USBPORT passa pelo TDH em memória. Na captura do sistema durante a enumeração com USBView, os 180 registros confirmados pelo xperf eram de inventário e IOCTLs do hub. A validação de transferências de hardware para `usb.io` continua pendente.

Em dogfooding, o xperf confirmou os comprimentos nos dez eventos sintéticos e sinalizou a conclusão truncada. A conclusão UCX com dados registrou uma transferência de 1.024 bytes e uma amostra de barramento de 3 bytes. O SDK oficial recuperou os eventos de evidência e recebeu o mesmo Markdown da CLI usando o ETL bruto e o índice. A seleção teve quatro conclusões, duas com pedido pareado. Os pedidos pareados somaram 4.608 bytes solicitados, e as três conclusões bem-sucedidas somaram 1.216 bytes transferidos.

```powershell
.\build\gcc\etl2md_make_etl.exe .\build\usb-fixture.etl --usb
.\build\gcc\etl2md.exe query .\build\usb-fixture.etl --view usb.io
.\build\gcc\etl2md_make_etl.exe .\build\usb-iso-fixture.etl --usb-iso
.\build\gcc\etl2md.exe query .\build\usb-iso-fixture.etl --view usb.io
ctest --test-dir build/gcc --output-on-failure -R integration.mcp_etl
```

Em Release, o benchmark `etl2md_schema_cache_bench` abriu um ETL privado com 40.000 eventos produzidos pela repetição da fixture. A mediana de cinco aberturas foi de 75,71 ms com cache de schemas e 259,72 ms com bypass. As duas alternativas produziram a mesma revisão, com 39.958 eventos com campos e 42 limitados pela cota padrão de propriedades. A consulta no núcleo sobre a captura aberta, com limite de dez linhas, teve mediana de 64,1 µs para 15.983 conclusões selecionadas e de 8,0 µs para uma janela com 100 conclusões. Os tempos de consulta medem 301 execuções por janela antes de renderizar Markdown. A diferença de escopo mede o custo da seleção e da agregação, além da paginação.

Após incluir USBPORT e as variantes com dados, uma nova rodada com o mesmo ETL de 40.000 eventos mediu 94,27 ms com cache de schemas e 348,96 ms com bypass. A revisão e a cobertura das propriedades coincidiram entre as duas estratégias.

Para a fixture isócrona repetida até 24.000 eventos, cinco aberturas em Release com cota de 256 MiB tiveram mediana de 55,52 ms com cache de schemas e 326,51 ms com bypass. Ambas as estratégias produziram a mesma revisão e campos em todos os eventos. A consulta selecionou 12.000 conclusões e informou os 4.000 registros truncados produzidos pela fixture.

## Comparação com WPA Exporter

No ETL público do PerfView, o WPA Exporter 11.7.395.48728 e o etl2md retornaram as mesmas **183 amostras** para o PID 106800 na janela de **400 a 581,6 ms** e as mesmas **792 amostras** na janela de **400 a 1.200 ms**. O script exporta as linhas individuais da tabela de CPU do WPA sem o filtro inicial de DPC/ISR do preset FastStartup. Depois de aplicar a janela `[início, fim)` ao timestamp de cada amostra, ele compara timestamp, TID amostrado, CPU e endereço, incluindo duplicatas. Os dois totais também coincidiram com o xperf.

O zoom do WPA exibiu uma **793ª amostra** na janela maior. A amostra `E126932` tem timestamp de 1.200,337 ms, TID 45728 e CPU 11. O intervalo de peso começou em 1.199,3374 ms, e o WPA exibiu 0,6626 ms desse peso dentro da janela. O script informa o total visível em `WpaVisibleSamples` e usa o total por timestamp em `WpaSamples` para comparar com a seleção do etl2md. [Peso na tabela CPU Usage (Sampled) do WPA](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/cpu-analysis#cpu-usage-sampled-graph)

O teste de borda usou os timestamps exatos de `E126930` e `E126932` como limites. O WPA exibiu duas amostras na janela, e a comparação por timestamp selecionou `E126930`, no início inclusivo, nos dois leitores. Numa janela de 1 ns imediatamente antes de `E126932`, o WPA exibiu uma amostra e a seleção por timestamp ficou vazia nos dois leitores.

```powershell
.\tests\compare_wpa.ps1 -Etl2md .\build\bench\etl2md.exe -Trace .\build\public-etl\SimpleAllocator-dotnet6.etl -OutputDirectory .\build\wpa-repro -ProcessId 106800 -FromNs 400000000 -ToNs 581600000
.\tests\compare_wpa.ps1 -Etl2md .\build\bench\etl2md.exe -Trace .\build\public-etl\SimpleAllocator-dotnet6.etl -OutputDirectory .\build\wpa-repro-wide -ProcessId 106800 -FromNs 400000000 -ToNs 1200000000
.\tests\compare_wpa.ps1 -Etl2md .\build\bench\etl2md.exe -Trace .\build\public-etl\SimpleAllocator-dotnet6.etl -OutputDirectory .\build\wpa-repro-edge -ProcessId 106800 -FromNs 1199337400 -ToNs 1200337000
```

## Intervalos de escalonamento

`scheduler.running` fecha um intervalo apenas entre trocas `CSwitch` clássicas v2 consecutivas da mesma CPU, quando o TID que entra na primeira é o mesmo que sai na segunda. A view exclui cadeias quebradas, bordas sem evidência e intervalos que atravessam reutilização de TID. O filtro de tempo corta cada intervalo em `[from_ns, to_ns)` e conserva os dois IDs de evidência. A duração é tempo escalonado e pode incluir DPC/ISR. [Layout CSwitch](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch)

- A fixture privada registra cinco eventos `CSwitch` clássicos com TIDs de teste. A CLI, o índice e o MCP produziram três intervalos válidos e indicaram uma quebra de cadeia. O xperf também leu os cinco eventos da fixture.
- O ETL público do exemplo do PowerPoint tem SHA-256 `f148a9bcbb3c7af43596f33fae654b69e31b637d7853cf706ef3354b6149b93f`. O leitor encontrou **177.912** registros `CSwitch`, **177.765** intervalos delimitados e **11** quebras de cadeia. O teste `integration.scheduler_xperf` comparou CPU e limites dos **12 intervalos** do TID 11780 entre **5,65 e 6,40 s**, dentro da resolução de 1 µs do CSV do xperf. Os intervalos somaram **715,972 ms**. O rundown observado para esse TID é apenas de fim, e o output conserva o TID com PID e instância desconhecidos no recorte. [ETL publicado por Bruce Dawson](https://randomascii.wordpress.com/2013/04/23/xperf-for-excess-cpu-consumption-wpa-edition/)
- Na mesma captura, a CLI e o SDK oficial do MCP produziram o mesmo Markdown a partir do índice verificado, com os metadados de artefato da sessão no retorno MCP. Em Release, nove consultas MCP sobre a captura aberta, após três aquecimentos, tiveram mediana de **3,45 ms** e intervalo de **3,15 a 4,16 ms**, incluindo publicação do Markdown e tráfego stdio local.
- No dogfooding com o ETL bruto, o ambiente padrão do SDK omitia `windir`, o que mudou a cobertura de campos TDH e a revisão da captura. No Windows, o executável agora preenche esse alias com o diretório retornado pelo sistema quando ele está ausente. A CLI e o SDK repetiram a mesma revisão e o mesmo Markdown a partir do ETL bruto. O teste com xperf também executa o leitor com o alias omitido no processo pai.

Os índices com `CSwitch` sem evidência de fila pronta usam `ETL2MDI2`. Quando há `ReadyThread` ou um `CSwitch` que deixou a thread em estado `Ready`, `ETL2MDI3` guarda também as notificações e o estado de saída. `ETL2MDI4` preserva registros DiskIo nativos, e `ETL2MDI5` também preserva FileIo. O leitor abre as cinco versões. Para recuperar registros especializados que faltam em um índice antigo, recrie o índice a partir do ETL.

```powershell
.\build\bench\etl2md.exe query .\build\scheduler-fixtures\slowppt.etl --view scheduler.running --tid 11780 --from-ns 5650000000 --to-ns 6400000000
cmake -S . -B build/gcc "-DETL2MD_SCHEDULER_TEST_TRACE=$PWD/build/scheduler-fixtures/slowppt.etl"
ctest --test-dir build/gcc --output-on-failure -R integration.scheduler_xperf
```

### Fila pronta e tempo bloqueado

`scheduler.ready` liga um `ReadyThread` clássico v2 à próxima troca que coloca a thread em execução. Quando a thread sai em estado `Ready` e segue até a próxima entrada sem notificação, a troca de saída fornece o início do intervalo. A view usa o estado `Ready` (1) para esse caso. O tempo bloqueado aparece quando o último `CSwitch` de saída mostrou a thread em estado `Waiting` antes de um `ReadyThread`. A linha indica a fonte, os IDs de evidência e o código da razão de espera quando disponível. [Layout e flags de ReadyThread](https://learn.microsoft.com/en-us/windows/win32/etw/readythread) · [Estados de CSwitch](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch)

A janela seleciona trocas de entrada em `[from_ns, to_ns)`. As durações usam os timestamps originais, inclusive quando a espera começou antes da janela. Notificações repetidas antes de uma troca, registros sem entrada correspondente e cadeias interrompidas aparecem na cobertura como ambíguos ou censurados. A view ignora notificações com flags de memória ou pilha ainda em swap. O resumo usa apenas os pares completos da seleção e calcula total, máximo, p50, p95 e p99 por posto mais próximo, independentemente da página atual.

No ETL do PowerPoint, o leitor reteve **89.059** notificações de fila pronta, com **354** censuradas ou ambíguas, e fechou **143** intervalos iniciados por `CSwitch Ready`. Para o TID 11780 entre **5,65 e 6,40 s**, as **12** entradas em execução têm evidência de fila pronta. Seis intervalos começam com `ReadyThread` e somam **163,740 µs**. Os outros seis começam com `CSwitch Ready` e somam **904,540 µs**. O conjunto soma **1.068,280 µs**, com **p50 de 9,796 µs** e **p95 de 782,784 µs**. O teste confere a fonte de cada linha, os timestamps e os intervalos bloqueados com o CSV do xperf e compara a releitura do índice com o ETL bruto.

O SDK oficial do MCP devolveu o mesmo conteúdo da CLI a partir do ETL bruto e do índice. Os dois eventos da primeira linha com origem `CSwitch Ready` também puderam ser inspecionados pelo MCP. Em Release, 31 consultas por origem, após três aquecimentos, tiveram mediana de **3,35 ms** com o ETL bruto e **3,28 ms** com o índice aberto. O p95 foi de **3,67 ms** e **3,80 ms**, respectivamente. A medição inclui o transporte stdio e a escrita do Markdown e começa com a captura já aberta.

```powershell
.\build\bench\etl2md.exe query .\build\scheduler-fixtures\slowppt.etl --view scheduler.ready --tid 11780 --from-ns 5650000000 --to-ns 6400000000
```

## I/O de disco

`disk.io` lê os layouts clássicos DiskIo v2 e v3 de 32 e 64 bits. A view lista leituras, gravações e flushes concluídos. Ela correlaciona o início e a conclusão pelo IRP e pelo tipo de operação, valida os TIDs disponíveis e exige timestamps em ordem. O tempo e a CPU do filtro vêm da conclusão. Os bytes lidos e gravados representam transferências reportadas pela conclusão. O tempo vem dos dois timestamps ETW. Com início ausente, ambíguo ou inválido, o campo `Elapsed` aparece como `N/A`. A identificação da instância da thread e do processo exige um início observado e informação de ciclo de vida. [Conclusões DiskIo](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1) · [Inícios DiskIo](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup2) · [Flush](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup3)

- Em `netcore.3.1.x64.twocontainers.etl` (SHA-256 `ba4c4df533ae100de8b26a5a02bd24500a4e9c97366bc9eb49fa835c7334cca1`), o xperf confirmou **1.286 conclusões** e **1.285 inícios pareados**. O teste confere operação, CPU, disco, tamanho, TID e timestamps dentro da resolução de 1 µs do CSV. Ele verifica a paginação sem IDs duplicados e a releitura pelo índice em modo disco. [Captura pública do PerfView fixada por commit](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/src/TraceEvent/TraceEvent.Tests/inputs/netcore.3.1.x64.twocontainers.etl.zip)
- No ETL do PowerPoint, o xperf confirmou as **207 conclusões** DiskIo v2. A captura contém somente conclusões de disco, e as 207 linhas exibem início e duração como `N/A`.
- O protótipo que usava propriedades TDH encontrou **1.161 conclusões** no mesmo ETL. A cota de propriedades genéricas deixou **250 eventos DiskIo** sem os campos necessários, incluindo **125 conclusões**. A ingestão especializada mantém os registros DiskIo sob uma cota própria, e o índice V4 preserva esses registros.
- Em **310 janelas de 10 ms** do mesmo ETL, a varredura dos cabeçalhos delimitada pelo tempo e a busca no índice de conclusões deram a mesma contagem em cada janela. A mediana Release foi de **2,03 µs** por janela com cabeçalhos e **0,70 µs** com o índice de conclusões. A comparação mede a contagem de conclusões por janela depois de abrir a captura, sem agregar bytes, renderizar ou gravar Markdown.
- Na janela de **87 a 150 ms**, o SDK oficial do MCP publicou o mesmo Markdown da CLI para o ETL bruto e o índice. Os eventos de início e conclusão da primeira operação pareada puderam ser inspecionados no MCP. Em 31 consultas por origem após aquecimento, a mediana foi de **3,42 ms** para o ETL bruto e **3,43 ms** para o índice, com a captura já aberta. A medição inclui transporte stdio e gravação do Markdown.

```powershell
$trace = "$PWD/build/scheduler-fixtures/netcore.3.1.x64.twocontainers.etl"
cmake -S . -B build/gcc "-DETL2MD_DISK_TEST_TRACE=$trace"
ctest --test-dir build/gcc --output-on-failure -R integration.disk_xperf
cmake --build build/bench --target etl2md_time_range_bench
.\build\bench\etl2md_time_range_bench.exe $trace
.\build\bench\etl2md.exe query $trace --view disk.io --from-ns 87000000 --to-ns 150000000
```

## I/O de arquivos

`file.io` decodifica pedidos clássicos FileIo v2/v3 de leitura e gravação. A janela em `[from_ns, to_ns)` e o filtro de CPU usam o início do pedido. A duração e o `NTSTATUS` vêm de uma conclusão `OperationEnd` pareada pelo IRP. O campo `Transferred bytes` usa `ExtraInfo` quando `NTSTATUS` é zero e o valor cabe no tamanho solicitado. As linhas permanecem disponíveis com `N/A` para transferência ou duração quando falta evidência. [FileIo_ReadWrite](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite) · [FileIo_OpEnd](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)

Para atribuir um caminho, a view procura uma observação anterior com a chave do arquivo ou o caminho de uma abertura bem-sucedida do objeto. Fechamento, exclusão e renomeação limitam o reaproveitamento desses nomes. O campo `Path evidence` identifica o evento que forneceu o caminho. O filtro de texto ignora maiúsculas e minúsculas ASCII e conta os caminhos desconhecidos como consultas indecidíveis. [FileIo_Name](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-name)

- Na captura pública do Explorer, SHA-256 `8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5`, o xperf confirmou **229.833 pedidos** e **229.832 conclusões pareadas**. A view atribuiu **229.684 caminhos** com evidência anterior e expôs **229.830 transferências**. O limite de caminhos deixou **147.346 registros de nome sem texto retido**, em uma captura com muitos registros de rundown no fim. [ETL público do Explorer](https://github.com/randomascii/blogstuff/blob/main/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl)
- O teste confere duas janelas com o CSV do xperf, paginação sem pedidos duplicados, equivalência entre ETL bruto e índice V5 e igualdade do Markdown da CLI e do MCP após normalizar o caminho do artefato e o cursor de sessão. O caminho, o início e a conclusão da primeira operação nomeada são recuperáveis com `inspect`.
- O benchmark Release comparou a varredura de cada pedido com os totais acumulados por blocos de 128 pedidos. As duas estratégias produziram os mesmos totais em todas as 31 seleções por largura. A mediana para a seleção integral caiu de **660,1 µs** para **7,5 µs** e, para 4.096 pedidos, de **23,4 µs** para **8,9 µs**. Para 64 pedidos, ambas ficaram em **8,8 µs**. A medição começa com a captura aberta e abrange somente a agregação.
- Em dogfooding com o SDK oficial do MCP, a janela de **1.643,2 a 1.643,3 ms** retornou **30 leituras** do arquivo de Jump List, com **2.040 bytes solicitados e transferidos**. O SDK verificou os três eventos de evidência da primeira linha e devolveu o Markdown da CLI a partir do ETL bruto e do índice. As medianas de 31 consultas aquecidas foram **4,41 ms** e **4,25 ms**, respectivamente, incluindo transporte stdio e gravação do artefato.

```powershell
$trace = "$PWD/build/scheduler-fixtures/jumplist.etl"
cmake -S . -B build/gcc "-DETL2MD_FILE_TEST_TRACE=$trace"
cmake --build build/gcc --target etl2md
ctest --test-dir build/gcc --output-on-failure -R integration.file_xperf
cmake --build build/bench --target etl2md_time_range_bench
.\build\bench\etl2md_time_range_bench.exe --file-summaries $trace
.\build\bench\etl2md.exe query $trace --storage disk --view file.io --from-ns 1643200000 --to-ns 1643300000 --text automaticDestinations-ms
```

## Timeline multirresolução

`timeline` usa faixas `[início, fim)` alinhadas ao início da captura. A resolução automática escolhe uma largura na sequência 1–2–5 com cerca de 100 faixas ou menos. A largura explícita admite até 4.096 faixas na seleção, que podem ser paginadas em Markdown. A primeira e a última faixa são cortadas pela janela efetiva, e a taxa usa a duração real de cada faixa.

| Métrica | Contribuição |
|---|---|
| `events` | Uma unidade por evento retido com timestamp conhecido |
| `cpu.samples` | Uma unidade por amostra de CPU decodificada |
| `scheduler.running.ns` | Tempo de cada intervalo escalonado sobreposto à faixa, incluindo idle salvo filtro |
| `scheduler.ready.ns` | Latência completa na fila pronta, na faixa que contém a troca de entrada |
| `disk.read.bytes`, `disk.write.bytes` | Bytes transferidos, na faixa da conclusão em disco |
| `file.read.bytes`, `file.write.bytes` | Bytes transferidos conhecidos, na faixa do início do pedido ao sistema de arquivos |

Para intervalos de escalonamento, um intervalo pode contribuir para várias faixas. Os tempos somam ao refinar por divisores exatos da largura, e a contagem indica trechos observados na faixa. Para métricas de arquivo, a diferença entre `Records` e `Observed` mostra pedidos sem valor de transferência disponível. Use `scheduler.ready` com as fronteiras da faixa para percentis exatos de latência.

- No ETL do PowerPoint, as oito faixas de 100 ms do TID 11780 entre **5,65 e 6,40 s** concordaram com a interseção dos intervalos do xperf dentro da resolução do CSV. A soma das faixas foi **715,972 ms**, igual à seleção em `scheduler.running`. A CLI também reproduziu o Markdown a partir do índice.
- Na timeline de fila pronta do mesmo TID, a faixa de **6,10 a 6,20 s** reuniu **três intervalos**, com **886.347 ns**. O refinamento em dez faixas de 10 ms preservou a contagem e a soma. O SDK oficial do MCP conferiu o Markdown da CLI a partir do ETL bruto e do índice, validou o artefato publicado e abriu os dois eventos de evidência da faixa preenchida.
- No benchmark Release para **1.122.576 eventos** e **69 faixas**, a contagem linear em uma passagem e a busca indexada de fronteiras produziram as mesmas contagens em todas as faixas, em 31 repetições. A mediana foi de **4.350,3 µs** para a passagem linear e **24,4 µs** pelo motor de consulta. Ambas as medições começam com a captura aberta e excluem renderização e I/O de Markdown.

```powershell
$trace = "$PWD/build/scheduler-fixtures/slowppt.etl"
.\build\bench\etl2md.exe query $trace --view timeline --metric scheduler.running.ns --tid 11780 --from 5.65s --to 6.4s --bucket 100ms
cmake --build build/bench --target etl2md_time_range_bench
.\build\bench\etl2md_time_range_bench.exe --timeline $trace
```

## Achados determinísticos

`findings` aplica uma regra por consulta. Os limiares são inclusivos e o mínimo de observações é independente do limiar. A saída mostra o recorte efetivo e as exclusões por cobertura. Os achados descrevem o que foi observado na captura e deixam a atribuição causal indeterminada.

| Regra | Limiar padrão | Mínimo padrão | Evidência e unidade de análise |
|---|---:|---:|---|
| `scheduler.ready.p99.v1` | 5.000.000 ns | 100 pares | P99 exato por posto mais próximo na janela de troca de entrada. Dois eventos para o par que ocupa o posto |
| `cpu.hotspot.share.v1` | 1.000 pontos-base | 100 amostras | Maior grupo por TID amostrado e endereço virtual. Um evento e, quando há vínculo, a pilha |
| `disk.write.rate.v1` | 10.485.760 B/s | 3 gravações por faixa | Soma dos bytes concluídos dividida pela duração real da faixa. Primeiro e último eventos de conclusão. Resolução padrão de 100 ms |

O P99 cobre somente pares completos. O agrupamento de CPU depende da frequência de amostragem e da delimitação de instâncias quando há reutilização de TIDs. A resolução da regra de disco influencia os picos visíveis. Use `--threshold`, `--min-samples` e, para disco, `--bucket` na CLI. No MCP, use `options.rule`, `options.threshold`, `options.min_samples` e `options.bucket_ns`.

- No ETL do PowerPoint, o xperf confirmou o P99 do TID 11780 entre **5,65 e 6,40 s**. Com limiar de **700.000 ns** e mínimo de **10 pares**, a view retornou **782.784 ns** em **12 pares** e apontou para **E225116** e **E225143**.
- No ETL do SimpleAllocator, a regra de CPU identificou **373 de 5.496 amostras** no grupo mais frequente, com limiar de **600 pontos-base**. No ETL de contêineres, a comparação com o xperf confirmou **sete faixas** de 20 ms acima de **1.000.000 B/s**, com mínimo de uma gravação. A faixa de **200 a 220 ms** registrou **327.680 bytes em seis gravações**.
- O SDK oficial do MCP publicou o mesmo Markdown da CLI para as três regras e abriu as referências de evidência, incluindo a pilha do achado de CPU. O achado de latência também foi reproduzido ao reabrir o índice.
- O benchmark Release sobre **88.848 intervalos prontos** do PowerPoint comparou a ordenação completa com a seleção dos postos. As 31 repetições preservaram P50, P95, P99, máximo e o evento no posto P99. A mediana caiu de **5,81 ms para 1,02 ms**. A medição começa com os intervalos carregados e exclui cópia do vetor, renderização e I/O.

```powershell
$trace = "$PWD/build/scheduler-fixtures/slowppt.etl"
.\build\bench\etl2md.exe query $trace --view findings --rule scheduler.ready.p99.v1 --threshold 700000 --min-samples 10 --from 5.65s --to 6.4s --tid 11780
cmake --build build/bench --target etl2md_time_range_bench
.\build\bench\etl2md_time_range_bench.exe --ready-ranks $trace
```

## Comparação entre capturas

`compare` usa a interseção da janela solicitada com a extensão temporal das duas capturas. A saída identifica as duas revisões, a janela comum e a cobertura de cada lado. A visão `overview` compara eventos, amostras de CPU, tempo escalonado, P99 da fila pronta e bytes de disco e arquivos usando as métricas das views existentes. Os IDs de evidência pertencem à captura indicada na coluna.

Em `cpu.hotspots`, o alinhamento padrão agrupa amostras pelo nome do módulo, tamanho da imagem PE, timestamp, checksum e RVA. O endereço virtual e os IDs locais podem variar entre capturas. `--match symbol` permite comparar builds distintos pelo nome do módulo e do símbolo resolvido com um PDB local verificado. O relatório identifica os builds em cada lado. Módulos com vários builds amostrados no mesmo lado e nomes com RVAs ambíguos são excluídos. Confira a equivalência de assinaturas e de inlining se usar o alinhamento por nome.

O percentual de variação usa a baseline e fica `N/A` para baseline zero. Os estados `new` e `removed` representam grupos observados em apenas uma seleção após alinhamento. Quando ambas as contagens de trabalho são fornecidas, as métricas aditivas também exibem valores por unidade de trabalho. Compare o perfil, o hardware, o período de amostragem e a carga das duas execuções antes de atribuir uma diferença ao build.

- Os testes sintéticos cobrem ASLR, IDs de thread locais, grupos presentes em apenas um lado, coincidência de RVA entre builds distintos, normalização, cursor e limite de Markdown. O teste com PDBs usa duas compilações do mesmo fixture e verifica que o alinhamento por símbolo une a função resolvida sem fundir os RVAs entre builds no modo padrão.
- A integração MCP compara um ETL com seu índice, confere a igualdade do Markdown da CLI, abre a página seguinte e rejeita esse cursor se a ordem dos handles mudar.
- No controle com o ETL bruto e o índice do SimpleAllocator, a CLI e o SDK oficial do MCP devolveram a mesma comparação para **418.366 eventos** e **5.496 amostras**. Cada lado mapeou **4.893 amostras** a um módulo e RVA. A revisão e os valores observados coincidiram. O SDK também paginou os hotspots e abriu os eventos de evidência dos dois lados.
- Em 31 repetições Release sobre o mesmo ETL com a captura já aberta, a comparação de hotspots com dois snapshots independentes teve mediana de **5,63 ms**. Ao reutilizar o mesmo snapshot nos dois lados, a mediana foi de **3,59 ms**. Todas as páginas foram idênticas.

```powershell
$trace = "$PWD/build/public-etl/SimpleAllocator-dotnet6.etl"
etl2md index $trace --out "$PWD/build/SimpleAllocator-compare.etli"
etl2md compare $trace "$PWD/build/SimpleAllocator-compare.etli" --view cpu.hotspots
cmake --build build/bench --target etl2md_time_range_bench
.\build\bench\etl2md_time_range_bench.exe --compare $trace
```

## Instâncias de processo e thread

O leitor reconhece os prefixos de ciclo de vida de Process v2–v4 e Thread v2–v3. O índice distingue instâncias pelo número do Windows e pelo intervalo ordenado por tempo e sequência de ingestão. O rundown inicial fornece a primeira observação, e o rundown final é evidência de que a instância ainda existia naquele momento. O fim de um processo conhecido limita os intervalos de suas threads. Um fim isolado dá uma evidência pontual e um novo início encerra uma instância anterior com o mesmo número. PID e TID ociosos iguais a zero ficam fora do catálogo. [Processo ETW](https://learn.microsoft.com/en-us/windows/win32/etw/process-v2-typegroup1) · [Thread ETW](https://learn.microsoft.com/en-us/windows/win32/etw/thread-v2-typegroup1)

- O teste sintético cobre PID e TID reutilizados, desempate de timestamps, encerramento atrasado com chave antiga, uma lacuna entre duas instâncias e o recorte de amostras por ambos os IDs.
- Na captura pública, o xperf confirmou o rundown de `SimpleAllocator.exe` (PID 106800) e da thread 45728. No recorte com os dois IDs de instância e uma janela temporal, os leitores concordaram sobre **1.158 amostras** e os primeiros 50 pares TID/endereço. Os horários de rundown coincidiram dentro da resolução de microssegundos da exportação do xperf. O SDK oficial do MCP abriu a captura uma vez, percorreu processo → thread → hotspot → evento e conferiu os arquivos Markdown.
- No benchmark Release sobre o mesmo ETL, o índice e a varredura retornaram a mesma instância para cada uma das 5.496 amostras consultadas. Encontraram um intervalo de thread em 4.791 casos, num catálogo de 4.472 instâncias. Na execução final, em nove passagens por estratégia, a mediana por consulta ao catálogo foi de **2.434 ns** por varredura e **31,1 ns** pelo índice. A medição isola a procura pelo TID e pelo tempo, sem incluir atribuição de processo, agrupamento ou renderização.

```powershell
cmake --build build/bench --target etl2md_lifetime_lookup_bench
.\build\bench\etl2md_lifetime_lookup_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl
```

## Imagens carregadas

O catálogo lê os eventos ImageLoad v2–v3 e guarda base, tamanho, caminho observado, timestamp e checksum da imagem, além das evidências de início e fim. Usa o PID do payload e a instância ativa no instante do evento. O rundown inicial estabelece a primeira observação. Um rundown final isolado sustenta apenas o próprio instante. Sobreposições entre mapeamentos ativos deixam o endereço sem associação. O catálogo reserva o PID 0 para imagens de sistema e usa esses mapeamentos somente para endereços de kernel em capturas de 64 bits. [Eventos ImageLoad da Microsoft](https://learn.microsoft.com/en-us/windows/win32/etw/image-load)

- No ETL público, o leitor processou **44.895 registros de imagem** e catalogou **22.447 mapeamentos**. O xperf confirmou o intervalo de endereços, o horário de rundown dentro da resolução de exportação, o timestamp e o checksum do `coreclr.dll` de SimpleAllocator. A amostra de IP `0x7ffc3920b612` caiu no deslocamento `0x12b612` em relação à base observada `0x7ffc390e0000`.
- Os testes sintéticos cobrem reutilização de endereço e PID, descarregamento atrasado, sobreposição, desempate pela sequência, fim do processo, rundown final isolado e módulo de kernel. A integração compara a seleção por módulo com o evento inspecionado e o artefato exportado. O cliente oficial do MCP percorreu a lista de módulos, a inspeção do carregamento, a consulta filtrada e a exportação.
- Em Release no mesmo ETL, o benchmark comparou o índice por endereço com uma varredura dos módulos da instância já selecionada. As **5.278 consultas com espaço de endereços conhecido** devolveram IDs iguais, com **5.069 resoluções**. Em 31 passagens alternadas por estratégia, o tempo mediano por consulta caiu de **114,2 ns para 33,0 ns**. A medição isola a consulta ao catálogo e exclui ingestão, identificação do processo e Markdown.

```powershell
cmake --build build/bench --target etl2md_module_lookup_bench
.\build\bench\etl2md_module_lookup_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl
```

## Símbolos locais

O CTest gera um PE com Clang e dois PDBs com `lld-link` quando as ferramentas estão no `PATH`. A captura sintética exercita o carregador real do DbgHelp. Duas amostras dentro da função entram na mesma linha do ranking e uma amostra fora dela permanece sem resolução. O teste confere nome, arquivo e linha na inspeção da amostra, outro endereço na inspeção da pilha e a busca por nome. A mesma imagem com um PDB de outro build e um registro de imagem com timestamp divergente ficam sem associação.

O carregador valida o PE contra os metadados observados no ETL e confere o GUID e age do PDB. Os endereços são deduplicados por carregamento e RVA antes das buscas. O ranking agrega amostras pelo início da função e mantém o total de amostras sem resolução. Pilhas exibem símbolos referentes à amostra de evidência, com consulta no endereço exato gravado. A reconstrução de funções inline dentro de um frame continua pendente. [Identidade de arquivo no DbgHelp](https://learn.microsoft.com/en-us/windows/win32/api/dbghelp/nf-dbghelp-symsrvgetfileindexinfow)

No ETL público, a raiz de símbolos da fixture não continha os binários da captura. A CLI e o SDK oficial do MCP devolveram o mesmo Markdown para a amostra de `coreclr.dll`, com RVA `0x12b612` e função sem resolução. A inspeção de pilha preservou essa evidência, e a busca por nome informou a amostra cuja função não pôde ser decidida.

Na validação com símbolos, a amostra `E118150` do ETL `SimpleAllocator-dotnet6.etl` aponta para o carregamento `M22125` de `coreclr.dll`. O PE do runtime oficial .NET 6.0.2 para Windows x64 tem o mesmo tamanho de imagem (5.226.496 bytes) e checksum (`0x4E347E`) observados no ETL. O registro CodeView e o PDB conferiram pelo GUID `21A977DF-2073-4CAD-A367-9784F92C5E7B` e age 1. O SHA-256 do PDB usado foi `831b200b0fa9088137080eb57f4105193eeea47e640c6d23cdc6d2cc8f22a2eb`. [Checksums do .NET 6.0.2](https://builds.dotnet.microsoft.com/dotnet/checksums/6.0.2-sha.txt) · [PDB do CoreCLR](https://msdl.microsoft.com/download/symbols/coreclr.pdb/21A977DF20734CADA3679784F92C5E7B1/coreclr.pdb)

No RVA amostrado `0x12b612`, o DbgHelp e o `llvm-symbolizer` identificaram a função C++ `WKS::gc_heap::allocate_more_space` em `gc.cpp:17453`. O ranking usa o RVA inicial da função (`0x12b5d4`) e conserva o evento `E118150` e a pilha `S575`. O teste opcional `integration.real_symbols` confere a inspeção de amostra e pilha, o ranking, a busca por nome e a igualdade dos artefatos MCP. Passou com GCC e Clang. O SDK oficial do MCP também resolveu a amostra e confirmou a igualdade com o arquivo. Para reproduzir, aponte `ETL2MD_CPU_TEST_TRACE` para o ETL do PerfView e `ETL2MD_CORECLR_TEST_SYMBOLS` para o diretório local com o PE e o PDB lado a lado.

O benchmark MCP abriu o mesmo ETL nos dois modos e alternou 31 consultas medidas de `cpu.functions` por modo, após três consultas de aquecimento. A primeira página tem até 50 linhas e o intervalo medido inclui consulta, renderização, gravação e transporte stdio. A mediana foi de **5,85 ms** com símbolos desativados e **5,88 ms** com o índice local sem correspondências. O p95 foi de 6,55 ms e 6,67 ms, respectivamente. A abertura e a resolução inicial ficam fora da medição. Cada resposta foi comparada byte a byte ao arquivo publicado.

Após separar a leitura stdio da execução para permitir cancelamento, o mesmo benchmark registrou medianas de **5,44 ms** sem símbolos e **5,65 ms** com o índice local sem correspondências. O p95 foi de **6,79 ms** e **6,65 ms**, respectivamente.

Com o PDB verificado, o mesmo benchmark resolveu **581 de 5.496 amostras** com o par local do CoreCLR. As medianas da consulta já aberta foram de **7,04 ms** com símbolos desativados e **6,46 ms** com símbolos locais, com p95 de **8,59 ms** e **8,75 ms**. Os conjuntos de funções e o Markdown diferem entre os modos.

Na CLI Release, uma consulta `cpu.functions` isolou `E118150` pelo TID 45728 e pela janela de 185.419.000 a 185.422.000 ns em `SimpleAllocator-storage.etli`. Foram medidas sete execuções por modo, em processos novos e ordem alternada após aquecimento. A mediana foi de **204 ms** com símbolos desativados e **385 ms** com resolução local. A medição inclui abertura do índice e construção do mapa de símbolos, com cache do sistema de arquivos aquecido.

```powershell
cmake --build build/bench --target etl2md
llvm-symbolizer --obj=build/public-etl/coreclr-reference/coreclr.dll --pdb=build/public-etl/coreclr-reference/coreclr.pdb --relative-address --no-inlines 0x12b612
ctest --test-dir build/gcc --output-on-failure -R integration.real_symbols
py -3.12 benchmarks/mcp_functions.py build/bench/etl2md.exe build/public-etl/SimpleAllocator-dotnet6.etl build/public-etl/coreclr-reference
```

## StackWalk e árvore de chamadas

O leitor usa timestamps brutos com QPC ou FILETIME quando o relógio é reconhecido. No caso de QPC, o primeiro cabeçalho da captura fornece a origem e a frequência do cabeçalho converte a diferença em nanossegundos. Em relógios que ficam fora dessa regra ou quando falta a origem, o leitor usa os timestamps convertidos pelo ETW e mantém a consulta de eventos disponível. Na sondagem do ETL público, a comparação direta entre timestamps convertidos e os timestamps de referência do payload StackWalk encontrou zero chaves em comum. QPC bruto, TID e CPU produziram 872 chaves em comum. [Modo cru do ETW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew) · [Layout StackWalk](https://learn.microsoft.com/en-us/windows/win32/etw/stackwalk-event)

- A associação verifica o primeiro frame contra o IP da amostra e confere o PID quando há identidade observada. Caminhos idênticos de uma mesma chave contam uma vez. Candidatos conflitantes ancorados no IP deixam a amostra sem associação. Em capturas de 64 bits, a junção exige fragmentos de kernel e usuário com o mesmo timestamp alvo, TID, CPU e PID, e endereços coerentes com os dois domínios. Outro fragmento sem junção segura mantém o caminho ancorado como parcial.
- A correlação por chave lê referências v2 de kernel e de usuário (opcodes 37 e 38) e definições terminais Delete e Rundown (35 e 36) em x64. O leitor escolhe a próxima definição da chave no mesmo espaço de endereços pela ordem do timestamp bruto e da sequência do evento. Uma definição com chave reconhecível e frames inválidos limita a geração e deixa suas referências sem resolução. A cota de StackWalk abrange os frames retidos de ambas as definições. A junção cobre os fragmentos registrados para a mesma chave da amostra. [Implementação de referência do PerfView](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/src/TraceEvent/TraceLog.cs#L3096)
- No ETL público, foram lidos **1.044 registros inline**, **6.201 referências** e **3.200 definições**. Foram associadas **5.290 das 5.496 amostras**, incluindo **4.543** com pelo menos uma definição por chave. A junção reuniu os dois domínios em **788** amostras. Outras **150** ficaram com fragmento adicional sem associação segura. Entre as referências com uma amostra candidata única, **27** ficaram sem definição válida.
- O teste com xperf verifica os **22 frames** de uma amostra inline, os **24 frames** de uma amostra por chave e os **35 frames** da pilha `S603`, composta por quatro frames de kernel e 31 de usuário. A árvore mantém a contagem própria na folha amostrada. Os testes sintéticos também cobrem conflitos de PID e de frames de usuário, definições ausentes e a cota das pilhas compostas. O SDK oficial do MCP devolveu os 35 frames em cinco páginas, na mesma ordem da CLI, com os quatro eventos de evidência e arquivos idênticos às respostas.
- Um índice `.etli` criado antes da junção devolveu a pilha composta ao ser reaberto. O arquivo guarda os registros de evidência e o leitor refaz a associação na abertura. A revisão da captura mudou para invalidar cursores emitidos com a regra anterior.

O benchmark em Release comparou repetir a inserção de um caminho para cada amostra e inseri-lo uma vez com seu peso. Cada estratégia executou 21 vezes, com ordem alternada, sobre o mesmo snapshot e com profundidade máxima de 32. Todas as linhas, contagens e IDs de evidência coincidiram.

| Seleção | Amostras com stack | Caminhos distintos | Nós | Inserção por amostra, p50 | Inserção agrupada, p50 |
|---|---:|---:|---:|---:|---:|
| Captura inteira | 5.290 | 3.513 | 26.602 | 7.888 µs | 7.277 µs |
| TID 45728 | 1.771 | 312 | 4.034 | 1.055 µs | 553 µs |

A medição isola a construção da árvore. Ingestão, seleção, preparação dos pesos e renderização ficam fora do intervalo cronometrado. O caminho agrupado é o padrão.

```powershell
cmake --build build/bench --target etl2md_calltree_bench
.\build\bench\etl2md_calltree_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl
.\build\bench\etl2md_calltree_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl 45728
```

## Índice persistente

A CLI grava um arquivo `.etli` com os registros normalizados e o SHA-256 do ETL original. Uma segunda soma SHA-256 protege o conteúdo do índice. A leitura verifica o formato, os limites das seções e as referências antes de disponibilizar a captura às consultas. A publicação usa um arquivo temporário no mesmo volume e exige que o destino ainda esteja livre. O formato deve mudar quando o layout ou a interpretação dos registros persistidos mudar.

- A fixture tipada e o MCP verificaram equivalência com a leitura do ETL, inclusive para inteiros acima de 2⁵³, texto Unicode e campos parciais. Os testes detectaram truncamento, checksum alterado, um ETL modificado com tamanho e horário preservados, e uma tentativa de acesso a um caminho fora da raiz. Dois escritores concorrentes publicaram um único arquivo.
- No ETL público, o índice devolveu exatamente o mesmo Markdown para o módulo CoreCLR, a amostra associada e a pilha por chave. Com o cliente oficial MCP, o recorte do guia retornou **10 eventos únicos em quatro páginas**, na mesma ordem do export. Os textos retornados coincidiram byte a byte com os arquivos.
- Em duas execuções Release, o arquivo de **15.868.175 bytes** produziu um índice de **50.343.194 bytes**. A publicação levou **3,36–3,50 s**. Cada medição abaixo é a mediana de nove aberturas por modo em ordem alternada, com comparação do Markdown fora do tempo medido.

| Modo de abertura | Mediana observada |
|---|---:|
| ETL com ETW e TDH | 224–225 ms |
| Índice independente | 185–186 ms |
| Índice com verificação do SHA-256 do ETL | 196–200 ms |

O arquivo atual favorece reaberturas repetidas e conserva a revisão sem depender da disponibilidade de schemas TDH na máquina que consulta. Uma sondagem separada com GZip Fastest reduziu o mesmo índice a **7.547.544 bytes** com round trip validado por SHA-256. A sondagem usou compressão sequencial fora do leitor e mediu cerca de **87 ms** para descompactar e calcular o hash. A compressão por bloco continua em avaliação.

```powershell
cmake --build build/bench --target etl2md_index_bench
.\build\bench\etl2md_index_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl .\build\public-etl\medicao.etli
```

## Cabeçalhos mapeados em disco

`--storage disk` usa arquivos temporários mapeados para os cabeçalhos e as posições das amostras de CPU. A captura conserva a ordem por tempo e sequência, os IDs e a revisão. O teto para cabeçalhos mapeados é de 1 GiB, e o arquivo persistido tem teto de 1.280 MiB. Propriedades, correlações e agregações continuam sujeitas às suas cotas. O Windows gerencia as páginas residentes dos mapeamentos.

- Testes sintéticos compararam crescimento, ordenação de timestamps empatados, cursores e hotspots com o armazenamento em memória. O ETL do PerfView preservou os frames após reabertura em disco, e os testes MCP verificaram a remoção dos arquivos temporários ao fechar a captura.
- A fixture privada de **194.117.632 bytes** continha **2.200.000 eventos**, com zero perdas declaradas. O modo em memória chegou à cota de cabeçalhos. Em disco, a CLI abriu o ETL e gerou um índice de **171.600.215 bytes**. O filtro pelo ID de evento 3 encontrou **550.000 eventos** e devolveu a mesma página no ETL e no índice. O SDK oficial do MCP abriu o índice verificando o ETL original e exportou os mesmos **20 eventos** percorridos em quatro páginas.
- Em processos Release separados, a abertura da fixture grande levou **915 ms** no ETL e **523 ms** no índice em disco. O pico do conjunto residente foi de aproximadamente **190 MiB** nos dois casos, incluindo páginas mapeadas. O pico de memória privada comprometida foi de **2,23 MiB** no ETL e **1,74 MiB** no índice. [Contadores de memória do Windows](https://learn.microsoft.com/pt-br/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex)
- No índice do PerfView com 418.366 eventos, cinco aberturas Release por modo, em ordem alternada e em processos separados, tiveram a mesma revisão. A mediana de abertura passou de **182 ms** em memória para **202 ms** em disco. A mediana do pico de memória privada comprometida caiu de **85,7 MiB** para **50,6 MiB**, com conjunto residente próximo a **86,5 MiB** nos dois modos. A leitura em memória continua como padrão.

```powershell
cmake --build build/gcc --target etl2md_make_etl
cmake --build build/bench --target etl2md_event_storage_bench etl2md
.\build\gcc\etl2md_make_etl.exe "$PWD\build\large-spill.etl" --large
.\build\bench\etl2md_event_storage_bench.exe .\build\large-spill.etl disk
.\build\bench\etl2md.exe index .\build\large-spill.etl --out .\build\large-spill.etli --storage disk
.\build\bench\etl2md_event_storage_bench.exe .\build\large-spill.etli disk
```

## Paginação e exportação de eventos

O MCP mantém uma seleção de eventos por captura. Para filtros além do tempo, a primeira página calcula a seleção e os totais exatos. Um bitmap registra as posições selecionadas, com uma contagem acumulada a cada 4.096 candidatos para localizar o começo de uma página. A cota é de 16.777.216 candidatos por seleção, com até 2 MiB de bitmap mais as contagens. Intervalos exclusivamente temporais usam diretamente o vetor ordenado. A exportação usa o mesmo motor e avança pelo número de linhas que coube no Markdown.

A exportação integral inclui todas as propriedades escalares retidas. O manifesto lista a projeção efetiva, os filtros, as perdas declaradas pelo ETW e os timestamps relativos da primeira e da última linha de cada parte. Timestamps desconhecidos aparecem como `null`. `complete` confirma a publicação de todas as partes da seleção retida. O teste de integração cobre propriedades aninhadas e inteiros acima de 2⁵³, projeção, modo de cabeçalhos e rejeição sem publicação quando uma página ultrapassa o orçamento.

No índice real do SimpleAllocator, o provedor ImageLoad selecionou 44.897 eventos. Cinco execuções Release em ordem alternada exportaram a mesma sequência de IDs e timestamps nos dois modos. A mediana foi de 0,555 s com todas as propriedades e 0,338 s no modo de cabeçalhos, incluindo abertura, consulta, renderização e escrita. As partes somaram 18.560.024 bytes em 285 arquivos com propriedades e 7.005.336 bytes em 107 arquivos no modo de cabeçalhos. A exportação completa preservou, por exemplo, `ImageBase=18446735288041472000` no evento `E361`. A conferência de igualdade ficou fora da medição.

- O teste sintético compara páginas com e sem cache e inclui correspondências separadas por blocos vazios, troca de filtros e retomada do cursor original. A integração verifica igualdade entre os eventos paginados e exportados, com orçamentos que cortam páginas antes do limite de linhas.
- Na captura de **2.200.000 eventos**, o ID 3 selecionou **550.000 eventos**. O benchmark Release comparou 31 páginas subsequentes, em ordem alternada, com validação byte a byte do Markdown e dos cursores. A mediana caiu de **20,45 ms** com uma nova varredura para **46 µs** com a seleção pronta. O p95 caiu de **24,97 ms** para **80 µs**. A primeira página com criação da seleção levou **17,41 ms**. A medição inclui consulta e renderização em memória.
- No SDK oficial do MCP, nove páginas retornaram **425 eventos** na ordem esperada, mesmo com inspeção de evidência entre páginas e mudança de orçamento. O recorte menor retornou os mesmos **36 eventos** na exportação. O tempo mediano observado nas oito páginas subsequentes foi de **8,70 ms**, incluindo gravação do artefato, stdio e leitura de verificação no cliente.

```powershell
cmake --build build/bench --target etl2md_event_pages_bench
.\build\bench\etl2md_event_pages_bench.exe .\build\large-spill.etli 3
```

### Vazão da exportação Markdown

O benchmark G abriu o índice da fixture privada de 2.200.000 eventos em modo disco, verificou o ETL de origem e selecionou os **550.000 eventos** com ID 3. A medição usou as colunas de cabeçalho e CPU, hoje selecionadas com `headers_only:true`. O cliente MCP Python SDK 1.27.0 usou uma sessão nova por exportação. A medição começa com a captura pronta e termina com a publicação do índice Markdown, incluindo seleção, formatação, gravação e stdio. Houve um aquecimento e cinco medições por orçamento de parte, em ordem alternada, com o cache do sistema de arquivos aquecido.

| Teto de cada parte | Partes | Bytes publicados | p50 (ms) | Mín. a máx. (ms) | Eventos/s | MiB/s de saída |
|---|---:|---:|---:|---:|---:|---:|
| 32 KiB | 2.458 | 80.470.025 | 2.203,7 | 2.145,8 a 2.669,2 | 249.584 | 34,82 |
| 64 KiB | 1.214 | 79.512.419 | 1.311,4 | 1.204,7 a 1.786,0 | 419.405 | 57,82 |

Fora do intervalo cronometrado, o benchmark conferiu tamanhos e contagens do manifesto, comparou o índice publicado com a resposta do MCP e percorreu os IDs esperados `E3, E7, …, E2199999` na ordem em que a fixture os gera. O SHA-256 das linhas dos eventos coincidiu em todas as execuções. Neste corpus, o teto padrão de 64 KiB produziu cerca de metade das partes e reduziu em **40%** a mediana de exportação. A vazão representa a publicação lógica de arquivos, com possível retenção de blocos no cache do sistema.

```powershell
python benchmarks/export_disk.py build/bench/etl2md.exe build/large-spill.etl build/large-spill.etli
```

## Núcleo, CLI e MCP stdio

O benchmark executou `cpu.hotspots` sobre o mesmo índice verificado contra `SimpleAllocator-dotnet6.etl`. Foram 30 consultas por caminho, com até 8 linhas para o TID 45728 (1.776 amostras) e até 50 linhas para toda a captura (5.496 amostras). A CLI abriu um processo por consulta e escreveu um Markdown em disco. O MCP iniciou um servidor por cenário, abriu a captura uma vez e publicou um Markdown por chamada. Os arquivos foram comparados byte a byte com a resposta do MCP e com o núcleo, descontados a linha de artefato e o prefixo de sessão do cursor.

Medição em Release com GCC 16.2.0, MinGW-w64 x64 MSVCRT, Windows 10 Pro build 19045, Ryzen 9 5900X com 12 processadores lógicos visíveis e Python 3.12.10. O cache de arquivos do sistema já estava aquecido. Os totais somam o tempo de abertura, quando separável, e as latências das primeiras 1, 10 ou 30 consultas, sem a verificação dos arquivos. A abertura do MCP inclui iniciar o subprocesso, negociar a sessão, listar as ferramentas e abrir o índice.

| Seleção | Caminho | p50 / p95 por consulta (ms, 30 execuções) | Total de 1 (ms) | Total de 10 (ms) | Total de 30 (ms) |
|---|---|---:|---:|---:|---:|
| TID 45728, 8 linhas | Núcleo | 0,19 / 0,24 | 177 | 179 | 182 |
| TID 45728, 8 linhas | CLI | 199,29 / 208,20 | 203 | 1.997 | 5.993 |
| TID 45728, 8 linhas | MCP | 4,03 / 5,61 | 204 | 244 | 329 |
| Toda a captura, 50 linhas | Núcleo | 0,97 / 1,31 | 185 | 194 | 214 |
| Toda a captura, 50 linhas | CLI | 200,44 / 217,90 | 212 | 2.029 | 6.084 |
| Toda a captura, 50 linhas | MCP | 5,01 / 5,84 | 205 | 251 | 352 |

A abertura repetida dominou o custo da CLI. Com a captura já aberta, o renderer consumiu **13–28 µs** na mediana, de modo que reduzir a formatação tem pouco efeito sobre a latência medida em stdio. O caminho MCP inclui despacho, gravação e transporte JSON.

O `tools/list` retornou **5.903 bytes** no stdio, e a serialização da lista de ferramentas teve **1.611 tokens**. Nas 30 chamadas, o cenário de 8 linhas enviou **4.944 bytes** e recebeu **49.605 bytes**. O cenário de 50 linhas enviou **4.074 bytes** e recebeu **113.415 bytes**. Com `tiktoken` 0.12.0 e `o200k_base`, a última chamada de cada cenário teve **50/42 tokens** no pedido JSON-RPC e **520/1.615 tokens** no Markdown, respectivamente. A contagem usa os textos medidos no benchmark. [Tokenizer o200k_base](https://pypi.org/project/tiktoken/0.12.0/)

```powershell
cmake --build build/bench --target etl2md etl2md_query_layers_bench
python benchmarks/query_layers.py build/bench/etl2md.exe build/bench/etl2md_query_layers_bench.exe build/public-etl/SimpleAllocator-dotnet6.etl build/public-etl/SimpleAllocator-storage.etli 45728
```

Para medir tokens, instale o tokenizer no ambiente Python do benchmark e acrescente `--encoding o200k_base`. As medições de latência e bytes só usam a biblioteca padrão do Python.

## Linha de base da leitura ETW

O benchmark A chama `OpenTraceW`, percorre o arquivo com `ProcessTrace` em timestamps brutos e fecha o handle. Os callbacks só contam registros e buffers. A medição Release inclui abertura e fechamento, com um aquecimento seguido de nove execuções por arquivo. Os números de bytes usam o tamanho do ETL e o cache de arquivos do sistema estava aquecido.

| ETL | Bytes de entrada | Registros ETW | Buffers | p50 (ms) | Mín. a máx. (ms) | Registros/s | MiB/s de entrada |
|---|---:|---:|---:|---:|---:|---:|---:|
| PerfView | 15.868.175 | 418.378 | 1.300 | 97,0 | 94,7 a 114,1 | 4.313.480 | 156,0 |
| Fixture privada grande | 194.117.632 | 2.200.002 | 2.962 | 173,6 | 170,6 a 182,5 | 12.673.900 | 1.066,5 |

A contagem inclui os registros de metadados do próprio ETW. O etl2md os contabiliza separadamente dos 418.366 e 2.200.000 cabeçalhos retidos nos dois arquivos. Os benchmarks TDH na seção seguinte incluem decodificação e montagem do snapshot. [ProcessTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace)

```powershell
cmake --build build/bench --target etl2md_read_count_bench
.\build\bench\etl2md_read_count_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl
.\build\bench\etl2md_read_count_bench.exe .\build\large-spill.etl
```

## Campos TDH e reuso de schemas

O TDH fornece o layout. O decoder lê o payload sequencialmente, com verificação de comprimentos, e retém o prefixo que conseguiu decodificar. A chave usa o provedor, o descritor completo, os flags de formato e, para TraceLogging, os bytes da extensão de schema. O decoder inclui números escalares, booleanos, GUIDs, strings UTF-16 e UTF-8 sinalizado e campos escalares de estruturas. Arrays, WPP e outros layouts ficam com cobertura parcial ou opaca. Em strings ANSI sem indicação de UTF-8, o subconjunto ASCII é interpretado. O leitor contabiliza os eventos que ficaram só com o cabeçalho por causa do limite de memória.

No benchmark Release em `SimpleAllocator-dotnet6.etl`, cada política abriu a captura cinco vezes em ordem alternada. Com o mesmo orçamento, as revisões do conteúdo coincidiram entre as políticas. O cache de schemas tem uma cota separada dentro do orçamento do decoder.

| Orçamento da captura | Eventos com campos | Eventos limitados pelo orçamento | Mediana com cache | Mediana consultando TDH por evento |
|---:|---:|---:|---:|---:|
| 256 MiB | 50.823 | 226.113 | 212 ms | 344 ms |
| 2.048 MiB | 237.141 | 0 | 388 ms | 698 ms |

Os dois casos retiveram os 418.366 cabeçalhos. Com 2.048 MiB, a mediana com cache foi cerca de 44% menor. Uma das aberturas sem cache levou 6,66 s nessa configuração. Os orçamentos são limites do leitor, e a tabela mede tempo total de abertura, incluindo leitura e montagem do snapshot. O pico real de memória ainda precisa ser medido.

```powershell
cmake --build build/bench --target etl2md_schema_cache_bench
.\build\bench\etl2md_schema_cache_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl 2048
.\build\bench\etl2md_schema_cache_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl 256
```

## Janela temporal indexada

O benchmark compara uma varredura integral com uma busca binária no vetor ordenado por tempo. Os dois caminhos aplicam o mesmo filtro de TID e comparam as contagens. O corpus sintético contém um milhão de eventos, com timestamps separados por 100 ns. Cada cenário tem 31 lotes de dez consultas com cache aquecido, e p50 e p95 usam o tempo médio por consulta em cada lote.

Medição inicial em Windows 10 Pro build 19045, Ryzen 9 5900X com 12 processadores lógicos visíveis, GCC 16.2.0 MinGW-w64, CMake 4.4.4, Ninja e build Release. Tempos em microssegundos.

| Eventos na janela | Varredura p50 | Varredura p95 | Índice p50 | Índice p95 |
|---:|---:|---:|---:|---:|
| 1.000 | 3.348,28 | 3.731,33 | 5,93 | 8,35 |
| 100.000 | 3.219,33 | 3.932,22 | 291,29 | 482,42 |
| 1.000.000 | 3.722,88 | 4.793,23 | 3.709,84 | 4.642,36 |

As contagens coincidiram nos três cenários. Na janela de 0,1% dos eventos, a mediana caiu de 3,35 ms para 5,93 µs. Na janela integral, os tempos ficaram próximos. O motor reutiliza a própria ordenação de paginação para recortar o tempo sem manter uma segunda estrutura.

## Índice de amostras de CPU

Medição Release na mesma máquina, sobre a captura `SimpleAllocator-dotnet6.etl` de 15.868.175 bytes e 418.366 cabeçalhos retidos, anterior à introdução da decodificação TDH. Foram feitas sete aberturas consecutivas e 31 consultas de hotspots de até 50 linhas sobre o snapshot já aberto. Comparei dois executáveis compilados antes e depois de manter um índice dos 5.496 registros com amostras decodificadas.

| Etapa | Varredura integral | Índice de amostras |
|---|---:|---:|
| Abrir ETL e montar snapshot, p50 | 156,99 ms | 164,48 ms |
| Consulta com snapshot aberto, p50 | 2.712,5 µs | 711,8 µs |
| Consulta com snapshot aberto, p95 | 3.624,1 µs | 837,7 µs |

O índice usa 43.968 bytes de posições nesse ETL e reduziu a mediana da consulta repetida em 3,8 vezes nessa medição. A formatação da página indexada de 2.742 bytes levou 30,6 µs na mediana. O caminho indexado é o padrão. A comparação com o xperf passou após a mudança. Ainda faltam medições de cache frio, pico de memória, escrita, símbolos e latência ponta a ponta da CLI e do transporte MCP.

```powershell
$toolchain = 'C:\mingw64_msvcrt_posix\bin'
$env:Path = "$toolchain;$env:Path"
cmake -S . -B build/bench -G Ninja "-DCMAKE_CXX_COMPILER=$toolchain/g++.exe" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DETL2MD_BUILD_BENCHMARKS=ON
cmake --build build/bench --target etl2md_time_range_bench
.\build\bench\etl2md_time_range_bench.exe
.\build\bench\etl2md_time_range_bench.exe .\build\public-etl\SimpleAllocator-dotnet6.etl
```

## Consultas de E/S com o Hantek 1008C

A captura física de 3 de dezembro de 2026 tem 8.776 transferências USB verificadas e uma captura de sistema com cerca de 3,2 milhões de cabeçalhos indexados. A consulta USB por duração retornou E169/E170, com 212,496 ms. Agrupar por dispositivo reproduziu o p95 de 0,351 ms. Em `file.io`, o filtro de gravações por caminho e processo encontrou E1372222/E1372387 em T3089. A consulta de CPU sugerida para essa linha encontrou duas amostras na janela.

Medição local via MCP stdio, build GCC Release e capturas abertas com `storage: "disk"`. Cada mediana cobre dez chamadas após uma chamada de aquecimento, incluindo a escrita do artefato Markdown.

| Consulta com captura aberta | Mediana |
|---|---:|
| USB por dispositivo, cinco maiores durações | 2,72 ms |
| Arquivo por processo, caminho e operação, cinco primeiras linhas | 2,85 ms |
| Mesmo recorte de arquivo, cinco maiores durações | 2,49 ms |
| Mesmo recorte de arquivo, agrupado por caminho | 2,65 ms |

## Compilação e empacotamento Windows

Comparação no Windows x64 com GCC 16.2.0 e Clang 23.1.3 do MinGW-w64 MSVCRT, CMake 4.4.4 e Ninja. Os tamanhos do executável usam `strip`. As latências em milissegundos são medianas de nove execuções CLI em processos novos e de 31 consultas MCP com a captura aberta. As variantes foram intercaladas após aquecimento. A CLI abriu o ETL USB do Hantek e o índice do SimpleAllocator. O MCP incluiu a gravação do resultado e o transporte stdio. O Markdown foi conferido entre variantes, descontados os identificadores de artefato e os cursores do MCP.

| Perfil | EXE (MiB) | CLI USB, 5 por duração (ms) | CLI CPU, 50 hotspots (ms) | MCP USB (ms) | MCP CPU (ms) |
|---|---:|---:|---:|---:|---:|
| GCC `-O3` dinâmico | 1,34 | 78,4 | 191,3 | 3,29 | 4,40 |
| GCC `-O2` estático | 2,44 | 81,8 | 246,6 | 3,43 | 4,21 |
| GCC `-O3` estático | 2,56 | 80,0 | 194,0 | 3,25 | 4,24 |
| GCC `-O2` estático + LTO | 2,25 | 84,4 | 251,0 | 3,13 | 4,37 |
| GCC `-O3` estático + LTO | 2,36 | 81,5 | 192,8 | 3,30 | 4,24 |
| Clang `-O2` estático + ThinLTO | 2,28 | 79,8 | 187,9 | 3,25 | 4,40 |

O GCC `-O3` estático reduziu em cerca de 21% o tempo da CLI para abrir o índice e consultar hotspots em relação a `-O2` estático. No GCC `-O3`, o LTO reduziu o executável em 8%, com latências próximas. O log do Ninja registrou cerca de 26 s no link com LTO e 0,5 s no link sem LTO. As diferenças nas consultas MCP com captura aberta ficaram abaixo de 0,3 ms. No GCC desta máquina, a seleção explícita do GNU Make da toolchain em `MAKE` resolveu a falha de linkagem paralela do LTO.

O `objdump -p` confirmou que os perfis estáticos importam apenas `ADVAPI32.dll`, `bcrypt.dll`, `dbghelp.dll`, `KERNEL32.dll`, `msvcrt.dll` e `tdh.dll`. Os avisos de licença incluídos no ZIP vêm das versões de GCC e MinGW-w64 usadas no teste. [GCC 16.2.0](https://github.com/gcc-mirror/gcc/tree/releases/gcc-16.2.0) [MinGW-w64 14.0.0](https://github.com/mingw-w64/mingw-w64/tree/v14.0.0) [CMake IPO](https://cmake.org/cmake/help/latest/module/CheckIPOSupported.html)

O ZIP gerado com GCC `-O3` e LTO ocupou 1.036.829 bytes, ante 1.117.758 bytes com GCC `-O3` sem LTO. Depois de conferir o SHA-256 e extrair o pacote com LTO, a CLI e o MCP reproduziram o mesmo resultado USB do Hantek com o `PATH` limitado aos diretórios do Windows. Os 11 testes do CTest passaram no build GCC com LTO. A integração MCP também passou com Clang e ThinLTO.
