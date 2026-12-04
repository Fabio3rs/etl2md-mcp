# Validação e desempenho

O baseline da refatoração recente, o perfil de abertura e os resultados A/B estão na [auditoria de desempenho](performance-audit.md).

## LibreScope Qt Quick com Hantek via WinUSB

Em 4 de dezembro, o LibreScope já estava em aquisição USB ao vivo após a queda de energia. Duas janelas de cerca de 8 s renderam **3.568 pares** em visualização e **3.543 pares** na gravação, sem falhas entre as conclusões pareadas. As consultas de dois grupos por pipe localizaram um pico de **213,1157 ms** na abertura da janela de gravação, concluído em `E157` a **401,709 ms** do início do ETL. Ao repetir a consulta a partir de 0,5 s, as 3.431 conclusões restantes tiveram máximo de **0,6946 ms**. O xperf conferiu as contagens e os percentis por pipe. O gravador fechou **287 blocos** em três segmentos com **22.384 bytes**, com tamanho e CRC32 conferidos. O LibreScope voltou à aquisição ao vivo.

Em `compare`, o P99 das transferências bem-sucedidas no pipe do pico foi **0,3492 ms** em 1.777 pares de visualização e **0,4027 ms** em 1.720 pares de gravação no recorte `[0, 8)` s. Cada ação `findings` encontrou 18 transferências a partir do P99 do seu lado. A primeira linha da gravação trouxe **213,1157 ms**, sustentados por `E156` e `E157`. Nas janelas de início de 100 a 500 ms e 200 a 500 ms, a ação de cadência reproduziu o P99 de **29,9884 ms** e **213,4180 ms**. A ação de sobreposição reproduziu **29,9884 ms** e **201,7089 ms**, com `E153` e `E157` sustentando o segundo valor. O xperf confirmou os percentis e a cobertura dessas consultas no recorte. O P99 de duração orientou a leitura da cauda, onde o pico ficou visível.

O resumo de duração e a primeira página dos achados da gravação somaram **1.120 tokens** de Markdown em `o200k_base`. As três comparações e as seis páginas abertas pelas ações coincidiram no ETL bruto no Windows e no ETLI no Windows e no WSL2, após remover o caminho do artefato e o cursor da sessão. Os relatórios ficaram em `C:\Traces\output\librescope-live-20261204-121401\usb-compare`.

Uma coleta de memória separada durante a visualização produziu **19 snapshots por PID**, sem perdas. O P99 de working set foi **42.636 páginas** para a GUI e **4.964 páginas** para o serviço. A CLI, o MCP e o XML do `tracerpt` concordaram. Os contadores de processo registraram **0,5938 s** de CPU da GUI na visualização e **0,4219 s** na gravação. O WPR retornou `0xc5585011` para CPU, disco e arquivos. O material ficou em `C:\Traces\input\librescope-live-20261204-121401`, com relatórios em `C:\Traces\output\librescope-live-20261204-121401`.

### Atribuição da espera USB na abertura

A captura de gravação ao vivo registra `E156` e `E157` como a **sexta leitura IN** da thread 15848. O pedido tinha 64 bytes, retornou um byte com sucesso e levou **213,1157 ms**. Duas execuções headless com o executável original reproduziram essa sexta leitura em **213,0969 ms** e **213,0597 ms**. A revisão histórica `1d951637`, anterior à data do binário original, foi recompilada numa cópia isolada com marcadores em torno de `read_bulk`. Nas duas execuções instrumentadas, a sexta leitura veio de `apply(&HardwareConfiguration::ranges)` em `UsbDevice::sync_hardware_configuration`. Os pares `E36`/`E37` levaram **213,0603 ms** e **213,4678 ms** no UCX. As chamadas completas levaram **213,2089 ms** e **213,5871 ms**.

O `tracerpt` forneceu timestamps UTC. O cruzamento com os marcadores por PID, TID, bytes e contenção temporal identificou de forma única **715 de 715** e **731 de 731** leituras bem-sucedidas nos dois ensaios históricos. O MCP ranqueou as operações pelo maior tempo e abriu o despacho e a conclusão, com IRP e thread conferidos. Na cópia da árvore atual, o pareamento também encontrou uma segunda leitura lenta na abertura, associada ao pedido `encode_exit_gnd`, além da aplicação das faixas. Os dois caminhos são síncronos e a espera medida está quase toda entre despacho e conclusão do USB. As capturas situam a espera no caminho WinUSB/dispositivo e não distinguem o tempo interno do driver do tempo de resposta do Hantek.

Os seis ensaios gravaram aproximadamente três segundos em Roll com oito canais e auditaram CRC, sequência e encerramento dos arquivos. A sessão Qt Quick voltou ao modo ao vivo após cada rodada. Os marcadores retiveram horários, thread, localização de chamada e contagens de bytes, sem payload USB. Capturas e relatórios ficaram em `C:\Traces\input` e `C:\Traces\output`, nas pastas `librescope-source-20261204-125315` e `librescope-source-legacy-20261204-125657`. As cópias de código e os scripts da coleta ficaram em `build/perf-work/hantek-usb-source/`.

O ensaio de 3 de dezembro de 2026 usou `hantek_quick.exe` com Qt Quick 6.7.0 conectado a uma instância local de `librescope_acqd.exe`. O Hantek `0783:5725` respondeu via WinUSB, interface 0, com endpoints bulk IN `0x81` e OUT `0x02`. Foram aproximadamente sete segundos por fase, em modo Roll, oito canais, com visualização contínua e rotação dos arquivos de gravação a cada três segundos. O controle de início e parada usou o RPC do serviço conectado à GUI. A captura da janela retornou uma imagem preta, portanto a validação do preview conferiu as sequências de frames publicadas pelo serviço. O driver permaneceu WinUSB.

| Fase | Transferências UCX pareadas | Bytes pedidos | Bytes transferidos | CPU da GUI | CPU do serviço | RAM residente da GUI | RAM residente do serviço |
|---|---:|---:|---:|---:|---:|---:|---:|
| Ocioso | 0 | 0 | 0 | 0,000 s | 0,000 s | 76,9 MiB | 6,5 MiB |
| Visualização | 1.830 | 59.494 | 18.281 | 0,375 s | 0,141 s | 77,6 MiB | 12,3 MiB |
| Gravação | 1.834 | 59.624 | 18.231 | 0,344 s | 0,141 s | 78,8 MiB | 12,9 MiB |

CPU é a diferença de tempo de CPU acumulado entre o início e o fim da janela observada. A RAM é o working set ao fim dela. O Logman gravou eventos UCX com a máscara `0x41`. O WPR recusou a habilitação do perfil de kernel com `0xc5585011`, de modo que este ensaio ficou com contadores de processo, USB e o manifesto do gravador. Os arquivos de dados registraram três segmentos, 176 blocos contíguos e 16.628 bytes. Os três tamanhos e CRC32 foram recalculados e conferidos com o manifesto.

| Fase | Endpoint | P50 (µs) | P95 (µs) | P99 (µs) | Máximo (µs) |
|---|---|---:|---:|---:|---:|
| Visualização | IN `0x81` | 195,7 | 279,9 | 433,6 | 213.195,2 |
| Visualização | OUT `0x02` | 187,4 | 346,1 | 481,5 | 1.081,2 |
| Gravação | IN `0x81` | 201,0 | 296,7 | 616,5 | 213.208,6 |
| Gravação | OUT `0x02` | 193,5 | 345,3 | 556,3 | 887,5 |

O rundown do UCX no xperf mapeou os handles dos pipes para os endpoints. O xperf também confirmou os totais de pares e bytes usando o IRP e a URB, além dos dois primeiros timestamps e durações em cada captura dentro da resolução de 1 µs do CSV. Os dois picos de aproximadamente 213 ms ocorreram antes de 0,5 s em ambas as fases, durante o início da aquisição. Após esse recorte, o máximo foi 1,081 ms na visualização e 2,533 ms na gravação. Os dois ETLs registraram zero falhas completadas, eventos perdidos e buffers perdidos. Uma execução curta por fase permite explorar a diferença observada com novos recortes e repetições.

A investigação via MCP abriu as duas capturas, descobriu `usb.io`, agrupou por pipe, ordenou por duração, seguiu referências de evidência, repetiu o ranking após 0,5 s, verificou `compare overview` e fechou as duas capturas. A sessão usou 19 chamadas com resposta, 2.627 bytes enviados e 35.928 bytes recebidos em 171 ms locais. Os Markdown publicados foram conferidos byte a byte. O ranking por pipe foi comparado consultando cada captura, pois `compare overview` resume volume e cobertura.

### Transições de início e parada

Com a mesma instância Qt Quick e o mesmo modo Roll de oito canais, três ensaios de visualização e três de gravação mantiveram a aquisição ativa por aproximadamente quatro segundos cada. O Logman capturou `Microsoft-Windows-USB-UCX` com máscara `0x41` em arquivos circulares de até 32 MiB. Cada sessão incluiu 250 ms de observação antes do pedido de início e após o estado final. Os horários de parede precisos dos pedidos RPC foram convertidos para o tempo relativo pelo `Trace Start` exportado pelo xperf. O intervalo entre o pedido de parada e a observação do estado final foi medido pelo relógio monotônico, com polling de 25 ms.

| Modo | Transferências por segundo, mediana | P99 após 500 ms e antes da parada, mediana | Maior duração nessa janela | Conclusões após o pedido de parada |
| --- | ---: | ---: | ---: | ---: |
| Visualização | 251,4 | 496,6 µs | 2.015,6 µs | 2–4 por ensaio |
| Gravação | 254,4 | 481,7 µs | 4.567,6 µs | 2–4 por ensaio |

O xperf confirmou as **6.036 transferências pareadas**, os pipes, os bytes e as durações dentro da resolução de 1 µs. Nenhum dos seis ETLs registrou eventos ou buffers perdidos ou falhas de transferência. Em todos os ensaios, as duas maiores transferências duraram de 213,064 a 214,665 ms e terminaram entre 225,5 e 446,1 ms depois do pedido de início. Após o pedido de parada, a última conclusão ocorreu de 7,9 a 26,4 ms depois e o estado final foi observado entre 26,7 e 52,7 ms. Os três manifestos de gravação fecharam normalmente. Tamanhos, CRC32 e continuidade dos 287 blocos foram conferidos nos seis segmentos.

Nos contadores de processo, a CPU acumulada mediana da GUI foi 0,234 s na visualização e 0,203 s na gravação. No serviço, foi 0,125 s e 0,172 s. Ao fim da janela ativa, o working set mediano foi de 80,7 e 80,1 MiB para a GUI e de 13,0 e 13,1 MiB para o serviço, respectivamente.

Na terceira execução, com gravação, o MCP reproduziu a janela inicial e o ranking da CLI, abriu o despacho e a conclusão da transferência de 214,665 ms e conferiu os arquivos publicados. Este ensaio observa as transições do dispositivo e os manifestos. A coleta de kernel e disco do ensaio anterior permanece documentada separadamente.

#### Comparação de P99 USB após a partida

As seis capturas foram comparadas em três pares cronologicamente próximos. Cada par usou a interseção das janelas relativas a cada ETL, desde pelo menos 500 ms após o pedido de início até antes do primeiro pedido de parada. O filtro selecionou conclusões UCX bulk/interrupt bem-sucedidas. A CLI e o MCP em JSON-RPC coincidiram, e o xperf confirmou as contagens e os percentis em 1 µs. Para cada comparação, o MCP abriu os quatro eventos do posto ranqueado, um despacho e uma conclusão de cada lado.

| Visualização → gravação | Pares medidos | P99 visualização | P99 gravação | Diferença |
|---|---:|---:|---:|---:|
| 01 → 02 | 972 → 982 | 485,7 µs | 481,7 µs | −4,0 µs |
| 04 → 03 | 950 → 978 | 545,4 µs | 624,8 µs | +79,4 µs |
| 05 → 06 | 968 → 956 | 496,6 µs | 438,5 µs | −58,1 µs |

A diferença mudou de sinal entre os pares. As três repetições observam variação de latência em aquisição estável e deixam em aberto um efeito sistemático do modo de gravação. A correlação entre o bloqueio da rotação e a USB exige dados das duas operações na mesma janela de captura.

```powershell
$trials = 'build/perf-work/hantek-transitions-ki8umz2k'
.\build\github-actions-local\etl2md.exe compare "$trials/01-preview/usb.etl" "$trials/02-record/usb.etl" --metric usb.transfer.ns --percentile p99 --from-ns 757951400 --to-ns 4259984000 --usb-provider ucx --usb-transfer bulk_or_interrupt --usb-status success
```

Uma nova coleta de aproximadamente 7,1 s por modo reutilizou a janela Qt Quick e o serviço de aquisição já abertos. O xperf confirmou 1.824 pares UCX na visualização e 1.802 na gravação, com máximos de 213,161 e 213,234 ms. A CLI e o MCP concordaram nos dois maiores pares de cada fase. O MCP também abriu os eventos de despacho e conclusão e publicou Markdown idêntico às respostas. O serviço somou 0,203 s de CPU na visualização e 0,438 s durante a gravação, com working set de 13,10 e 13,28 MiB ao fim das janelas. A GUI somou 0,500 e 0,422 s de CPU, com working set de 80,98 e 80,33 MiB. Os três segmentos gravados totalizaram 16.612 bytes e 176 blocos contíguos, com CRC32 conferido. O WPR retornou `0xc5585011` para CPU, disco e arquivos.

#### Visualização sob carga concorrente de CPU

Com o Hantek `0783:5725` via WinUSB, seis ensaios de cinco segundos reutilizaram a GUI Qt Quick e o serviço já abertos, em Roll com oito canais, sem gravação. A ordem foi controle/carga, carga/controle, controle/carga. Em cada fase de carga, quatro workers fizeram apenas aritmética em memória por até 6,4 s, acumulando entre 21,30 e 21,69 segundos de CPU. O serviço terminou o ensaio ocioso com a configuração inicial. O driver permaneceu WinUSB.

| Controle → carga | Pares na janela | P99 controle | P99 carga | Diferença |
|---|---:|---:|---:|---:|
| 01 → 02 | 1.178 → 1.182 | 774,8 µs | 969,4 µs | +194,6 µs |
| 04 → 03 | 1.214 → 1.182 | 826,0 µs | 892,9 µs | +66,9 µs |
| 05 → 06 | 1.238 → 1.212 | 715,3 µs | 748,6 µs | +33,3 µs |

O recorte de cada comparação começa pelo menos 500 ms depois do pedido de início e termina antes de qualquer pedido de parada. O xperf conferiu os **7.458 pares UCX** das seis capturas, com zero falhas, perdas de eventos ou perdas de buffers observadas. CLI e MCP coincidiram no P99 das janelas pareadas. O MCP abriu os despachos e as conclusões das seis transferências ranqueadas e conferiu o Markdown publicado. O agrupamento por pipe e o rundown UCX associaram os maiores P99 ao endpoint OUT `0x02` em ambos os lados dos três pares. Ao comparar somente esse endpoint, a diferença do P99 mudou de sinal no terceiro par.

Nas seis janelas, a consulta ao serviço observou sequências finais de preview entre 117 e 121. O working set da GUI variou de 80,54 a 81,32 MiB, e o do serviço, de 13,08 a 13,21 MiB. O P99 agregado subiu nos três pares sob carga e o máximo variou nos dois sentidos. O ensaio mede a diferença observada na cauda da latência USB dessas janelas. Atribuir a espera a uma thread ou função requer escalonamento ou pilhas capturados na mesma execução.

Uma tentativa posterior de iniciar o perfil `CPU.Verbose.File` do WPR numa sessão nomeada recebeu novamente `0xc5585011`. O processo de coleta estava sem elevação. O replay da navegação por fila pronta usou o índice da gravação anterior do Hantek e uma nova captura perf no WSL2.

## Leitura de perf em Linux e Windows

O WSL2 com Ubuntu 24.04 e kernel 6.18.58.1 disponibilizou os eventos de software e os tracepoints de scheduler usados no ensaio. Os eventos de hardware `cycles`, `instructions` e `cache-misses` retornaram indisponíveis nesse ambiente. O binário oficial era `perf` 6.8.12. O workload em `tests/perf_workload.cpp` tem regiões de CPU identificáveis e gravações delimitadas.

O `perf report -D` confirmou as 277 leituras individuais de `cpu-clock:uS` e as 160 leituras do grupo `{cpu-clock:u,page-faults}:S` capturado com `--no-inherit`. A comparação conferiu timestamps, PID/TID, endereços, períodos e os IDs, valores acumulados e perdas registrados para cada membro. CLI e MCP retornaram as mesmas linhas em Windows e WSL2, com filtro tipado e reabertura do `.etli`. Os índices e os relatórios produzidos nos dois sistemas foram idênticos byte a byte. As fixtures cobrem leituras individuais e de grupo nas duas ordens de bytes, valores acima de 2⁵³, truncamento, retenção parcial e uma amostra que também contém propriedades de tracepoint.

Em uma captura separada com `perf record -s -e cpu-clock:u -e page-faults`, os 24 registros `PERF_RECORD_READ` coincidiram com o `perf report -D` em timestamp, PID/TID, ID, valor, tempos habilitado e em execução e perdas. Para a thread do workload, `perf report -T` reportou 1.400.707.600 ns em `cpu-clock:u` e 8 page faults, os mesmos totais obtidos dos registros desta captura. A CLI e o MCP devolveram as mesmas linhas ao consultar o `perf.data` e o `.etli`. Consultas por evento e valor recuperaram os registros de evidência. As fixtures exercitam leitura individual, grupo e trailer ausente nas duas ordens de bytes, além de layouts ambíguos e bytes excedentes.

Em duas capturas gravadas com `perf stat record`, o dump do `perf report -D` confirmou 24 leituras na captura por intervalo e duas na captura com uma rodada final. Na primeira, 20 leituras tinham um dos cinco marcadores de rodada posteriores. As quatro leituras adicionais repetiam os valores finais e ficaram com horário indisponível. O `perf stat report` exibiu somente as rodadas fechadas. Os valores coincidiram com os da CLI e do MCP, dentro da resolução de 0,01 ms usada pelo `perf` para `cpu-clock` e `task-clock`. Os índices e relatórios coincidiram no Windows e no WSL2. As fixtures verificam o mapa de threads, uma rodada fora de ordem, a coexistência de relógios e valores acima de 2⁵³.

Na captura por intervalo, as 16 diferenças disponíveis coincidiram com a saída impressa durante `perf stat record -I 250`, incluindo três zeros em page faults. Os valores acumulados e os tempos do dump confirmaram as subtrações exatas. A primeira rodada serviu como referência para a seguinte. CLI e MCP retornaram as mesmas linhas a partir da captura e do `.etli` no Windows e no WSL2. As fixtures exercitam reset, lacuna, duplicata, leitura sem rodada de fechamento e aritmética inteira acima de 2⁵³ nas duas ordens de bytes.

Na timeline da mesma captura, `cpu-clock` somou 1.159.956.200 ns em quatro diferenças conhecidas de cinco leituras com horário. O P99 foi 356.562.800 ns, com evidência E13 e leitura anterior E8. `page-faults` teve P50 zero e nove faltas de página acumuladas nas quatro diferenças. Os relatórios mantiveram as unidades e as contagens de cada contador.

Em uma captura WSL2 com mapeamentos anônimo privado e compartilhado de 32 MiB cada, `perf script` confirmou 9.079 leituras de RSS anônimo, 408 de arquivos e 8.208 de memória compartilhada do processo Python. As 12 linhas em janelas de 100 ms coincidiram em contagem, mínimo, P25, P50, P75, P95, P99 e máximo. Os maiores P99 por janela foram 37.097.472, 6.594.560 e 33.525.760 bytes, respectivamente. Windows e WSL2 retornaram as mesmas linhas pela CLI e pelo MCP, no `perf.data` e no `.etli`. A ação de refinamento preservou processo, `mm_id` e janela e a inspeção abriu a leitura que forneceu o P99. As fixtures nas duas ordens de bytes verificam zeros observados, separação de espaços de endereços, atualizações de terceiros e exclusão do componente de swap.

Em uma captura perf separada, os timestamps de `perf script` confirmaram 16 gravações no descritor 3 e P1, P25, P50, P75, P95 e P99 de 73,7, 87,9, 114,3, 142, 180 e 180 µs. CLI e MCP coincidiram no Windows e no WSL2. A timeline filtrada pela syscall e pelo descritor preservou 1.048.576 bytes ao refinar a faixa. No índice ETW do Hantek, filtrar os segmentos `physical_part` retornou 102 gravações, com 113.988 bytes em 89 operações com transferência conhecida, tanto na timeline quanto em `file.io`.

Para as métricas de latência de arquivo, `perf script` confirmou 16 gravações e quatro sincronizações em uma captura e duas leituras posicionadas em outra. Os maiores P99 por janela ficaram em 180 µs para gravação, 13,5691 ms para sincronização e 8,9 µs para leitura. A CLI e o MCP coincidiram no Windows e no WSL2. A inspeção confirmou os timestamps de ambos os eventos usados no P99; a consulta sugerida de `file.io` preservou a janela e o descritor.

No ETLI da gravação do Hantek, a timeline concordou com as 100 durações do relatório anterior de `file.io` para `P250` e o caminho `physical_part`. Na janela de 11 a 12 s, as oito gravações tiveram P99 de 1,2826 ms. O pedido `E1372222` e a conclusão `E1372387` sustentam a medida. Nessa janela, uma das oito gravações tinha status de falha. A fixture também cobre uma conclusão fora da janela do pedido e um pedido sem duração conhecida.

Para repetir a coleta automática com Python 3.9 ou posterior, configure o caminho do binário `perf` que funciona com o kernel em uso. No WSL2, esse caminho pode ser o binário do pacote `linux-tools`, pois o comando `perf` da distribuição pode ser um wrapper que procura a versão exata do kernel. Use um diretório de build no filesystem do Linux.

```bash
cmake -S . -B /tmp/etl2md-live -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DETL2MD_PERF_TEST_EXECUTABLE="$(command -v perf)"
cmake --build /tmp/etl2md-live --target etl2md etl2md_perf_workload
ctest --test-dir /tmp/etl2md-live -R '^integration\.perf_live_' --output-on-failure
```

Os cinco testes optativos gravam uma captura curta por cenário e conferem a saída com `perf script --ns`. CPU compara contagens, períodos, ranking e uma pilha ligada ao evento de evidência. Scheduler compara intervalos completos em uma CPU permitida. I/O de arquivo compara descritores, contagens conhecidas, retornos e durações de `write` e `writev`, incluindo as 16 gravações de 64 KiB esperadas. I/O de disco sincroniza apenas o arquivo temporário do teste e compara as conclusões de bloco capturadas no sistema por horário, operação, dispositivo, bytes, status e CPU. O teste de memória toca um mapeamento anônimo privado de 32 MiB e confere a contagem, P1, P25, P50, P75, P95, P99, máximo e maior crescimento de RSS no espaço de endereços do workload. Cada teste compara os resultados do `perf.data` e do índice. O CTest marca o cenário como pulado quando o `perf` informa falta de permissão ou indisponibilidade do evento. O teste de disco também pula se o filesystem temporário não produzir escritas de bloco observáveis. [Validação com tracepoints do kernel](https://docs.kernel.org/trace/tracepoint-analysis.html)

Os mesmos testes percorrem o MCP a partir do `perf.data` em memória e do `.etli` em disco. Conferem descoberta da view, ranking, continuação por cursor, `inspect` com evidência estruturada e equivalência da comparação com a CLI. A timeline usa uma chamada de refinamento produzida pelo servidor e confere as somas das duas janelas com os registros do `perf script`. Em uma execução no WSL2, CPU usou 15 chamadas e recebeu 20.144 bytes, scheduler usou 17 chamadas e recebeu 20.264 bytes, e I/O usou 17 chamadas e recebeu 27.860 bytes. Os números somam as respostas JSON-RPC das chamadas de ferramenta com o Markdown retornado. A verificação lê os arquivos publicados separadamente e confere seu conteúdo byte a byte.

Em três repetições no WSL2, o teste de disco conferiu **6 a 25 conclusões** por captura. O replay usou **15 chamadas MCP** por captura, recebeu **21.100 a 21.427 bytes** e somou **12,5 a 15,5 ms** de ida e volta nas chamadas. A conferência também reproduziu as **54 conclusões** e **1.224.704 bytes de escrita** da captura de bloco arquivada. Os números descrevem atividade de bloco do sistema, incluindo as escritas disparadas pela carga.

Em três repetições no WSL2, o teste de RSS conferiu **8.273 a 8.274 atualizações** por captura e cerca de **32,25 MiB** de crescimento observado. O MCP devolveu os delimitadores do crescimento e abriu as duas evidências no `perf.data` e no ETLI. A investigação usou **16 chamadas**, recebeu de **25.857 a 25.905 bytes** e somou **36,3 a 43,4 ms** de ida e volta por captura. A referência usa as atualizações emitidas pelo kernel, que incluem o RSS anônimo já observado durante o processo, além das páginas tocadas no mapeamento.

Uma captura real no WSL2 com `sched:sched_process_exec` e `syscalls:sys_enter_openat` confirmou o texto dinâmico `/usr/bin/python3` no evento de execução. O `perf script --ns`, a CLI e o MCP retornaram o mesmo caminho. A consulta por `filename` retornou a mesma linha com o `perf.data` e com o índice. O campo de mesmo nome em `sys_enter_openat` continha apenas o ponteiro registrado pelo kernel. As fixtures cobrem os dois tipos de localizador em little-endian e big-endian e a preservação de propriedades válidas quando um localizador está malformado.

Um workload C++ no WSL2 usou dois vetores de 24 e 16 bytes para executar `pwritev`, `pwritev2`, `preadv` e `preadv2` em um arquivo temporário. O `perf script --ns` confirmou os cinco pares de eventos, os descritores, a CPU de entrada e as durações. Foram 80 bytes retornados pelas gravações e 30 pela leitura curta. A leitura em EOF retornou zero e a escrita pelo descritor aberto apenas para leitura retornou `EBADF`. O filtro `perf_event` reproduziu cada syscall separadamente na CLI e no MCP com o `perf.data` e seu índice. A fixture também verifica que a saída de uma variante jamais completa a entrada de outra.

Em outra captura real, um `write` em `/dev/null` solicitou 5.368.709.120 bytes por meio de um mapeamento anônimo e retornou 2.147.479.552 bytes. Um `read` no mesmo descritor solicitou e retornou zero bytes. O `perf script --ns` confirmou os dois pares, os valores e a duração. A CLI e o MCP reproduziram o relatório do `perf.data` e do índice nos builds Windows e WSL2. As fixtures verificam a leitura de `count` acima de 32 bits nas duas ordens de bytes, o total acima de 64 bits e uma janela cujo total é exato apesar do extravasamento do prefixo anterior. [Limite aplicado por `vfs_write`](https://github.com/torvalds/linux/blob/master/fs/read_write.c#L3271-L3296)

Um workload no WSL2 abriu três arquivos com inodes distintos e reutilizou o FD 3 após fechar o primeiro. O `perf script --ns` confirmou as quatro operações e a transição entre os usos. O agrupamento por processo e FD encontrou 160 bytes lógicos em três operações no FD 3 e 16 bytes em uma operação no FD 5. A consulta por processo, FD 3 e janela a partir do segundo `openat` reteve apenas a escrita e a leitura de 64 bytes cada. As consultas ao `perf.data` e ao índice coincidiram na CLI e no MCP, com os eventos de evidência acessíveis por `inspect`. A fixture cobre FD 0, descritor desconhecido e a rejeição de um cursor criado para outro FD.

Ao abrir a escrita de 64 bytes do FD 3 pelo MCP, os atalhos localizaram **quatro retornos de `openat` e três entradas de `close`** anteriores à operação, na mesma instância de processo. Em ordem decrescente, o primeiro pedido de fechamento é **E31**, a **1.005.500 ns**, e o primeiro retorno de abertura é **E33**, a **1.033.600 ns**. O replay compara os timestamps com o `perf script` e confere a CLI e o MCP no Windows e no WSL2 com o `perf.data` e o ETLI. A fixture também confirma que outra instância com o mesmo descritor e um fechamento posterior à operação ficam fora dos atalhos.

A regressão de paginação usa 13.000 eventos com correspondências esparsas, timestamps empatados e dois eventos sem timestamp. O teste compara todas as páginas com e sem cache, alterna o tamanho da página e verifica que a direção faz parte do cursor. No replay do FD 3, as dez chamadas receberam **12.229 bytes** em cada sistema.

- Na captura `cpu-clock:u`, o `perf script` e o etl2md confirmaram 695 amostras em dez hotspots. Os contadores por TID e endereço, as somas de período de cada grupo e a ordenação por período coincidiram. O etl2md ligou as 695 amostras a callchains e totalizou 1.392.785.560 ns em períodos amostrados. O ranking foi reproduzido no Windows e no WSL2. A origem do relógio e a duração observada de 1,404 s aparecem nas views de descrição e visão geral.
- Na captura mista, o leitor reteve 691 amostras de `cpu-clock:u` e dez de `page-faults`. A consulta de hotspots exige a seleção de um evento para manter os períodos separados.
- Na captura de scheduler, o leitor reconstruiu 196 intervalos delimitados a partir de 208 trocas de contexto. Todos os intervalos retornados pela CLI, incluindo CPU, TID, limites e duração, coincidiram com os pares de trocas no `perf script --ns` depois de aplicar a origem temporal reportada por `describe`. Foram observados 117 intervalos completos de fila pronta, com P95 de 176,7 µs e máximo de 4,0163 ms. O `perf sched latency` reportou máximo de 4,016 ms.
- No ensaio de I/O, a carga escreveu 16 blocos de 65.536 bytes e executou quatro `fsync` em um arquivo novo. O `perf script --ns` confirmou as 20 operações retornadas por `file.io`, incluindo descritores, timestamps, durações e 1.048.576 bytes retornados por `write`. O P95 das 16 escritas foi 180 µs. O maior `fsync` levou 13,569 ms.
- Na mesma captura, uma timeline com apenas `rate` acrescentou os **1.048.576 bytes** e as **16 escritas medidas** ao relatório. A faixa efetiva de **422,591601 ms** produziu **2.481.298,72 bytes/s**. CLI e MCP por JSON-RPC devolveram a mesma faixa e as mesmas medidas no Windows e no WSL2.
- Com `mean,variance,stddev`, a timeline classificou as quatro faixas de 100 ms com escritas no FD 3. O `perf script` confirmou os denominadores, médias, variâncias populacionais e a ordem das faixas. A faixa de **0 a 100 ms** liderou por desvio padrão de **37,795 µs**, com **três** escritas e média de **127,700 µs**. No Windows e no WSL2, CLI e MCP concordaram no `perf.data` e no ETLI.
- Uma segunda captura em todo o sistema observou 51 emissões, 54 conclusões de bloco e oito eventos de entrada/saída de sincronização ext4. O `perf script --ns` confirmou timestamp, CPU, dispositivo, tipo, status e bytes de cada conclusão exibida em `disk.io`. Foram 8.151.040 bytes de leitura e 1.224.704 bytes de escrita observados no sistema. As duas capturas usaram a mesma carga em execuções separadas. O Markdown de cada uma coincidiu entre Windows, WSL2 e o índice V6. O cliente MCP encontrou as views, abriu as evidências apontadas pelo ranking e obteve os mesmos relatórios da CLI, também conferidos com os arquivos publicados. O WSL2 desta máquina expôs eventos de bloco, ext4 e syscalls. O catálogo consultado por `perf list tracepoint` não apresentou um grupo USB.
- No MCP Linux executado via WSL2, a investigação de CPU abriu a captura real, descobriu a unidade de período em `describe`, recuperou os três primeiros hotspots, abriu a árvore de chamadas e inspecionou um evento de evidência. Foram oito chamadas, 1.220 bytes enviados e 16.537 recebidos em 312 ms, incluindo a publicação e a verificação byte a byte dos Markdown no volume compartilhado com o Windows.
- A fixture portátil cobre ambos os endiannesses, múltiplos layouts de amostra, IDs e períodos acima de 2⁵³, filtros de tracepoint, limites/truncamento e equivalência entre CLI, MCP e artefatos. Ela roda no CTest com Python 3.9 ou superior.

## Cadência de submissão DXGI

A captura pública `P01TimeSpyDemoFS2080.etl` do PresentMon tem SHA-256 `b1f60ddf4769a0a182ffbd3b62b2d69212a50367d9e8c4229ade007fdd84482d`. O replay via MCP conferiu com xperf os timestamps, os PIDs, as flags e os endereços de swap chain dos **2.108 eventos DXGI Present Start**. A leitura sem reserva havia esgotado a cota de propriedades durante a captura. O leitor agora inclui esses eventos na mesma reserva adaptativa que preserva os campos USB. Para recuperar propriedades que faltam em um índice antigo, recrie-o a partir do ETL. [Manifesto da captura de referência](https://github.com/planetchili/IPMAuxTestData/blob/a1cb0ff34a412152079340e552ee66141d9d4f27/etl-manifest.json)

O replay agrupou por processo e endereço de swap chain e excluiu **68 chamadas `DXGI_PRESENT_TEST`**. A instância do processo estava indisponível nesse ETL, portanto a identidade observável foi o PID e o endereço da swap chain. Para o PID 19736, swap chain `0x36b47b0`, ficaram **2.039 intervalos** entre chamadas. ETL e ETLI produziram os mesmos percentis e os mesmos eventos de evidência. [Flags de apresentação DXGI](https://learn.microsoft.com/en-us/windows/win32/direct3ddxgi/dxgi-present)

| Origem | Observações | P50 | P95 | P99 |
|---|---:|---:|---:|---:|
| DXGI Start → Start no replay | 2.039 | 15,2445 ms | 30,9370 ms | 33,2742 ms |
| PresentMon `MsBetweenPresents` | 2.037 | 15,2445 ms | 30,9370 ms | 33,2742 ms |
| PresentMon `MsBetweenDisplayChange` | 2.037 | 15,0139 ms | 31,1317 ms | 33,8721 ms |
| PresentMon `MsGPUBusy` | 2.037 | 11,1106 ms | 17,1826 ms | 17,6325 ms |

Os eventos `E95357` e `E95653` sustentaram o P99, e seu inverso foi **30,05 FPS**, seguindo a convenção `1000 / P99 em ms` usada pelo leitor Rust. O denominador de PresentMon vem das linhas de quadro do CSV. Tempo entre apresentações na tela e atividade GPU são medições próprias desse CSV. [CSV de referência](https://github.com/planetchili/IPMAuxTestData/blob/a1cb0ff34a412152079340e552ee66141d9d4f27/Data/F01TimeSpyDemoFS2080_gold.csv) · [Definições das métricas do PresentMon](https://github.com/GameTechDev/PresentMon/blob/main/README-ConsoleApplication.md)

A timeline nativa `dxgi.present.interval.ns` reproduziu os seis percentis, os 2.039 pares e as duas evidências no ETL e no ETLI. CLI e MCP devolveram o mesmo relatório, descontado o caminho do artefato. O MCP abriu os dois eventos e refinou a janela preservando o endereço de swap chain. A sessão com sete chamadas de ferramenta, da abertura ao fechamento, recebeu cerca de **11 KB**. O replay de verificação integral havia usado 15 chamadas e 356.875 bytes para percorrer os cabeçalhos.

O `compare` agora aceita a swap chain e o PID de cabeçalho ou a instância de processo por lado. No replay do Time Spy, o ETL e seu índice produziram **33,2742 ms de P99** em **2.039 pares de 2.040 chamadas selecionadas**. A coluna `MsBetweenPresents` do CSV de referência tem **2.037** linhas para o mesmo PID e a mesma swap chain e confirmou o P99. O relatório teve **507 tokens** de Markdown em `o200k_base`, coincidiu entre a CLI e o MCP e abriu `E95357` e `E95653` nos dois handles, com a projeção de swap chain e flags. A cobertura informa que a captura não verificou a instância de processo dos pares. A fixture também compara dois PIDs e endereços distintos, incluindo reutilização de PID e a evidência anterior à janela.

```powershell
$trace = 'build/presentmon-corpus/P01TimeSpyDemoFS2080.etl'
$dump = 'build/presentmon-corpus/dxgi.csv'
xperf -i $trace -o $dump -a dumper -provider '{ca11c036-0102-4a2d-a6ad-f03cfed5d3c9}' -add_fieldnames
python benchmarks/dxgi_cadence.py build/github-actions-local/etl2md.exe $trace $dump build/presentmon-corpus/raw --verify-timeline
.\build\github-actions-local\etl2md.exe query $trace --view timeline --metric dxgi.present.interval.ns --bucket 60s --header-pid 19736 --group-by property:pIDXGISwapChain --metrics count,observed,p1,p25,p50,p75,p95,p99 --sort p99:desc
```

### Pacotes DMA de renderização

No mesmo ETL do Time Spy, a timeline `dxgkrnl.dma.render.ns` mede o tempo entre o início DMA e o evento de conclusão por interrupção. A atribuição parte da submissão de renderização na fila, encontrada pelo contexto e pela sequência de submissão. O par DMA também exige contexto, sequência e fence compatíveis. A análise cobre o layout v1 observado e deixa preempções fora dos intervalos concluídos. [Conclusões DMA no DxgKrnl](https://learn.microsoft.com/en-us/previous-versions/hh706294(v=vs.85)) · [Pacotes e tempos no GPUView](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/selections-in-the-gpu-hardware-queue)

Dos 15.959 pacotes encerrados por interrupção de conclusão, os 15.959 tinham início pareado e cinco ficaram sem submissão atribuível. No PID 19736, foram **15.866 registros com medida**, com **P50 de 1,660 ms**, **P95 de 8,421 ms**, **P99 de 9,320 ms** e **máximo de 10,567 ms**. A reconstrução a partir do CSV do xperf confirmou a contagem e os percentis dentro de 1 µs. O MCP abriu a submissão `E148754`, o início DMA `E148766` e a conclusão `E148782` do P99, depois refinou uma janela mantendo o filtro da fila. CLI e MCP produziram o mesmo relatório no ETL e no ETLI.

A soma de 44,917 s em uma janela de 34,968 s inclui pacotes que se sobrepõem. A unidade é duração acumulada por pacote.

Na segunda passagem disparada pela cota de propriedades, o leitor mantém os campos numéricos usados para atribuir e parear os pacotes DMA. Nessa captura, a mesma leitura conservou os 2.039 intervalos da cadência DXGI. Recrie índices anteriores a partir do ETL se a retenção original tiver omitido esses campos.

```powershell
.\build\github-actions-local\etl2md.exe query $trace --view timeline --metric dxgkrnl.dma.render.ns --bucket 60s --header-pid 19736 --metrics observed,p50,p95,p99,max --sort p99:desc
```

No mesmo ETL, `compare` selecionou o PID **19736** e o contexto de submissão **18446681437834970720** nos dois lados, com janelas independentes de **[5, 10) s** e **[20, 25) s**. O P99 foi de **8,9121 ms em 2.149 pacotes** e **8,6074 ms em 1.476 pacotes**. A reconstrução independente do xperf confirmou as contagens e os valores arredondados de **8,912 ms** e **8,608 ms**. O MCP abriu os três eventos de cada pacote, **E49429/E49485/E49521** e **E112192/E112193/E112210**, e conferiu o contexto e a sequência de submissão. A CLI e o MCP coincidiram com ETL bruto e ETLI no Windows e com ETLI no WSL2. O replay está em `build/presentmon-corpus/compare-dma.py`. A fixture compara contextos distintos e verifica a indisponibilidade do delta para um PID sem pacotes atribuídos.

### Tempo ativo observado de renderização

`dxgkrnl.dma.render.active.ns` une os intervalos DMA sobrepostos dos pacotes atribuídos e recorta a união nas bordas de cada faixa. `active_percent` divide a soma pela duração efetiva da faixa. O resultado se refere à atividade observada nesses pacotes de renderização. A atribuição por quadro e a cobertura de outros tipos de trabalho da GPU exigem sinais adicionais.

No Time Spy, a união para o PID 19736 somou **23,8396 s em 34,9679 s**, ou **68,18%**. O cálculo independente com xperf confirmou as **350 faixas** de 100 ms, com diferença máxima de **6,7 µs** por faixa e **28,8 µs** no total. A soma das faixas coincidiu exatamente com a consulta de uma única janela no etl2md. CLI e MCP devolveram os mesmos valores no ETL e no ETLI. O MCP refinou a faixa de maior atividade de 100 ms para 10 ms preservando o total e abriu os dois eventos de borda.

No replay com apenas `active_percent`, CLI e MCP acrescentaram o tempo ativo. A janela de maior atividade apresentou **99,7411 ms em 100 ms** no ETL e no ETLI. O replay repetiu a conferência das 350 faixas com o CSV do xperf.

Em `compare`, duas janelas do mesmo Time Spy para o PID 19736 e o contexto `18446681437834970720` ilustraram a diferença de escala. Entre `[8, 15)` s e `[5, 10)` s, o tempo ativo passou de **4,7691 s** para **4,5429 s**, enquanto a fração observada passou de **68,130%** para **90,858%**, uma diferença de **22,728 pontos percentuais**. A união calculada a partir do CSV do xperf diferiu por até **13,3 µs**. A CLI e o MCP coincidiram no Windows e no WSL2, e as ações de inspeção abriram o primeiro início DMA e a última conclusão de cada janela.

| Janela (s) | Tempo DMA ativo observado | P99 entre chamadas Present | Pares de Present |
|---|---:|---:|---:|
| 7,9–8,0 | 99,7411% | 12,615 ms | 9 |
| 26,0–26,1 | 42,6250% | 106,144 ms | 2 |

A primeira faixa liderou o ranking de atividade DMA. A segunda liderou o ranking de P99 de `Present` em faixas de 100 ms e contém apenas dois intervalos. Esses resumos direcionam a investigação para janelas diferentes. O CSV do PresentMon também registra 23,809 s somados de GPU ocupada em 2.037 quadros associados. A união medida aqui cobre a janela integral e preserva o recorte da própria captura.

```powershell
.\build\github-actions-local\etl2md.exe query $trace --view timeline --metric dxgkrnl.dma.render.active.ns --bucket 100ms --header-pid 19736 --metrics active_percent --sort active_percent:desc --limit 5
```

### Do diagnóstico ao intervalo exato da pausa

`dxgi.present.spike.v1` exige pelo menos 100 pares na mesma swap chain e declara um achado para cada intervalo de 50 ms ou mais. Os limites são ajustáveis em `findings`. No Time Spy, quatro dos **2.039** intervalos atenderam à regra. O xperf confirmou as quatro ocorrências. A maior foi de **106,144 ms** entre `E124459` e `E124558`, com o início em 25,9355791 s e o fim em 26,0417231 s.

O atalho de `diagnose` mediu a união DMA do PID 19736 nessas duas bordas, com **17,6702 ms de atividade observada (16,647%)**. O cálculo independente com xperf encontrou 17,6700 ms. O resultado orienta a investigação da pausa e conserva a distinção entre coincidência temporal e atribuição causal. A resposta de diagnóstico e a consulta de atividade somaram **778 tokens** de Markdown em `o200k_base` e **5.785 bytes** de resposta JSON-RPC após a abertura do ETLI.

O MCP percorreu as ações do achado e inspecionou as duas chamadas, preservando o PID, a swap chain e a janela. O ETL e o ETLI produziram a mesma lista de achados e o mesmo resultado da consulta DMA. A comparação da lista com a CLI normalizou o caminho do artefato.

```powershell
.\build\github-actions-local\etl2md.exe query $trace --view findings --rule dxgi.present.spike.v1 --header-pid 19736 --limit 4
```

## Agrupamentos compostos

O agrupamento `event,property:prev_pid` paginou as 208 trocas de contexto da captura real em 38 grupos. As contagens por PID anterior coincidiram com o `perf script`. Na captura do Hantek em visualização, `device,pipe` reuniu as 1.830 conclusões em dois grupos, com P99 e máximo confirmados pelo xperf na resolução de 1 µs do CSV. O cliente MCP descobriu as dimensões pela view, recuperou a evidência do P99 e verificou a igualdade do relatório com a CLI e o artefato publicado.

No índice ETW da captura de sistema do Hantek, uma consulta pelo MCP com `group_by: ["event", "cpu"]` selecionou 3.199.797 registros em 1.755 grupos. Os oito primeiros representaram 1.307.818 registros (40,9%) em 1.573 bytes de Markdown. A mediana foi de 415 ms em sete consultas com a captura aberta em modo disco e publicação do artefato incluída. A abertura custou 1,09 s nessa execução. As sete consultas retornaram o mesmo ranking e a mesma cobertura.

A fixture de regressão cobre a distinção entre inteiro assinado, inteiro não assinado, texto e campo ausente, cursores de grupos, ordenação temporal, agrupamento por status, limite de cardinalidade e cobertura da página em `structuredContent`.

Com ordenação por contagem decrescente e início do intervalo decrescente, 3.288 grupos de 100 ms por CPU da captura de sistema do Hantek foram comparados com uma ordenação independente em Python. Os 3.199.797 registros somados e a ordem dos grupos coincidiram. Os primeiros 35 grupos também coincidiram em cinco páginas curtas do MCP. A verificação do Markdown desconsiderou apenas o identificador de artefato e o prefixo de sessão do cursor MCP. Uma fixture testa o mesmo desempate na ordenação completa e na ordenação parcial, inclusive quando a primeira chave é ausente.

Na gravação real do Hantek, `distinct_by: "tid"` encontrou **seis TIDs de cabeçalho por pipe** em **3.544 despachos UCX**. Os conjuntos reconstruídos do XML do `tracerpt` confirmaram as cardinalidades e as **1.772 observações por pipe**. Em uma captura perf, `distinct_by: "property:prev_pid"` ranqueou as CPUs por diversidade de threads retiradas da CPU. O `perf script` confirmou os **208 eventos em 12 grupos**. A CPU 1 liderou com **oito valores distintos em 55 observações**. CLI e MCP devolveram os mesmos grupos, denominadores, ordem e evidências ao paginar uma linha por vez. O ETL bruto e o ETLI coincidiram no Windows, e o replay do ETLI e do `perf.data` também coincidiu no WSL2. A fixture cobre valores de tipos diferentes, duplicatas, ausências, mudança de parâmetro com cursor e o limite de cardinalidade do agregado.

No índice de sistema do Hantek com **3.199.797 registros**, a CPU 2 liderou por volume, com **687.263 registros**. A CPU 4 liderou por **1.115 TIDs distintos** entre **21.149 cabeçalhos com TID**. Outros **113.855 registros** da CPU 4 ficaram no denominador de ausências. Em uma sessão MCP no Windows, alternando as consultas com a captura aberta e cinco linhas por página, as medianas de nove repetições foram **178,8 ms** para contar registros e **224,5 ms** para contar os TIDs e ranquear por cardinalidade. Os dados brutos do ensaio estão em `build/perf-work/distinct-events-20261204/large-windows/`.

### Cobertura-alvo

Na captura de sistema do Hantek, a meta de 80% por contagem selecionou os 50 primeiros de 1.755 grupos, representando 2.561.947 dos 3.199.797 registros (80,06%). A validação calculou o menor prefixo a partir do ranking completo da CLI e conferiu a ordem, os pesos e a cobertura acumulada em cinco páginas MCP, cada uma limitada a 2.300 bytes. A mediana das cinco chamadas foi 405 ms com a captura aberta. A seleção terminou sem cursor ao atingir a meta.

No ETL de visualização do Hantek, a meta de 80% por bytes USB retornou somente o pipe que concentrou 17.347 de 18.281 bytes observados (94,89%). A combinação de meta de 95% e mínimo de 10% por grupo excluiu o segundo pipe e indicou explicitamente que a meta ficou inalcançável. Os testes automatizados também cobrem páginas interrompidas pelo limite de linhas, a ausência de denominador positivo, a rejeição de cursores com parâmetros modificados e a precisão acima de 2⁵³ na soma de períodos.

### Estatísticas de duração

Na captura de visualização, 1.830 durações de USB foram comparadas com os pares reconstruídos dos timestamps do xperf, com 915 observações por pipe. A contagem coincidiu exatamente. Mínimo, máximo, percentis, média e desvio padrão ficaram dentro da tolerância de 1 µs da referência. A soma foi conferida com a tolerância acumulada e a variância foi conferida pela sua raiz quadrada.

O pipe com a transferência de 213,1952 ms teve P90 de 0,2501 ms e média de 0,6678 ms. A paginação de uma linha por página preservou as estatísticas, e o MCP publicou o mesmo Markdown da CLI, descontado o identificador do artefato. As fixtures também cobrem duração ausente, duração zero, soma acima de 64 bits e variação unitária junto ao limite inteiro.

O histograma exato de `usb.transfer.ns` no pipe IN do Hantek usou limites de **0,5, 1, 10 e 100 ms** no recorte `[0, 8)` s. A visualização produziu **1.775 / 1 / 1 / 0 / 0** em 1.777 pares. A gravação produziu **1.714 / 4 / 1 / 0 / 1** em 1.720 pares, com máximo de **213,1157 ms**. O xperf confirmou cada classe, com todas as durações da referência a mais de 1 µs dos limites. O Markdown da CLI e do MCP coincidiu ao reabrir os ETLs e os ETLIs no Windows e os ETLIs no WSL2, descontado o identificador do artefato. As fixtures conferem igualdade no limite, denominador com pares ausentes, janela vazia, janela fora da retenção e invalidação de cursor ao mudar os limites.

Uma única chamada `compare` devolveu as mesmas cinco contagens por lado, os dois P99 e as evidências em **2.069 bytes** de Markdown. A ação do lado da gravação abriu o par de **213,1157 ms**. CLI e MCP coincidiram com ETL bruto e ETLI no Windows e com ETLI no WSL2.

## Símbolos ELF offline

- No executável Linux PIE da captura de CPU, o Windows e o WSL2 resolveram as 695 amostras em 561 de `heavy(unsigned long)` e 134 de `light(unsigned long)`, com nomes C++ demangled e arquivo/linha. Os totais coincidiram com o `perf script`. Nos dois ambientes, o índice V7 retornou o mesmo relatório da captura original.
- Numa segunda captura real, as 420 amostras da biblioteca compartilhada `libtrace_routine.so` foram atribuídas à função `spin`, como no `perf report`. A saída incluiu a função inline `mix(unsigned int)` e a linha da fonte.
- A fixture AArch64 usa um ELF com endereço virtual diferente do offset de arquivo e DWARF separado por Build ID. O teste valida tradução de endereços, nomes e frames inline, equivalência CLI/MCP, reabertura via V7, rejeição de um binário com identidade alterada e alinhamento de duas capturas com endereços virtuais diferentes. A validação ocorreu no Windows com LLVM 23.1.3 e no WSL2 com LLVM 18.1.3. A fixture AArch64 é consultada como dados.
- Para habilitar o teste opcional, configure o CMake com `-DETL2MD_PERF_SYMBOL_TEST_LLVM_BIN=DIR` apontando para o diretório que contém Clang, LLD, `llvm-symbolizer`, `llvm-nm` e `llvm-objcopy`. O workflow Windows passa esse diretório a partir do WinLibs.
- O ZIP Windows local de 1.315.644 bytes contém um executável de 3.095.566 bytes. O teste conferiu a soma SHA-256 e executou a consulta de CPU no binário extraído com apenas diretórios do sistema no `PATH`. A tabela de importações mostrou DLLs do Windows e da UCRT. A resolução ELF usa `llvm-symbolizer` quando solicitada.

## Verificação da entrega

Uma cópia extraída diretamente do commit `0d0b8b4`, com **165 arquivos**, passou nos **nove testes exigidos no Windows** e nos **seis no Linux**, repetidos em WSL1 e WSL2. As duas configurações passaram no `actionlint`. O ZIP Windows de **1.837.018 bytes** passou na verificação SHA-256 e nos testes da etapa de empacotamento com o `PATH` limitado ao Windows. A execução ocorreu localmente. A branch de entrega ainda não teve execução no GitHub Actions.

O executável extraído e os dois builds Linux reprocessaram seis capturas reais de CPU, escalonamento, arquivo, bloco e contadores perf. Os seis ETLIs ficaram idênticos byte a byte aos índices de referência, e os replays conferiram a paginação, os rankings e as evidências entre CLI e MCP nas três formas de abertura. Uma rodada anterior também verificou o índice V8 de RSS nos **3.296.920 bytes** e reproduziu o ranking por P99.

No replay da gravação física do Hantek, o executável extraído confirmou **23,5015 ms** para a sincronização do primeiro segmento, na janela de **6,5 a 6,6 s**. O diagnóstico por processo e caminho e os resumos de disco, file I/O e timeline somaram **1.933 tokens de Markdown e 1.035 tokens estruturados** em `o200k_base`. Foram **9.795 bytes** de resposta e **11,49 ms** somados de ida e volta após a abertura. Os atalhos separaram a escrita de **1 MiB** do processo System da sincronização do gravador e recuperaram a pilha com `RotatingCaptureWriter::close_current_segment` e a espera escalonada. O build Linux abriu o índice USB físico e reproduziu os P99 de **704,5 e 583,4 µs** nos dois recortes e a evidência da transferência de **212,4964 ms**, sem exportar a captura.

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

Os testes USB de transferências usam fixtures de esquema UCX e USBPORT. A captura física descrita acima cobre transferências bulk no UCX. A validação de hardware isócrono continua pendente. Eventos com metadados WPP ficam disponíveis como cabeçalhos opacos.

## Ingestão e MCP

O teste portátil `integration.mcp_boundaries` valida o isolamento das raízes com links simbólicos no Linux e junctions no Windows. Ele abre apenas alvos de entrada autorizados, rejeita índices e subdiretórios de símbolos externos, confere que um orçamento insuficiente não publica artefatos e testa duas sessões gravando simultaneamente na mesma raiz. Também verifica que consultas e exportações recusam uma pasta de sessão redirecionada e que o destino externo permanece intacto. No Windows, a resolução usa o caminho final devolvido pelo sistema para o objeto aberto. O workflow repete a fixture com o executável extraído do ZIP.

- A fixture do CTest cria um ETL privado do Windows com 128 eventos próprios, distribuídos em quatro IDs de evento. O teste consulta 32 eventos de um ID, verifica o percurso de todas as páginas, compara o Markdown da CLI e do MCP e confirma a igualdade byte a byte com os arquivos. Também compara a seleção às partes exportadas e verifica falhas de entrada, cursor e transporte.
- Uma segunda captura privada intercala dois schemas TraceLogging com o mesmo provedor e descritor de evento. O teste confere strings UTF-16 e UTF-8, um campo inteiro assinado dentro de uma estrutura, um booleano e a distinção entre `9007199254740992` e `9007199254740993`. Também confere um payload truncado, projeção, escaping Markdown, invalidação de cursor após trocar a projeção e equivalência de CLI, MCP e exportação. O cliente oficial MCP consultou o campo aninhado e confirmou a igualdade do artefato.
- O xperf 10.0.26100.9457 contou os mesmos 128 eventos do provedor da fixture. O comando usado foi `xperf -i fixture.etl -o xperf.csv -a dumper`. A comparação cobre contagem de eventos do provedor.
- O cliente stdio do MCP Python SDK 1.27.0 negociou a revisão 2025-11-25, listou as ferramentas, abriu o ETL e consultou uma página cujo texto conferiu com o arquivo.
- O cancelamento usa uma fila de até 32 pedidos pendentes e uma thread de execução, enquanto a leitura de stdio continua. O teste com 2,2 milhões de eventos cancela a abertura depois de aparecer o primeiro mapeamento, cancela uma exportação que já escreveu em staging e retira um fechamento da fila. O cliente recebe o próximo `ping` sem resposta dos pedidos cancelados. O teste confirma a remoção dos temporários, a preservação da captura aberta e o reaproveitamento do número do próximo artefato. Nas execuções finais com GCC e Clang, o intervalo entre o envio da notificação e o retorno do `ping` ficou entre **0,74 e 0,79 ms** para a abertura e entre **1,51 e 9,97 ms** para a exportação. O SDK oficial também cancelou uma abertura ativa e reabriu a captura no handle `C1` na mesma sessão. [Cancelamento no MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation)
- Para CPU, o teste opcional comparou a captura pública do PerfView com o xperf. Os dois leitores contaram 5.496 amostras clássicas e produziram o mesmo ranking dos 50 primeiros pares TID/endereço, tanto no conjunto total quanto ao filtrar pelo TID 45728. O primeiro hotspot teve 373 amostras, e o cliente oficial MCP consultou o hotspot e o evento de evidência com igualdade byte a byte entre resposta e arquivos. [Captura do PerfView fixada por commit](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/src/TraceEvent/TraceEvent.Tests/inputs/AutomatedAnalysis/SimpleAllocator-dotnet6.etl.zip)
- O ETL descompactado tem SHA-256 `5876415dbc49e6b86bd96906e77a2237deced01a8841684644f3bd303a1cf812`. Configure `-DETL2MD_CPU_TEST_TRACE=C:/caminho/SimpleAllocator-dotnet6.etl` com Python e o `xperf` no `PATH` para habilitar o teste `integration.cpu_xperf`.
- O `wpr -start CPU -filemode` retornou `0xc5585011` ao habilitar a política de profiling nesta sessão. A captura pública permitiu validar amostras, instâncias, pilhas e símbolos com o PDB correspondente.

## Investigação com o cliente MCP

### Portabilidade do índice

Os índices V7 de quatro capturas perf reais, com CPU, scheduler, syscalls de arquivo e conclusões de bloco, ficaram idênticos byte a byte quando gerados no Windows e no WSL2. Foram conferidos os SHA-256 da fonte e do conteúdo de cada índice. O Windows abriu os índices do WSL2, e WSL1 e WSL2 abriram os índices do Windows. As consultas com armazenamento em disco coincidiram com as consultas das capturas originais para árvore de chamadas, espera de scheduler e agrupamentos de I/O. O índice ETW V1 do Hantek, gerado no Windows, também reproduziu o relatório USB no WSL1 e no WSL2.

O teste `integration.portable_usb_index` reproduz offline o índice do fixture USB. No Windows, execute `etl2md_make_etl.exe smoke-usb.etl --usb` e depois `etl2md.exe index smoke-usb.etl --out smoke-usb.etli`. Aponte `ETL2MD_PORTABLE_USB_TEST_INDEX` para esse arquivo ao configurar o build de destino.

```sh
cmake -S . -B build/portable -DETL2MD_PORTABLE_USB_TEST_INDEX=/caminho/smoke-usb.etli
cmake --build build/portable
ctest --test-dir build/portable -R integration.portable_usb_index --output-on-failure
```

O teste mantém somente o ETLI no diretório temporário. Ele confere a equivalência entre CLI e MCP, abre a evidência USB, executa o atalho inclusivo para achados e compara a cadência da mesma captura com armazenamento em disco e em memória. Também pode ser executado como `python tests/package_smoke.py ETL2MD INDEX --etli`.

O mesmo índice do fixture, produzido pelo executável do ZIP Release, passou no Windows, WSL1 e WSL2. Os três produziram o mesmo relatório de quatro conclusões USB, após normalizar as quebras de linha. No índice da captura real do Hantek, os dois ambientes WSL recuperaram ainda os dois pares a partir de **100 ms** e seguiram o atalho inclusivo com o limiar exato de **213,1952 ms**.

Para verificar também a escrita do índice perf entre máquinas, coloque as capturas `*.perf.data` em um diretório. Gere as referências no primeiro sistema e configure o teste no segundo com o mesmo diretório.

```sh
python tests/perf_index_portability.py /caminho/etl2md /caminho/corpus --write-reference
cmake -S . -B build/portable -DETL2MD_PORTABLE_PERF_TEST_CORPUS=/caminho/corpus
cmake --build build/portable
ctest --test-dir build/portable -R integration.portable_perf_index --output-on-failure
```

`integration.portable_perf_index` regenera cada ETLI em um diretório temporário e o compara byte a byte com a referência. Também confere os relatórios de eventos e métricas ao consultar a fonte, o índice sozinho e o índice verificado contra a fonte. Windows, WSL1 e WSL2 reproduziram os seis índices do corpus de CPU, escalonamento, syscalls de arquivo, conclusões de bloco e leituras finais e temporizadas de `perf stat`. Windows e WSL2 conferiram as referências do outro sistema. Em uma cópia de teste, alterar um único byte fez a verificação falhar e mostrar os dois SHA-256.

O teste percorre as duas primeiras páginas de eventos a partir do primeiro timestamp disponível e inspeciona os eventos nas extremidades do recorte. Ele verifica que o artefato coincide com a resposta MCP, que as páginas usam o cursor retornado e que seus IDs são únicos. O modo `--write-reference` salva o Markdown normalizado e os eventos estruturados em arquivos `*.mcp.json` para comparação no host de destino. Com referências antigas, a comparação usa a captura bruta no host que executa o teste. Alterar um ID de evidência no JSON de referência fez o teste falhar mesmo com o ETLI intacto.

O replay descobre quais análises cada captura oferece e confere o Markdown da CLI, as linhas estruturadas do MCP e as inspeções sugeridas. No corpus, verificou hotspots agrupados por thread, P99 de fila pronta por CPU, P99 de escrita por FD, bytes gravados por dispositivo e deltas de `cpu-clock`. A maior janela de fila pronta retornou **4,0163 ms** em duas observações, com `E226` e `E227`. A maior diferença de contador, **356.562.800**, veio das leituras `E8` e `E13`. Alterar a soma no JSON de referência fez o teste falhar, mesmo com o ETLI intacto.

Nos dois servidores MCP, Windows e WSL2, `open_capture` rejeitou um índice de versão desconhecida com instrução de reconstrução. Em seguida, o mesmo servidor abriu um índice V7 gerado no outro sistema e reproduziu uma página de dez linhas da árvore de chamadas com o mesmo conteúdo da CLI.

Na repetição com os builds atuais, Windows, WSL1 e WSL2 geraram índices byte a byte idênticos para as mesmas quatro capturas. As consultas em disco também devolveram Markdown idêntico no `perf.data` e no índice para árvore de chamadas, fila pronta, I/O lógico por operação e conclusões de disco agrupadas por dispositivo. O replay de CPU do próprio etl2md produziu os mesmos rankings e eventos de evidência via MCP nos três ambientes, excluídos os identificadores de artefato e os cursores de sessão. No WSL1, o replay com nomes de função usou `llvm-symbolizer` 18.1.3 com `ETL2MD_LLVM_SYMBOLIZER` apontando para o executável local. O build Release e a suíte portátil passaram no WSL1, com quatro testes. No WSL2, passaram oito testes, incluindo coleta real de CPU, scheduler e I/O.

O `perf` 6.8.12 no WSL1 observado (kernel 4.4.0-19041-Microsoft) rejeitou os contadores de software e hardware testados. A tentativa de `perf record -e cpu-clock:u` gerou um arquivo de 2.696 bytes sem amostras em `perf script`. No WSL2 (kernel 6.18.58.1), `task-clock`, `context-switches` e `page-faults` produziram contagens; `cycles`, `instructions` e `cache-misses` retornaram indisponíveis. O suporte à leitura offline foi verificado de forma independente dessas sondagens.

Na revalidação com os atalhos de inspeção USB, o WSL1 passou nos **sete testes portáteis**, incluindo os índices ETW e perf e os símbolos ELF. Ao habilitar os testes de coleta, o `perf record -e cpu-clock:u` retornou código zero apesar do erro 22 de `perf_event_open`, e o `perf script` ficou vazio. O teste de CPU agora confirma a falta do contador com `perf stat` antes de marcar a coleta como indisponível. Os cinco testes de coleta foram pulados no WSL1 e executados com sucesso no WSL2, onde passaram **12 testes**. O replay USB com os mesmos ETLIs gerou os mesmos resultados nos dois ambientes, com entrada e saída tanto no filesystem Linux quanto em `/mnt/c`.

### Consultas e ações de evidência

O replay de `describe` por métrica executou as consultas sugeridas de todas as métricas anunciadas nos arquivos usados. Foram **18 ações e 12 métricas distintas no Windows**, com seis capturas comuns ao WSL2 e um ETL bruto do Hantek. No **WSL2**, foram **16 ações e 11 métricas distintas** com cinco capturas perf e o ETLI do Time Spy. Em ambos, o Markdown produzido pela ação coincidiu com a consulta equivalente da CLI e os arquivos publicados. Para RSS anônimo na captura real, a resposta JSON-RPC de descoberta passou de **3.754 bytes** no catálogo de timeline para **922 bytes** na consulta específica. A resposta menor inclui o ID do evento, os dois grupos obrigatórios e a ação de consulta.

Uma investigação executada nos servidores MCP do Windows e do WSL2 abriu uma captura real de `cpu-clock:u`, descobriu o catálogo, executou `diagnose`, identificou a thread `T3`, localizou uma faixa de 250 ms, refinou a timeline e consultou as funções do recorte. O `inspect` com `include_event` retornou a mesma amostra `E264`, a pilha `S7`, o Build ID do ELF e a função `heavy(unsigned long)` em `tests/perf_workload.cpp:14` nos dois servidores. A comparação com uma segunda execução do mesmo binário retornou 561 → 559 amostras em `heavy` e 134 → 136 em `light`, contagens confirmadas por `perf script` nas duas fontes.

Em outra coleta `cpu-clock:u` a 499 Hz, com `--buildid-mmap` e DWARF no ELF, o atalho de `cpu.functions` selecionou `heavy` pela instância do módulo e pelo RVA da função. O ranking `source_line` atribuiu **442 amostras à linha 18** e **118 à linha 17** de `tests/perf_workload.cpp`, cobrindo as **560 amostras** da função. O `perf script -F ip,sym,srcline` confirmou as duas contagens. A página custou **445 tokens** de Markdown em `o200k_base`, e `inspect` confirmou o arquivo e a linha de cada evento de evidência. A CLI e o MCP via JSON-RPC coincidiram no Windows e no WSL2, tanto no `perf.data` quanto no ETLI reaberto.

Cada sessão enviou 3.240 bytes em 17 mensagens, incluindo a notificação inicial. No Windows foram recebidos 35.785 bytes. O Markdown ocupou 3.665 tokens e os objetos estruturados 2.902 tokens em `o200k_base`. No WSL2 foram recebidos 35.759 bytes, com 3.652 tokens de Markdown e 2.889 estruturados. Nesta execução, a soma das latências de transporte e servidor foi de 250 ms no Windows e 2.887 ms no WSL2, incluindo abertura e resolução local de símbolos. A verificação executou as ações de evidência de ambos os lados da comparação e conferiu o Markdown publicado.

Em duas capturas reais do WSL2 com syscalls de gravação e amostras de CPU, um cliente MCP executou as ações `file.io` → `cpu.hotspots` → `inspect` e conferiu o relatório de CPU com a CLI. A captura com `cpu-clock:u` e `page-faults` usou grupos por métrica. Nos dois arquivos, um recorte adicional de 1 ns verificou que a ação preservava os limites da janela. Uma timeline agrupada por evento retornou um `inspect` executável para a evidência do grupo.

Em uma nova visualização de sete segundos com a instância Qt Quick já aberta, o xperf confirmou as 1.804 transferências pareadas e as duas maiores durações, de 213,209 e 213,008 ms, com tolerância de 1 µs. A projeção `count,p99,known_durations` reduziu a saída da CLI de 1.514 para 1.245 bytes. As duas páginas do MCP reproduziram a ordem, as métricas e as evidências da CLI. Os arquivos publicados coincidiram byte a byte com o Markdown do MCP.

O catálogo de `describe` foi conferido na visualização USB do Hantek e na captura de bloco Linux. Na USB, os campos de duração, bytes e status estavam presentes nas 1.830 transferências. A contagem de durações coincidiu com os pares reconstruídos pelo xperf. No bloco Linux, 46 de 54 operações tinham bytes observados e todas tinham status. A duração teve cobertura zero e ficou fora dos campos de ordenação anunciados para essa view. A saída Markdown da CLI coincidiu com a página MCP nas duas capturas.

O SDK oficial abriu `SimpleAllocator-dotnet6.etl` com o PDB local e localizou `SimpleAllocator.exe` nas instâncias de processo. O hotspot bruto do processo apontou o TID 45728. Entre **400 e 581,6 ms**, o ranking dessa thread selecionou **183 amostras**, com pilha em **181** e função resolvida em **64**. O maior grupo foi o RVA `0x15ae58` do CoreCLR, com **43 amostras** e sem nome verificado pelo etl2md. A maior função resolvida no recorte, `memset_repmovs`, teve **38 amostras**.

O ranking de `memset_repmovs` escolheu `E119801`, que tem a pilha `S570`. A CLI e o MCP produziram a mesma inspeção desse evento, com o caminho de artefato acrescentado na resposta MCP. A inspeção da pilha paginou dentro do orçamento aproximado de `max_tokens`. Em um segundo recorte, de **550 a 561 ms**, os **11 eventos** de quatro páginas coincidiram em ordem com a exportação, sem duplicatas. O cliente conferiu os arquivos publicados com as respostas.

Na versão que convertia `max_tokens` em quatro bytes por token, uma página de pilha solicitada com `max_tokens=350` ocupou **1.347 bytes** e **581 tokens** em `o200k_base`. A versão atual estima os tokens nas linhas efetivamente retornadas. Veja a comparação entre os dois métodos em [polimento e otimização](polishing-and-optimization.md).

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

Na tabela **CPU Usage (Precise) → Thread Delays** do PowerPoint, o WPA Exporter e o etl2md devolveram os mesmos **12 intervalos positivos de fila pronta** do TID 11780 entre 5,65 e 6,40 s. Os timestamps de entrada na fila e na CPU, a duração e a CPU coincidiram ao nanossegundo. Os valores comuns deram P50 de **9,796 µs** e P95, P99 e máximo de **782,784 µs**. O teste compara linhas individuais e aplica a janela semiaberta ao switch-in dos dois lados.

Na gravação do Hantek, entre **6,50 e 6,60 s** para o TID 1208, o WPA retornou **13** pares positivos e o etl2md retornou **10**. Os dez pares comuns coincidiram ao nanossegundo. Na resolução de 1 µs do xperf, as três linhas exclusivas do WPA, de **26,4**, **3,9** e **4,5 µs**, começam com uma troca para a thread e terminam com a thread saindo em estado `Running`, com razão `WrCalloutStack`. O etl2md exige evidência de `ReadyThread` ou saída em estado `Ready` seguida de entrada na CPU. O **P99 de 80,5 µs** coincide apesar da diferença de cobertura. O script sinaliza a divergência e grava as tuplas em `differences.csv`.

```powershell
./tests/compare_wpa_ready.ps1 -Etl2md build/github-actions-local/etl2md.exe `
  -Trace build/scheduler-fixtures/slowppt.etl -OutputDirectory build/wpa-ready-ppt `
  -ThreadId 11780 -FromNs 5650000000 -ToNs 6400000000
```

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

### Ocupação observada por CPU

A timeline de `scheduler.running.ns` ranqueia por `busy_percent` e inclui `coverage_percent`. Em seis faixas de **200 ms** na CPU 0 de uma captura WSL2, a reconstrução independente pelo `perf script --ns` coincidiu em todos os valores. As três faixas líderes mediram **96,96%, 96,78% e 94,97%** de ocupação, com **100%** de cobertura. A primeira faixa cronológica mostrou **31,91%** de ocupação e **47,40%** de cobertura. No ETL do PowerPoint, o xperf conferiu quatro faixas de 200 ms na CPU 0, com diferença máxima de **0,00139 ponto percentual**. O MCP e a CLI produziram os mesmos valores no replay perf em Windows e WSL2 e no replay ETW em Windows. Ao seguir o atalho para a faixa líder, o MCP encontrou **228 intervalos** na captura perf e **82** no ETL. A fixture cobre faixa ociosa, quebra de cadeia e falta de observações. O replay local está em `build/perf-work/cpu-busy-20261204/`.

Na faixa líder, o atalho de `scheduler.busy.ns` atribuiu **173,1299 ms em 92 intervalos** ao `python3` (TID 240), de **193,9138 ms** ocupados na CPU 0. O `perf script` reproduziu os três totais por TID e o MCP abriu o maior intervalo da thread líder por **E1955/E1956**. No ETL do PowerPoint, o xperf confirmou a ordem dos cinco primeiros TIDs e os respectivos totais dentro de **10 µs**. O TID 8 liderou com **13,666432 ms** e o MCP abriu **E231813/E232392**. O script `rank-replay.py` compara o Markdown da CLI e do MCP, descontando os caminhos de artefato e os cursores, e segue a consulta de intervalos do TID líder na mesma CPU e janela.

Uma nova captura WSL2 combinou `sched_switch` e `cpu-clock` com período de 1 ms. O intervalo líder de aproximadamente **40,11 ms** foi delimitado por **E361/E402**. O MCP conferiu o TID **461** do escalonador no emissor da troca de contexto e abriu as amostras com PID de cabeçalho **21** e TID **23**. O `perf script --ns` confirmou **40 amostras** na CPU 0 e no intervalo selecionado. Com o ELF verificado, o ranking deu **35 amostras em `heavy` e cinco em `light`**. `inspect E362` resolveu `heavy` em `tests/perf_workload.cpp:18`. As respostas coincidiram no Windows e no WSL2. A fixture verifica que o atalho exclui amostras no timestamp ambíguo de entrada e amostras de outro PID com o mesmo TID.

O replay perf no WSL2 usou **seis chamadas MCP e 5.100 bytes de Markdown** da abertura à inspeção. Na leitura do ETL bruto da gravação física do Hantek, o mesmo caminho abriu **uma amostra** da thread **4004** na CPU **11**, dentro do intervalo **E334609/E334686**. O xperf confirmou o recorte. A ação retornou o endereço amostrado **0xfffff80120405874** no evento **E334669**. A captura perf, os resultados e o replay estão em `build/perf-work/scheduler-hotspot-20261204/`.

Em uma consulta adicional sugerida pelo ranking agrupado por símbolo, as **35 amostras de `heavy`** se dividiram entre as linhas **18 (30)** e **17 (5)** de `tests/perf_workload.cpp`. A consulta manteve CPU, janela, PID, TID e evento perf do hotspot e acrescentou módulo e RVA da função. O `line-replay.py` extraiu os endereços do `perf script`, aplicou o mapeamento observado no `perf report -D` e conferiu as contagens com uma chamada independente ao `llvm-symbolizer`. A CLI e o MCP retornaram o mesmo ranking no Windows e no WSL2. A fixture de símbolos AArch64 também cobre a passagem do ranking por período ao ranking de linhas, incluindo o denominador da participação.

### Fila pronta e tempo bloqueado

Em uma captura real do WSL2, `scheduler.blocked` reportou 35 pares de saída em espera e wakeup. Uma reconstrução independente a partir de `perf script --ns` conferiu início, fim, duração, TID, CPU de saída e ordem das 35 linhas. O maior intervalo foi de 1.408,139 ms para `migration/2` (TID 27), entre os eventos `E101` e `E252`. O `perf sched timehist --state --wakeups` confirmou as duas bordas na resolução exibida. Windows e WSL2 reproduziram a consulta reaberta do índice ETLI. O MCP abriu os dois eventos de evidência e confirmou seus timestamps. A fixture de regressão inclui um wakeup após a última troca observada, seleção na borda da janela e paginação por duração.

Na mesma captura, `perf script --ns` confirmou **110 wakeups e 15 migrações** nas novas views. As linhas coincidiram em timestamp, tipo, TID afetado, TID e CPU emissores e CPUs de origem e destino quando registradas. Em `E421`, o emissor estava na CPU 10 e a migração foi da CPU 11 para a CPU 2. A CLI reproduziu os relatórios pelo índice ETLI e os servidores MCP do Windows e WSL2 devolveram o mesmo Markdown e abriram as mesmas evidências.

Em outra captura WSL2, duas threads Python alternaram a afinidade entre as CPUs 3 e 4. Com `group_by: ["tid"]`, o ranking retornou **80 migrações** para o TID 365, **24** para o 366 e **2** para a thread que coletou a captura. Agrupar também por `from_cpu` e `to_cpu` mostrou **40 e 12** migrações, respectivamente, por sentido nas duas threads do ensaio. O `perf script` confirmou todos os grupos e associou os TIDs aos nomes gravados pelas threads. No Windows e no WSL2, CLI e MCP coincidiram no `perf.data` e no ETLI. O ranking por TID usou **294 tokens** de Markdown, e a expansão por rota usou **453**, excluindo o caminho do artefato. Captura, carga e replay estão em `build/perf-work/migration-rank/`.

O replay por JSON-RPC direto restringiu a origem à CPU 3 e pediu uma linha do ranking por rota. O MCP apontou o TID 365, da CPU 3 para a 4, e ofereceu uma consulta pronta para abrir o grupo. O detalhe selecionou as **40 migrações** da referência do `perf script` e mostrou as primeiras **10**. O replay abriu a evidência `E195` e conferiu o detalhe com a CLI no Windows e no WSL2, tanto no `perf.data` quanto no ETLI. A fixture também verifica a interseção de janelas, a preservação dos predicados originais e o filtro `target_cpu` no detalhe de wakeups.

Consultando só `share` e uma linha por página, o ranking apresentou **80**, **24** e **2** migrações por TID. O denominador permaneceu em **106** em todas as páginas, e o peso acumulado chegou a **80**, **104** e **106**. A primeira página representou **75,47%** da seleção. O rodapé apresenta a cobertura por página com duas casas decimais truncadas e conserva os pesos inteiros para conferir o cálculo. CLI e MCP coincidiram no Windows e no WSL2, no arquivo bruto e no ETLI. No replay com `count,share`, o rodapé acrescentou **50 tokens** em `o200k_base` a cada relatório. A fixture de I/O também verificou a projeção combinada, com **40 bytes conhecidos em uma das cinco operações** e **três durações** para o P99.

O `perf` 6.8.12 instalado no WSL2 anunciou `--off-cpu` e ignorou a opção por falta de `BUILD_BPF_SKEL=1`. A captura de `sched_switch` com `--call-graph fp` preservou 215 callchains. Para o `perf_workload`, 17 saídas em espera com duração verificável tiveram todos os endereços comparados na mesma ordem com `perf script --ns`. A maior espera bloqueada, de 752,642 ms, apontou para `E274`. A referência do perf identificou `futex_wait`, `std::thread::join()` e `main` na pilha. A consulta do MCP no Windows e no WSL2 retornou os mesmos 17 endereços nessa evidência após reabrir o `.etli`.

Na mesma captura, uma reconstrução independente de `perf script --ns` conferiu os pesos dos dois caminhos de `offcpu.hotspots` para o TID 587. Os 17 intervalos com pilha somaram **1.397,671 ms** fora da CPU, dos quais **1.396,230 ms** bloqueados e **1,441 ms** em fila pronta. A soma das raízes e a soma do tempo próprio dos 29 nós de `offcpu.calltree` coincidiram com o total. O maior caminho retornou `E274`, `E302` e `E303` para saída, wakeup e retorno. CLI, índice ETLI e MCP no Windows e WSL2 reproduziram os resultados. A fixture também cobre um intervalo iniciado em estado apto a executar, uma espera sem retorno observado e uma árvore cortada antes da folha.

Em um ensaio WSL2 com duas threads e um `std::mutex` conhecido, o agrupamento de `syscalls:sys_enter_futex` pelo valor de `uaddr` e por operação encontrou **8 esperas privadas** no mesmo endereço. O `perf script --ns` confirmou a ordem das oito sequências de entrada em futex, saída bloqueada, chamada do emissor e wakeup. A thread que aguardou apareceu como TID **27** no cabeçalho perf e como **350** no payload do escalonador. A inspeção de **E213** confirmou os dois IDs no mesmo `sched_switch` e resolveu `wait_on_contended_mutex` na pilha. `scheduler.wakeups` mostrou que o TID **25**, dono do mutex no programa de teste, emitiu o evento **E218**.

O MCP reproduziu **299,434 ms** bloqueados e um máximo de **60,457 ms** entre **E213/E218** em oito chamadas de ferramenta e **2.804 tokens** de Markdown (`o200k_base`). Foram conferidos os oito intervalos contra o `perf script`. Windows e WSL2 geraram ETLIs byte a byte idênticos e devolveram os mesmos resultados. A inspeção e os relatórios de escalonamento identificam quem esperou e quem emitiu o wakeup. O desenho do ensaio identificou previamente o dono do mutex. O código, a captura e o replay local estão em `build/perf-work/lock-contention-20261204/`.

O diagnóstico `futex.wait.latency.v1` encontrou **8 pares** com retorno zero e duração de pelo menos 10 ms para a thread que aguardou. O maior par durou **60,574674 ms**, entre **E212/E221**, e coincidiu com o intervalo entre entrada e retorno no `perf script`. O atalho preservou o TID do escalonador, **350**, e encontrou **60,456563 ms** efetivamente bloqueados na janela desse par. A investigação direta somou **7 chamadas e 1.970 tokens** de Markdown (`o200k_base`), incluindo abertura, os dois eventos, a consulta de escalonamento e fechamento. A fixture binária testa ambas as ordens de bytes, limiar inclusivo, retorno de erro, entradas sobrepostas, retorno de uma thread diferente, retorno depois do fim da janela e censura após perda de amostras.

A regeneração dos índices com endereços escalares entre as propriedades alterou a referência da captura de syscalls de I/O. Os seis ETLIs regenerados no Windows e no WSL2 ficaram byte a byte iguais e seus relatórios foram verificados no arquivo bruto, no índice isolado e no índice acompanhado da fonte. As referências anteriores foram preservadas em seu diretório original.

#### Triagem de uma captura perf com 2,2 milhões de amostras

Em uma captura real no WSL2, `perf script --ns` confirmou **2.200.278 amostras**, incluindo **2.200.000 entradas em `getpid`** e as duas pontas das oito esperas do ensaio de mutex. O etl2md reteve **2.200.406 cabeçalhos**, contando também metadados e outros registros. O perf informou zero perdas. Na primeira indexação, as chamadas de `getpid` ocuparam a cota de propriedades antes das esperas, deixando os argumentos de futex indisponíveis.

Com a reserva de **1 MiB dentro da cota de propriedades**, o MCP recuperou as **8 esperas**. A maior mediu **60,536767 ms** entre **E1100249/E1100258**. O atalho de escalonamento confirmou **60,468161 ms** bloqueados nessa janela. Os índices de **184.857.570 bytes** gerados no Windows e no WSL2 ficaram byte a byte iguais. Uma indexação em disco no WSL2 levou **2,28 s** e teve pico de **215.076 KiB** de memória residente. A cota ainda limitou as propriedades de **2.132.516** registros. Os cabeçalhos conservaram a contagem e os argumentos de futex sustentaram o diagnóstico.

No Windows, o replay com o índice em disco usou **7 chamadas e 2.028 tokens de Markdown** em `o200k_base`. A abertura levou **856 ms** e o diagnóstico com TID levou **10,5 ms** nesta execução. O replay conferiu as durações com o `perf script`, seguiu a ação de `findings`, abriu os dois eventos e confirmou o bloqueio sem exportar o conjunto de eventos. Os resultados estruturados coincidiram no Windows e no WSL2. A captura, a carga e os relatórios estão em `build/perf-work/large-perf-triage-20261204/`.

Com `futex.wait.ns`, o MCP ranqueou por P99 as **quatro faixas de 100 ms** com esperas do mutex na mesma captura. A faixa de **8,1 a 8,2 s** reuniu **duas esperas**, com **P50 de 25,445 ms** e **P99 de 60,537 ms**. O `perf script` confirmou os oito valores e os percentis por faixa. A ação de `findings` preservou os filtros, usou o P99 como limiar inclusivo e abriu **E1100249/E1100258**. O critério temporal usou a entrada no bucket, incluindo o retorno depois do final da faixa. O replay completo, da abertura ao fechamento, somou **6 chamadas e 1.270 tokens** de Markdown. O relatório da timeline e a primeira página de achados usaram **1.009 tokens** desse total.

O snapshot agora indexa as entradas e retornos de futex e os eventos de criação e saída que interrompem o pareamento. O índice é reconstruído em ordem temporal ao abrir a captura e reutiliza o armazenamento em disco quando solicitado. O formato ETLI permanece o mesmo. A fixture verifica que uma saída de thread registrada fora de ordem impede o pareamento também após reabrir o ETLI.

No ETLI de **2.200.406 cabeçalhos**, duas sessões MCP por build abriram a captura do disco e repetiram 30 consultas por view, com o cache do SO aquecido. O benchmark exigiu equivalência do Markdown e dos resultados estruturados em todas as respostas, descontando apenas o caminho do artefato e o cursor.

| Plataforma | Timeline P50 (ms) | Timeline P95 (ms) | Findings P50 (ms) | Findings P95 (ms) |
|---|---:|---:|---:|---:|
| Windows | 10,31 → 3,34 | 11,81 → 4,20 | 10,03 → 3,22 | 11,71 → 3,86 |
| WSL2 | 7,90 → 0,62 | 10,11 → 0,82 | 8,01 → 0,60 | 9,82 → 0,88 |

Nas duas aberturas medidas por build, a mediana passou de **773 para 793 ms** no Windows e de **3.184 para 2.982 ms** no WSL2, lendo o ETLI no sistema de arquivos do Windows. Para repetir o ensaio, execute `python benchmarks/futex_queries.py ANTES DEPOIS CAPTURA.etli --pid 18 --tid 20` com o corpus acima. Os resultados brutos das duas plataformas estão em `build/perf-work/futex-index-benchmark-20261204/`.

Na captura perf pequena da comparação de mutex, com os mesmos oito pares e sem os 2,2 milhões de eventos de fundo, as medianas no WSL2 ficaram abaixo de **0,7 ms** para as duas views e os dois builds. As respostas também coincidiram nessa leitura direta de `perf.data`.

#### Comparação de esperas de futex entre execuções

Duas novas capturas WSL2 executaram o mesmo binário na CPU 0 com oito disputas pelo mesmo mutex em cada execução. A variante reduziu à metade as pausas programadas enquanto a thread dona segurava o mutex. A consulta usou o PID de cada execução e janelas independentes que cobriram as oito esperas. O P99 foi de **60,407051 para 30,363734 ms**, uma redução de **30,043317 ms (49,735%)**. Com oito pares por lado, o P99 correspondeu ao maior valor observado. O `perf script --ns` confirmou as contagens, a ausência de perdas foi registrada pelo perf e o cálculo independente reproduziu o percentil em nanossegundos. A CLI e o MCP coincidiram em Windows e WSL2, com as evidências **E587/E590** e **E242/E245** abertas pelo MCP. A fixture verifica também a indisponibilidade do delta com uma captura censurada. As capturas e o replay local estão em `build/perf-work/futex-compare-20261204/`.

Uma repetição incluiu `sched_switch`, `sched_wakeup` e pilhas por frame pointer. O `compare` deu P99 de **60,5155 para 31,0394 ms**. Em cada lado, o atalho abriu um intervalo no TID do escalonador (**243** e **249**), com **60,4486 e 30,9513 ms** de bloqueio. Em Windows e WSL2, seguindo os IDs **E222** e **E160**, o MCP resolveu a pilha até `wait_on_contended_mutex` em `workload.cpp:28` com o ELF de Build ID correspondente. A fixture mista confirma a seleção quando o TID do cabeçalho difere do TID do escalonador e quando falta evidência de bloqueio em um dos lados. O material está em `build/perf-work/futex-scheduler-followup-20261204/`.

Uma segunda coleta usou `--buildid-mmap --call-graph fp` e registrou **754,079 ms de bloqueio** no maior caminho do workload. O `llvm-symbolizer` direto e os relatórios do Windows e do WSL2 localizaram o endereço de retorno em `main`, `tests/perf_workload.cpp:57`. O MCP também mostrou a origem inline em `ostream:173`. Os pesos coincidiram com símbolos habilitados e desabilitados. A primeira captura, que tinha mapeamento do executável mas carecia de Build ID, continuou exibindo endereços e offsets com o motivo da resolução indisponível. A fixture AArch64 distinguiu a função externa da origem inline e conferiu a rejeição após alterar o Build ID do ELF local.

Com buckets de 100 ms para o TID 587, uma reconstrução a partir de `perf script` confirmou as contagens, somas e P99 em oito faixas observadas de cada métrica de timeline. O maior pico foi de **752,642 ms bloqueado** e **752,740 ms fora da CPU**, na faixa final da captura a partir de 1,5 s. A timeline off-CPU exibiu uma ocorrência adicional cuja saída estava ausente. Windows e WSL2 voltaram da faixa ao ranking de detalhes pelo MCP e inspecionaram `E274`, `E302` e, para o tempo off-CPU, `E303`.

A timeline off-CPU também foi executada sobre uma captura perf sem pilhas. No ETL `slowppt`, o limite anterior permitia consultar 37.449 pares de bloqueio. O índice do scheduler passou a conservar os **88.148 pares verificados**, incluindo **20.598 pares a partir de 15 s**, depois de atingido o limite anterior. A captura reteve 89.059 de 89.059 wakeups e 177.912 de 177.912 trocas. O xperf confirmou as duas bordas e as CPUs dos seis pares do TID 11780 entre 5,65 e 6,40 s. O teste conferiu a consulta ao ETL bruto e ao índice reaberto com armazenamento em disco.

Uma captura perf com três workers concorrendo por uma CPU registrou três saídas `R+`. O `perf script --ns` confirmou as bordas de saída e de retorno dos três intervalos em `scheduler.ready`. O maior intervalo, de **70,3 µs** para o TID 11, entrou integralmente em fila pronta em `offcpu.hotspots`, com zero nanossegundos bloqueados. A consulta reaberta pelo índice coincidiu no Windows e no WSL2, e o MCP inspecionou `E3455` e `E3456`. As fixtures cobrem duas máscaras, expressões inválidas e limites aritméticos.

`scheduler.ready` liga um `ReadyThread` clássico v2 à próxima troca que coloca a thread em execução. Quando a thread sai em estado `Ready` e segue até a próxima entrada sem notificação, a troca de saída fornece o início do intervalo. A view usa o estado `Ready` (1) para esse caso. O tempo bloqueado aparece quando o último `CSwitch` de saída mostrou a thread em estado `Waiting` antes de um `ReadyThread`. A linha indica a fonte, os IDs de evidência e o código da razão de espera quando disponível. [Layout e flags de ReadyThread](https://learn.microsoft.com/en-us/windows/win32/etw/readythread) · [Estados de CSwitch](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch)

A janela seleciona trocas de entrada em `[from_ns, to_ns)`. As durações usam os timestamps originais, inclusive quando a espera começou antes da janela. Notificações repetidas antes de uma troca, registros sem entrada correspondente e cadeias interrompidas aparecem na cobertura como ambíguos ou censurados. A view ignora notificações com flags de memória ou pilha ainda em swap. O resumo usa apenas os pares completos da seleção e calcula total, máximo, p50, p95 e p99 por posto mais próximo, independentemente da página atual.

Em uma coleta no WSL2, dois workers de CPU compartilharam um núcleo com uma thread que dormia por 1 ms entre iterações. A timeline por CPU destacou a faixa de **700 a 800 ms** para o TID 299. Foram **64** esperas na fila pronta e P99 de **9,1314 ms**, confirmado pela reconstrução de `sched_wakeup` e `sched_switch` a partir do `perf script --ns`. O MCP usou **390 tokens** para o ranking e **576 tokens** para o detalhe das três maiores esperas. A inspeção de `E1278` e `E1280` confirmou um wakeup anterior à faixa e um switch-in dentro dela. O detalhe ordenado por duração coincidiu com as CLIs Windows e WSL2.

O mesmo percurso no ETLI de gravação do Hantek abriu o par `E782890` e `E782911` da thread `T3089` na faixa de **6,5 a 6,6 s**. A espera de **80,5 µs** na CPU 11 apareceu no ranking e no detalhe. Essa medida corresponde à captura anterior de gravação e à hora da entrada em execução do par.

No ETL do PowerPoint, o leitor reteve **89.059** notificações de fila pronta, com **354** censuradas ou ambíguas, e fechou **143** intervalos iniciados por `CSwitch Ready`. Para o TID 11780 entre **5,65 e 6,40 s**, as **12** entradas em execução têm evidência de fila pronta. Seis intervalos começam com `ReadyThread` e somam **163,740 µs**. Os outros seis começam com `CSwitch Ready` e somam **904,540 µs**. O conjunto soma **1.068,280 µs**, com **p50 de 9,796 µs** e **p95 de 782,784 µs**. O teste confere a fonte de cada linha, os timestamps e os intervalos bloqueados com o CSV do xperf e compara a releitura do índice com o ETL bruto.

O SDK oficial do MCP devolveu o mesmo conteúdo da CLI a partir do ETL bruto e do índice. Os dois eventos da primeira linha com origem `CSwitch Ready` também puderam ser inspecionados pelo MCP. Em Release, 31 consultas por origem, após três aquecimentos, tiveram mediana de **3,35 ms** com o ETL bruto e **3,28 ms** com o índice aberto. O p95 foi de **3,67 ms** e **3,80 ms**, respectivamente. A medição inclui o transporte stdio e a escrita do Markdown e começa com a captura já aberta.

```powershell
.\build\bench\etl2md.exe query .\build\scheduler-fixtures\slowppt.etl --view scheduler.ready --tid 11780 --from-ns 5650000000 --to-ns 6400000000
```

## I/O de disco

A comparação por dispositivo foi conferida em dois ETLs do corpus PerfView, ambos com disco 0. O xperf confirmou **286.720 bytes em 21 gravações** e **26.415.616 bytes em 513 gravações**. Os P99 do etl2md foram **62,2763 ms** e **27,0859 ms**, com diferença de até **0,7 µs** em relação aos pares reconstruídos do CSV. A CLI e o MCP devolveram o mesmo relatório. As ações MCP abriram a seleção de cada disco e os eventos de evidência. As capturas correspondem a workloads distintos.

Na captura Linux `block.perf.data`, a comparação selecionou o dispositivo `8:48` (`8388656`) e gravações com sucesso nos dois lados. Dividindo a captura em **203,5853 ms**, o `perf script` confirmou **655.360 bytes em oito conclusões** antes do corte e **569.344 bytes em oito conclusões** depois. A CLI e o MCP preservaram os limites e o status dos dois lados. A fixture com dois dispositivos verifica também a exclusão de conclusões de outros dispositivos.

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

### Ranking de latência de disco por janela

`disk.read.ns`, `disk.write.ns` e `disk.flush.ns` ficam disponíveis quando há ao menos um par temporizado da operação. A conclusão determina a janela e a CPU. `count` inclui conclusões sem início e `observed` é o denominador dos percentis. O ETL de PowerPoint e a fixture `block_rq_complete` do perf, que só trazem conclusões, continuam oferecendo volume e contagem.

- Na captura do PerfView, o P99 mais alto de gravação em janelas de 20 ms foi **46,34 ms**, no disco 0 entre 13.720 e 13.740 ms. O xperf confirmou as dez operações pareadas e P50, P95, P99 e máximo dentro de 1 µs. A CLI e o MCP via JSON-RPC coincidiram no ETL e no ETLI. O MCP abriu as dez gravações da janela com `disk_device=0` e `disk_operation=write`, e inspecionou `E169524` e `E178966`.
- No ETLI de sistema do Hantek, o primeiro de 259 grupos de 100 ms ficou entre **18.600 e 18.700 ms**, no disco 0. O xperf confirmou **44 gravações pareadas**, P50 de **0,379 ms**, P95 de **20,887 ms** e P99 de **40,161 ms**, dentro de 1 µs do ranking. A consulta `disk.io` atribuiu a maior gravação, de **1 MiB**, ao PID 4 (System) e registrou `E2186373` e `E2190421`. No CSV do xperf, a conclusão com o mesmo disco, CPU, TID, tamanho e timestamp resolvia para o arquivo temporário `WPR System Collector.etl` da própria coleta.

### Triagem do caminho de gravação do Hantek

| Recorte no MCP | Janela priorizada | P99 | Operação que sustentou o ranking |
|---|---:|---:|---|
| `disk.write.ns` global, por disco | 18.600–18.700 ms | 40,161 ms | 1 MiB do coletor ETL do WPR, `E2186373` e `E2190421` |
| `disk.write.ns` por disco, processo `P250` | 9.800–9.900 ms | 1,613 ms | 4 KiB do journal NTFS (`$LogFile`), `E1171932` e `E1172020` |
| `file.write.ns`, processo `P250` e caminho `physical_part` | 11.500–11.600 ms | 1,283 ms | Requisição lógica para `physical_part0002.lsrec`, `E1372222` e `E1372387` |

O xperf também identificou 14 gravações físicas pareadas nos quatro segmentos `.lsrec`, somando 67.584 B, com máximo de 0,885 ms entre início e conclusão. Os dois volumes descrevem camadas diferentes. O ranking das escritas lógicas aponta para a thread `T3089` e a escrita do segundo segmento. O ranking das sincronizações de arquivo, medido abaixo, prioriza o fechamento do primeiro segmento.

Os três rankings e os três detalhes sugeridos pelo MCP somaram **3.140 tokens** de Markdown com `o200k_base`. A listagem das **1.798 gravações físicas** ocupou **93.064 tokens** em quatro páginas, com IDs de conclusão únicos. A comparação mede duas estratégias de leitura para essa investigação, incluindo o recorte lógico na estratégia compacta. O teste opcional `integration.disk_xperf` também compara o ranking da CLI no ETL e no ETLI e verifica contagens, percentis e evidências com o CSV do xperf.

## I/O de arquivos

No replay do segmento físico `physical_part0001.lsrec`, o filtro `file_status=success` selecionou **21 transferências e 27.776 bytes** tanto no ETLI do Hantek quanto no `perf.data` de um workload que repetiu os tamanhos no descritor 3. O filtro `failed` encontrou **três pedidos ETW** e **nenhuma syscall Linux** nesse descritor. O filtro `unknown` não encontrou operações entre os pedidos atribuídos ao caminho e ao descritor especificados. As referências foram os códigos de conclusão do xperf e os retornos de `write` do `perf script`. CLI e MCP devolveram o mesmo Markdown, e as ações `file.io` de cada lado preservaram status, instância, caminho ou descritor e janela.

`file.io` decodifica pedidos clássicos FileIo v2/v3 de leitura, gravação e sincronização. Use `--operation sync` para filtrar Flush e `file.sync.ns` para ranquear suas durações por janela. A janela em `[from_ns, to_ns)` e o filtro de CPU usam o início do pedido. A duração e o `NTSTATUS` vêm de uma conclusão `OperationEnd` pareada pelo IRP. O campo `Transferred bytes` usa `ExtraInfo` quando `NTSTATUS` é zero e o valor cabe no tamanho solicitado. As linhas permanecem disponíveis com `N/A` para transferência ou duração quando falta evidência. Sincronizações têm duração e status quando pareadas, com `N/A` nas duas colunas de bytes. Recrie índices ETLI antigos a partir do ETL para consultar as sincronizações. [FileIo_SimpleOp](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-simpleop) · [FileIo_ReadWrite](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite) · [FileIo_OpEnd](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)

Para atribuir um caminho, a view procura uma observação anterior com a chave do arquivo ou o caminho de uma abertura bem-sucedida do objeto. Fechamento, exclusão e renomeação limitam o reaproveitamento desses nomes. O campo `Path evidence` identifica o evento que forneceu o caminho. O filtro de texto ignora maiúsculas e minúsculas ASCII e conta os caminhos desconhecidos como consultas indecidíveis. [FileIo_Name](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-name)

- Na captura pública do Explorer, SHA-256 `8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5`, o xperf confirmou **229.840 pedidos** e **229.839 conclusões pareadas**, incluindo sete sincronizações. O limite de caminhos deixou **147.346 registros de nome sem texto retido**, em uma captura com muitos registros de rundown no fim. [ETL público do Explorer](https://github.com/randomascii/blogstuff/blob/main/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl)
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

### Sincronização dos segmentos no Hantek

Na captura de gravação física, o filtro `process=P250` e `path=physical_part` encontrou quatro pedidos `FileIoFlush` com conclusão bem-sucedida. O xperf confirmou o caminho e os dois timestamps de cada par. Os relatórios mantiveram a escrita lógica e a sincronização como operações distintas.

| Segmento | Sincronização | Início e conclusão |
|---|---:|---|
| `physical_part0001.lsrec` | 23,5015 ms | `E787705` e `E789841` |
| `physical_part0002.lsrec` | 21,7612 ms | `E1372219` e `E1375161` |
| `physical_part0003.lsrec` | 17,8816 ms | `E1963430` e `E1965451` |
| `physical_part0004.lsrec` | 14,2721 ms | `E2507910` e `E2509280` |

A janela de 6,5 a 6,6 s ficou em primeiro lugar no ranking de `file.sync.ns`, com um par observado. A CLI e o MCP em JSON-RPC produziram o mesmo ranking no ETL e no ETLI recriado. A consulta sugerida pelo MCP preservou processo, caminho e janela, selecionou `operation: "sync"` e abriu os dois eventos do primeiro segmento. A sincronização do primeiro segmento durou aproximadamente 18 vezes a maior escrita lógica da captura, de 1,283 ms. O fechamento com sincronização é o primeiro ponto a investigar no gravador. Com `group_by: ["path"]`, a sugestão do MCP recuperou uma única sincronização do primeiro arquivo e refinou a mesma janela para 10 ms com `path_exact`. A consulta de detalhe coincidiu com `--path-exact` na CLI.

Após decodificar o layout `CSwitch` v4 de 24 bytes e recriar o ETLI, a janela exata da sincronização passou a conter três bloqueios, três esperas na fila pronta e quatro intervalos de CPU de `T3089`. O xperf confirmou os limites de cada intervalo dentro de 1 µs. A soma fecha os 23,5015 ms da sincronização. [PerfView e layout CSwitch](https://raw.githubusercontent.com/microsoft/perfview/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs)

| Estado de T3089 | Tempo durante a sincronização |
|---|---:|
| Bloqueada | 21,8023 ms |
| Pronta para executar | 0,0737 ms |
| Escalonada na CPU | 1,6255 ms |

O maior bloqueio foi **21,2952 ms**, de `E787993` a `E789826`. O detalhe `file.io` sugeriu pelo MCP `scheduler.blocked` com a mesma thread e o intervalo exato do pedido. A consulta devolveu os mesmos três pares do ETL e do ETLI na CLI. A consulta de CPU do etl2md devolveu uma amostra sem pilha (`E787839`). A retenção cobre parte da captura, com 190.650 de 604.773 `CSwitch` preservados no índice.

Uma nova consulta partiu do maior bloqueio e seguiu o retorno da mesma thread (`E789830`), **37,3 µs** após o wakeup. O StackWalk `E789832` tem **76 frames**. Com limite de 64, o MCP e a CLI retornaram os mesmos **64 endereços**, confirmados pelo xperf, e marcaram a omissão dos frames restantes. Os módulos da pilha no retorno incluem `CLASSPNP.SYS`, `disk.sys` e `Ntfs.sys`. O xperf observou o `CSwitch` de saída `E787993` sem pilha correspondente. Os relatórios estão em `build/perf-work/hantek-switch-stack/`.

#### Atribuição ao código no início do flush

O dump do ETL bruto com `xperf -a dumper -stacktimeshifting` associou a pilha a cada `FileIoFlush`, pelo timestamp e TID do início da operação. Para o primeiro segmento, a pilha tem 24 frames a partir de `E787705`. O dump do `CSwitch` do bloqueio mais longo (`E787993`) não continha uma pilha para essa troca. [Opções do dumper do xperf](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/dumper)

O módulo `M11671` do processo `P250` tinha base `0x7ff7d9060000`, tamanho de imagem `0x11b000`, timestamp PE `0x6b0acf4d` e checksum `0x19f91c`. O executável local `librescope_acqd.exe` coincidiu nesses três campos de identidade. Seu SHA-256 foi `d45437549fcd3614699dd1ce38fd6976f858d2d7c62fa62a886d5ea3aebee471`. Para cada frame do aplicativo, subtraímos a base observada e adicionamos a base preferencial do PE, `0x140000000`. A tabela de símbolos e as instruções no endereço de retorno confirmaram a cadeia.

| Segmentos | Caminho do LibreScope, do chamador para o chamado |
|---|---|
| 1 a 3 | `RecordingQueue::consume` → `RotatingCaptureWriter::write_batch` → `RotatingCaptureWriter::close_current_segment` → `CaptureWriter::close` → `_commit` |
| 4 | `RotatingCaptureWriter::close` → `RotatingCaptureWriter::close_current_segment` → `CaptureWriter::close` → `_commit` |

O RVA `0x23a67` é o primeiro retorno do LibreScope nas quatro pilhas e cai imediatamente após a chamada importada a `_commit`. O RVA `0x82987` confirma a rotação dentro de `write_batch` nos três primeiros arquivos. O RVA `0x82b6a` confirma o fechamento final no quarto. Isso localiza a espera medida no caminho síncrono de rotação da fila de gravação. A captura não mede o impacto dessa espera na aquisição USB.

```powershell
$xperf = 'C:\Program Files (x86)\Windows Kits\10\Windows Performance Toolkit\xperf.exe'
$trace = 'build/hantek-physical-20261203-121327/system.etl'
& $xperf -i $trace -o first-flush.csv -a dumper -range 6553901 6553905 -stacktimeshifting
```

O `inspect --request-stack true` e a opção MCP `request_stack: true` releem o ETL original para buscar a pilha inline de um pedido `FileIo`. A junção verifica o evento original e usa timestamp bruto, TID e CPU. A consulta usa espaço limitado ao redor do timestamp escolhido e identifica o evento StackWalk, o módulo e o RVA de cada frame. A abertura pode usar o ETLI associado. Os 24 frames de cada um dos quatro flushes do Hantek coincidiram na ordem e nos endereços com o xperf. A CLI e o MCP coincidiram no ETL bruto e com o ETLI associado. Em uma sessão com a captura aberta, as quatro inspeções levaram de 325 a 337 ms cada. Consultas que dependem de referências de pilha em cache ainda exigem o leitor de referência.

Com o executável MinGW original no diretório de símbolos, `inspect` verifica tamanho da imagem, timestamp e checksum antes de ler a tabela COFF. Para um frame chamador, consulta o byte anterior ao endereço de retorno e exige que o início do símbolo coincida com um intervalo da tabela de funções x64. O relatório conserva o endereço e o RVA originais. Esse caminho fornece nomes de funções da imagem PE. Nos quatro flushes do Hantek, o MCP nomeou os **20 frames do LibreScope**, com saída igual à CLI no primeiro flush. O `llvm-symbolizer` corroborou as funções do LibreScope. Num frame do runtime, ele retornou o rótulo `.l_start`, que o `objdump` situou dentro de `mainCRTStartup`, a função indicada pela tabela x64. A consulta preservou os RVAs sem nomes ao receber um PE com checksum divergente ou uma tabela COFF fora do arquivo. [Formato PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

#### Investigação encadeada pelo MCP

Com o ETL aberto e os símbolos locais configurados, o cliente ranqueou os quatro segmentos por `file.sync.ns` e executou sucessivamente os argumentos de `structuredContent.followups`. O detalhe recuperou uma sincronização de `physical_part0001.lsrec`. A ação `request_stack` devolveu 24 frames, quatro resolvidos, e ofereceu `M11671` para conferir a identidade do executável e `E787708` para abrir o StackWalk. O atalho `scheduler.blocked` preservou a thread e a janela do pedido. Com `limit: 3`, a consulta declarou 24 frames disponíveis e três retornados. A abertura do ETLI sozinho manteve as evidências da operação e deixou de sugerir a leitura do ETL.

Os cinco relatórios usados na triagem somaram **2.823 tokens** de Markdown em `o200k_base`, sem incluir a abertura e a descoberta. O ranking consumiu 641 tokens, o detalhe 608, a pilha 795, o módulo 330 e os bloqueios 449. A investigação recuperou o caminho da rotação e o bloqueio de 21,2952 ms seguindo ações produzidas pelo MCP.

#### O que os resumos permitiram priorizar

Uma repetição lançou o executável do build local como servidor MCP stdio e usou JSON-RPC diretamente. As três primeiras consultas somaram **1.553 tokens** de Markdown em `o200k_base`. A primeira mostrou as três janelas de escrita física com maior P99. A segunda agrupou por operação os pedidos do processo do gravador com caminho contendo `.lsrec`. A terceira ranqueou as janelas de sincronização por caminho.

O agregado de arquivos colocou sincronização em primeiro lugar com **P50 de 14,272 ms e máximo de 23,502 ms em sete pares**. As 103 escritas lógicas do mesmo recorte tiveram **P50 de 0,039 ms, P99 de 1,191 ms e máximo de 1,283 ms**. As sete sincronizações deste recorte incluem caminhos além dos quatro segmentos numerados. Com sete amostras, P95 e P99 equivalem ao máximo. O relatório também marcou 70 caminhos indecidíveis e três identidades não resolvidas. A janela de 6,5 a 6,6 s apontou para o primeiro segmento com um par observado, suficiente para localizar a operação mais lenta medida.

No recorte dos segmentos numerados, um ranking de `file.write.ns` por desvio padrão foi conferido recalculando a dispersão das **100 durações de escrita** no CSV de operações exportadas. A faixa de **11 a 12 s** liderou as **21 faixas** com durações conhecidas e apresentou **443,929 µs** de desvio padrão em **oito** escritas. O MCP incluiu o denominador mesmo com apenas `stddev` na consulta.

Com uma única linha no ranking por `stddev`, a ação MCP abriu as **oito escritas** dessa faixa com os filtros de processo e caminho preservados. Os extremos voltaram como pares de eventos e os quatro `inspect` confirmaram as durações. No segundo segmento e na mesma thread `T3089`, o mínimo foi **23,5 µs para 216 bytes** (`E1372214` / `E1372217`) e o máximo foi **1,2826 ms para 14.152 bytes** (`E1372222` / `E1372387`). Ambos os pares coincidiram com o CSV de operações.

Quatro consultas de evidência sugeridas pelo MCP custaram **2.364 tokens** adicionais. O detalhe de disco atribuiu o pico global de 40,161 ms ao PID 4, e a conferência anterior com xperf identificou o arquivo do coletor WPR. O detalhe da sincronização, sua pilha e o escalonamento confirmaram a rotação síncrona do gravador e os **21,295 ms** de bloqueio de `T3089`. O caminho de rotação é o primeiro ponto de investigação para reduzir a espera dessa fila. Determinar se a espera causa perda ou atraso na aquisição USB exige correlacionar a operação com o comportamento da aquisição.

Partindo da captura inteira, `diagnose` mostrou **55,059 ms** para a primeira sincronização do ranking, com **12 ocorrências acima ou iguais a 10 ms** em **27 pares**. A ação abriu três ocorrências de `findings`, confirmou o valor e a evidência **E654628** e devolveu um cursor. A página consumiu **674 tokens** de Markdown em `o200k_base`, ante **1.646** com as 12 ocorrências. A operação da primeira linha pertencia ao PowerShell. Para investigar o gravador, o replay manteve a consulta por processo e caminho `.lsrec`, que apontou para a sincronização de **23,502 ms** do primeiro segmento.

O mesmo replay agora executa `diagnose` com `process: "P250"` e `path: ".lsrec"`. O relatório custou **370 tokens** em `o200k_base` e incluiu escrita lógica e sincronização. A primeira regra ficou abaixo do limiar e sinalizou **duas identidades não resolvidas e 67 caminhos indecidíveis**. A segunda encontrou **quatro de sete** sincronizações com pelo menos 10 ms. O atalho preservou os dois filtros e recuperou a sincronização de **23,502 ms** de `physical_part0001.lsrec`. O caminho exato desse segmento isolou **um único par**, com a mesma evidência **E789841**. A CLI e o MCP reproduziram o mesmo Markdown no Windows. A CLI do WSL2 confirmou o relatório ao reabrir o ETLI, descontados os identificadores de revisão e artefato.

Uma repetição com o executável atual consumiu **371 tokens** no diagnóstico do gravador e **1.587 tokens** nas três consultas agregadas de disco, operações e janelas de sincronização. Antes de abrir qualquer evento, elas priorizaram o primeiro segmento e a janela de **6,5 a 6,6 s**. A pilha e o escalonamento confirmaram o caminho de rotação e o bloqueio de **21,295 ms**. A operação global do PowerShell e a escrita física do coletor ficaram visíveis como operações de outros processos.

Para repetir a validação com a captura original, o índice reconstruído e o PE correspondente, execute a partir da raiz do repositório. A opção `--encoding o200k_base` requer `tiktoken` e pode ser omitida.

```powershell
python benchmarks/triage_mcp.py build/github-actions-local/etl2md.exe build build/triage-hantek C:/Users/Hantek1008c/build_gcc16_headless --encoding o200k_base hantek hantek-physical-20261203-121327/system.etl dogfood-hantek-sync-muttmy9d/system-cswitch4.etli
```

O replay segue os argumentos devolvidos pelo MCP, confere os pares de evidência, valida o Markdown publicado e escreve `measurements.json`. Uma execução completa enviou 11 mensagens e recebeu dez respostas, com **2.609 bytes enviados, 17.438 bytes recebidos, 3.999 tokens de Markdown e 1.899 ms somados de ida e volta**. Esses totais incluem a negociação, a abertura e o fechamento da captura. O cronômetro mede cada troca JSON-RPC, incluindo a publicação do servidor, e deixa fora o tempo do cliente para conferir os arquivos e contar tokens.

O diagnóstico padrão do índice mesclado custou **413 tokens de Markdown** em uma repetição pelo MCP local com armazenamento em disco. Ele destacou uma conclusão USB acima de 100 ms entre 8.776 pares e observações de volume de escrita. A regra de escrita mede vazão por faixa. O ranking de duração por operação e caminho foi necessário para localizar a sincronização do gravador. Os três agregados dirigidos custaram **1.558 tokens** e as quatro consultas de evidência acrescentaram **2.365 tokens** nessa repetição. O pico físico do coletor e a espera da rotação tiveram origens distintas.

Com a nova regra `file.sync.latency.v1`, o diagnóstico da captura de sistema destacou **12 de 27** sincronizações medidas acima ou no limiar de 10 ms. O maior pedido global, de **55,059 ms**, atingiu um arquivo de cache do PowerShell. Com os filtros do gravador e do caminho `.lsrec`, quatro dos sete pares passaram pelo limiar. O primeiro foi o flush de **23,502 ms** do segmento 1, sustentado por `E787705` e `E789841`. As ações MCP recuperaram a pilha da rotação e o bloqueio de **21,295 ms**. O diagnóstico, o ranking global de uma linha, o ranking filtrado e as consultas de pilha e bloqueio somaram **3.054 tokens** de Markdown em `o200k_base`.

Na captura real de I/O do WSL2, a regra encontrou **dois dos quatro** `fsync` no FD 3. A CLI no WSL2 e o MCP no Windows recuperaram o maior par, de **13,5691 ms**, e a posição do segundo, de **12,4454 ms**. Ambos coincidiram com as diferenças de timestamps do `perf script --ns`. A fixture verifica que uma conclusão posterior ao fim da janela ainda sustenta o pedido, que o limiar é inclusivo e que o filtro de descritor é preservado no detalhe.

O replay de `file.sync.ns` com `at_or_above_threshold:desc` e limiar de **10 ms** ofereceu `file.sync.latency.v1` diretamente. Na captura Linux, o atalho preservou o FD 3, a janela e os **dois pares** confirmados pelo `perf script`. No Hantek, preservou a instância do gravador e o filtro de texto `.lsrec`, recuperando **quatro de sete** pares. Os `inspect` confirmaram a duração de **23,5015 ms** do maior pedido entre `E787705` e `E789841`. Ao agrupar por caminho em janelas de 100 ms e desempatar pelo máximo, o atalho abriu esse mesmo pedido com o caminho exato de `physical_part0001.lsrec` na janela de **6,5 a 6,6 s**.

#### Transferências USB durante a rotação

Os ETLs de sistema e de USB da gravação física de 20 segundos foram coletados em paralelo. O `xperf -merge` colocou os pedidos de sincronização, as trocas de contexto e as transferências UCX no mesmo eixo temporal. O dump confirmou os quatro pares de sincronização no ETL mesclado, com diferença de até 1 µs frente ao etl2md. O rundown de endpoints associou os dois handles ao OUT `0x02` e ao IN `0x81`. [Opções do dumper do xperf](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/dumper)

A primeira leitura do ETL mesclado reteve os cabeçalhos UCX e atingiu a cota de propriedades antes de decodificar os pares USB. O leitor agora repete a ingestão quando um evento candidato a transferência USB esbarra nessa cota. Nessa segunda passagem, reserva até 32 MiB e no máximo metade da cota de propriedades para USB, dentro do orçamento original. A captura reindexada conservou os **8.776 pares UCX**, com zero omissões e falhas observadas, além dos quatro flushes.

`diagnose` com `usb.errors` mostrou **0 falhas em 8.776 conclusões decodificadas** no índice mesclado do Hantek. O resultado coincidiu no MCP e na CLI no Windows e no WSL2, com zero conclusões indecodificáveis e zero omissões registradas. No ETL sintético, o diagnóstico encontrou **uma falha em quatro conclusões decodificadas** e informou uma conclusão indecodificável. A ação abriu a transferência `E3`/`E4` e o detalhe permitiu agrupar as falhas por pipe. O relatório `findings` usou 280 tokens de Markdown na fixture e 258 na captura física em `o200k_base`. O teste USBPORT inclui uma conclusão com falha sem pedido pareado e uma conclusão isócrona bem-sucedida com falha de pacote. A regra conta a primeira. O detalhe `usb.io` expõe a falha de pacote.

Cada janela anterior e posterior tem a mesma duração da sincronização correspondente. A tabela mostra o maior intervalo entre conclusões consecutivas do endpoint IN `0x81`, com ambas as conclusões dentro da janela. Os timestamps e as durações das transferências de cada janela consultada no MCP coincidiram com o xperf dentro de 1 µs.

| Segmento | Duração da sincronização | Antes | Durante | Depois | Conclusões IN durante |
|---|---:|---:|---:|---:|---:|
| 1 | 23,502 ms | 0,995 ms | 9,881 ms | 14,561 ms | 7 |
| 2 | 21,761 ms | 11,252 ms | 10,899 ms | 1,980 ms | 4 |
| 3 | 17,882 ms | 14,730 ms | 12,969 ms | 1,093 ms | 4 |
| 4 | 14,272 ms | 1,522 ms | N/A | N/A | 0 |

Durante o maior bloqueio da thread gravadora, de **21,295 ms**, o ETL mesclado registrou cinco conclusões em cada endpoint e zero falhas. Os intervalos longos de conclusão também ocorreram fora dos flushes. As duas últimas conclusões USB antecederam o quarto flush, de encerramento. O gravador verificou 731 blocos nos quatro segmentos com zero lacunas de sequência e zero overruns nesse ensaio. A captura confirma que a USB continuou durante as rotações; a magnitude de um efeito sobre a cadência requer mais ensaios comparáveis.

O teste também mede o trecho de cada intervalo entre conclusões que cai dentro da janela, mesmo quando uma das conclusões fica do lado de fora. As três fases dos primeiros três segmentos ficaram inteiramente delimitadas por conclusões nos dois endpoints. No IN `0x81`, o maior trecho sem conclusão **antes / durante / depois** foi **18,981 / 9,881 / 14,561 ms** no segmento 1, **11,252 / 10,899 / 10,498 ms** no 2 e **14,730 / 12,969 / 11,184 ms** no 3. Nos dois endpoints, o máximo durante cada flush ficou abaixo do máximo imediatamente anterior. O quarto flush ficou depois da última conclusão e sem cobertura para estimar a cadência. O xperf confirmou os limites dentro de 2 µs, e o MCP abriu as duas conclusões que delimitam o maior trecho durante cada flush ativo. Nessa gravação, a espera do gravador merece atenção pelo tempo bloqueado, com evidência de que a aquisição continuou durante as rotações observadas.

A métrica nativa `usb.completion.interval.ns` mede o intervalo completo e localiza a faixa pela conclusão posterior. No IN `0x81`, o `compare` retornou **42,0078 ms em 5 intervalos** antes do primeiro flush e **9,8811 ms em 7 intervalos** durante o flush. O xperf confirmou as contagens e mediu **42,008 e 9,881 ms**. O intervalo de 42,0078 ms começou antes da janela anterior ao flush. Dentro daquela janela, ele ocupou **18,9805 ms**. O relatório MCP usou **594 tokens** de Markdown, coincidiu com a CLI e abriu `E787685`/`E791815` e `E792473`/`E793407`. O teste opcional compara também os máximos e as duas evidências da timeline nativa no ETL e no índice.

No replay via JSON-RPC, `findings` selecionou o maior flush dos segmentos e o cliente executou as ações devolvidas para `file.io`, `timeline` e `inspect` com os argumentos originais. O ranking ficou dentro da janela exata do primeiro flush, com **9,8811 ms em 7 intervalos** no IN `0x81` e **9,8582 ms em 6 intervalos** no OUT `0x02`. As três consultas somaram **1.447 tokens** de Markdown em `o200k_base`. Abrir `E792473` e `E793407` acrescentou **1.877 tokens**. O teste seguiu o atalho para os três flushes ativos e verificou sua ausência durante o flush final, após as conclusões observadas.

O atalho agora usa `usb.completion.overlap.ns`. Para o primeiro flush, cada janela antes, durante e depois teve **23,502 ms de cobertura** nos dois pipes. No IN, os máximos recortados foram **18,981 / 9,881 / 14,561 ms**. No OUT, foram **18,511 / 9,858 / 14,382 ms**. As três páginas agruparam por pipe e devolveram cobertura, contagem, máximo e os dois eventos de evidência em **1.191 tokens** de Markdown (`o200k_base`). A métrica exige as duas conclusões do intervalo e pode medir uma janela inteiramente entre elas. O teste de regressão inclui essa situação, paginação e comparação por percentil.

Com `bucket_alignment: "selection"`, o atalho para o primeiro flush agora devolve as seis linhas em **uma consulta de 621 tokens** de Markdown. A faixa central coincide com o pedido e a conclusão da sincronização. As duas faixas adjacentes têm a mesma largura. O replay confirmou os mesmos limites, valores e IDs das três consultas individuais. O teste com xperf verifica a ação nos três flushes ativos e repete a consulta ao reabrir o ETLI.

```powershell
$xperf = 'C:\Program Files (x86)\Windows Kits\10\Windows Performance Toolkit\xperf.exe'
$source = 'build/hantek-physical-20261203-121327'
$merged = 'build/hantek-usb-rotation/merged.etl'
New-Item -ItemType Directory -Force (Split-Path $merged) | Out-Null
& $xperf -merge "$source/system.etl" "$source/usb.etl" $merged
.\build\github-actions-local\etl2md.exe index $merged --out 'build/hantek-usb-rotation/merged-usb.etli' --storage disk
```

Para verificar a regressão com a captura de referência, coloque o xperf no `PATH` e configure o teste opcional. O teste reconstrói o índice, repete a investigação a partir do ETL e do ETLI em sessões MCP separadas e confere os 8.776 pares, os limites dos quatro flushes, os eventos nas janelas da tabela e os intervalos que cruzam suas bordas. A captura local é suficiente para repetir a verificação.

```powershell
cmake -S . -B build/github-actions-local "-DETL2MD_HANTEK_ROTATION_TEST_TRACE=$PWD/$merged"
ctest --test-dir build/github-actions-local -R '^integration.hantek_rotation_xperf$' --output-on-failure
```

### Limite de retenção na timeline de escalonamento

Na captura de sistema do Hantek, o xperf contou 604.773 `CSwitch` e 309.216 `ReadyThread`. O programa reteve 190.650 trocas e 91.180 notificações. A última troca retida corresponde a **8,409699 s** no CSV e a última notificação retida a **7,968340 s**. Entre 18,6 e 18,7 s, o xperf observou **2.842 trocas** e **1.439 notificações** que ficaram além da cota do índice.

Nessa faixa, as timelines de CPU escalonada, fila pronta e bloqueio retornam `N/A` nas contagens e no total. O resultado estruturado do MCP inclui o limite de retenção e identifica as linhas sem dados. O ranking trata essas linhas como desconhecidas. Os pares observados no primeiro flush continuam com contagem e duração medidas.

## Timeline multirresolução

O catálogo da timeline usa a mesma definição de unidade, tipo de observação e referência temporal na CLI e no MCP. No ETLI da gravação física do Hantek, `describe` identificou `usb.transfer.ns` como duração em ns, atribuída à conclusão. O denominador inclui conclusões com despacho verificado. Na captura real de `perf stat record`, a descrição da mesma métrica `perf.stat.delta` apresentou **ns** para `cpu-clock` e **raw counts** para `page-faults`. As consultas sugeridas mantiveram esses eventos e as unidades. Elas reproduziram **1.159.956.200 ns** e **9 faltas de página**, cada total baseado em **quatro deltas conhecidos**. No Windows e no WSL2, o Markdown de descoberta coincidiu entre CLI e MCP, descontado o campo de artefato. Os três relatórios de descoberta ocuparam até **449 bytes de Markdown** cada. O replay está em `build/perf-work/timeline-catalog-windows/`.

O ranking por P99 foi conferido na captura ETW do PowerPoint para o TID 11780 entre 5,65 e 6,40 s. Uma ordenação independente dos 12 intervalos já validados contra o xperf confirmou os oito buckets de 100 ms, suas contagens, somas, percentis e os IDs dos eventos usados no P99. A faixa de 6,10 a 6,20 s veio primeiro, com P99 de 782.784 ns e evidência `E225143`. O MCP reproduziu o relatório, inspecionou esse evento e executou a consulta de refinamento para buckets de 10 ms, preservando o filtro de thread.

No índice de sistema do Hantek, o ranking de gravações de 100 ms foi comparado a uma ordenação independente das 275 faixas cronológicas. As cinco primeiras coincidiram. A faixa de maior volume registrou 12.584.448 bytes.

O agrupamento por caminho nessa mesma captura produziu 509 pares preenchidos. Somar os grupos reproduziu os números de operações, de valores conhecidos e de bytes de cada uma das 275 faixas originais. Os 12.584.448 bytes da faixa de 22,30 a 22,40 s pertencem ao arquivo temporário `WPR Event Collector.etl`. Um filtro direto pelo caminho confirmou as 13 operações e o volume. No MCP, o agrupamento por CPU e caminho preservou a ordem entre páginas, e o refinamento consultou faixas de 10 ms com a CPU da primeira linha.

No WSL2, a consulta de `sched_switch` por CPU e faixas de 100 ms reproduziu os 208 eventos que o `perf script` registrou em 67 pares de faixa e CPU, usando a origem temporal da captura.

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

Em `diagnose`, a captura USB de visualização do Hantek mostrou duas transferências com pelo menos 100 ms entre 1.830 pares. As durações reportadas foram 213,1952 e 213,0979 ms, dentro de 1 µs da referência reconstruída com o xperf. A ação do MCP abriu a consulta de detalhes da mesma regra, restringiu a view USB ao dispositivo, pipe e timestamp da maior transferência, e inspecionou o despacho `E24` e a conclusão `E25`.

Na timeline `usb.transfer.ns` da mesma captura, o xperf confirmou 1.830 pares em 69 janelas preenchidas de 100 ms. O recorte do pipe do maior pico teve 915 pares. P50, P95, P99 e máximo por janela coincidiram dentro de 1 µs nos dois recortes. O maior P99 foi 213,1952 ms, na janela de 200 a 300 ms, sustentado por `E24` e `E25`. O MCP abriu os dois eventos e sugeriu `usb.io` com a mesma janela e os filtros da consulta. A CLI e o MCP produziram o mesmo relatório no ETL e no ETLI no Windows, e no ETLI no WSL2.

### Quanto do relatório a triagem precisou ler

#### Working set por PID no Windows

Uma sessão Logman com a máscara `0x40` registrou **28 eventos 2 de versão 2**, sem perdas declaradas, em lotes de até 256 entradas. A carga Python tocou 8 e depois 32 MiB. Para o PID **25412**, as **14 observações** de working set, working set privado e commit coincidiram com o XML do `tracerpt`. O pico de working set registrado também coincidiu com o máximo de `WorkingSet64`, de **43.044.864 bytes**, com páginas de 4.096 bytes. O MCP abriu **E27** nas duas fontes, e a CLI e o MCP reproduziram o mesmo relatório no ETL e no ETLI. O WSL2 reabriu o ETLI e confirmou as mesmas 14 observações e evidência. [Schema de referência do PerfView](https://raw.githubusercontent.com/microsoft/perfview/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs)

Calculei por posto mais próximo, sobre as 14 leituras de working set, **P25 de 9.486.336 bytes**, **P50 de 17.879.040** e **P95 e P99 de 43.044.864**. O cálculo usou a consulta de eventos exportada. Na mesma coleta, as 14 leituras da GUI `hantek_quick` (PID 3368) devolviam **84.918.272 bytes** de working set e as 14 do serviço `librescope_acqd` (PID 2408), **8.650.752 bytes**. Os valores dos dois processos coincidiram com o `tracerpt`. A coleta registrou os processos já abertos, sem comandar aquisição ou gravação.

A timeline nativa reproduziu P1, P25, P50, P75, P95, P99, máximo e contagem das três métricas nos três PIDs, em páginas da máquina de captura. A CLI e o MCP concordaram no ETL e no ETLI em Windows e no ETLI em WSL2. O ranking de working set do PID 25412 por P99 em faixas de 2 s priorizou **[4, 6) s**, com **10.509 páginas em quatro snapshots**, e abriu **E33**. A faixa seguinte, de 6 s ao fim da captura, teve o mesmo P99 em três snapshots. A consulta de refinamento manteve o PID e o recorte temporal.

Uma segunda coleta repetiu a carga com 8 e 16 MiB no PID 26640. Com janelas independentes **[4, 6) s** e **[4,2, 6,2) s**, o `compare` retornou P99 de working set de **10.509 → 6.404 páginas**, working set privado de **9.132 → 5.035** e commit de **9.619 → 5.517**. Cada lado teve quatro snapshots, de modo que P99 corresponde ao máximo observado. O `tracerpt` confirmou os valores e as contagens. O MCP seguiu **E33** e **E36** com o campo da métrica e o PID de cada lado. O Markdown coincidiu com a CLI em Windows, no ETL e no ETLI, e em WSL2, no ETLI.

Em uma observação passiva do LibreScope ao vivo em 4 de dezembro de 2026, duas sessões Logman simultâneas gravaram snapshots de memória e conclusões USB. O `xperf` mesclou as sessões. A seleção abrangeu **12,615 s**, com oito canais ativos e aquisição USB contínua. O `tracerpt` confirmou **24 snapshots por processo** para working set, working set privado e commit. A GUI do PID 15556 atingiu P99 de **40.952 páginas (159,97 MiB)** de working set. O serviço do PID 15064 ficou em **7.449 páginas (29,10 MiB)**. Em cerca de 12,4 s, os contadores externos acumularam **796,875 ms de CPU** para a GUI e **46,875 ms** para o serviço.

O diagnóstico e o ranking USB encontraram **zero falhas em 5.528 conclusões**. O dump independente do `xperf` confirmou **2.764 pares por endpoint**. Os P99 do OUT `0x02` e do IN `0x81` foram **421,6 e 401,7 µs**, e os máximos **3,033 e 2,632 ms**. O diagnóstico USB, o ranking dos pipes e as duas timelines de working set consumiram **1.482 tokens** de Markdown em `o200k_base`. Os resultados coincidiram entre CLI e MCP no ETL e no ETLI em Windows e no ETLI em WSL2. Os agregados priorizam a GUI para uma próxima coleta de CPU no modo ao vivo. A medição de CPU é por processo e a sessão foi feita sem gravação. O corpus e o replay local estão em `build/perf-work/hantek-live-memory-20261204-102618/`.

#### CPU por thread e cadência da interface ao vivo

Em três janelas de aproximadamente 12 s, `GetThreadTimes` mediu a thread **14908** com **547, 453 e 359 ms** de CPU, respectivamente **85%, 97% e 100%** do total do processo da GUI. `GetWindowThreadProcessId` confirmou que ela possui a janela principal. O serviço concentrou seu custo na thread **14840**. A soma das diferenças dos contadores das threads coincidiu com o total de cada processo nos três recortes. O WPR recusou a amostragem de pilha com o código `0xc5585011`. Os contadores atribuem o custo à thread, e obter a função exige amostras de pilha ou instrumentação do aplicativo.

O ETL de uma gravação física anterior registrou **430 amostras** na thread do gravador (`T3089`, TID 1208). O índice informou **0/430** pilhas retidas após exceder a cota de StackWalk da captura. Abrindo o ETL original junto com o índice, o atalho do ranking respondeu à amostra **E273539** com dois StackWalks independentes, **E273544** e **E273547**. O xperf confirmou os **19 endereços** em ordem, com seis frames de kernel e 13 de usuário. O PE local verificado nomeou `RotatingCaptureWriter::write_batch` e `RecordingQueue::consume`. O agrupamento líder tinha **172 amostras no mesmo endereço de instrução**. A pilha recuperada descreve o caminho de uma dessas amostras. O MCP devolveu os 19 frames em **1.231 bytes** de Markdown, com os mesmos bytes publicados em disco e o mesmo conteúdo da CLI, descontado o campo de artefato. O replay está em `build/perf-work/hantek-cpu-inline-20261204/`.

Na terceira janela, o Logman capturou **112 chamadas `Present`** da GUI, todas na thread **15700**. O dump do `xperf` e o MCP confirmaram os **111 intervalos** da mesma swap chain, com **P50 de 110,675 ms, P95 de 131,348 ms e P99 de 133,071 ms**. A evidência de P99 foi `E455`/`E468` no ETL e no ETLI em Windows e no ETLI em WSL2. A métrica mede a cadência de submissão DXGI.

Na mesma seleção, a regra com limiar padrão de **50 ms** encontrou **108 de 111** intervalos. Com **221,350 ms**, o dobro da mediana observada, a consulta encontrou zero. O máximo foi **135,028 ms**. As três respostas de timeline e `findings` usaram **928 tokens** de Markdown em `o200k_base`. Nesse ensaio, a timeline deu a referência necessária para interpretar o limiar fixo e os contadores por thread indicaram investigar a thread da janela. O LibreScope continuou ao vivo durante a coleta. Os ETLs, os contadores e o replay local estão em `build/perf-work/hantek-live-cpu-20261204-103003/`.

`diagnose` passou a aplicar `dxgi.present.relative_spike.v1`. Cada cadeia com pelo menos **100 pares** usa sua própria mediana por posto mais próximo e o limiar inclusivo de **200%**. Para o LibreScope, `filter.header_pid: 15556` retornou zero ocorrências e informou o máximo de **135,0284 ms**, a mediana de **110,675 ms** e o par **E442/E455**. A ação de timeline preservou o PID, a cadeia e a janela e confirmou o mesmo máximo. No Time Spy, o PID 19736 teve **141 ocorrências em 2.039 intervalos** acima ou no limiar de **30,489 ms**. O atalho de `findings` recuperou o pico de **106,144 ms** entre **E124459/E124558**. O replay `benchmarks/dxgi_cadence.py --verify-relative` confirmou os denominadores e as duas situações com os timestamps do `xperf`, levando em conta sua resolução de 1 µs. `dxgi.present.spike.v1` continua disponível em `findings` para orçamentos absolutos.

#### Crescimento observado de RSS

Na captura WSL2 de um processo Python que tocou mapeamentos privado e compartilhado, `memory.rss.anon.growth.v1` destacou **35,39 MiB** de alta em **324,17 ms**, a partir de 12.288 bytes até 37.126.144 bytes. A conferência com `perf script` reproduziu os dois timestamps, o `mm_id` 1174008654 e as **9.079 atualizações** da série do PID 23. A CLI e o MCP no Windows e no WSL2 devolveram `E15` e `E17693` no `perf.data` e em novos ETLIs. A ação de detalhe preservou processo, evento, espaço de endereços e a janela inclusiva nas duas evidências. O diagnóstico e o relatório do achado somaram **807 tokens** de Markdown em `o200k_base`. O replay executou também a timeline e as duas inspeções.

As regras por componente foram validadas com um novo dump `perf script --ns -F comm,pid,tid,time,event,trace` da mesma captura. `diagnose` aplica o padrão de **16 MiB** e **10 atualizações por série**. Para medir também o crescimento de RSS de arquivos, o replay usou um limiar de **1 MiB** em `findings`.

| Componente | Atualizações | Maior alta | Evidências | Estado com padrão |
|---|---:|---:|---|---|
| Anônimo | 9.079 | 37.113.856 bytes | `E15` / `E17693` | Observação |
| Arquivos | 408 | 6.529.024 bytes | `E19` / `E17731` | Abaixo do limiar |
| Compartilhado | 8.208 | 33.550.336 bytes | `E1154` / `E17694` | Observação |

O `perf script` confirmou os tamanhos, timestamps e denominadores do PID 23 e `mm_id` 1174008654. No Windows e no WSL2, o Markdown do MCP coincidiu com o da CLI no arquivo bruto e no ETLI já existente. Cada atalho abriu a timeline do componente correspondente e os eventos de início e fim da alta. As fixtures exercitam as regras em ambos os formatos de ordem de bytes.

O mesmo replay, com `--pid 23` na CLI e `filter.pid` no MCP, recuperou o mesmo denominador, crescimento e par de eventos para os três componentes. O atalho conservou o PID e acrescentou a instância `P2` e o `mm_id` da observação. A fixture também confere que filtrar um PID sem crescimento elegível ou combinar PID e PID de cabeçalho incompatíveis devolve zero achados.

O teste de RSS ao vivo executa diretamente a ação de `describe` para a regra de crescimento anônimo e o PID do workload. A CLI e o MCP produzem o mesmo exemplo e o mesmo relatório antes e depois de indexar. As fixtures também executam as ações para concentração de CPU com evento implícito ou explícito e para uma rajada de page faults com o contador selecionado.

As fixtures nas duas ordens de bytes exercitam redução seguida de aumento a partir de zero, separação por processo e `mm_id`, limite de observações e janela que exclui o pico. Atualizações de terceiros, páginas compartilhadas e valores negativos ficam fora da série.

#### Episódios de latência USB

O ensaio usou as capturas de visualização e gravação do Hantek. Em cada captura, comparou o resumo global por pipe, as três primeiras janelas de 100 ms ordenadas por P99 e as quatro inspeções dos dois pares mais lentos com a leitura paginada de todas as conclusões. O critério do ensaio foi recuperar todos os pares de pelo menos 100 ms que constavam na referência xperf. As contagens usam tokens apenas do Markdown entregue pelo MCP, medidos com `o200k_base`.

| Captura | Conclusões | Listagem completa | Resumo global | Três janelas | Quatro inspeções | Pares recuperados |
|---|---:|---:|---:|---:|---:|---:|
| Visualização | 1.830 | 111.755 | 497 | 417 | 3.648 | 2 de 2 |
| Gravação | 1.834 | 112.026 | 499 | 421 | 3.654 | 2 de 2 |

No pipe afetado, o P99 global foi de 0,434 ms na visualização e 0,617 ms na gravação. O máximo global de aproximadamente 213 ms sinalizou a exceção. A timeline mostrou dois episódios no mesmo pipe em cada captura, nas janelas de 200 a 300 ms e de 400 a 500 ms. Depois dos primeiros 500 ms, os máximos da referência foram 1,082 ms na visualização e 2,533 ms na gravação. Isso prioriza investigar o início da aquisição. A atribuição da espera a código do aplicativo precisaria de uma pilha ou de um marcador correlacionado ao despacho.

Em um replay da visualização com apenas `p99` e `max` nas métricas, a CLI e o MCP acrescentaram a coluna `observed`. As duas primeiras janelas tiveram **4** e **9** pares, com P99 igual ao máximo de **213,1614 ms** e **213,1482 ms**, respectivamente. O replay da gravação em `benchmarks/triage_mcp.py` também omite os denominadores das três consultas de ranking e confere as contagens devolvidas, incluindo **7** durações de sincronização e **103** de escrita lógica.

Ao ordenar a mesma captura por variância e agrupar por pipe, a janela de **200 a 300 ms** liderou com **quatro pares**. O MCP recuperou o mínimo de **132,5 µs** (`E36` / `E37`) e o máximo de **213,1614 ms** (`E24` / `E25`). A consulta de detalhe preservou o dispositivo, o pipe UCX e a janela, e os quatro eventos de evidência confirmaram as diferenças de timestamps.

Em outra captura de visualização, o ranking por `at_or_above_threshold` com limiar de **100 ms** recuperou os dois pares do xperf no mesmo pipe, nas janelas de **200–300 ms** e **400–500 ms**. Ao usar como limiar o valor exato do pico da primeira janela, **213,1952 ms**, `above_threshold` retornou **zero** e `at_or_above_threshold` retornou **um**. O atalho de `findings` recuperou esse par com o mesmo limiar e recorte. CLI e MCP coincidiram no ETL e no ETLI no Windows e no ETLI no WSL2.

Agrupando por pipe, operação e status, as ações do MCP abriram quatro conclusões da janela de visualização de 200 a 300 ms e onze da janela de gravação de 400 a 500 ms. Os dois recortes tiveram o mesmo dispositivo e pipe UCX, com transferências bulk/interrupt bem-sucedidas. As inspeções reproduziram os pares `E24`/`E25` e `E40`/`E41`. A mesma consulta com o seletor `usb_provider=usbport` retornou zero conclusões. CLI e MCP coincidiram, incluindo a leitura do ETLI da visualização no WSL2.

Em outro replay por JSON-RPC direto, a regra `usb.transfer.latency.v1` reutilizou os seletores de dispositivo, pipe, provedor, operação e status do ranking. Na janela **[200, 500) ms**, o mesmo pipe teve **13** pares completos na visualização e **11** na gravação. O limiar de **100 ms** retornou dois pares em cada captura, em ordem de duração. As contagens e os tempos coincidiram com o pareamento independente no CSV do xperf, dentro do arredondamento de **1 µs** do CSV. O MCP paginou um par por resposta e abriu as duas evidências de cada par. Ranking e duas páginas somaram **1.130–1.132 tokens** de Markdown com `o200k_base`. As quatro inspeções acrescentaram **3.646 tokens** por captura. O Markdown da primeira página coincidiu com a CLI após retirar o nome do artefato e o prefixo de sessão do cursor.

O MCP também pode gerar a consulta `findings` diretamente a partir de cada faixa ranqueada. O replay executou a ação como recebida nas duas primeiras páginas da timeline por P99 e obteve os mesmos pares do xperf nas janelas de 200–300 e 400–500 ms. Na visualização, as janelas continham **4 e 9** pares completos e os limiares gerados foram **213,1614 e 213,1482 ms**, respectivamente. Na gravação, foram **4 e 7** pares e **213,1618 e 213,2339 ms**. As duas páginas da timeline e as duas chamadas `findings` somaram **1.456–1.458 tokens** de Markdown por captura. As quatro inspeções acrescentaram **3.650 tokens**.

Em uma comparação de ponta a ponta, o rundown UCX exportado pelo xperf mapeou o endpoint de entrada **`0x81`** para handles de dispositivo e pipe distintos em `build/perf-work/hantek-open-oaz44els/preview.usb.etl` e `build/hantek-physical-20261203-121327/usb.etl`. Selecionando cada handle separadamente, a janela comum **[0, 7) s** teve **910 e 1.177** pares UCX bulk/interrupt bem-sucedidos, com P99 de **539,6 e 783,5 µs**. O pareamento independente pelo CSV confirmou os denominadores e deu **540 e 784 µs**. O MCP direto usou **518 tokens** de Markdown, reproduziu a CLI e abriu `E1780`/`E1781` e `E1677`/`E1678` nos handles correspondentes. Os modos de operação e os tempos de início da aquisição diferiram entre as capturas. Esta comparação valida a seleção e o cálculo e serve de ponto de partida para investigar a diferença.

Com limites independentes, o replay alinhou os primeiros **500 ms a partir da primeira conclusão bem-sucedida** do endpoint `0x81`. A visualização começou em **28,5639 ms** e a gravação em **1.419,142 ms**, medidos a partir do início de cada captura. O P99 da visualização foi **213,1614 ms em 18 pares** e o da gravação **212,4964 ms em 61 pares**. Com esses denominadores, P99 equivale ao máximo nas duas janelas. O pareamento dos CSVs do xperf confirmou as contagens e deu **213,161 e 212,496 ms**. CLI e MCP coincidiram, e os quatro eventos de evidência abriram nos handles corretos. O relatório do MCP usou **566 tokens** de Markdown em `o200k_base`.

No índice de sistema do Hantek, uma conferência independente a partir da timeline confirmou as 196 faixas em que as gravações em arquivos atingiram o limiar padrão de 10 MiB/s e o mínimo de três operações com bytes conhecidos. A gravação em arquivos representa I/O lógico. Na ausência de eventos USB nesse índice, o diagnóstico registrou evidência ausente para essa regra.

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

### Escalonamento com TIDs observados

No WSL2, a mesma carga executou **180 esperas de 1 ms** na CPU 3, em duas capturas de `sched_switch`, `sched_wakeup` e `sched_wakeup_new`. Na segunda execução, dois workers de aritmética disputaram a mesma CPU. O `perf script --ns` identificou a thread `etl-ready` como TID **300** na primeira coleta e **306** na segunda. A comparação usou os respectivos TIDs e a extensão observada de cada captura.

O etl2md mediu **181 → 180** pares completos. O P95 passou de **130,3 µs** para **1.499,4 µs**, e o P99 de **1.321,0 µs** para **7.140,3 µs**. A reconstrução independente pelo `perf script --ns` confirmou contagens e percentis. CLI Windows, CLI WSL2 e MCP coincidiram. O relatório P99 usou **470 tokens** de Markdown em `o200k_base` e ofereceu os pares de evidência `E237`/`E238` e `E495`/`E497`, que foram abertos nos handles correspondentes.

```sh
etl2md compare baseline.perf.data candidate.perf.data --metric scheduler.ready.ns \
  --percentile p99 --window independent --baseline-tid 300 --candidate-tid 306
```

### Totais de contadores coletados com perf stat

Duas execuções controladas tocaram **2.048** e **4.096** páginas privadas, depois de uma pausa inicial de 400 ms para deslocar as escritas para além da primeira leitura. O `perf stat record -I 100 -e page-faults,task-clock` registrou os contadores. No recorte **[300, 640) ms**, os deltas válidos de page faults foram **207 + 1.841** no baseline e **4.096** no candidato. As diferenças entre os valores acumulados de `perf stat report` e os horários e tempos de execução de `perf report -D` confirmaram os totais e a exclusão de um intervalo cruzando a borda em cada lado e um intervalo sem execução completa no candidato. A normalização retornou **1 page fault por página tocada** nos dois lados.

CLI e MCP coincidiram no Windows e no WSL2, com as fontes e com ETLIs novos. O replay abriu `E15` e `E18` no baseline e `E15` no candidato para conferir os deltas. O relatório do MCP usou **462 tokens** de Markdown em `o200k_base`. No mesmo recorte, o `task-clock` retornou **18.047.100 ns** e **9.587.900 ns** na CLI, os mesmos totais obtidos dos registros completos no dump. As fixtures também cobrem eventos incompatíveis, cálculo exato de deltas a partir de contadores acumulados acima de 2⁵³, recortes de intervalo e exclusão de execução incompleta.

Em outra coleta WSL2, `perf stat record -a -C 0` gravou a baseline, e `-C 0,1` gravou a candidata. A comparação sem filtro recusou os conjuntos de séries diferentes. Com `--cpu 0` na CLI ou `filter.cpu: 0` no MCP, a comparação de page faults retornou **771 e 773**, com **quatro deltas integrais em cinco leituras** por lado. O `perf report -D` confirmou os totais pelas diferenças de valores acumulados e pelos tempos habilitado e em execução. CLI e MCP coincidiram em Windows e WSL2, no `perf.data` e depois de reabrir o ETLI. A fixture também recusa comparações quando as séries registradas coincidem, mas séries diferentes têm deltas integralmente medidos em cada lado. Capturas, dumps e replay estão em `build/perf-work/stat-scope-20261204/`.

No mesmo recorte da CPU 0, o tempo de execução registrado para os deltas válidos foi de **473.236.200 ns** e **423.310.700 ns**. A taxa por segundo desse tempo foi de **1.629,21 e 1.826,08 page faults**, diferença de **12,08%**. A duração acumulada dos intervalos foi de **473.004.100 ns** e **423.429.100 ns**. O `rate-replay.py` refez as subtrações a partir do `perf report -D` e conferiu as taxas da CLI e do MCP no Windows e no WSL2, com as capturas brutas e os ETLIs. Uma fixture com durações distintas também confirma um caso em que o total bruto cresce e a taxa cai.

Em uma nova coleta de 4.096 páginas com `perf stat record -I 100 -e task-clock,page-faults`, o catálogo colocou `page-faults` no ID 2. O `describe` com esse ID retornou uma consulta pronta para ranquear cinco faixas por soma. As duas primeiras fecharam leituras de **3.640** e **456** faults. As diferenças do `perf stat report` foram **4.963 − 1.323** e **1.323 − 867**. O MCP abriu `E19` e `E22`, as leituras que delimitam o maior delta. O ranking custou **361 tokens** de Markdown em `o200k_base` e coincidiu com as CLIs Windows e WSL2. No Windows, a CLI produziu o mesmo ranking a partir do `perf.data` e do ETLI. Cada delta foi atribuído à faixa que contém sua leitura final. A posição dentro do intervalo entre leituras e a função responsável exigem evidência adicional.

Na mesma coleta, `diagnose` selecionou `memory.page_faults.burst.v1` e a ação `findings` destacou **3.640 faults entre 521,868262 e 625,981075 ms**, em linha com o `perf stat report`. Das nove leituras candidatas, quatro tinham deltas elegíveis, quatro tinham execução incompleta e uma carecia de delta temporizado. O replay abriu o detalhe da leitura final e inspecionou os valores acumulados **1.323** em `E19` e **4.963** em `E22`. Diagnóstico e achado somaram **768 tokens** de Markdown em `o200k_base`. CLI e MCP coincidiram no Windows e no WSL2 com `reordered.perf.data` e `reordered.etli` de `build/perf-work/counter-page-fault-ranking/`. A fixture cobre também limiar inclusivo, leitura cortada pela janela, mínimo de amostras e contador incompatível.

Em uma coleta separada, um ELF com símbolos locais escreveu um byte por página em uma região anônima privada. Duas funções sem inlining tocaram partes disjuntas da região. `touch_small` acessou 1.024 páginas e `touch_large` acessou 16.384. O `perf record -e page-faults:u -c 32 --buildid-mmap` gravou **545 amostras**, com o período 32 no atributo do evento e sem `PERF_SAMPLE_PERIOD` nos registros. O `perf script -F period,ip,sym` confirmou 512 amostras em `touch_large`, 32 em `touch_small` e uma na inicialização da biblioteca. A soma de períodos foi **16.384**, **1.024** e **32**, respectivamente. O ranking preservou a amostra da biblioteca em `N/A` porque o diretório local continha apenas o ELF do workload.

O ranking de três linhas via JSON-RPC custou **330 tokens** de Markdown em `o200k_base`. A inspeção da primeira evidência acrescentou **305 tokens** e localizou a escrita em `touch.cpp`. O mesmo ranking saiu das CLIs Windows e WSL2 lendo o `perf.data` e do MCP no Windows lendo um ETLI V8 gerado antes da correção. A recuperação usa os atributos já presentes no V8. [Leitura de amostras do perf](https://github.com/torvalds/linux/blob/v6.8/tools/perf/util/evsel.c#L2232-L2236)

O replay também seguiu a ação de `describe` para `cpu.hotspots` e o ID de `page-faults:u`. Essa resposta custou **88 tokens de Markdown** e devolveu a consulta com agrupamento por símbolo, soma dos períodos e limite de cinco funções. O ranking e a inspeção coincidiram com os valores anteriores. As fixtures executam os exemplos CLI e as ações MCP, incluindo o ranking por endereço sem símbolos e o ranking por contagem quando o período não está disponível.

```sh
etl2md compare baseline.perf.data candidate.perf.data \
  --metric perf.stat.delta --baseline-perf-event 1 --candidate-perf-event 1 \
  --from 300ms --to 640ms --baseline-work 2048 --candidate-work 4096
```

### Percentis de RSS entre execuções

Em duas capturas WSL2, um processo Python executou **8.192 escritas de uma página** em cada ensaio, usando primeiro um mapeamento anônimo privado de 8.192 páginas e depois reutilizando um de 4.096. O P99 observado caiu de **36.184.064 bytes** (8.938 atualizações) para **19.574.784 bytes** (4.834 atualizações), uma diferença de **16.609.280 bytes**, ou **45,90%**. Os valores e as contagens foram calculados independentemente a partir do `perf script`. O percentil pondera as atualizações registradas e o ensaio usa uma captura por configuração.

A CLI e o MCP coincidiram no Windows e no WSL2, com os arquivos brutos e com índices recém-gerados. O replay abriu as evidências `E9271` e `E5205` e conferiu os valores e os timestamps das atualizações que sustentaram o P99. A resposta comparativa do MCP usou **436 tokens** de Markdown em `o200k_base`. As fixtures também verificam processos e espaços de endereços separados, janela independente e ausência de observações em um dos lados.

Com limites de **8, 16 e 32 MiB**, o `perf script` confirmou **2.050 / 2.052 / 4.104 / 732** atualizações na primeira execução e **2.050 / 2.052 / 732 / 0** na segunda. Os dois histogramas, percentis, denominadores e evidências couberam em até **1.691 bytes** de Markdown em uma chamada MCP. O replay verificou cada classe, abriu a evidência de cada P99 e conferiu a equivalência CLI e MCP para `perf.data` e ETLI no Windows e no WSL2.

Para reproduzir a coleta, grave o programa abaixo como `rss-workload.py`. Use `perf record -e kmem:rss_stat --sample-cpu -o baseline.perf.data -- python3 rss-workload.py 8192` e repita com `candidate.perf.data` e `4096`. Obtenha os novos IDs agrupando a timeline por `process,property:mm_id`.

```python
import mmap
import sys

pages = int(sys.argv[1])
page_size = mmap.PAGESIZE
with mmap.mmap(-1, pages * page_size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as region:
    for index in range(8192):
        region[(index % pages) * page_size] = 1
```

```sh
etl2md compare baseline.perf.data candidate.perf.data \
  --metric memory.rss.anon.bytes --percentile p99 --window independent \
  --baseline-process P2 --baseline-mm-id 1964076759 \
  --candidate-process P2 --candidate-mm-id 3505001349
```

### Percentis de duração por janela

`compare --metric file.sync.ns --percentile p99` calcula o posto mais próximo sobre as durações medidas em cada janela inteira e mantém os denominadores e os IDs de evidência de cada lado. O resultado usa os timestamps de início de `file.sync.ns`, inclusive quando a conclusão fica fora da janela. O teste sintético seleciona uma janela que cruza uma divisão da timeline. O P50 cai de 8 para 5 ns enquanto o P99 sobe de 20 para 50 ns. Um pedido sem conclusão entra no denominador de pedidos, com três de quatro durações observadas em cada lado.

O ensaio com o LibreScope comparou a gravação física à simulada, entre 5,5 e 22,5 s, usando o filtro de caminho `_part`. Ambas tiveram quatro sincronizações pareadas. O xperf confirmou P25, P50, P95 e P99 dentro de 1 µs. A CLI e o MCP devolveram o mesmo Markdown para P50 e P99. Os atalhos abriram o pedido e a conclusão que sustentam cada percentil em cada captura.

| Percentil | Gravação física (ms) | Gravação simulada (ms) |
|---|---:|---:|
| P25 | 14,2721 | 44,7111 |
| P50 | 17,8816 | 78,0215 |
| P95 e P99 | 23,5015 | 86,0846 |

Com quatro observações, P95 e P99 selecionaram o máximo de cada grupo. As gravações tinham volumes distintos, de 56.076 B e 64.168.716 B. O ensaio valida a comparação e a recuperação de evidência entre capturas. Atribuir uma regressão ao modo de gravação exige duas execuções com carga equivalente.

`compare` usa por padrão a interseção da janela solicitada com a extensão temporal das duas capturas. A opção `window: "independent"` exibe a duração e as taxas das métricas aditivas de cada lado. A visão `overview` compara eventos, amostras de CPU, tempo escalonado, P99 da fila pronta e bytes de disco e arquivos usando as métricas das views existentes. Os IDs de evidência pertencem à captura indicada na coluna.

A comparação explícita de bytes de gravação em arquivo reproduziu, na CLI e no MCP, a soma das timelines do índice ETW do Hantek e da captura perf de I/O. O ETW registrou 452.004.138 bytes em 4.427 de 4.589 operações durante 27,453 s. O perf registrou 1.048.576 bytes em 16 de 16 operações durante 0,423 s. As taxas foram conferidas com as durações inteiras em ns. As capturas representam workloads diferentes e serviram para validar os valores e a semântica da métrica. A mesma comparação rejeitou contagens de CPU e bytes físicos de disco entre origens.

Para validar a mesma quantidade de trabalho, o xperf identificou **21 gravações bem-sucedidas**, de **27.776 bytes** ao todo, no caminho exato de `physical_part0001.lsrec` da instância `P250` do LibreScope. As 24 operações do recorte incluíram três falhas. No WSL2, um script refez os 21 tamanhos em um arquivo e intercalou 21 escritas de cinco bytes em outro descritor da mesma instância. O `perf script` confirmou as duas sequências. A comparação selecionou apenas o descritor 3 da instância `P2`, retornou **27.776 bytes** nos dois lados e delta de **0 B por unidade de trabalho**. O ETW reportou também duas operações com identidade não resolvida e 67 sem caminho verificável no escopo avaliado. O ensaio reproduz os tamanhos das transferências bem-sucedidas e valida volume normalizado. As durações de captura e aplicações diferem. O material do replay está em `build/perf-work/scoped-file-compare/`.

Com limites de **0, 512, 1.024 e 4.096 bytes**, a comparação retornou **0 / 2 / 18 / 0 / 1** nos dois lados. O replay conferiu a distribuição com os tamanhos de transferência do xperf e do `perf script`. O lado ETW manteve **21/24** operações com bytes conhecidos e o lado perf **21/21**. Em ambos os sentidos, as ações `file.io` preservaram processo e caminho ou descritor e colocaram a maior gravação no topo. CLI e MCP coincidiram no Windows e no WSL2, e o relatório comparativo ocupou até **2.354 bytes** de Markdown. Os resultados estão em `build/perf-work/scoped-file-compare/windows-histogram/`.

A CLI e o MCP retornaram a mesma página nos dois sentidos da comparação. O Markdown coincidiu entre o ETL bruto no Windows e o ETLI recém-gerado tanto no Windows quanto no WSL2, com o `perf.data` do replay na outra ponta. O resumo custou cerca de **624 tokens** de Markdown em `o200k_base`. As ações `file.io` repetiram os seletores e janelas de cada lado, devolveram **24 e 21 operações**, respectivamente, e os links de inspeção abriram os eventos nos handles correspondentes.

Uma fixture perf com quantidades controladas de trabalho validou um aumento bruto de 40 para 80 bytes quando a duração triplicou e o trabalho dobrou. A taxa por segundo caiu e o delta por unidade de trabalho foi zero.

No retorno estruturado do MCP para a comparação ETW e perf, os valores brutos, deltas e denominadores coincidiram com o relatório da CLI. As ações `inspect` localizaram `E56787` no handle da baseline ETW e `E21` no handle do candidato perf. Uma consulta de oito linhas com orçamento para uma linha retornou um único item estruturado. O cursor estruturado retomou as sete linhas restantes.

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

Na recuperação dessa amostra pelo ETL original, o DbgHelp consultou sob demanda os endereços de retorno ajustados que faltavam no índice de símbolos. A CLI e o MCP resolveram **nove linhas em 24 frames**, incluindo a folha em `gc.cpp:17453` e os chamadores em `gc.cpp:43676` e `jithelpers.cpp:2324`. Uma chamada em lote ao `llvm-symbolizer` confirmou os nove pares de arquivo e linha. O pacote anterior nomeava um frame da amostra no mesmo percurso e o build atual nomeou nove. No PE da gravação do LibreScope, o `llvm-symbolizer` retornou linha zero nos RVAs das funções do gravador. O replay continua a mostrar os nomes verificados de `write_batch` e `consume` e conserva os 19 frames da fonte.

Na revalidação após incluir a identidade ELF no modelo compartilhado, a estimativa antiga esgotou o orçamento de imagens ao abrir o ETL bruto. O catálogo passou a reservar espaço uma vez por possível carregamento e a contabilizar a capacidade do caminho retido. Com o mesmo orçamento, o ETL e um ETLI recém-gerado recuperaram **44.895 eventos de imagem e 22.447 mapeamentos**, e o teste opcional de símbolos passou nas duas entradas.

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

O `perf script` reconstruiu os **13 nós** da árvore de uma captura real de CPU no WSL2, com **695 amostras** e soma de períodos de **1.392.785.560 ns**. As quatro ordenações da árvore de CPU coincidiram com a referência em três páginas de cinco linhas, via CLI e MCP no Windows e no WSL2. A folha de maior período próprio reteve **129 amostras e 258.517.032 ns**, com evidência `E22`. O teste portátil também usa períodos inteiros acima de 2⁵³, um par de ramos que troca de ordem ao ranquear por peso próprio e a rejeição do cursor quando a ordenação muda.

O leitor usa timestamps brutos com QPC ou FILETIME quando o relógio é reconhecido. No caso de QPC, o primeiro cabeçalho da captura fornece a origem e a frequência do cabeçalho converte a diferença em nanossegundos. Em relógios que ficam fora dessa regra ou quando falta a origem, o leitor usa os timestamps convertidos pelo ETW e mantém a consulta de eventos disponível. Na sondagem do ETL público, a comparação direta entre timestamps convertidos e os timestamps de referência do payload StackWalk encontrou zero chaves em comum. QPC bruto, TID e CPU produziram 872 chaves em comum. [Modo cru do ETW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew) · [Layout StackWalk](https://learn.microsoft.com/en-us/windows/win32/etw/stackwalk-event)

- A associação verifica o primeiro frame contra o IP da amostra e confere o PID quando há identidade observada. Caminhos idênticos de uma mesma chave contam uma vez. Candidatos conflitantes ancorados no IP deixam a amostra sem associação. Em capturas de 64 bits, a junção exige fragmentos de kernel e usuário com o mesmo timestamp alvo, TID, CPU e PID, e endereços coerentes com os dois domínios. Outro fragmento sem junção segura mantém o caminho ancorado como parcial.
- A correlação por chave lê referências v2 de kernel e de usuário (opcodes 37 e 38) e definições terminais Delete e Rundown (35 e 36) em x64. O leitor escolhe a próxima definição da chave no mesmo espaço de endereços pela ordem do timestamp bruto e da sequência do evento. Uma definição com chave reconhecível e frames inválidos limita a geração e deixa suas referências sem resolução. A cota de StackWalk abrange os frames retidos de ambas as definições. A junção cobre os fragmentos registrados para a mesma chave da amostra. [Implementação de referência do PerfView](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/src/TraceEvent/TraceLog.cs#L3096)
- No ETL público, foram lidos **1.044 registros inline**, **6.201 referências** e **3.200 definições**. Foram associadas **5.290 das 5.496 amostras**, incluindo **4.543** com pelo menos uma definição por chave. A junção reuniu os dois domínios em **788** amostras. Outras **150** ficaram com fragmento adicional sem associação segura. Entre as referências com uma amostra candidata única, **27** ficaram sem definição válida.
- O teste com xperf verifica os **22 frames** de uma amostra inline, os **24 frames** de uma amostra por chave e os **35 frames** da pilha `S603`, composta por quatro frames de kernel e 31 de usuário. A árvore mantém a contagem própria na folha amostrada. Os testes sintéticos também cobrem conflitos de PID e de frames de usuário, definições ausentes e a cota das pilhas compostas. O SDK oficial do MCP devolveu os 35 frames em cinco páginas, na mesma ordem da CLI, com os quatro eventos de evidência e arquivos idênticos às respostas.
- Um índice `.etli` criado antes da junção devolveu a pilha composta ao ser reaberto. O arquivo guarda os registros de evidência e o leitor refaz a associação na abertura. A revisão da captura mudou para invalidar cursores emitidos com a regra anterior.

Com `inspect request_stack: true`, a recuperação pelo ETL original conferiu os **24 frames** de `E118150` com a referência `E118151` e a definição `E417968`. Para `E118247`, recuperou os **35 frames** com os pares kernel `E118248` / `E418180` e usuário `E118251` / `E417371`. Para cada referência da amostra pedida, o leitor conserva, em uma segunda passagem, somente a primeira definição posterior da chave e do domínio correspondentes. O replay comparou cada endereço com o xperf, abriu os quatro eventos no MCP e conferiu igualdade entre CLI, MCP e Markdown publicado. A resposta de 35 frames usou **1.608 bytes**, com `max_depth: 64`. A amostra inline de 19 frames do Hantek também foi revalidada.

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

A CLI grava um arquivo `.etli` com os registros normalizados e o SHA-256 da captura original. Uma segunda soma SHA-256 protege o conteúdo do índice. A leitura verifica o formato, os limites das seções e as referências antes de disponibilizar a captura às consultas. A publicação usa um arquivo temporário no mesmo volume e exige que o destino ainda esteja livre. O formato muda quando o layout ou a interpretação dos registros persistidos muda.

As capturas perf reais de CPU, scheduler e I/O produziram índices V6 idênticos byte a byte no Windows e no WSL2. Em ambos, o Markdown da captura original, do índice independente e do índice verificado contra a fonte coincidiu para o ranking de hotspots por período, a fila pronta e o filtro tipado de escritas de 65.536 bytes. Os índices ocuparam 117.546, 98.475 e 10.682 bytes, respectivamente, para fontes de 81.068, 76.068 e 29.194 bytes. A fixture confere, além disso, callchains, IDs e períodos acima de 2⁵³, fontes big-endian, corrupção, rejeição de referências inválidas mesmo com checksum recalculado e publicação concorrente sem substituir o destino.

O índice ETW V5 de 284 MB do ensaio do Hantek reabriu em modo disco no Windows e no WSL2. O relatório dos cinco primeiros hotspots e a revisão da captura coincidiram para 143.534 amostras de CPU.

Na captura perf de CPU com 695 amostras, `etl2md_index_bench` mediu nove aberturas alternadas por modo em builds Release, com os arquivos no sistema de arquivos local de cada ambiente. Os tempos excluem a formatação e o lançamento do processo. São medições de uma captura curta.

| Ambiente | Criação do índice | perf.data, mediana | Índice independente, mediana | Índice com verificação, mediana |
|---|---:|---:|---:|---:|
| Windows | 8,73 ms | 0,96 ms | 0,91 ms | 1,35 ms |
| WSL1 | 4,16 ms | 0,63 ms | 0,68 ms | 0,89 ms |
| WSL2 | 3,26 ms | 0,53 ms | 0,62 ms | 0,59 ms |

- A fixture tipada e o MCP verificaram equivalência com a leitura do ETL, inclusive para inteiros acima de 2⁵³, texto Unicode e campos parciais. Os testes detectaram truncamento, checksum alterado, um ETL modificado com tamanho e horário preservados, e uma tentativa de acesso a um caminho fora da raiz. Dois escritores concorrentes publicaram um único arquivo.
- No ETL público, o índice devolveu exatamente o mesmo Markdown para o módulo CoreCLR, a amostra associada e a pilha por chave. Com o cliente oficial MCP, o recorte do guia retornou **10 eventos únicos em quatro páginas**, na mesma ordem do export. Os textos retornados coincidiram byte a byte com os arquivos.
- Em duas execuções Release, o arquivo de **15.868.175 bytes** produziu um índice de **50.343.194 bytes**. A publicação levou **3,36–3,50 s**. Cada medição abaixo é a mediana de nove aberturas por modo em ordem alternada, com comparação do Markdown fora do tempo medido.

| Modo de abertura | Mediana observada |
|---|---:|
| ETL com ETW e TDH | 224–225 ms |
| Índice independente | 185–186 ms |
| Índice com verificação do SHA-256 do ETL | 196–200 ms |

O arquivo atual favorece reaberturas repetidas e conserva a revisão sem depender da disponibilidade de schemas TDH na máquina que consulta. Uma sondagem separada com GZip Fastest reduziu o mesmo índice a **7.547.544 bytes** com round trip validado por SHA-256. A sondagem usou compressão sequencial fora do leitor e mediu cerca de **87 ms** para descompactar e calcular o hash. A compressão por bloco continua em avaliação.

### Fases da ingestão e da reabertura

O modo `--phases` de `etl2md_index_bench` mede primeiro a abertura nativa antes de criar o índice. Depois alterna 31 aberturas de cada modo e publica P50, P95 e P99. A varredura sequencial da fonte é uma medição própria com o cache do sistema aquecido. O tempo de ingestão inclui a I/O do parser, a decodificação e a normalização. O snapshot é cronometrado a partir dos registros já decodificados. Os valores da primeira abertura dependem do estado inicial do cache do sistema e do processo.

| Captura | SO | Registros | Varredura P50 | Ingestão P50 | Snapshot P50 | Nativa P50 / P95 / P99 | ETLI P50 | ETLI verificado P50 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| CPU perf real | Windows | 714 | 0,254 | 0,696 | 0,299 | 1,001 / 1,407 / 1,654 | 0,808 | 1,220 |
| CPU perf real | WSL2 | 714 | 0,020 | 0,138 | 0,293 | 0,494 / 0,768 / 0,925 | 0,377 | 0,452 |
| RSS perf real | Windows | 17.733 | 0,642 | 19,798 | 6,009 | 26,583 / 31,113 / 31,349 | 12,906 | 14,202 |
| RSS perf real | WSL2 | 17.733 | 0,157 | 15,251 | 6,428 | 22,615 / 26,331 / 33,005 | 13,594 | 12,791 |
| Hotspots perf sintético | Windows | 180.000 | 1,972 | 30,207 | 14,366 | 44,910 / 49,592 / 50,419 | 33,968 | 39,158 |
| Hotspots perf sintético | WSL2 | 180.000 | 0,524 | 26,066 | 15,212 | 41,086 / 46,843 / 48,959 | 34,407 | 36,048 |
| PerfView ETL | Windows | 418.366 | 4,556 | 286,919 | 58,393 | 345,807 / 370,240 / 391,753 | 123,183 | 134,867 |

Tempos em ms, com Windows no NTFS e WSL2 no sistema de arquivos Linux. O benchmark conferiu o Markdown de `overview` em cada abertura fora da janela cronometrada. Na captura real de RSS, a ingestão sustentou aproximadamente **1,16 milhão de registros/s** no WSL2 e ocupou **15,25 ms** na mediana. A abertura independente por ETLI levou **13,59 ms** no mesmo ambiente. O custo mediano da varredura sequencial foi **0,157 ms**, o que dá uma referência de I/O para esse arquivo.

A primeira ingestão do ETL PerfView em um processo novo levou **3.948,51 ms**, ante **286,92 ms** na mediana das repetições no mesmo processo. A primeira medição inclui a inicialização do leitor ETW e do TDH. O ensaio não mediu separadamente quanto dessa diferença veio de cada cache. Essa rodada antecedeu a correção da retenção de imagens descrita em [Símbolos locais](#símbolos-locais).

### Perfil do benchmark de ingestão de RSS

Uma coleta separada do benchmark inteiro com `cpu-clock:u` a 999 Hz reuniu **1.461 amostras**. Na análise por outra instância do etl2md via MCP, as duas primeiras linhas do ranking apontaram `CaptureSnapshot::CaptureSnapshot` com **494** amostras e a ordenação de eventos desse construtor com **167**. O `perf report --no-children` confirmou as participações de **33,81%** e **11,43%**. A coleta abrangeu os três modos de abertura, que constroem o snapshot, além da criação do índice. O ranking em duas linhas consumiu **930 tokens** de Markdown em `o200k_base`, incluindo o nome demangled completo da função de ordenação. A inspeção da amostra do construtor consumiu mais **296 tokens** e confirmou o mesmo símbolo.

No replay da mesma captura, formatar o símbolo C++ como código inline reduziu a resposta de **930 para 752 tokens** em `o200k_base` e de **2.765 para 2.455 bytes**. O comparativo reaplicou a codificação anterior à mesma resposta, com os mesmos identificadores de artefato e paginação. As duas linhas couberam no teto de 2.500 bytes. O cliente comparou os nomes completos do ranking com a inspeção estruturada de cada amostra e conferiu o arquivo publicado byte a byte.

### Ordenação do snapshot com registros sem timestamp

A captura de RSS tinha **17.733 registros**, 20 sem timestamp e zero inversões entre os registros datados. O perfil separou a ordenação completa dos eventos, com **11,51% das amostras** em uma nova gravação do benchmark anterior. A versão ajustada conserva a sequência já ordenada dos eventos datados e move até 256 registros sem timestamp para o fim. Inversões na chave `(timestamp, sequência)` dos eventos datados e lotes maiores com registros sem timestamp intercalados usam a ordenação completa. O mesmo símbolo de ordenação ficou sem amostras na gravação do benchmark ajustado para esse RSS.

| Cenário | Snapshot, antes / depois | Abertura nativa, antes / depois |
|---|---:|---:|
| RSS real no WSL2 | 6,53 / 4,93 ms | 22,19 / 20,54 ms |
| RSS real no Windows | 6,09 / 4,88 ms | 26,54 / 24,60 ms |
| Controle ordenado de 180.000 registros no WSL2 | 15,68 / 14,72 ms | 41,84 / 42,03 ms |

Valores são as medianas dos P50 de quatro pares alternados, com 31 aberturas aquecidas por modo e por rodada. O controle já chegava em ordem e sem timestamps ausentes. A abertura nativa desse controle variou menos de 0,5% entre as medianas. A exportação integral do RSS, com **36 partes**, e os índices gerados antes e depois ficaram idênticos byte a byte. O ranking por P99 de janelas de 100 ms também coincidiu entre as CLIs e o MCP direto, com a fonte bruta ou o índice e com armazenamento em memória ou em disco.

Uma nova coleta do benchmark de RSS atribuiu **38,68%** das amostras de CPU ao construtor de `CaptureSnapshot`. O identificador de provedor dos registros perf era composto de 16 bytes zero. O cálculo da revisão continuou incluindo o comprimento e esses bytes, multiplicando o estado FNV uma vez pelo produto das 16 etapas. Uma variante que aplicava o atalho à metade superior de todos os inteiros de 64 bits aumentou os tempos de abertura e foi descartada.

| Entrada no MCP | Pares por SO | WSL2 antes / depois (ms) | Windows antes / depois (ms) |
|---|---:|---:|---:|
| RSS real, `perf.data` | 21 | 25,11 / 23,66 | 25,28 / 24,73 |
| CPU sintético, `perf.data` com 180.000 registros | 21 | 33,01 / 29,63 | 49,41 / 46,35 |
| SimpleAllocator, ETLI | 11 | 145,49 / 148,05 | 150,17 / 153,43 |
| Hantek mesclado, ETLI em disco | 7 | 734,30 / 727,70 | 870,83 / 866,73 |

Cada linha compara as medianas de aberturas aquecidas com a ordem alternada dentro de cada par. O WSL2 leu as entradas de seu filesystem nativo e o Windows usou NTFS. A revisão e o Markdown de overview e dos recortes de eventos, CPU ou USB coincidiram antes e depois. A abertura do índice SimpleAllocator ficou aproximadamente 2% mais lenta nessa comparação.

No benchmark por fase no WSL2, a mediana dos quatro P50 do snapshot caiu de **5,05 para 4,65 ms** no RSS e de **14,88 para 11,67 ms** no perf sintético. Cada fase usou 31 aberturas aquecidas por rodada. Os índices de cada par, gerados antes e depois, ficaram idênticos byte a byte.

Depois do perfil do próprio etl2md, testei outra variante que agrupava, em tempo de compilação, as multiplicações dos bytes zero superiores dos campos inteiros estreitos. A representação no digest continuou com oito bytes por inteiro. No A/B pela abertura do MCP, a mediana das diferenças pareadas (variante menos referência) foi a seguinte.

| Entrada | Pares por sistema | WSL2 | Windows |
|---|---:|---:|---:|
| RSS real, `perf.data` | 21 | −0,07 ms | +0,41 ms |
| CPU sintético, `perf.data` com 180.000 registros | 21 | +2,74 ms | +0,96 ms |
| SimpleAllocator, ETLI | 11 | +1,04 ms | +1,57 ms |
| Hantek mesclado, ETLI em disco | 7 | −7,81 ms | −0,66 ms |

Descartei a variante por aumentar a abertura no controle sintético e no índice do SimpleAllocator, usado no perfil do próprio etl2md. As revisões e os relatórios MCP conferidos coincidiram em todas as entradas. No controle sintético, o Windows também gerou ETLIs idênticos byte a byte e devolveu o mesmo cursor da CLI. O replay pareado e as observações individuais estão em `build/perf-work/digest-ab-20261204/replay.py` e `build/perf-work/digest-width-20261204/`.

```sh
cmake --build /tmp/etl2md-perf --target etl2md_index_bench
/tmp/etl2md-perf/etl2md_index_bench capture.perf.data new.etli --phases
```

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

### Núcleo, CLI e MCP em capturas perf dos três ambientes

O mesmo benchmark processou CPU, scheduler e I/O em Windows, WSL1 e WSL2. O cenário CPU selecionou o TID 154 na captura de 695 amostras, o de scheduler ranqueou faixas de 10 ms por tempo escalonado e o de I/O ranqueou descritores por P99. Cada célula registra o P50 de 30 consultas em milissegundos na ordem **núcleo / CLI / MCP**. Os cenários usaram ETLIs byte a byte idênticos. As fontes e os índices ficaram no volume Windows compartilhado. As medições incluem a abertura em cada execução CLI; no MCP a abertura é medida separadamente.

| Ambiente | CPU | Scheduler | I/O lógico |
|---|---:|---:|---:|
| Windows | 0,072 / 21,67 / 3,89 | 0,059 / 21,22 / 4,15 | 0,029 / 20,64 / 3,88 |
| WSL1 | 0,060 / 10,49 / 2,13 | 0,045 / 10,22 / 1,96 | 0,017 / 9,71 / 1,91 |
| WSL2 | 0,058 / 46,03 / 0,97 | 0,073 / 44,61 / 0,98 | 0,018 / 40,40 / 1,01 |

No WSL2, três rodadas alternadas com cópias byte a byte verificadas isolaram o efeito da localização da fonte e do índice para o cenário de CPU. A mediana dos P50 da CLI foi **32,31 ms** no volume Windows e **5,42 ms** no filesystem Linux. A abertura do MCP caiu de **48,22 para 9,91 ms**. As consultas com o índice já aberto ficaram entre **0,89 e 0,92 ms** e publicaram o Markdown em diretório temporário Linux nos dois casos. Cada rodada verificou a igualdade do Markdown do núcleo, da CLI e do MCP.

```sh
bench=/tmp/etl2md-perf
source=build/perf-work/cpu.perf.data
index=cpu.etli
"$bench/etl2md" index "$source" --out "$index"
python3 benchmarks/query_layers.py "$bench/etl2md" "$bench/etl2md_query_layers_bench" "$source" "$index" --scenario cpu 154
```

### Comparação de hotspots com o perf diff

Em duas capturas WSL2 do mesmo ELF `perf_workload`, cada execução registrou 695 amostras de `cpu-clock:u` e 1.392.785.560 ns de período total. Com janelas independentes e alinhamento por módulo e símbolo, a CLI e o MCP em Windows e WSL2 coincidiram com os períodos inteiros do `perf diff`. Os percentuais e os deltas de participação coincidiram dentro do arredondamento de 0,005 ponto percentual da referência. Ambas as funções foram resolvidas localmente. [Manual do perf diff](https://man7.org/linux/man-pages/man1/perf-diff.1.html)

Na captura baseline, `cpu.functions` com `period_desc` reproduziu os **1.124.248.488 ns em 561 amostras** de `heavy` e os **268.537.072 ns em 134 amostras** de `light` que o `perf report --no-children` atribuiu às funções. Todas as 695 amostras do recorte tinham período conhecido. Seguindo o atalho da primeira função, a linha **14** de `perf_workload.cpp` liderou com **865.731.456 ns em 432 amostras**, ou **77,01%** do período próprio de `heavy`. O relatório do perf agrupado por símbolo e linha confirmou os quatro pares de contagem e período. No Windows, a primeira página de funções e as linhas da função líder custaram **892 tokens de Markdown e 668 tokens estruturados** em `o200k_base`, com a captura aberta. A CLI e o MCP coincidiram em Windows e WSL2.

| Função | Baseline (ns) | Candidata (ns) | Delta (ns) | Delta de participação no perf diff (pp) |
|---|---:|---:|---:|---:|
| `heavy` | 1.124.248.488 | 1.120.240.472 | −4.008.016 | −0,29 |
| `light` | 268.537.072 | 272.545.088 | +4.008.016 | +0,29 |

```sh
baseline=build/perf-work/cpu.perf.data
candidate=build/perf-work/code-evidence-8d9e3488/candidate.perf.data
perf diff --compute delta --period --sort dso,symbol "$baseline" "$candidate"
/tmp/etl2md-perf/etl2md compare "$baseline" "$candidate" --view cpu.hotspots \
  --window independent --match symbol --weight period --symbol-root build/perf-work/elf-real
```

Por padrão, o etl2md ordena pelo delta absoluto de período. O comando de referência ordena pelo delta assinado de participação. A conferência alinhou as linhas por função. O teste automatizado cobre períodos variáveis, um total que inclui amostras sem mapeamento, rejeição de evento sem período e igualdade entre CLI e MCP.

Na mesma dupla, `delta:desc` priorizou `light` (**+4.008.016 ns**) e `delta:asc` priorizou `heavy` (**−4.008.016 ns**). Nos dois sentidos de ordenação por magnitude, `heavy` ficou primeiro pelo maior período observado, usado no desempate. Windows e WSL2 reproduziram os valores do `perf diff` e a mesma sequência via CLI e MCP em duas páginas de uma linha. O teste também abriu os eventos das páginas e verificou que mudar a ordem invalida o cursor.

O benchmark versionado `hotspot-compare` confere o ranking e os períodos inteiros de cada símbolo, verifica a igualdade entre CLI e MCP e abre a evidência da primeira página de cada ordem. O JSON registra bytes e latência por mensagem. Com `--encoding o200k_base`, registra também tokens de Markdown, conteúdo estruturado e schema.

Uma nova coleta com o workload do repositório, a 499 Hz no WSL2, confirmou deltas de **+8.016.032 ns** para `light` e **+2.004.008 ns** para `heavy`. A participação de `heavy` caiu **0,55 ponto percentual** no `perf diff`, apesar do aumento em período amostrado. Windows e WSL2 reproduziram os valores. No Windows, a primeira página por aumento e as duas inspeções somaram **1.329 tokens de Markdown** e **6.746 bytes de resposta**, com a captura já aberta. Os resultados de uma coleta por lado medem a variação observada entre execuções.

Para repetir em Linux, ajuste `perf` e `etl2md` para os executáveis do ambiente e preserve o ELF no diretório da captura. Se o `perf diff` omitir a coluna DSO ao restringir o módulo, passe seu nome em `--reference-module`.

```sh
work=$(mktemp -d)
g++ -std=c++23 -O2 -g -fno-omit-frame-pointer -pthread tests/perf_workload.cpp -o "$work/perf_workload"
for side in baseline candidate; do
  perf record -e cpu-clock:u -F 499 --call-graph fp --buildid-mmap -o "$work/$side.perf.data" \
    -- "$work/perf_workload" "$work/$side.bin"
done
LC_ALL=C perf diff --compute delta --period --field-separator ';' --sort dso,symbol --dsos perf_workload \
  "$work/baseline.perf.data" "$work/candidate.perf.data" > "$work/perf-diff.txt"
python3 benchmarks/triage_mcp.py ./build/etl2md "$work" "$work/report" "$work" \
  hotspot-compare baseline.perf.data candidate.perf.data "$work/perf-diff.txt" \
  --reference-module perf_workload --pages 2
```

#### Builds distintos com a mesma quantidade de trabalho

Uma segunda coleta no WSL2 usou `cpu-clock:u` a 999 Hz. Os dois builds GCC executaram 1.800 iterações da mesma sequência `light(heavy(state))` e devolveram o mesmo checksum, `13474373304792025091`. O baseline compilou as duas funções com `-O0`. O candidato usou `-O3` em `heavy` e `-Og` em `light`. Os Build IDs foram `2fe03c471c6b072b3d889d42077d552f2110657d` e `b16c92c1d4a46cb887e47f2bccfb17f0e68d23be`.

| Função | Baseline (ns) | Candidata (ns) | Delta por iteração (ns) | Delta de participação (pp) |
|---|---:|---:|---:|---:|
| `heavy` | 968.968.968 | 942.942.942 | −14.458,903 | +0,158 |
| `light` | 247.247.247 | 237.237.237 | −5.561,117 | −0,245 |

A participação de `heavy` subiu enquanto o custo absoluto e o custo por iteração caíram **2,686%** nessa dupla de capturas. A CLI e o MCP direto em Windows e WSL2 reproduziram os períodos e o arredondamento do `perf diff` para os dois símbolos do workload. O `perf diff` resolveu também três amostras do carregador dinâmico. O etl2md incluiu seus períodos nos denominadores (1.216 e 1.181 amostras) e reportou a cobertura de símbolos com os diretórios locais do workload. A diferença percentual desta rodada mede a variação observada entre as duas execuções. Estimar um ganho estável de compilação exige repetições.

```sh
root=build/perf-work/compare-builds
/tmp/etl2md-perf/etl2md compare "$root/baseline/run.data" "$root/candidate/run.data" \
  --view cpu.hotspots --window independent --match symbol --weight period \
  --baseline-symbol-root "$root/baseline" --candidate-symbol-root "$root/candidate" \
  --baseline-work 1800 --candidate-work 1800
```

O teste de símbolos também verifica essa combinação de sinais com entradas determinísticas, incluindo o delta por unidade de trabalho no retorno estruturado.

#### Configuração de amostragem na comparação

Duas capturas reais de `cpu-clock:u` do mesmo ELF usaram alvos de 999 e 499 Hz. O `perf evlist -v` confirmou os alvos, a herança e as exclusões de kernel, hipervisor e convidado. O etl2md mostrou a diferença de alvo na comparação e os mesmos atributos no retorno do MCP. Windows e WSL2 geraram índices V8 idênticos para a captura de 499 Hz. O MCP abriu dois índices reais anteriores, V6 e V7, e devolveu os atributos como desconhecidos.

As fixtures exercitam a rejeição de escopos diferentes e de cada campo estendido `config1`, `config2` e `config3` nas duas ordens de bytes. Também conferem que uma mudança de modo e alvo de amostragem aparece no relatório após reabrir o V8.

## Perfil do próprio etl2md no WSL2

Uma instância Release agrupou por processo as 5.496 amostras do índice do SimpleAllocator, com oito linhas por resposta. Outra instância analisou os arquivos `perf.data` pela CLI e por MCP stdio lançado diretamente. O teste conferiu o Markdown das 401 consultas MCP com a CLI, abriu os eventos de evidência e usou o ELF da captura para resolver símbolos. O `perf script` confirmou 2.666 amostras nos 12 processos da CLI, uma amostra em `seq` e 648 amostras no processo MCP. O ensaio usou `cpu-clock:u` a 999 Hz e relógio monotônico, com os horários de abertura e consultas marcados pelo cliente.

A mediana de nove execuções CLI, cada uma reabrindo o índice, foi 270,68 ms. Na sessão MCP gravada, `open_capture` levou 290,07 ms. Depois de aberta a captura, `query` levou 1,73 ms na mediana e 3,44 ms no P95, com stdio e publicação do Markdown. Na janela de abertura, a construção de `CaptureSnapshot` respondeu por 63 de 228 amostras. Nas consultas com captura aberta, `LifetimeIndex::at` respondeu por 97 de 414 amostras, confirmadas pelo `perf report`.

Na repetição via MCP direto, os dois rankings de três linhas somaram **1.476 tokens** de Markdown. Inspecionar uma amostra de cada função líder acrescentou **603 tokens**. As janelas vieram das marcações do cliente, e cada ranking identificou a função a investigar naquele caminho. A coleta tem amostras de CPU de usuário e zero pilhas. Ela permite localizar o custo de CPU por função e deixa em aberto o caminho de chamadas, o tempo bloqueado e a pressão de memória.

Em um replay inicial, o `diagnose` da captura inteira custou **411 tokens de Markdown** e retornou zero observações na regra de concentração de CPU, que mede a participação do par thread/endereço mais amostrado. A função líder respondeu por **27,6%** das amostras durante a abertura e **23,4%** durante as consultas com a captura aberta. O diagnóstico e os rankings medem concentrações em escalas diferentes.

O diagnóstico agora oferece uma consulta das três funções mais amostradas com os mesmos filtros de CPU. Usando o MCP local por JSON-RPC e os recortes do cliente, a regra por endereço ficou abaixo do limiar na abertura e gerou uma observação na fase de consultas. A ação recuperou `CaptureSnapshot::CaptureSnapshot` e `LifetimeIndex::at` com **63** e **97** amostras, respectivamente. Os dois diagnósticos, dois rankings e duas inspeções somaram **2.769 tokens** de Markdown em `o200k_base`.

Uma repetição no Windows anterior à regra por função consumiu **2.303 tokens** nos dois diagnósticos e rankings e **603 tokens** nas duas inspeções. Os rankings reproduziram as mesmas funções e contagens na captura original. O resultado da abertura exemplifica um caso em que a concentração por endereço fica abaixo do limiar, embora o agregado por função aponte um local de investigação.

A regra `cpu.function.share.v1` agora mostra as duas funções no próprio diagnóstico de cada fase, usando os mesmos recortes temporais. Na abertura, `CaptureSnapshot::CaptureSnapshot` concentrou **63 de 228 amostras (27,63%)**, com **158 de 228** amostras resolvidas. Nas consultas com a captura aberta, `LifetimeIndex::at` concentrou **97 de 414 (23,43%)**, com **383 de 414** resolvidas. Os dois diagnósticos custaram **1.209 tokens** de Markdown em `o200k_base`. Os rankings e as inspeções adicionais corroboraram os nomes, contagens e evidências. A fixture ELF também verifica um caso em que o grupo de endereços sem símbolo supera a função líder, mas suas amostras continuam no denominador integral do diagnóstico.

O replay verifica os 648 eventos do perfil original com servidores Windows e WSL2. Agora cada ranking parte da ação `cpu.functions` retornada pelo diagnóstico da fase. A concentração por par thread/endereço medida na abertura foi **3,07% em 228 amostras**. Na fase de consultas, foi **12,08% em 414 amostras**. A regra usa um limiar de 10%. Preserve `mcp.perf.data`, o JSON com as marcações monotônicas e o ELF gravado em `symbols`.

```sh
profile=build/perf-work/self-release-9b7e1c20
python3 benchmarks/triage_mcp.py /tmp/etl2md-perf/etl2md "$profile" build/triage-self "$profile/symbols" self-profile mcp.perf.data "$profile/measurements.json"
```

Na execução anterior, com os rankings chamados diretamente, a versão de Windows consumiu 2.283 tokens de Markdown. As duas páginas de diagnóstico da execução atual somaram aproximadamente **980 tokens** em `o200k_base`. Os dois diagnósticos, os dois rankings e as duas inspeções coincidiram entre Windows e WSL2 após retirar os identificadores de artefato e os cursores da sessão.

### Atribuição a linhas no próprio etl2md

Uma nova gravação do mesmo workload usou `RelWithDebInfo` com `-O2 -g`. Na abertura, **93 de 170 amostras** foram atribuídas a `CaptureSnapshot::CaptureSnapshot`, das quais **65** caíram na multiplicação por `prime` em `src/core/digest.hpp:74`. Nas consultas com o índice aberto, **66 de 371 amostras** foram atribuídas a `LifetimeIndex::at`, das quais **29** caíram na comparação por identidade em `src/analysis/lifetime.cpp:210`. O `perf script` confirmou os rankings por função e linha nos recortes monotônicos. As inspeções de **E71** e **E202** confirmaram as linhas mais amostradas.

O replay da investigação usou apenas MCP após a coleta e produziu as mesmas contagens e evidências nos servidores Windows e WSL2. Cada fase usou quatro chamadas, de `diagnose` até `inspect`. Os dois rankings por linha custaram **576 e 585 tokens** de Markdown no Windows. A investigação inteira, incluindo abertura, descoberta e fechamento, somou **5.239 tokens** de Markdown em `o200k_base`, com **2.129 bytes enviados** e **29.759 recebidos** em 11 chamadas de ferramenta. As somas dos tempos de ida e volta foram **698 ms** no Windows e **3.318 ms** no WSL2, em execuções locais sem equalização de cache. O ensaio anterior usou um build Release com outras opções de compilação.

Com a ação direta de `diagnose` para as linhas da função líder, o replay da mesma captura usou **três consultas por fase**. O diagnóstico identificou a função, a ação ranqueou suas linhas e `inspect` verificou o evento líder. Windows e WSL2 reproduziram as contagens de `digest.hpp:74` (**65 de 93**) e `lifetime.cpp:210` (**29 de 66**), a cobertura e as evidências `E71` e `E202` conferidas com o `perf script`. A execução Windows, incluindo abertura, descoberta e fechamento, usou **9 chamadas**, **3.609 tokens** de Markdown em `o200k_base` e **24.978 bytes** de resposta. Isso representa duas chamadas e cerca de 31% dos tokens a menos que o replay anterior da mesma captura.

Uma repetição com o mesmo ELF confirmou as duas funções no topo. A linha `digest.hpp:74` concentrou **74 das 97 amostras** de `CaptureSnapshot::CaptureSnapshot`. Em `LifetimeIndex::at`, as amostras se distribuíram entre a comparação de `EventTime` em `lifetime.hpp:20` (**23**) e a comparação do identificador em `lifetime.cpp:210` (**22**). Nos dois ensaios, a função a investigar na fase de consultas foi a mesma, e a linha mais amostrada dentro dela variou.

O agrupamento por processo ou thread passou a reaproveitar até 16 instâncias recentes de cada tipo, em **128 bytes por consulta**. Cada acesso valida novamente o PID ou TID e o intervalo de vida em `(timestamp, sequência)`. A fixture repete a resolução após a reutilização dos IDs e volta a consultar a instância anterior. No WSL2, entre chamadas diretas de `CaptureSnapshot::context` no mesmo binário, o P50 caiu de **34,49 para 26,32 ns por amostra** no SimpleAllocator e de **19,82 para 11,48 ns** na captura perf de 49.770 amostras. Os checksums das atribuições foram iguais.

Na consulta MCP inteira, o ganho foi mais visível na captura de 49.770 amostras. O agrupamento por processo no Windows passou de **7,72 para 6,88 ms** e por processo e thread de **8,54 para 8,08 ms**. No WSL2, o agrupamento por processo e thread passou de **5,21 para 4,97 ms**. No SimpleAllocator, o tempo por processo ficou próximo ao da versão anterior em ambos os sistemas. Na captura de 695 amostras, o agrupamento por processo e thread subiu de **3,26 para 3,38 ms** no Windows e de **0,310 para 0,319 ms** no WSL2. Os valores são medianas dos P50 de oito pares alternados de blocos com 40 consultas. A revisão e o Markdown coincidiram em todas as consultas. O script de A/B e os resultados individuais estão em `build/perf-work/lifetime-lookup-cache-20261204/`.

Para repetir, separe os passos de gravação e investigação. O comando `record` copia o ELF para o diretório de símbolos, grava 401 consultas com o índice aberto e salva a saída de referência do `perf script`. O comando `replay` usa essa referência para verificar as respostas MCP.

```sh
cmake -S . -B /tmp/etl2md-self-lines -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTING=OFF
cmake --build /tmp/etl2md-self-lines --target etl2md --parallel
python3 benchmarks/self_source_profile.py record /tmp/etl2md-self-lines/etl2md \
  build/perf-work/cpu-rank-profile-3c50b6a7/data/SimpleAllocator-storage.etli \
  "$(command -v perf)" build/self-source-profile
python3 benchmarks/self_source_profile.py replay /tmp/etl2md-self-lines/etl2md \
  build/self-source-profile build/self-source-report
```

Para reproduzir o caminho da CLI com um ELF Release e uma cópia local do índice, use o `perf` correspondente ao kernel disponível. O comando grava 12 processos com a mesma consulta.

```sh
perf record -e cpu-clock:u -F 999 --clockid mono --sample-cpu --buildid-mmap -o cli.perf.data -- \
  sh -c 'for i in $(seq 1 12); do "$@" > /dev/null || exit; done' sh \
  ./etl2md query SimpleAllocator-storage.etli --view cpu.hotspots --group-by process \
  --metrics count --sort count:desc --limit 8
```

Para gravar a sessão persistente, use as mesmas opções de `perf record` com `./etl2md mcp --stdio --input-root DIR --output-root DIR` como comando. Envie `initialize`, `notifications/initialized`, `open_capture` e chamadas repetidas de `query` por JSON-RPC. Preserve o ELF gravado para `--symbol-root` e compare `query --view cpu.functions` com `perf report --show-nr-samples`.

### Busca de processos e threads no perfil

O índice de identidades passou a guardar o PID ou TID junto ao ID da instância ordenada. Isso acrescenta quatro bytes por entrada e evita acessar o catálogo completo quando basta comparar IDs. A atribuição reutiliza a busca do processo do cabeçalho quando o proprietário da thread tem o mesmo PID naquele evento.

No Windows, sete pares intercalados do `etl2md_lifetime_lookup_bench` sobre o SimpleAllocator reduziram a mediana da busca isolada de 28,68 para 20,82 ns. Cada execução verificou as 5.496 amostras contra uma varredura linear. As duas compilações resolveram 4.791 amostras e produziram o mesmo checksum.

No WSL2, dois processos MCP receberam a mesma consulta `cpu.hotspots`, agrupada por processo, com oito linhas e a captura aberta em cada servidor. Foram três rodadas de 101 consultas por binário e por índice, no mesmo núcleo, com ordem alternada. O Markdown coincidiu depois de excluir os identificadores de artefato e cursores de sessão. Os valores da tabela são as medianas das três rodadas, incluindo stdio e publicação do Markdown.

| Amostras | P50 anterior | P50 novo | P95 anterior | P95 novo |
|---:|---:|---:|---:|---:|
| 5.496 | 1,021 ms | 0,968 ms | 1,767 ms | 1,820 ms |
| 155.832 | 15,119 ms | 14,465 ms | 19,520 ms | 18,668 ms |

A última rodada do índice maior teve P50 de 14,66 ms antes e 14,76 ms depois. A abertura variou entre rodadas e ficou fora da comparação.

Um experimento posterior testou um cache por consulta com 64 entradas para processos e 64 para threads. Cada acerto exigia que o timestamp permanecesse dentro da instância resolvida. No WSL2, os dois binários foram fixados no mesmo núcleo e consultados alternadamente em cinco rodadas de 80 consultas medidas por versão e por captura, após uma consulta de aquecimento por rodada. A resposta Markdown coincidiu em todas as consultas após remover o caminho de artefato e o cursor. O cronômetro incluiu JSON-RPC e publicação do Markdown e começou com a captura aberta.

| Captura | P50 atual | P50 com cache | P95 atual | P95 com cache |
|---|---:|---:|---:|---:|
| SimpleAllocator, 5.496 amostras | 1,123 ms | 1,151 ms | 1,827 ms | 2,245 ms |
| PowerPoint, 155.832 amostras | 14,393 ms | 15,126 ms | 19,161 ms | 19,601 ms |

A tabela usa a mediana das cinco rodadas. O cache experimental foi retirado após aumentar a latência nas duas capturas. O replay local e os dados por rodada estão em `build/perf-work/context-hints-ab/`. Os executáveis comparados ficam em `/tmp/etl2md-context-hints-ab/` no WSL2. O relatório mede o custo de ponta a ponta do agrupamento por processo. Isolar o custo das buscas restantes exige outro perfil do núcleo.

O cenário reproduzível `cpu-process` de `benchmarks/query_layers.py` mede a mesma consulta por processo em camadas. No Windows, o core, a CLI e o MCP produziram a mesma página, descontando o caminho do artefato e o prefixo de sessão do cursor. O cenário mede uma sessão MCP de 30 consultas antes de iniciar a série de processos CLI.

| Captura | Amostras / grupos | Consulta no core P50 | Markdown no core P50 | MCP com captura aberta P50 / P95 | CLI com abertura P50 |
|---|---:|---:|---:|---:|---:|
| SimpleAllocator | 5.496 / 75 | 0,554 ms | 18,2 µs | 4,834 / 6,861 ms | 189,316 ms |
| PowerPoint | 155.832 / 2 | 11,266 ms | 25,8 µs | 16,863 / 22,588 ms | 317,960 ms |

Em cada sessão Windows, a abertura validou o índice contra o ETL. A chamada de abertura MCP levou **154,309 ms** no SimpleAllocator e **269,449 ms** no PowerPoint. A preparação da sessão, incluindo descoberta de ferramentas, levou **24,707 e 20,813 ms**, respectivamente. Com `o200k_base`, a resposta MCP do ranking usou **431 + 162** e **339 + 130** tokens de Markdown e conteúdo estruturado, respectivamente. A solicitação JSON-RPC usou **65 tokens** em ambas e as definições das ferramentas somaram **4.097 tokens**. Os CSVs do ensaio estão em `build/perf-work/cpu-process-layers/`.

No WSL2, com os arquivos em `/mnt/c`, as consultas no core tiveram P50 de **0,610 e 13,974 ms** e as consultas MCP aquecidas de **0,965 e 14,801 ms**, respectivamente. A renderização no core consumiu **13,0 e 19,4 µs**. A abertura com verificação do índice levou **1.653,255 e 2.963,652 ms**. Copiar o mesmo par ETL/ETLI do SimpleAllocator para o filesystem Linux baixou a abertura para **178,704 ms**, com a consulta MCP em **1,065 ms**. As sessões WSL2 usaram o mesmo binário e núcleo e conferiram a igualdade da página entre os três caminhos. A diferença de abertura é sensível ao local dos arquivos neste ambiente e inclui a verificação do ETL original.

O mesmo benchmark registra picos cumulativos do processo ao abrir e depois das consultas 1, 10 e 30. O Windows expõe pico de memória residente e de commit. O Linux expõe pico residente, por `getrusage` para o core e `VmHWM` para o processo MCP. Os contadores são lidos fora do intervalo temporizado de cada consulta. [Contadores de processo no Windows](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters) · [getrusage no Linux](https://man7.org/linux/man-pages/man2/getrusage.2.html) · [/proc no Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)

| Captura | Windows residente, core / MCP | Windows commit, core / MCP | WSL2 residente, core / MCP |
|---|---:|---:|---:|
| SimpleAllocator | 89,14 / 89,59 MiB | 89,68 / 90,02 MiB | 90,96 / 92,09 MiB |
| PowerPoint | 160,52 / 160,78 MiB | 158,23 / 158,22 MiB | 162,39 / 163,65 MiB |

Nessas execuções, a abertura estabeleceu o pico e as 30 consultas por sessão ficaram dentro desse limite. O ensaio WSL2 usou as cópias no filesystem Linux. O Markdown foi conferido entre core, CLI e MCP. Os CSVs atualizados estão em `build/perf-work/query-memory/`.

### Catálogo dinâmico e custo das ferramentas

O schema de `query` passou a declarar nomes de views, métricas, regras e chaves de ordenação como strings limitadas. `describe` lista os nomes disponíveis na captura aberta e o servidor valida cada nome na consulta. Nas duas compilações Release do Windows, a resposta medida de `tools/list` passou de **15.114 para 13.695 bytes** e a lista de ferramentas passou de **4.097 para 3.731 tokens** com `o200k_base`. A definição de `query` passou de **1.690 para 1.324 tokens**.

O replay por JSON-RPC usou `preview.usb.etl` do Hantek. O cliente descobriu `usb.completion.interval.ns` e as opções da métrica na descrição da timeline, pediu o exemplo executável e seguiu seus argumentos. O catálogo, a descrição do exemplo e o ranking coincidiram entre as duas versões após normalizar o identificador do artefato e o cursor da sessão. O teste MCP verifica também a rejeição de nomes desconhecidos em cada campo alterado.

Na mesma captura, uma descrição focada em `usb.completion.interval.ns` passou a incluir filtros, agrupamentos, projeções e campos de ordenação. O exemplo agrupa por pipe e inclui P99 e máximo. Para obter essas opções e um exemplo executável, o replay anterior fez duas chamadas `describe`, com **3.621 bytes** de resposta e **455 + 535 tokens** de Markdown e conteúdo estruturado. O novo replay fez uma chamada, com **1.362 bytes** e **105 + 268 tokens**. Executar o exemplo novo produziu o mesmo ranking que adicionar manualmente pipe e máximo ao exemplo anterior. A primeira linha teve máximo de **237,4599 ms** e evidências `E39`/`E43`.

### Abertura de ETLI pelo MCP

A leitura de campos de tamanho fixo usa uma cópia de tamanho conhecido quando o campo cabe no bloco já carregado. O leitor usa o caminho de recarga para campos que atravessam blocos e calcula o SHA-256 na leitura de cada bloco. O índice perf gerado no Windows e no WSL2 coincidiu byte a byte com o índice anterior.

No WSL2, dois executáveis Release rodaram em sessões MCP stdio separadas no mesmo núcleo. A medição alternou a ordem das versões, descartou duas aberturas de aquecimento por arquivo e temporizou `open_capture` até a resposta JSON-RPC. Cada captura foi fechada antes da próxima abertura. Os relatórios de overview foram comparados fora da medição e coincidiram quanto à revisão e ao conteúdo, descontados os identificadores de artefato.

| Índice | Armazenamento | Pares | P50 anterior | P50 novo |
|---|---|---:|---:|---:|
| SimpleAllocator, 50,3 MB | Memória | 11 | 215,01 ms | 149,56 ms |
| PowerPoint, 103,6 MB | Memória | 11 | 426,26 ms | 283,91 ms |
| Hantek, 284,5 MB | Disco | 5 | 1.036,96 ms | 701,73 ms |
| `perf stat`, 7,1 kB | Memória | 21 | 0,252 ms | 0,229 ms |

Uma rodada anterior, com 11 pares por índice em memória, retornou 211,53 e 150,40 ms para o SimpleAllocator e 435,39 e 293,78 ms para o PowerPoint. Para repetir o ensaio, use os mesmos arquivos locais nos dois servidores iniciados com a mesma configuração, envie `open_capture` com `storage: "disk"` para o índice do Hantek e compare `query` com `view: "overview"` fora da janela medida.

A verificação da fonte começa com um bloco de 64 KiB e usa blocos de 1 MiB nas leituras seguintes. O SHA-256 continua cobrindo a fonte inteira. A leitura e o checksum do próprio ETLI seguem o mesmo caminho de antes. Uma sondagem isolada no WSL2 motivou a mudança. No ETL mesclado de 436 MB sobre o volume Windows, a varredura com SHA-256 levou **9,25 s** com leituras de 64 KiB e **5,55 s** com leituras de 1 MiB, na mediana de três rodadas.

Na comparação de duas versões Release no mesmo núcleo do WSL2, a abertura verificada do ETL USB do Hantek de 5,1 MB caiu de **253,0 para 224,0 ms** no volume Windows. O mesmo ETLI aberto sozinho ficou em **152,5 e 151,8 ms**. Com os arquivos no filesystem Linux, a abertura verificada ficou em **31,34 e 31,18 ms**. Na captura perf pequena no volume Windows, ficou em **63,59 e 64,09 ms**. Cada valor é a mediana de 11 pares após dois aquecimentos. O Markdown de overview coincidiu em todos os ensaios. Uma fixture de mais de 2 MiB confere o SHA-256 armazenado e verifica que alterar o último byte da fonte provoca `INDEX_STALE`.

Na captura mesclada de 436 MB, a abertura verificada pelo MCP com armazenamento em disco caiu de **14,33 para 11,23 s** no WSL2 lendo o volume Windows, na mediana de três pares alternados após um aquecimento. O overview também coincidiu nesse recorte.

Em um segundo ensaio, o leitor do próprio ETLI passou a usar blocos de **1 MiB** para índices maiores que esse tamanho. No WSL2, a abertura isolada do ETLI mesclado do Hantek, com **285 MB** no volume Windows e armazenamento em disco, caiu de **5,77 para 3,83 s** na mediana de três pares. A abertura isolada do índice de gravação de 5,2 MB caiu de **152,0 para 117,1 ms** no volume Windows, na mediana de 11 pares. No filesystem Linux, ficou em **27,3 e 28,4 ms**. Os relatórios coincidiram. Um teste cria um índice que usa os blocos maiores, verifica a equivalência com o relatório da fonte e confirma a rejeição de um checksum alterado.

Com apenas `merged-usb.etli` no diretório de entrada, o MCP no Windows e no WSL2 devolveu `standalone_index`, `source=etl` e `storage=disk`. A consulta reutilizou o identificador de `structuredContent` para ranquear **8.776 conclusões USB pareadas** e abriu os dois eventos da transferência de **212,4964 ms**. O teste de portabilidade de perf também verifica os modos `raw` e `verified_index`.

Do achado de **212,4964 ms** no ETL físico mesclado, três ações do MCP abriram o intervalo
`[1425884700, 1638381100) ns`. Encontraram **2 pedidos de arquivo**, **1 conclusão de disco** e
**908 esperas na fila pronta**. O pedido de arquivo mais lento foi uma escrita do PID 4 de
**540,5 µs** (`E257901/E257962`); a escrita no disco 0 levou **401,6 µs** (`E257909/E257950`).
A maior espera na fila pronta foi de **1,8614 ms** no TID 2336 (`E265236/E265358`).
O teste confere o intervalo da transferência com o xperf, executa os três atalhos no ETL e no ETLI
e verifica que ambos reproduzem as contagens e evidências. Cada ranking devolve até três linhas.
Os resultados descrevem atividade simultânea do sistema. O vínculo causal da espera USB continua indeterminado.
Com o ETLI aberto, o replay do pacote Windows recebeu **9.567 bytes JSON-RPC** nas quatro respostas
do achado e dos rankings. O MCP do WSL2 devolveu as mesmas linhas e evidências sobre o mesmo ETLI.

As descrições de abertura acrescentaram **25 tokens** ao catálogo `tools/list`, que passou de **3.733 para 3.758 tokens** em `o200k_base`, medidos com `benchmarks/token_budget.py --catalog-only`.

Com a seleção de regra e PID em `describe`, o catálogo passou de **3.758 para 3.792 tokens**. No ETLI isolado do Hantek, a ação de `describe` para `usb.transfer.latency.v1` devolveu um achado acima do limiar padrão e abriu **E256757** e **E266608**, separados por **212,4964 ms**. O exemplo CLI, o relatório da regra e os artefatos publicados coincidiram.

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

### Timeline USB e achados por camada

O benchmark `query_layers.py` aceita os cenários `usb-threshold` e `usb-findings`. O primeiro ranqueia janelas de 100 ms por pipe, com contagem inclusiva a partir de 100 ms, denominador, P99 e máximo. O segundo enumera os pares que atingiram o mesmo limiar. Cada rodada confere a igualdade do Markdown entre núcleo, CLI e MCP e verifica os arquivos publicados. Na timeline, o MCP também retorna as linhas estruturadas.

Nos três sistemas, o ETL e o ETLI estavam no volume Windows. A visualização produziu **138 grupos de janela e pipe** e **dois achados**, e a gravação física produziu **404 grupos** e **um achado**. Na tabela, cada valor é a mediana de três rodadas de 30 consultas por cenário na captura de gravação. A CLI inclui o lançamento do processo e a abertura do índice. O MCP usa a captura já aberta.

| Host | Consulta | Núcleo, P50 (ms) | Markdown, P50 (ms) | CLI, P50 (ms) | MCP, P50 / P95 / P99 (ms) |
|---|---|---:|---:|---:|---:|
| Windows | Timeline | 0,878 | 0,019 | 59,484 | 5,458 / 9,114 / 9,954 |
| Windows | Achados | 0,035 | 0,011 | 59,918 | 3,898 / 6,361 / 8,972 |
| WSL1 | Timeline | 0,597 | 0,014 | 57,231 | 2,887 / 5,705 / 6,281 |
| WSL1 | Achados | 0,032 | 0,009 | 55,883 | 2,039 / 3,740 / 5,200 |
| WSL2 | Timeline | 0,709 | 0,015 | 291,340 | 1,884 / 3,193 / 5,094 |
| WSL2 | Achados | 0,039 | 0,010 | 289,116 | 0,901 / 1,772 / 2,414 |

Na timeline da gravação, a primeira resposta do MCP depois de abrir a captura teve mediana de **5,745 ms** no Windows, **3,111 ms** no WSL1 e **2,046 ms** no WSL2. Os CSVs em `build/perf-work/usb-threshold-layers/` registram também o tempo de abertura, os bytes de cada camada e a memória quando o sistema fornece a medida.

Em três pares alternados no WSL2, o ETL e o ETLI foram copiados byte a byte para o filesystem Linux. Na timeline da gravação, o P50 da CLI passou de **279,500 para 46,373 ms**, e a mediana de abertura dentro do MCP passou de **281,159 para 49,837 ms**. A consulta MCP com a captura aberta ficou em **1,878 e 1,905 ms**, respectivamente. A diferença observada se concentra na abertura pelo volume compartilhado. Os três hosts geraram o mesmo Markdown para ambas as capturas e consultas, após normalizar as quebras de linha.

Na rodada Windows com `o200k_base`, uma página da timeline com oito linhas usou **721 tokens de Markdown** e **1.046 tokens de conteúdo estruturado**. O pedido JSON-RPC usou **106 tokens**. Essa medição inclui as linhas estruturadas e os atalhos da consulta.

```sh
python3 benchmarks/query_layers.py /caminho/etl2md /caminho/etl2md_query_layers_bench \
  recording.etl recording.etli --scenario usb-threshold
```

Habilite `ETL2MD_BUILD_BENCHMARKS` ao configurar o build. Use `--scenario usb-findings` para medir a consulta de achados ou `--encoding o200k_base` com `tiktoken` para medir o contexto.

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

### Perfis de compilação após a integração do backend perf

Três ZIPs Windows x64 foram gerados da mesma árvore (`9dff5a8`) com GCC 16.2 e UCRT. Os três usaram
`ETL2MD_MINGW_STATIC_RUNTIME=ON`, com `-O2 -DNDEBUG` ou `-O3 -DNDEBUG` em
`CMAKE_CXX_FLAGS_RELEASE`. O perfil LTO usou `ETL2MD_RELEASE_IPO=ON` e o GNU Make da toolchain em
`MAKE`. Os hashes SHA-256 do CPack conferiram. Os três executáveis importaram apenas DLLs do Windows e UCRT.

| GCC Release | EXE (bytes) | ZIP (bytes) | Link (s) | USB CLI / MCP (ms) | Arquivos CLI / MCP (ms) | CPU perf CLI / MCP (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `-O2` estático | 3.945.486 | 1.690.733 | 0,535 | 91,96 / 2,84 | 921,49 / 5,29 | 67,46 / 5,05 |
| `-O3` estático | 4.300.302 | 1.845.464 | 0,534 | 89,61 / 2,83 | 688,28 / 5,60 | 62,01 / 5,23 |
| `-O3` estático com LTO | 3.848.206 | 1.662.932 | 65,338 | 93,01 / 2,90 | 687,72 / 5,51 | 60,07 / 4,87 |

O tempo de link vem do log do Ninja, durante builds que se sobrepuseram na mesma máquina. As consultas foram
medidas depois dos builds, alternando a ordem dos perfis. São medianas de 15 execuções CLI com novo processo e
cache de arquivos aquecido, e de 31 chamadas MCP com a captura já aberta. As consultas ranquearam cinco
transferências USB no ETL físico do Hantek, cinco operações de arquivo por duração no ETLI de gravação do
LibreScope e 50 hotspots por período no `perf.data` de CPU. Todos os relatórios coincidiram entre CLI, MCP e
perfis, excluídos identificadores de artefato e cursor. O benchmark também conferiu os artefatos gravados pelo MCP.

O perfil padrão `-O3` com runtimes MinGW estáticos reduziu em 25% o tempo mediano da CLI no ETLI de gravação
em relação a `-O2`. O LTO reduziu o ZIP em 9,9% em relação ao pacote padrão, com diferenças inferiores a
0,4 ms nas consultas MCP. Os três ZIPs extraídos passaram pelo smoke USB, limites de acesso e concorrência do
MCP e fixtures `perf.data` com o `PATH` restrito ao Windows.

`benchmarks/package_profiles.py` recebe a raiz das capturas, os três caminhos relativos em
`--usb`, `--file` e `--cpu`, e um `--profile NOME=EXE` por binário extraído. O JSON de `--out`
registra as amostras individuais, P50/P95/P99 e os hashes dos executáveis. Os pacotes e as medições desta
rodada estão em `build/perf-work/optimization-audit-20261204-150208/`.

O workflow do Windows verifica o SHA-256 e executa o binário extraído antes de anexar o ZIP. Com o `PATH` limitado ao Windows, o smoke test também verifica os guias instalados, indexa um ETL USB sintético, confere o Markdown da mesma consulta no CLI e no MCP e segue um ID de evidência. O executável extraído também executa a suíte de fixtures `perf.data`. Uma repetição local com o perfil Release estático UCRT gerou um ZIP de 1.565.089 bytes. O binário extraído abriu a captura real mesclada do Hantek e a captura perf do próprio etl2md, reproduzindo 8.776 conclusões USB e 648 amostras de CPU. A tabela de imports mostrou apenas DLLs do Windows, incluindo o UCRT.

O perfil estático agora inclui o gerador de ETL e os executáveis dos testes de consulta e símbolos. O `objdump` confirmou apenas DLLs do Windows nos quatro binários. O CTest local passou em **11 de 11** com apenas `System32` e o diretório do Windows no `PATH`. O gerador criou o ETL do smoke test sob a mesma restrição, e a suíte portátil de `perf.data` passou com o executável extraído do ZIP de **1.686.601 bytes**. O workflow aplica esse `PATH` ao CTest e à geração da fixture do pacote.

O replay atual com GCC Release `-O3` e runtime UCRT estático gerou um ZIP de **1.655.401 bytes** e conferiu seu SHA-256 antes da extração. Com o `PATH` limitado ao Windows, a versão extraída passou pelo smoke ETW e pela suíte portátil de fixtures perf. Em um diretório de trabalho separado, abriu os **8.776 pares USB** no ETL bruto e no índice mesclado do Hantek. A consulta de catálogo filtrada encontrou `cpu-clock:u` na captura perf com 34 atributos e sua ação abriu o ranking MCP. Um ETLI V8 de page faults retornou **545 amostras com período conhecido**, somando **17.440**. A CLI extraída coincidiu com a CLI do build para os três casos.

Uma nova compilação do mesmo perfil produziu **1.667.442 bytes no ZIP** e **3.878.414 bytes no executável extraído**. Depois de conferir o SHA-256, o smoke gerou e abriu o índice com caminhos relativos em um diretório temporário e executou o MCP a partir desse diretório. O teste descobriu a métrica de cadência USB por `describe`, seguiu o exemplo por pipe e comparou no CLI e no MCP o ETL sintético com seu índice. A suíte `perf.data` passou com o `PATH` limitado ao Windows. A tabela de imports confirmou as DLLs do sistema e do UCRT. Em capturas reais, o binário extraído abriu os eventos USB a partir do flush do Hantek e seguiu o catálogo do perfil perf do etl2md até as **648 amostras de CPU**. ZIP e checksum locais estão em `build/perf-work/package-latest-verified/dist/`.

O pacote atual, em `build/perf-work/package-current-20261204/dist/`, tem **1.683.386 bytes no ZIP** e **3.919.374 bytes no executável extraído**. O SHA-256 coincidiu com o checksum do CPack. O workflow passou a conferir a tabela de imports do PE antes de executar o smoke com o `PATH` restrito ao Windows. O smoke verifica os avisos de licença, o limiar inclusivo USB e o atalho de achados. No pacote extraído, as fixtures `perf.data` passaram, a captura USB real devolveu os mesmos dois pares a partir de 100 ms e os replays de sincronização devolveram **quatro pares do Hantek** e **dois `fsync` do WSL2** a partir de 10 ms. O replay da rotação também recuperou a pilha e o bloqueio da thread do gravador. O `actionlint` aprovou os dois workflows.

O pacote com as regras de falha USB e concentração de CPU por função está em `build/perf-work/package-diagnose-current-20261204/dist/`. O ZIP de **1.730.489 bytes** passou na verificação SHA-256. Com o `PATH` restrito ao Windows, o executável extraído passou pelo smoke de USB e pelas suítes de `perf.data` e símbolos ELF. A suíte de símbolos recebeu ferramentas LLVM por caminho explícito. O smoke percorreu a falha sintética desde `diagnose` até `findings` e `inspect`. Nos replays reais por MCP, o índice do Hantek voltou a mostrar **0 falhas em 8.776 conclusões decodificadas**, e o perfil do etl2md reproduziu as funções líderes da abertura e das consultas com **1.209 tokens** de Markdown nos dois diagnósticos.

### Revalidação de uma cópia limpa

A cópia de **161 arquivos de código, testes e configuração** foi montada a partir da árvore de trabalho, incluindo arquivos novos que o Git não ignora. A configuração Release do Windows com GCC 16.2 e UCRT estático passou nos **8 testes** disponíveis sem capturas externas. A configuração do workflow Linux com GCC 13 passou nos **5 testes exigidos** no WSL2. O build WSL1 passou em **7 testes**, incluindo portabilidade USB, portabilidade perf e símbolos ELF com LLVM e LLD 18.

O ZIP dessa cópia, em `build/perf-work/release-audit-20261204-103946/dist/`, tem **1.739.417 bytes**. O SHA-256 do CPack conferiu. O executável extraído passou nas suítes de USB, `perf.data` e símbolos ELF com o `PATH` restrito aos diretórios do Windows. Os replays do pacote e do WSL1 reproduziram o diagnóstico relativo da cadência do LibreScope e as linhas líderes de CPU do próprio etl2md, com as mesmas evidências vistas no WSL2.

Na mesma rodada, as validações independentes com `xperf` conferiram o ranking de **5.496 amostras de CPU**, os frames inline e referenciados, **177.912 trocas de contexto** no PowerPoint, **1.286 conclusões de disco** e **229.840 pedidos de arquivo** na captura do Explorer. A atribuição a funções de CPU do LibreScope ao vivo continua pendente de amostragem de pilhas, pois o WPR recusou esse perfil no ambiente atual.

A etapa de publicação do workflow foi executada localmente com `gh` simulado, em sete cenários. Uma release editável com dois anexos presentes e digest divergente agora gera erro. Releases com anexos correspondentes terminam com sucesso e, quando faltar um anexo em uma release editável compatível, a etapa envia apenas esse arquivo. O `actionlint` passou nos workflows Windows e Linux.

### Pacote com o percurso de CPU até a linha de código

Em `build/perf-work/distribution-20261204-115127/`, uma cópia limpa de **163 arquivos** produziu um ZIP de **1.783.371 bytes** e um executável de **4.155.918 bytes** com GCC 16.2, `-O3` e runtimes MinGW linkados estaticamente. O SHA-256 do ZIP coincidiu com o checksum do CPack. A tabela PE apresentou apenas DLLs do Windows e UCRT. O build limpo passou em **8 testes no Windows** e **10 no WSL2**, incluindo as cinco coletas Linux ao vivo e a fixture ELF AArch64. Os dois workflows passaram no `actionlint`.

Com o `PATH` restrito ao Windows, o binário extraído passou pelo smoke USB, pela suíte `perf.data` e pela suíte ELF. O replay de CPU recebeu o `llvm-symbolizer` por caminho absoluto e reproduziu **30 amostras na linha 18 e cinco na linha 17** da função `heavy`. O replay ETW no ETL físico do Hantek voltou a abrir **E334669**. A cópia paralela em `C:\Traces\builds\distribution-20261204-115127` teve o mesmo SHA-256 do executável extraído e respondeu a `initialize` e `tools/list` com as raízes usuais de entrada e saída do Codex.

### Pacote com comparações navegáveis

O pacote em `C:\Traces\builds\package-replay-20261204-124023` contém um ZIP de **1.802.449 bytes**, o checksum do CPack e um executável de **4.206.606 bytes**. O Release usou GCC 16.2 com o runtime do MinGW linkado estaticamente. O SHA-256 coincidiu antes e após a cópia. A tabela de imports do executável mostrou apenas DLLs do Windows e UCRT. Com o `PATH` restrito ao Windows, a extração passou nos testes de USB, `perf.data` e símbolos ELF. O smoke executado pelo workflow agora segue as ações de cadência e de cauda de latência dos dois handles da comparação USB e verifica os valores e eventos retornados.

O executável empacotado reproduziu **37 relatórios** do build local, entre comparações, detalhes e inspeções. A conferência retirou o identificador de artefato e o prefixo de sessão do cursor. O replay incluiu USB ao vivo e em gravação no ETL e ETLI, comparação de **27.776 bytes** lógicos entre ETW e perf em ambos os sentidos e comparação de tempo ativo da GPU no Time Spy. Em uma sessão JSON-RPC iniciada da cópia em `C:\Traces`, o MCP abriu os índices nas raízes usuais, comparou o P99 e seguiu o atalho até o pico de **213,1157 ms**.

### Pacote com histogramas

O pacote em `C:\Traces\builds\distribution-histogram-20261204-132026` contém um ZIP de **1.816.738 bytes** com SHA-256 do CPack e um executável de **4.238.350 bytes**. O build Release usa GCC, `-O3`, UCRT e os runtimes MinGW linkados estaticamente. Os imports PE contêm DLLs do Windows e UCRT. Com o `PATH` limitado aos diretórios do Windows, o executável extraído passou no smoke de USB, nas suítes de `perf.data` e símbolos ELF e no replay de histogramas do Hantek no ETL e ETLI. O smoke do pacote confere os limites inclusivos e a igualdade do relatório CLI e MCP.

O cadastro global `etl2md` do Codex passou a usar o executável desse pacote. Uma sessão lançada com os argumentos lidos de `codex mcp get etl2md --json` negociou o protocolo, descobriu o parâmetro de histograma, abriu o ETLI da gravação a partir de `C:\Traces\input` e publicou o relatório em `C:\Traces\output`. Os bytes do Markdown no protocolo coincidiram com os do arquivo, e o histograma devolveu **1.714 / 4 / 1 / 0 / 1**.

O build WSL1 passou nos **sete testes portáteis** e reproduziu as cinco classes dos dois ETLIs físicos. A primeira execução do teste de portabilidade comparou `io.perf.data` com um ETLI de um corpus anterior. O WSL1 e o Windows produziram o mesmo SHA-256 para o novo índice desse arquivo. A revalidação do WSL1 usou o corpus de referência atual, também usado pelos testes de portabilidade no Windows e no WSL2.

O pacote posterior em `C:\Traces\builds\distribution-io-20261204-133202` inclui comparação por faixa para bytes por operação e para métricas com percentil. O ZIP de **1.819.017 bytes** passou na verificação do SHA-256. O executável de **4.242.446 bytes** passou no smoke USB, nas fixtures perf e ELF e no replay comparativo ETLI Windows versus ETLI perf, com o `PATH` limitado ao Windows. O cadastro global do Codex aponta para esse pacote. Uma nova sessão lançada com os argumentos cadastrados publicou e conferiu o relatório do ETLI físico do Hantek.

O pacote em `C:\Traces\builds\distribution-stacks-20261204-134656` inclui a recuperação de pilhas de CPU inline e por referência ao cache. O ZIP de **1.822.675 bytes** passou na verificação do SHA-256. Com o `PATH` restrito ao Windows, o binário extraído passou pelo smoke USB e pelas fixtures `perf.data` e reproduziu os **35 frames** e os IDs de definição de `E118247`. O cadastro global do Codex foi atualizado para esse executável, e uma sessão com os argumentos cadastrados publicou novamente o relatório do ETLI físico do Hantek.

O pacote em `C:\Traces\builds\distribution-switch-in-20261204-140106` acrescenta a pilha do retorno à CPU e linhas de PDB nas pilhas recuperadas. O ZIP de **1.825.521 bytes** passou na verificação do SHA-256. Com o `PATH` restrito ao Windows, o pacote extraído passou no smoke USB, nas fixtures `perf.data` e no teste CLI/MCP com o PDB real do CoreCLR. Também reproduziu o StackWalk `E789832` com **64 frames exibidos**. O cadastro global do Codex aponta para esse executável.

O pacote posterior em `C:\Traces\builds\distribution-io-status-20261204-141823` incorpora o catálogo de métricas temporais e os filtros por status de arquivo e disco. O ZIP de **1.834.810 bytes** passou na verificação SHA-256. O executável extraído passou no smoke USB, nas suítes `perf.data` e ELF e no replay comparativo Hantek/perf com o `PATH` restrito ao Windows. O CTest passou em **11 de 11** no Windows e **12 de 12** no WSL2. O cadastro global do Codex foi atualizado para esse pacote. Uma sessão com os argumentos cadastrados confirmou os seletores em `tools/list`, abriu o ETLI USB físico em `C:\Traces\input` e conferiu o Markdown publicado em `C:\Traces\output`.
