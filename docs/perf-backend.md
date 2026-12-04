# Capturas Linux com perf

O etl2md abre arquivos `perf.data` finalizados diretamente no Windows e no Linux. A leitura funciona offline e dispensa o executável `perf` na máquina de análise. Para gravar, use `perf record` no Linux com os eventos que o kernel disponibiliza. Em ambientes virtualizados, comece com `cpu-clock:u` e confira separadamente a disponibilidade da PMU e dos tracepoints. [Formato de arquivo](https://github.com/torvalds/linux/blob/master/tools/perf/Documentation/perf.data-file-format.txt) · [ABI dos eventos](https://github.com/torvalds/linux/blob/master/include/uapi/linux/perf_event.h)

## Comparação dos caminhos de ingestão

No WSL2, com perf 6.8.12, comparamos a saída de texto de `perf script` com um plugin experimental
`dlfilter` C++ de ABI C. O plugin escreve registros binários com IP, PID, TID, CPU, timestamp, ID do
evento, período, peso, origem dos dados, callchain e payload bruto. O script de medição conferiu a sequência,
PID, TID, CPU, timestamp em nanossegundos, período, identidade do evento e IP quando presente na linha de
texto. O corpus de CPU trouxe 249.018 entradas de callchain e o de scheduler trouxe 18.652 bytes de
payload bruto. Os campos de peso e origem foram transmitidos pelo protótipo. As duas capturas só
permitiram validar a presença dos campos no formato de saída. [ABI do dlfilter no perf 6.8](https://github.com/torvalds/linux/blob/v6.8/tools/perf/include/perf/perf_dlfilter.h)

| Captura real | Amostras exportadas | Cabeçalhos na leitura nativa | Texto (bytes) | Binário (bytes) | Texto / plugin / leitura nativa (ms) |
|---|---:|---:|---:|---:|---:|
| CPU `cpu-clock:u` | 49.770 | 49.964 | 6.821.514 | 6.371.904 | 115,83 / 16,90 / 65,32 |
| Scheduler | 333 | 437 | 31.302 | 47.956 | 166,11 / 16,92 / 4,40 |

Os tempos são medianas de 12 processos por caminho, iniciados em ordem rotativa, com cache quente,
capturas no filesystem do WSL2 e saída para `/dev/null`. As exportações incluem a formatação dentro
do perf. A leitura nativa inclui a construção do snapshot e um resumo `describe`; as saídas têm escopos
diferentes. `perf report -D` confirmou os dois totais de amostras e de cabeçalhos. O plugin reduz o
custo de exportar amostras e exige o executável Linux `perf`. O callback de amostras deixa de fora
registros de mapeamento, processo e perda. Para ingestão offline portátil, o projeto usa o leitor
nativo. `perf script` e `perf report` servem como referências independentes.
[Contrato do callback](https://www.man7.org/linux/man-pages/man1/perf-dlfilter.1.html)

Com `perf_dlfilter.h` da versão do perf, salve o cabeçalho e compile o protótipo a partir da raiz
do repositório. Informe as capturas e o caminho do perf que funciona no ambiente.

```bash
g++ -std=c++23 -O2 -Wall -Wextra -fPIC -shared -I /pasta/do/cabecalho \
  benchmarks/perf_dlfilter.cpp -o samples.so
python3 benchmarks/perf_ingestion_paths.py --plugin ./samples.so --etl2md ./build/etl2md \
  cpu.perf.data sched.perf.data > ingestion-paths.json
```

O replay local em `build/perf-work/ingestion-paths-20261204/` usa `large-cpu.perf.data` de
`query-bench-9f1ca66f/` e `sched.perf.data` de `clean-ci-20261204-142019/portability-corpus/`.

```sh
perf record -e cpu-clock:u -F 499 --sample-cpu --call-graph fp -o cpu.perf.data -- ./meu_programa
etl2md describe cpu.perf.data --view cpu.hotspots
etl2md query cpu.perf.data --view cpu.hotspots --perf-event 1 --sort period_desc --limit 10
etl2md query cpu.perf.data --view cpu.calltree --perf-event 1 --limit 10
```

Compile o programa com frame pointers se usar `--call-graph fp`. Escolha o ID retornado por `describe` para aquela captura. Em MCP, o mesmo parâmetro vai em `filter.perf_event` de `query`. Use `describe` depois de `open_capture` para localizar os IDs em `structuredContent.perf_events` e as views no Markdown. `cpu.hotspots` informa separadamente contagem e soma dos períodos. Quando há mais de um evento de CPU, escolha um deles antes de agregar. A soma é calculada sobre as amostras retidas e depende do evento selecionado. Em particular, ciclos, page faults e nanossegundos descrevem grandezas distintas.

Em capturas por período fixo com `perf record -c N`, o etl2md usa o atributo de gravação quando o registro de amostra omite `PERF_SAMPLE_PERIOD`. `describe` informa a origem em `sampled_period_source`. O valor presente na amostra tem precedência. Se a captura usa frequência e omite o período por amostra, o peso permanece indisponível. A soma representa os períodos das amostras retidas. [Leitura de amostras no perf](https://github.com/torvalds/linux/blob/v6.8/tools/perf/util/evsel.c#L2232-L2236)

Para atribuir page faults amostrados a funções, grave `perf record -e page-faults:u -c 32 --buildid-mmap -o faults.perf.data -- ./meu_programa`. Abra a captura com símbolos locais e passe `view: "cpu.hotspots"` e o ID de `page-faults:u` em `perf_event` para `describe`. A ação devolvida consulta até cinco grupos por símbolo e ordena pela soma dos períodos, quando disponível. O grupo `N/A` mostra o peso das amostras sem função resolvida. Se nenhum símbolo estiver disponível, a ação consulta endereços por thread. O ranking atribui as amostras pelo IP observado. Na CLI, use `etl2md describe faults.perf.data --view cpu.hotspots --perf-event ID --symbols local --symbol-root DIR`.

Quando a amostra contém `PERF_SAMPLE_READ`, a view `events` e o `inspect` expõem uma leitura acumulada com a quantidade de membros em `perf.read.nr`. Os índices de membro começam em zero. `perf.read.0.value` é o valor bruto de 64 bits, `.id` é o ID gravado pelo kernel, `.event` é o ID `perf_event` do catálogo quando identificado e `.lost` é o contador de perdas do membro quando gravado. `perf.read.time_enabled_ns` e `perf.read.time_running_ns` aparecem se o formato os registrar. Em grupos sem ID, as posições continuam disponíveis. O leitor retém até 64 membros por amostra e identifica leituras maiores como parciais. [ABI do perf](https://github.com/torvalds/linux/blob/master/include/uapi/linux/perf_event.h) · [Amostragem pelo líder de grupo](https://github.com/torvalds/linux/blob/master/tools/perf/Documentation/perf-list.txt#L1475-L1489)

```sh
perf record --no-inherit -e '{cpu-clock:u,page-faults}:S' -F 199 -o counters.perf.data -- ./meu_programa
etl2md query counters.perf.data --view events --event-id 9 --limit 10 \
  --field perf.read.0.value --field perf.read.1.value --field perf.read.1.event
```

No MCP, passe os mesmos nomes em `fields` ou em `filter.where`. O período amostrado e a leitura acumulada são campos distintos. As propriedades preservam os valores brutos, inclusive em capturas com multiplexação. Recrie índices antigos a partir do arquivo original para recuperar essas leituras.

`perf record -s` também pode emitir `PERF_RECORD_READ` com contadores por thread. Consulte esses registros com `--event-id 8` ou `filter.event_id: 8` no MCP. Eles expõem as mesmas propriedades `perf.read.*`, o PID/TID gravado e o timestamp quando o trailer o informa. `--perf-event` permite restringir aos registros cujo atributo foi identificado. Quando o layout do registro é ambíguo, o cabeçalho fica disponível com o payload opaco. [Registro `PERF_RECORD_READ`](https://github.com/torvalds/linux/blob/master/include/uapi/linux/perf_event.h) · [Opção `perf record -s`](https://github.com/torvalds/linux/blob/master/tools/perf/Documentation/perf-record.txt)

### Capturas `perf stat record`

Em um `perf.data` produzido por `perf stat record`, `--event-id 76` seleciona as leituras de contadores e `--event-id 77` seleciona os marcadores de rodada. Filtre o evento com o ID de `describe`. A leitura expõe `perf.stat.value`, `perf.stat.time_enabled_ns` e `perf.stat.time_running_ns`, tal como gravados. `perf.stat.cpu` preserva `-1` quando o contador não está associado a uma CPU específica, e `perf.stat.thread_index` mantém a posição no mapa de threads. O cabeçalho recebe o TID quando o mapa o identifica. [Formato dos registros de estatística](https://github.com/torvalds/linux/blob/master/tools/lib/perf/include/perf/event.h#L378-L427)

```sh
perf stat record -I 250 -e cpu-clock,page-faults -o stat.perf.data -- ./meu_programa
etl2md query stat.perf.data --view events --event-id 76 --perf-event 2 \
  --field perf.stat.value --field perf.stat.time_running_ns
```

Os valores representam leituras acumuladas. Em capturas de `stat`, o tempo da consulta é o tempo decorrido até a rodada que fechou a leitura. Leituras sem marcador posterior ficam com horário indisponível. Se houver eventos com relógio do kernel no mesmo arquivo, consulte `perf.stat.elapsed_ns` nos marcadores de rodada para ver o tempo decorrido no relógio do `stat`. A CLI e o MCP usam os mesmos campos e filtros. [Manual do perf stat](https://github.com/torvalds/linux/blob/master/tools/perf/Documentation/perf-stat.txt)

`perf.stat.delta` é a diferença bruta entre duas rodadas consecutivas válidas para o mesmo contador, CPU e posição no mapa de threads. `perf.stat.delta_enabled_ns` e `perf.stat.delta_running_ns` registram as diferenças dos tempos do contador. `perf.stat.interval_ns` registra a duração da janela. `perf.stat.previous_event` contém o número do evento anterior, por exemplo `8` para `inspect E8`. Uma diferença medida pode valer zero. A primeira leitura, um reset, uma lacuna, uma duplicata ou uma rodada incompleta podem deixar esses campos indisponíveis. O delta preserva a unidade original e pode ser consultado sem aplicar escala por multiplexação. Recrie índices anteriores para incluir os novos campos.

```sh
etl2md query stat.perf.data --event-id 76 --where perf.stat.delta:exists \
  --field perf.stat.delta --field perf.stat.interval_ns --field perf.stat.previous_event
```

Use a timeline `perf.stat.delta` para ordenar janelas de um contador. `describe --view timeline` indica os IDs com diferenças temporizadas e suas unidades. Selecione um ID por consulta. Cada diferença inteira vai para o bucket da rodada de fechamento, mesmo se a rodada anterior estiver fora da janela. `count` inclui as leituras temporizadas e `observed` conta aquelas com diferença conhecida. A soma representa as diferenças observadas na seleção. Para restringir um escopo, filtre CPU, TID ou o ID bruto com `--where perf.stat.id:eq:ID`. Para consultar a leitura anterior, use `inspect` com o ID indicado por `perf.stat.previous_event`. A API conserva a unidade em `structuredContent.timeline_counter`. Em uma captura com relógios incompatíveis, as diferenças sem timestamp continuam disponíveis em `events`.

Em `compare`, os conjuntos de pares CPU e slot de thread da seleção devem coincidir, assim como os pares com deltas integralmente medidos. Use `--cpu N` para comparar uma CPU comum em capturas feitas com listas diferentes de CPUs. No MCP, passe `filter.cpu`. As evidências incluem o ID bruto, CPU e slot das leituras exibidas.

```sh
etl2md describe stat.perf.data --view timeline
etl2md query stat.perf.data --view timeline --metric perf.stat.delta --perf-event 1 \
  --bucket 250ms --metrics count,observed,sum,p95,max --sort p95:desc --limit 8
```

```sh
perf record -a -e sched:sched_switch -e sched:sched_wakeup -e sched:sched_wakeup_new -e sched:sched_migrate_task -o sched.perf.data -- ./meu_programa
etl2md query sched.perf.data --view scheduler.running --limit 10
etl2md query sched.perf.data --view scheduler.ready --limit 10
etl2md query sched.perf.data --view scheduler.blocked --sort duration_desc --limit 10
etl2md query sched.perf.data --view scheduler.wakeups --tid 12 --limit 10
etl2md query sched.perf.data --view scheduler.migrations --where dest_cpu:eq:2 --limit 10
etl2md query sched.perf.data --view events --where prev_pid:eq:19 --limit 10
etl2md query sched.perf.data --view events --event-id 9 --group-by event,property:prev_pid --sort count_desc
etl2md query cpu.perf.data --view cpu.hotspots --perf-event 1 --group-by thread,time_bucket --bucket 50ms --sort time_asc
```

Use as permissões de profiling adequadas para a captura de scheduler em todo o sistema. A investigação de scheduler usa as trocas de contexto e os wakeups observados. As durações de fila pronta incluem o intervalo até o switch-in correspondente. Se a captura reporta perda, o leitor evita afirmar continuidade dos intervalos sem evidência de qual CPU ou trecho foi afetado. [Leitor de metadados de tracepoints do perf](https://github.com/torvalds/linux/blob/master/tools/perf/util/trace-event-read.c)

Os schemas incluídos no `perf.data` permitem ler campos escalares, endereços de 32 ou 64 bits, arrays fixos de `char` e textos dinâmicos declarados como `__data_loc char[]` ou `__rel_loc char[]`. Um ponteiro escalar é registrado como inteiro sem sinal, com o valor e a ordem de bytes da captura. Arrays de ponteiros e arrays numéricos continuam indisponíveis. O texto dinâmico deve caber na área variável do registro, ter até 4.096 bytes incluindo o terminador e conter um byte nulo dentro da extensão declarada. Um localizador inválido deixa a propriedade indisponível e marca o payload como parcial, preservando as outras propriedades legíveis. Use `fields` e `where` para projetar e filtrar as propriedades. Recrie índices antigos a partir do `perf.data` para carregar os endereços e textos. [Formato dos eventos](https://www.kernel.org/doc/html/next/trace/events.html) · [Localizadores no código do kernel](https://github.com/torvalds/linux/blob/master/include/trace/stages/stage3_trace_output.h)

Quando a captura tem os dois tracepoints `sys_enter_futex` e `sys_exit_futex`, o leitor reserva até **1 MiB dentro da cota de propriedades** para os campos dessas chamadas. Em capturas densas, `overview` informa quantos payloads atingiram a cota. Os cabeçalhos retidos continuam disponíveis para contagem e seleção temporal. Para aplicar a reserva a um arquivo já indexado, recrie o ETLI a partir da fonte.

`scheduler.blocked` exige uma troca com estado anterior de espera `S` ou `D` e um wakeup observado para a thread. A janela usa o wakeup, a duração abrange o par completo e o filtro `cpu` usa a CPU de saída. A view informa quantos wakeups e trocas foram retidos e quantos pares puderam ser fechados. O armazenamento tem no máximo uma entrada por wakeup retido e usa mapeamento em disco com `--storage disk`. Em capturas sem esses pares, `describe` informa a indisponibilidade.

Ao ler `sched_switch`, o etl2md obtém do `print fmt` do próprio arquivo a máscara que produz `R+`. A preempção reconhecida inicia um intervalo de fila pronta na troca de saída e usa a troca seguinte de entrada como fim, quando ambas são observadas. Formatos cuja máscara não pode ser decodificada conservam o estado bruto para inspeção. Recrie os índices anteriores à mudança para incorporar a classificação. [Definição de `sched_switch` no Linux](https://github.com/torvalds/linux/blob/master/include/trace/events/sched.h)

`scheduler.wakeups` distingue `sched_wakeup` de `sched_wakeup_new` e mostra a CPU de destino registrada. `scheduler.migrations` mostra a origem e o destino de `sched_migrate_task`. Nas duas views, a janela usa o timestamp do tracepoint. Os filtros de `tid`, `pid`, `thread` e `process` selecionam a entidade afetada, e `cpu`, `header_tid` e `header_pid` selecionam o emissor. Use `where` para filtrar `target_cpu`, `orig_cpu` ou `dest_cpu` quando o schema contém o campo. As linhas mostram os eventos individuais retidos mesmo quando a captura informa perdas.

Acrescente `--call-graph fp` à captura para registrar pilhas nas trocas de contexto. Depois de ordenar `scheduler.blocked` por duração, use `inspect` com o ID de saída da CPU. Se o `sched_switch` contém uma callchain, o Markdown lista seus endereços da folha à raiz. O MCP também os fornece em `structuredContent.event.switch_out_callchain` com `include_event: true`. A retenção tem orçamento próprio de 1/64 da memória do leitor perf e aceita até 256 entradas por callchain. A coluna de inspeção mostra até 32 endereços no padrão. Para recuperar callchains de índices construídos antes deste suporte, reconstrua o `.etli` a partir do `perf.data` original.

```sh
etl2md query sched.perf.data --view offcpu.hotspots --tid 587 --limit 10
etl2md query sched.perf.data --view offcpu.calltree --tid 587 --max-depth 12 --limit 30
etl2md query sched.perf.data --view timeline --metric scheduler.blocked.ns --bucket 100ms --sort sum:desc --limit 10
etl2md query sched.perf.data --view timeline --metric scheduler.offcpu.ns --bucket 100ms --sort p99:desc --limit 10
```

As duas views selecionam pelo retorno à CPU e contabilizam a duração integral dos pares completos. `Blocked` mede da saída ao wakeup, e `Ready` do wakeup ao retorno. Quando a troca observa que a thread saiu ainda apta a executar, toda a duração medida entra em `Ready`. `offcpu.hotspots` soma por caminho completo e espaço de endereços. `offcpu.calltree` soma a duração inclusiva desde a raiz e atribui a duração própria à folha observada. Um limite de profundidade preserva a duração inclusiva dos nós exibidos. A cobertura mostra a parcela observada atribuída a callchains. Linhas com contexto de endereço desconhecido têm escopo próprio por evento. O agrupamento usa endereços gravados e identidades de mapeamento disponíveis na captura.

Na timeline, `scheduler.blocked.ns` agrega os bloqueios pelo wakeup e `scheduler.offcpu.ns` agrega o tempo total pelo retorno à CPU. Cada intervalo medido contribui com sua duração integral. Em `scheduler.offcpu.ns`, a coluna `Records` inclui intervalos de fila pronta cuja saída ficou sem evidência. `Observed`, a soma e os percentis de duração usam os intervalos cuja saída foi verificada. As duas métricas aceitam `--group-by process,thread,cpu` e também podem ser selecionadas explicitamente em `compare --view overview --metric`.

Para identificar funções nas pilhas da espera, grave também com `--buildid-mmap` e abra a captura com `--symbols local --symbol-root DIR`. O ranking mantém o endereço da folha e acrescenta a primeira função resolvida da folha à raiz. A árvore mostra a função e a origem de cada frame resolvido. A linha exibida corresponde ao endereço gravado na pilha, que pode ser um endereço de retorno. Quando há código inline, o MCP fornece a origem da função externa em `source` e a origem do trecho inline em `inline_source`.

Para MCP, passe por exemplo `"group_by":["event","property:prev_pid"]` em `query`. `describe` com a view devolve as dimensões em `structuredContent.group_by`. Campos desconhecidos compartilham o grupo `N/A`. Os valores inteiros assinados, não assinados, reais, booleanos e strings conservam chaves tipadas distintas. Agrupamentos de hotspots que selecionam vários eventos perf exigem separar por `metric` ou `event` e retornam contagens por grupo. Para somar ou ordenar períodos, selecione um evento perf. A consulta falha explicitamente se a seleção produzir mais de 65.536 grupos.

Os timestamps são relativos ao primeiro timestamp conhecido da captura. `describe` mostra a origem no relógio de origem em nanossegundos. Compare duas capturas perf com `compare --view overview` para conferir contagens de amostras e cobertura. A frequência de amostragem, o escopo e a carga precisam ser compatíveis para interpretar diferenças.

## Investigar memória residente

`kmem:rss_stat` registra o tamanho em bytes de um componente do RSS sempre que o kernel emite uma atualização. A captura pode disponibilizar `memory.rss.anon.bytes`, `memory.rss.file.bytes` e `memory.rss.shared.bytes`. A timeline usa atualizações atribuíveis ao próprio processo (`curr=1`), com `mm_id` conhecido, e exige os grupos `process` e `property:mm_id` para manter cada série separada. Os percentis dão o mesmo peso a cada atualização observada. Para ver a base amostral, inclua `observed`. [Tracepoint `rss_stat` do kernel Linux](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/5920da4455a393490309d6483636b9749ec785fd/include/trace/events/kmem.h#431)

```sh
perf record -e kmem:rss_stat --sample-cpu -o ram.perf.data -- ./meu_programa
etl2md describe ram.perf.data --view timeline
etl2md query ram.perf.data --view timeline --metric memory.rss.anon.bytes \
  --bucket 100ms --group-by process,property:mm_id \
  --metrics observed,p50,p95,p99,max --sort p99:desc --limit 8
```

Use `--process P…` ou `--pid N` para restringir o processo. Se a captura tiver mais de um atributo perf para o mesmo componente, selecione um ID com `--perf-event`. No MCP, as ações de refinamento preservam processo, `mm_id` e janela. `inspect` abre a atualização que sustenta o percentil ou extremo. Para acompanhar valores simultâneos entre componentes ou estimar médias ponderadas pelo tempo, seria preciso reconstruir a série entre atualizações.

Use o mesmo `--pid N` para buscar o maior crescimento no processo.

```sh
etl2md query ram.perf.data --view findings --rule memory.rss.anon.growth.v1 --pid N
```

No MCP, passe `filter.pid`. A seleção usa o PID das instâncias identificadas e cada série continua separada por instância, `mm_id` e evento. Para consultar uma única instância, use `--process P…` ou `filter.process`. O `describe` de `findings` lista os filtros aceitos por cada regra de crescimento de RSS.

Para obter uma consulta pronta, use `etl2md describe ram.perf.data --view findings --rule memory.rss.anon.growth.v1 --pid N`. No MCP, envie `view: "findings"`, `rule: "memory.rss.anon.growth.v1"` e `pid` no nível superior de `describe` e execute a ação em `structuredContent.followups`. A ação busca até cinco achados com os limiares padrão. A escolha de `perf_event` é opcional para RSS, e cada evento continua em uma série separada.

## Investigar I/O

```sh
perf record -e syscalls:sys_enter_write -e syscalls:sys_exit_write -e syscalls:sys_enter_fsync -e syscalls:sys_exit_fsync -o io.perf.data -- ./meu_programa
etl2md describe io.perf.data --view file.io
etl2md query io.perf.data --view file.io --operation write --group-by thread --sort duration_desc
etl2md query io.perf.data --view file.io --operation sync --sort duration_desc --limit 5
etl2md query io.perf.data --view timeline --metric file.write.bytes --bucket 50ms
```

`file.io` correlaciona entradas e saídas da mesma syscall pelo PID e TID registrados. Ele cobre `read`, `write`, `pread64`, `pwrite64`, `readv`, `writev`, `preadv`, `pwritev`, `preadv2`, `pwritev2`, `fsync` e `fdatasync`. Mostra descritor, duração, código de retorno negativo como errno e bytes retornados quando conhecidos. O filtro temporal usa a entrada e preserva a evidência da saída fora da janela. Perdas declaradas ou identidade/tempo inutilizáveis suspendem o pareamento. Pedidos escalares preservam o valor de `count` de até 64 bits. Em chamadas vetoriais, o total solicitado fica indisponível. A atribuição de caminhos depende de reconstruir a vida útil dos descritores. [Tracepoints de syscall do kernel](https://github.com/torvalds/linux/blob/master/kernel/trace/trace_syscalls.c) · [Implementação das chamadas de leitura e escrita](https://github.com/torvalds/linux/blob/master/fs/read_write.c)

O resumo de bytes solicitados considera toda a seleção, mesmo quando o relatório mostra uma página curta. Cada direção exibe `N/A` se nenhuma operação tiver contagem conhecida, `0` para uma soma conhecida de zero e `Overflow` se a soma passar de 64 bits. No MCP, `structuredContent.requested_bytes.read` e `.write` trazem `known_operations`, `overflow` e `bytes` como string decimal ou `null`.

Para separar duas syscalls da mesma operação, escolha no `describe` um ID marcado como `file.io entry` e passe `--perf-event ID` para `query --view file.io`. O MCP marca essas entradas como `file_io_entry` no catálogo de `describe` e aceita o ID em `filter.perf_event`. O relatório mantém a saída pareada e os eventos de evidência da operação selecionada.

Use `--fd N` ou `filter.fd` no MCP para selecionar o número do descritor na entrada. `--group-by process,fd` resume o uso observado por instância de processo e número. O catálogo informa quantas operações têm descritor conhecido. Combine processo e janela de tempo ao investigar um arquivo específico, pois o mesmo número pode ser reutilizado após `close`. Se a captura incluir `sys_enter_close` e `sys_exit_openat`, localize as transições na view `events` com `--where fd:eq:N` para as entradas de `close` e `--where ret:eq:N` para os retornos de `openat`, restringindo cada consulta ao respectivo ID `perf_event`. [Reúso de descritores em `close(2)`](https://man7.org/linux/man-pages/man2/close.2.html)

Quando a primeira linha de `file.io` tiver descritor e instância de processo conhecidos, o MCP oferece essas consultas para os tracepoints configurados de `openat`, `openat2` e `close`. Cada ação restringe a seleção à mesma instância, ao número do descritor e aos eventos anteriores ao início da operação. A primeira página traz os retornos de abertura e pedidos de fechamento mais recentes. A atribuição a um caminho também exige evidência com o texto do caminho e a identidade do arquivo.

As métricas de timeline `file.read.bytes` e `file.write.bytes` aceitam os mesmos filtros de descritor e syscall. Use `describe` na view `timeline` para consultar `structuredContent.timeline_file_filters`. Em um resultado agrupado por `fd`, a ação de refinar o intervalo mantém o descritor e os filtros da seleção original. No ETW, use `path` para restringir as mesmas métricas a um caminho.

Use `file.read.ns`, `file.write.ns` ou `file.sync.ns` para ordenar janelas por latência. A duração integral é atribuída ao início da operação. A conclusão pode aparecer fora da janela. `count` conta os pedidos selecionados, `observed` conta as durações conhecidas e `known_status` informa quantas operações puderam ser classificadas como sucesso ou falha. Um código de retorno desconhecido pode coexistir com uma duração medida.

```sh
etl2md query io.perf.data --view timeline --metric file.write.ns --bucket 100ms \
  --group-by fd --metrics count,observed,p50,p95,p99,known_status,failures \
  --sort p99:desc --limit 8
```

Ordenar por P99, mínimo ou máximo conserva os IDs do pedido e da conclusão usados na medida. O MCP oferece `inspect` para os dois IDs. Quando o grupo pode ser expresso por filtros, também oferece uma consulta `file.io` no mesmo recorte, com o tipo de operação selecionado.

```sh
perf record -a -e block:block_rq_complete -o block.perf.data -- ./meu_programa
etl2md query block.perf.data --view disk.io --sort bytes_desc --limit 10
etl2md query block.perf.data --view timeline --metric disk.write.bytes --bucket 50ms
```

`disk.io` mostra conclusões de leitura, escrita e flush, incluindo conclusões parciais, dispositivo `major:minor`, CPU, status e bytes das conclusões bem-sucedidas. O evento bruto mantém campos como setor e `rwbs`. Os tracepoints convencionais não fornecem identidade suficiente para atribuir emissão, duração ou processo solicitante a cada conclusão. As duas views medem camadas diferentes da mesma atividade. Use seus totais separadamente. [Tracepoints de bloco do kernel](https://github.com/torvalds/linux/blob/master/include/trace/events/block.h)

## Resolver símbolos ELF localmente

Use `llvm-symbolizer` disponível no `PATH` ou indique o caminho absoluto em `ETL2MD_LLVM_SYMBOLIZER`. No diretório de símbolos, coloque o ELF original no caminho relativo que ele tinha no Linux, pelo nome-base, ou em `.build-id/AB/CDEF…`. Um arquivo separado de depuração pode ficar em `.build-id/AB/CDEF….debug`, onde `AB` são os dois primeiros dígitos do Build ID. O ELF original fornece os segmentos de execução. O etl2md confere o Build ID do original e do arquivo de depuração antes da consulta em lote. [Manual do llvm-symbolizer](https://llvm.org/docs/CommandGuide/llvm-symbolizer.html)

```sh
etl2md query cpu.perf.data --view modules
etl2md query cpu.perf.data --view cpu.functions --symbols local --symbol-root ./symbols
etl2md inspect cpu.perf.data --id E18 --symbols local --symbol-root ./symbols
```

Para MCP, configure `--symbol-root DIR` no servidor e use `"symbols":"local"` em `open_capture`. Em `cpu.functions`, a função externa recebe as amostras próprias. `inspect` detalha arquivo, linha e frames inline para o IP da evidência. Quando a resolução fica indisponível, o relatório preserva o módulo, o deslocamento ou endereço e o motivo. Use `--symbols none` para consultar endereços. A cobertura depende dos mapeamentos observados e dos Build IDs disponíveis na captura. O cálculo usa o offset do mapeamento e o segmento executável `PT_LOAD` do ELF. [Especificação de segmentos ELF](https://gabi.xinuos.com/elf/08-pheader.html)

`etl2md compare baseline.perf.data candidate.perf.data --view cpu.hotspots` alinha amostras do mesmo evento por Build ID registrado e offset de arquivo. Isso preserva a correspondência quando a imagem muda de endereço por ASLR. `--match symbol` requer símbolos locais verificados nas duas capturas e usa o nome-base do módulo e o nome da função para alinhar builds diferentes.

## Reabrir capturas pelo índice

```sh
etl2md index cpu.perf.data --out cpu.etli
etl2md query cpu.etli --view cpu.hotspots --perf-event 1 --sort period_desc
etl2md query cpu.perf.data --index cpu.etli --view cpu.hotspots --perf-event 1
```

O índice perf conserva os IDs de eventos e pilhas, o catálogo e os períodos, os campos de tracepoints, o relógio, as perdas e os registros usados para reconstruir processos, mapeamentos e escalonamento. A V7 acrescentou os offsets de arquivo e Build IDs ELF. A V8 também guarda o alvo de amostragem, as exclusões, a herança e os campos estendidos de configuração do evento. O leitor aceita V6 e V7. Para recuperar os atributos que faltam, recrie o índice a partir da captura original. Os símbolos permanecem no diretório local de símbolos. Abra o arquivo `cpu.etli` diretamente, ou passe o arquivo original junto com `--index` para verificar sua identidade por SHA-256. Para MCP, passe `path: "cpu.etli"` ou `path: "cpu.perf.data", index: "cpu.etli"` em `open_capture`. O leitor também aceita índices ETW V1 a V5. No Linux, compilação e execução usam o componente Crypto do OpenSSL, e a publicação do índice requer um sistema de arquivos com suporte a hard links. No Windows, o índice usa a API criptográfica do sistema. [API EVP de digest](https://docs.openssl.org/3.0/man3/EVP_DigestInit/)

Se o leitor reconhecer o formato ETLI, mas desconhecer a versão, use um executável compatível ou rode `etl2md index SOURCE --out NEW.etli` com a captura original. O mesmo comando reconstrói um índice cujo SHA-256 da fonte difere da captura (`INDEX_STALE`). Escolha um novo caminho de saída. Se dois processos tentarem publicar no mesmo caminho, só um publica e o outro recebe `INDEX_EXISTS`.

Esta etapa cobre amostras com endereço e TID, callchains do host, metadados de processo e mapeamentos observados, perdas e um subconjunto de tracepoints. O I/O USB Linux, o desenrolamento DWARF de pilhas e a leitura de streams perf em formato pipe aguardam implementação.
