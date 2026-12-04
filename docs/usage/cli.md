# Consultar e exportar pela CLI

```powershell
$etl2md = '.\build\gcc\etl2md.exe'
& $etl2md report .\trace.etl
& $etl2md report .\trace.etl --out .\report\
& $etl2md query .\trace.etl --view providers
& $etl2md query .\trace.etl --view processes
& $etl2md query .\trace.etl --view threads --process P12
& $etl2md query .\trace.etl --view modules --process P12
& $etl2md inspect .\trace.etl --id M4
& $etl2md query .\trace.etl --view cpu.hotspots --module M4
& $etl2md query .\trace.etl --view cpu.functions --symbol-root .\symbols
& $etl2md query .\trace.etl --symbol-root .\symbols --symbol 'Worker::run'
& $etl2md query .\trace.etl --view cpu.hotspots --process P12 --thread T9
& $etl2md query .\trace.etl --view cpu.calltree --thread T9 --max-depth 16
& $etl2md inspect .\trace.etl --id S3
& $etl2md query .\trace.etl --view events --stack S3
& $etl2md query .\trace.etl --view events --header-tid 42 --from-ns 1000000 --to-ns 6000000 --limit 20
& $etl2md inspect .\trace.etl --id E42
& $etl2md query .\trace.etl --text read --search-field Operation --where 'Bytes:ge:4096' --field Operation --field Bytes
& $etl2md query .\trace.etl --view cpu.hotspots --sample-tid 42 --limit 20
& $etl2md export .\trace.etl --view events --out .\exported
```

`report --out DIRECTORY` publica um diretório novo com `INDEX.md`, `METADATA.md`, páginas das análises disponíveis e `manifest.json`. O índice informa quais views ficaram indisponíveis para a seleção e leva às evidências das primeiras linhas exibidas. Cada seção é uma página do motor compartilhado, com seus próprios totais de cobertura e cursor de continuação. `--limit` e `--max-bytes` valem por página. Use `report --out FILE.md` para gravar o resumo em um único arquivo.

Os filtros combinam-se por AND. O tempo é relativo ao início da captura, com limite inferior inclusivo e superior exclusivo. Em caso de empate, os eventos seguem a sequência de ingestão. `--header-tid` e `--header-pid` usam os identificadores do cabeçalho. `--sample-tid` seleciona o TID decodificado da amostra de CPU. Para continuar uma consulta, repita-a com `--cursor`. O ID `E…` identifica o evento dentro da revisão e pode ser usado em `inspect` via MCP.

Use os IDs `P…` e `T…` descobertos na própria captura para isolar instâncias com `--process` e `--thread`. Os filtros `--pid` e `--tid` podem abranger mais de uma instância do mesmo número. Os registros de início e fim usam o PID e o TID do payload. As amostras usam o TID amostrado. Os demais eventos usam o contexto do cabeçalho, e qualquer conflito com a instância proprietária deixa a associação sem resolução. As páginas informam quantos eventos ficaram fora da seleção por falta de identidade. `inspect` aceita também IDs de processos e threads.

Os IDs `M…` identificam carregamentos observados de imagens. A inspeção de uma amostra mostra o módulo e o deslocamento relativo ao carregamento quando o endereço e o tempo correspondem a um único intervalo da instância. `--module M4` e `filter.module` selecionam amostras cujo IP pertence a esse carregamento. A mesma seleção serve para consulta e exportação. Os mapeamentos de kernel com PID 0 são usados para endereços de kernel em capturas de 64 bits.

Para usar símbolos, coloque lado a lado o binário da captura e seu PDB em um diretório local e passe `--symbol-root DIR`. O leitor verifica o tamanho e os campos de identidade disponíveis da imagem, além do GUID e age do PDB. É necessário que o ETL registre o checksum ou o timestamp da imagem. A busca `--symbol` procura um trecho do nome desmanglado com distinção de maiúsculas. As consultas por função retêm as amostras sem símbolo como módulo e RVA ou como endereço virtual contextualizado. O índice local tem cota de 32.768 endereços e 8 MiB para resultados. Use `--symbols none` para desativá-lo.

Um ID `S…` identifica um caminho retido. `inspect` mostra os frames do mais recente ao mais antigo, a amostra e os registros StackWalk que sustentam a associação. Para pilhas por chave, a inspeção inclui os eventos de definição. Em capturas de 64 bits, o leitor junta os fragmentos de kernel e usuário quando ambos apontam para a mesma amostra e têm PID e endereços compatíveis. Se há um fragmento adicional sem junção segura, a pilha ancorada no IP amostrado permanece marcada como parcial. O filtro `--stack` seleciona as amostras associadas ao caminho. No MCP, use `filter.stack`, `max_depth` e o mesmo `cursor` de paginação para continuar. A árvore usa endereços virtuais e mostra quantas amostras do recorte têm stack. Uma árvore grande pode exigir um recorte mais estreito por tempo ou por instância.

`scheduler.running` mostra intervalos observados entre dois registros `CSwitch` clássicos v2 na mesma CPU. Use os filtros de tempo, CPU, TID ou instância de thread. Consulte os IDs de evidência com `inspect` para ver as trocas originais. A view mede tempo escalonado, que pode incluir DPC/ISR. Consulte `describe` no MCP para ver a disponibilidade na captura aberta.

`scheduler.ready` mede a latência até a entrada em execução a partir de uma notificação `ReadyThread` ou de um `CSwitch` que deixou a thread em estado `Ready`. Cada linha identifica a fonte e os eventos de evidência. Quando a troca anterior mostrou a thread em `Waiting`, a view também calcula o tempo bloqueado até o `ReadyThread`. O resumo inclui contagem, total, máximo e percentis dos intervalos completos que entram na janela.

`scheduler.blocked` seleciona pelo wakeup e mostra a duração integral desde uma saída da CPU em estado de espera, inclusive quando o retorno à CPU fica fora da captura. Use `--sort duration_desc` para encontrar os maiores intervalos observados. O filtro de CPU refere-se à troca de saída.

`disk.io` mostra leituras, gravações e flushes concluídos no disco físico, com bytes transferidos e evidência ETW. A duração aparece quando o início e a conclusão da mesma solicitação foram observados. A janela de tempo e o filtro de CPU usam a conclusão.

`file.io` mostra pedidos de leitura e gravação de arquivos, bytes solicitados e, quando a conclusão permite, bytes transferidos, duração e `NTSTATUS`. A janela usa o início do pedido. Use `--path` para buscar um trecho dos caminhos observados e `--operation read|write` para escolher a operação. O filtro `--text` continua disponível para caminhos.

`usb.io` mostra conclusões de transferências de controle, bulk/interrupt e isócronas dos provedores UCX e USBPORT. Mostra bytes solicitados e duração quando encontra o pedido correspondente, além do código USBD e do NTSTATUS quando o provedor o registra. Nas transferências isócronas, mostra também quantos pacotes e erros o URB registrou. A janela usa a conclusão. Use os identificadores exibidos na captura com `--usb-device` e `--usb-pipe`, ou restrinja o recorte com `--usb-transfer` e `--usb-status`. Para partir de um PID, consulte `events --header-pid PID` e inspecione o evento de envio para localizar o dispositivo.

```powershell
& $etl2md describe .\usb.etl --view usb.io
& $etl2md query .\usb.etl --view usb.io --sort duration_desc --limit 5
& $etl2md query .\usb.etl --view usb.io --group-by pipe --sort duration_desc
& $etl2md query .\system.etli --storage disk --view file.io --path physical_part --operation write --sort duration_desc
```

`describe --view VIEW` enumera as dimensões disponíveis para a captura. Use até quatro dimensões separadas por vírgula na CLI, ou uma lista em `group_by` no MCP. Por exemplo, `events --group-by event,property:prev_pid` separa os eventos pelo tipo e pelo valor do campo, e `usb.io --group-by device,pipe,status` separa cada pipe por status. Para agrupar por tempo, inclua `time_bucket` e informe `--bucket` ou `options.bucket_ns`.

Grupos são ordenados por contagem decrescente por padrão. `count_asc` e `count_desc` escolhem a direção, e `time_asc` ordena grupos temporais pelo início do intervalo. Em views de I/O com pares, `p99_desc`, `p99_asc` e `duration_desc` ordenam pelo P99 ou pelo máximo. `bytes_desc` ordena pela soma dos bytes conhecidos. As medidas desconhecidas ficam no fim da ordenação. Os percentis usam o posto mais próximo sobre as durações observadas antes da paginação. A página informa quantos registros e grupos representa e aponta para as evidências do P99 e do máximo.

Para ampliar a análise de duração em grupos de I/O, use `--duration-stats true` na CLI ou `options.duration_stats: true` no MCP. A página acrescenta contagem de durações ausentes, soma inteira, mínimo, média, variância populacional, desvio padrão, P90, P99,9 e os IDs dos eventos correspondentes ao mínimo e aos novos percentis. A variância usa ns² e as demais medidas de duração usam ns. Um grupo sem duração conhecida exibe `N/A`. A soma exibe `Overflow` quando ultrapassa o intervalo inteiro de 64 bits. O perfil padrão mantém a tabela compacta.

Consultas agrupadas aceitam até quatro chaves. Por exemplo, `--sort p99:desc,count:desc` ordena primeiro pelo P99 e desempata pela contagem. No MCP, envie `"sort":[{"field":"p99","order":"desc"},{"field":"count","order":"desc"}]`. Use `describe` para descobrir os campos da view. `time` exige agrupamento por `time_bucket`, e `period` exige hotspots de uma única métrica perf. Medidas ausentes e somas de duração que excedem 64 bits ficam no fim em ambas as direções. Empates restantes seguem a ordem dos valores das dimensões. Em consultas com cobertura-alvo, a primeira chave precisa ser a medida de cobertura em ordem decrescente. Reenvie as mesmas chaves na mesma ordem ao usar o cursor.

Em grupos e timelines, `--metrics` seleciona as colunas de interesse em ordem. Por exemplo, `--group-by pipe --sort p99:desc --metrics count,p99,known_durations` mantém o ranking e a evidência com três colunas de medidas. No MCP, envie `"metrics":["count","p99","known_durations"]` e use `include_rows: true` para receber também as medidas das linhas exibidas em JSON. `describe` lista as projeções aceitas. A projeção faz parte da seleção vinculada ao cursor.

`--target-coverage 80` mantém o menor prefixo de grupos que alcança 80% do total da seleção. Use `--coverage-by records` (padrão), `bytes` nas views de I/O ou `period` para hotspots de um único evento perf. `--min-percent 1.25` exclui grupos abaixo desse percentual do total original. O relatório distingue a participação da página da cobertura acumulada até ela e indica se o mínimo tornou a meta inalcançável. As duas opções aceitam até duas casas decimais.

```powershell
etl2md query usb.etl --view usb.io --from 1s --to 3s --limit 10
etl2md query usb.etl --view usb.io --group-by device,pipe --coverage-by bytes --target-coverage 80 --limit 10
```

`timeline` agrega uma métrica em faixas de tempo alinhadas ao início da captura. A resolução é automática. Use `--metric`, `--from`, `--to` e `--bucket` para refinar a consulta.

```powershell
etl2md query captura.etl --view timeline --metric scheduler.ready.ns --from 5.65s --to 6.4s --bucket 100ms
etl2md query captura.etl --view timeline --metric scheduler.ready.ns --from 5.65s --to 6.4s --bucket 100ms --sort p99:desc,count:desc --limit 10
etl2md query captura.etl --view timeline --metric file.write.bytes --bucket 100ms --group-by cpu,path --sort sum:desc,count:desc --limit 10
```

O ranking considera todas as faixas da janela antes de paginar. `describe CAPTURA --view timeline` lista os campos de ordenação por métrica. As métricas com valores medidos aceitam percentis exatos e o ranking mostra o ID da evidência quando o primeiro critério é um percentil, mínimo ou máximo. As métricas de I/O também aceitam `failures`, com o denominador de status conhecidos, e `rate`, calculada pela largura efetiva da faixa. Para contar valores estritamente acima de um limiar, use `--sort above_threshold:desc --threshold N` com o limiar na unidade da métrica. Os percentis exatos aceitam até dois milhões de observações por consulta.

Use `--group-by` para subdividir cada faixa em até quatro dimensões oferecidas pela métrica. `describe` lista as dimensões disponíveis para a captura. A janela e a resolução funcionam da mesma forma, e o resultado lista os pares de faixa e grupo que têm registros. O valor `N/A` conserva registros cuja dimensão é desconhecida. O limite é de 65.536 pares preenchidos por consulta.

`findings` aplica uma regra versionada à janela selecionada. O resultado inclui o limiar, o mínimo de observações, a cobertura e os IDs relevantes. No MCP, `describe` lista as regras com dados disponíveis e a unidade de cada limiar.

```powershell
etl2md query captura.etl --view diagnose
etl2md query captura.etl --view findings --rule scheduler.ready.p99.v1 --threshold 700000 --min-samples 10 --from 5.65s --to 6.4s --tid 11780
etl2md query captura.etl --view findings --rule usb.transfer.latency.v1 --threshold 100000000
```

`diagnose` executa as regras disponíveis com seus limiares versionados. Cada linha mostra o resultado, o denominador e a evidência correspondente quando disponível. Use `--from` e `--to` para delimitar a janela. `--process`, `--pid`, `--thread` e `--tid` restringem o diagnóstico às regras que podem atribuir a atividade à identidade escolhida. Em ETW, `--path` e `--path-exact` selecionam as regras de arquivo. Em perf, `--perf-event` seleciona a métrica do detector de CPU. No MCP, `structuredContent.diagnosis` expõe os resultados e `followups` abre as consultas detalhadas com o mesmo recorte. A GUI Qt Quick oferece essa visão em **Diagnosis**.

`file.write.rate.v1` usa gravações com bytes conhecidos por faixa de 100 ms, com limiar padrão de 10 MiB/s e mínimo de três operações. `file.sync.latency.v1` destaca sincronizações de arquivo de pelo menos 10 ms. `usb.transfer.latency.v1` compara durações de pares de despacho e conclusão com o limiar padrão de 100 ms. As regras de duração exigem pelo menos um par observado. Os limiares são inclusivos.

`compare` usa uma janela comum por padrão. Com `--window independent`, cada captura mantém sua própria duração dentro do intervalo solicitado. A saída preserva valores brutos, delta e razão. Nas métricas aditivas, também mostra valores e delta por segundo quando as janelas são independentes, e por unidade de trabalho quando as duas contagens são fornecidas.

`overview` traz os totais e a cobertura de cada lado. Selecione `--metric` para restringir a comparação a uma métrica. Entre ETW e perf, as métricas admitidas são `file.read.bytes` e `file.write.bytes`, que mostram os bytes lógicos conhecidos atribuídos ao instante inicial da operação. Confira a cobertura de cada origem e a equivalência do workload antes de interpretar diferenças como regressões. Em `cpu.hotspots`, o alinhamento padrão usa identidade PE e RVA para ETW ou Build ID e offset de arquivo para perf. `--match symbol` usa os nomes dos símbolos verificados nos dois builds.

No MCP, `compare` devolve metadados e ações de inspeção junto ao Markdown. Use `include_rows: true` para receber os valores das linhas exibidas em formato estruturado, com os IDs de evidência de cada lado.

```powershell
etl2md compare baseline.etl candidate.etl --view overview --workload "ensaio A" --baseline-work 100 --candidate-work 100
etl2md compare baseline.etl candidate.perf.data --view overview --metric file.write.bytes --window independent
```

Uma projeção usa `--field` repetido na CLI e `fields` no MCP. A busca com `--text` procura substrings nos campos textuais decodificados e ignora diferenças entre maiúsculas e minúsculas ASCII. Especifique `--search-field` ou `filter.fields` para limitar o escopo. Predicados `--where FIELD:OP:JSON` e `filter.where` aceitam `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `contains` e `exists`. Para enviar um inteiro acima de 2⁵³ pelo MCP, use uma string decimal como operando de um campo inteiro. Em estruturas escalares, use um caminho como `Details.Delta`. Campos desconhecidos em payloads parciais ou opacos são contabilizados como casos indecidíveis e ficam fora da seleção.

A exportação cria um diretório novo com `INDEX.md`, `manifest.json` e partes Markdown. Por padrão, inclui todas as propriedades escalares retidas. Use `--field` para uma projeção ou `--headers-only true` para manter as colunas de cabeçalho e CPU. O manifesto registra filtros, cobertura e os timestamps da primeira e da última linha de cada parte.

A consulta emite até 50 itens e 8 KiB por padrão. Cada parte exportada tem até 500 itens e 64 KiB por padrão. A exportação usa até 128 MiB e 4096 partes. O orçamento padrão da captura é de 256 MiB, com cotas de até 64 MiB para campos decodificados e schemas, 8 MiB para o catálogo de processos e threads, 16 MiB para StackWalk e 32 MiB para módulos. Se uma cota de correlação se esgotar, o leitor mantém os cabeçalhos e informa a perda de cobertura. O esgotamento da capacidade de cabeçalhos impede a abertura da captura.

## Reutilizar uma captura indexada

```powershell
& $etl2md index .\trace.etl --out .\trace.etli
& $etl2md query .\trace.etli --view cpu.hotspots
& $etl2md query .\trace.etl --index .\trace.etli --view cpu.hotspots
& $etl2md export .\trace.etli --out .\exported
```

O índice `.etli` mantém os eventos normalizados, propriedades, metadados de cobertura e evidências de processos, threads, módulos e pilhas. Ele pode ser aberto sozinho. Use `--index` junto ao ETL para verificar que os bytes da fonte ainda correspondem ao SHA-256 registrado. O comando `index` publica o arquivo somente após gravá-lo inteiro e exige um destino novo. Cada abertura verifica o formato e o SHA-256 do próprio índice.

A reabertura recria os índices de consulta. Por padrão, os cabeçalhos ficam em memória. Para capturas que ultrapassam essa cota, use `--storage disk` em `query`, `report`, `inspect`, `export` ou `index`. Esse modo mapeia os cabeçalhos e as posições das amostras de CPU em arquivos temporários, removidos quando a captura é fechada. O limite para os cabeçalhos mapeados é de 1 GiB. As cotas de propriedades e correlações continuam em vigor. O formato guarda dados normalizados, e os PDBs são lidos à parte quando habilitados.
