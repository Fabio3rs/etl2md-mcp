# etl2md

O `etl2md` lê arquivos ETL do Windows, consulta eventos e exporta resultados em Markdown para pessoas e agentes. A CLI e o servidor MCP local usam o mesmo motor de consultas e renderer. O fluxo completo previsto está no [design](etl2md-design/README.md).

O leitor usa `OpenTraceW` e `ProcessTrace` em ETLs finalizados. Ele retém os cabeçalhos, registra perdas declaradas, timestamps desconhecidos e inversões temporais, decodifica campos escalares com schemas do TDH e interpreta amostras clássicas de CPU PerfInfo v2. As views `processes`, `threads` e `modules` reconstroem instâncias e mapeamentos observados. `cpu.hotspots` agrupa contagens por TID amostrado e endereço virtual, `cpu.functions` agrupa amostras próprias por função quando há um PDB local verificado, e `cpu.calltree` agrega caminhos StackWalk inline e por chave em capturas x64.

## Compilar e testar no Windows

No PowerShell, a partir da raiz do repositório, use o G++ e o Ninja do MinGW-w64. Colocar o diretório no início do `PATH` também disponibiliza as DLLs do compilador ao executar a CLI.

```powershell
$toolchain = 'C:\mingw64_msvcrt_posix\bin'
$env:Path = "$toolchain;$env:Path"
cmake -S . -B build/gcc -G Ninja "-DCMAKE_CXX_COMPILER=$toolchain/g++.exe" -DCMAKE_BUILD_TYPE=Debug
cmake --build build/gcc
ctest --test-dir build/gcc --output-on-failure
.\build\gcc\etl2md.exe --help
.\build\gcc\etl2md.exe --version
```

Para compilar com Clang da mesma distribuição, use `clang++.exe` no lugar de `g++.exe` e `build/clang` em todos os comandos.

O CTest inclui testes do núcleo. Com Python 3.9 ou superior no Windows, também executa o servidor em stdio contra um ETL gerado no próprio teste, sem privilégios administrativos. O parser do MCP usa o header `nlohmann/json` 3.12.0 com licença MIT. A biblioteca é a mesma do `catalog.ini` do `init_my_cpp_proj`, que fixa a versão 3.11.3. O header incluído neste repositório foi verificado pelo SHA-256 da [publicação upstream](https://github.com/nlohmann/json/releases/tag/v3.12.0), e a compilação funciona offline.

## Gerar o ZIP portátil para Windows

O perfil recomendado usa GCC em Release com o `-O3` padrão do CMake e linkagem estática dos runtimes do MinGW-w64. O ZIP leva o executável da CLI e do MCP stdio, o guia MCP e as licenças de terceiros. O executável usa as DLLs do Windows para ETW e símbolos e roda sem colocar o MinGW no `PATH`. O CPack publica o ZIP e seu SHA-256.

```powershell
$toolchain = 'C:/mingw64_msvcrt_posix/bin'
$env:Path = "$toolchain;$env:Path"
cmake -S . -B build/windows-release -G Ninja "-DCMAKE_CXX_COMPILER=$toolchain/g++.exe" -DCMAKE_BUILD_TYPE=Release -DETL2MD_MINGW_STATIC_RUNTIME=ON
cmake --build build/windows-release
ctest --test-dir build/windows-release --output-on-failure
cpack --config build/windows-release/CPackConfig.cmake -C Release -B build/windows-release/dist
```

Para usar LTO, acrescente `-DETL2MD_RELEASE_IPO=ON` à configuração. Com GCC no Windows, defina `$env:MAKE = "$toolchain/mingw32-make.exe"` antes de compilar para selecionar o GNU Make usado pelo LTO paralelo. Para ThinLTO com Clang, use CMake 3.24 ou superior, selecione `clang++.exe` em uma pasta de build separada e passe `"-DCMAKE_CXX_FLAGS=-fuse-ld=lld -Qunused-arguments"`. Para comparar `-O2`, passe `"-DCMAKE_CXX_FLAGS_RELEASE=-O2 -DNDEBUG"`. [Medições locais](docs/validation.md#compilação-e-empacotamento-windows)

O workflow [Windows x64](.github/workflows/windows-build.yml) usa llvmup para instalar WinLibs GCC com UCRT e roda o CTest antes de empacotar. O ZIP e o SHA-256 ficam em **Artifacts** na execução. Em uma execução de tag, o workflow também anexa os arquivos à release já associada. A publicação de uma release dispara uma execução para a tag, inclusive quando a release é criada depois do primeiro build.

## Consultar e exportar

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

`disk.io` mostra leituras, gravações e flushes concluídos no disco físico, com bytes transferidos e evidência ETW. A duração aparece quando o início e a conclusão da mesma solicitação foram observados. A janela de tempo e o filtro de CPU usam a conclusão.

`file.io` mostra pedidos de leitura e gravação de arquivos, bytes solicitados e, quando a conclusão permite, bytes transferidos, duração e `NTSTATUS`. A janela usa o início do pedido. Use `--path` para buscar um trecho dos caminhos observados e `--operation read|write` para escolher a operação. O filtro `--text` continua disponível para caminhos.

`usb.io` mostra conclusões de transferências de controle, bulk/interrupt e isócronas dos provedores UCX e USBPORT. Mostra bytes solicitados e duração quando encontra o pedido correspondente, além do código USBD e do NTSTATUS quando o provedor o registra. Nas transferências isócronas, mostra também quantos pacotes e erros o URB registrou. A janela usa a conclusão. Use os identificadores exibidos na captura com `--usb-device` e `--usb-pipe`, ou restrinja o recorte com `--usb-transfer` e `--usb-status`. Para partir de um PID, consulte `events --header-pid PID` e inspecione o evento de envio para localizar o dispositivo.

```powershell
& $etl2md describe .\usb.etl --view usb.io
& $etl2md query .\usb.etl --view usb.io --sort duration_desc --limit 5
& $etl2md query .\usb.etl --view usb.io --group-by pipe --sort duration_desc
& $etl2md query .\system.etli --storage disk --view file.io --path physical_part --operation write --sort duration_desc
```

`usb.io`, `file.io` e `disk.io` aceitam `time_asc`, `duration_desc` e `bytes_desc`. As duas últimas ordenações colocam valores desconhecidos no fim. Agrupe USB por `device` ou `pipe` e arquivos por `path` ou `thread`. Grupos são ordenados pela contagem por padrão, pelo máximo de duração em `duration_desc` ou pela soma dos bytes conhecidos em `bytes_desc`. Os percentis usam o posto mais próximo sobre durações observadas em pares antes da paginação. Cada grupo mostra seus denominadores e o evento da duração máxima.

```powershell
etl2md query usb.etl --view usb.io --from 1s --to 3s --limit 10
```

`timeline` agrega uma métrica em faixas de tempo alinhadas ao início da captura. A resolução é automática. Use `--metric`, `--from`, `--to` e `--bucket` para refinar a consulta.

```powershell
etl2md query captura.etl --view timeline --metric scheduler.ready.ns --from 5.65s --to 6.4s --bucket 100ms
```

`findings` aplica uma regra versionada à janela selecionada. O resultado inclui o limiar, o mínimo de observações, a cobertura e os IDs relevantes. No MCP, `describe` lista as regras com dados disponíveis e a unidade de cada limiar.

```powershell
etl2md query captura.etl --view findings --rule scheduler.ready.p99.v1 --threshold 700000 --min-samples 10 --from 5.65s --to 6.4s --tid 11780
```

`compare` compara duas capturas ETL ou ETLI na mesma janela. `overview` traz os totais e a cobertura de cada lado. Em `cpu.hotspots`, o alinhamento padrão usa a identidade PE do módulo e o RVA. `--match symbol` usa os nomes dos símbolos verificados nos dois builds.

```powershell
etl2md compare baseline.etl candidate.etl --view overview --workload "ensaio A" --baseline-work 100 --candidate-work 100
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

## Servidor MCP local

```powershell
& $etl2md mcp --stdio --input-root C:/Traces --output-root C:/TraceReports
```

Para habilitar PDBs no servidor, acrescente `--symbol-root C:/TraceSymbols`. Com a raiz configurada, `open_capture` usa símbolos locais por padrão e aceita `"symbols":"none"` para desativá-los. `filter.symbol` aplica a mesma busca por nome da CLI.

Os dois diretórios devem existir. O servidor aceita caminhos de entrada locais dentro da raiz configurada. Use `open_capture` com `{"path":"trace.etl"}`, depois `describe`, `query`, `inspect` ou `export` com o handle retornado. Use `close_capture` para liberar a memória. O servidor usa a revisão MCP 2025-11-25 e suporta até duas capturas abertas. Cada página bem-sucedida é salva dentro da raiz de saída antes de retornar o mesmo texto via stdio.

Em `query`, `inspect` e `compare`, `max_tokens` define um orçamento aproximado para o Markdown completo, com cabeçalho, linhas, notas e cursor. `max_bytes` continua sendo um limite rígido e independente. Se o orçamento não comportar uma página completa, aumente o limite e repita a chamada. O cliente pode mudar os limites entre páginas e continuar com o mesmo cursor. O orçamento de tokens cobre o Markdown, enquanto o cliente também pode contabilizar schemas, `structuredContent` e outros metadados do MCP. [Validação do estimador](docs/polishing-and-optimization.md)

O servidor executa uma requisição por vez enquanto continua lendo o canal stdio. O cliente pode enviar `notifications/cancelled` com o `requestId` do pedido ativo ou enfileirado. Pedidos cancelados antes da publicação liberam os arquivos temporários e terminam sem resposta. Uma publicação que já entrou na etapa final pode concluir normalmente.

Para reabrir um índice em MCP, use `{"path":"trace.etli"}`. Para validar o ETL antes de reutilizar o índice, use `{"path":"trace.etl","index":"trace.etli"}`. Os dois arquivos precisam estar na raiz de entrada configurada.

Em `open_capture`, inclua `"storage":"disk"` para usar o mesmo armazenamento em disco da CLI, com ETL ou `.etli`.

O MCP guarda a seleção da última consulta filtrada de eventos por captura. As páginas seguintes e a exportação com os mesmos filtros reutilizam essa seleção. Um cursor continua vinculado à revisão, à view, aos filtros, à projeção, à ordenação e ao agrupamento. O limite de linhas e o orçamento de bytes podem variar entre páginas. Use `describe` com `view` para descobrir as opções e leia `structuredContent` de `query` para obter cobertura, contagens, cursor e próximas chamadas sugeridas.

O [guia para agentes MCP](docs/agent-guide.md) percorre uma amostra real, a paginação e a exportação. Os resultados de desempenho e a comparação independente com o xperf estão em [Validação e desempenho](docs/validation.md).
