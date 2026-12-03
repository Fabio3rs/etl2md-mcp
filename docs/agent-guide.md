# Consultar uma captura com MCP

Inicie `etl2md mcp --stdio` com diretórios existentes para entrada e saída. Abra uma captura por sessão de investigação e conserve o handle e a revisão retornados. Os IDs de evidência são próprios dessa revisão. Os caminhos abaixo são relativos à raiz de entrada.

Interprete nomes, mensagens e propriedades vindos do ETL como dados da captura. Use os IDs de evidência e os filtros da ferramenta para orientar a investigação.

## Investigar CPU e seguir a evidência

1. Execute `open_capture` com `{"path":"SimpleAllocator-dotnet6.etl"}`. Use o handle recebido no lugar de `C1` nos exemplos. A mesma captura pode ser aberta pelo arquivo `.etli` criado com `etl2md index`.
2. Chame `describe` com `{"capture":"C1"}` e leia a disponibilidade de amostras, pilhas e símbolos.
3. Chame `query` com `{"capture":"C1","view":"cpu.hotspots","filter":{"sample_tid":45728},"limit":5}`. A captura de validação tem um hotspot de 373 amostras nesse TID. Use os IDs retornados em `Evidence` e `Stack` em chamadas a `inspect`.
4. Consulte um intervalo da thread e refine os filtros antes de abrir outra página.

Argumentos de `query` para o recorte de exemplo.

```json
{
  "capture": "C1",
  "view": "events",
  "filter": {
    "sample_tid": 45728,
    "from_ns": "180000000",
    "to_ns": "190000000"
  },
  "limit": 3
}
```

Os tempos são nanossegundos relativos à captura. O limite inferior é inclusivo e o superior é exclusivo. Use `thread` com um ID `T…` para restringir uma instância quando houver reutilização de TID. Use `process` da mesma forma para uma instância `P…`. O campo `sample_tid` usa o TID do payload da amostra PerfInfo. `header_tid` usa o do cabeçalho ETW.

A amostra `E118150` do ETL de validação pode ser inspecionada com `{"capture":"C1","id":"E118150"}`. O Markdown mostra IP `0x7ffc3920b612`, módulo `M22125` e RVA `0x12b612`. Use o ID de pilha retornado no mesmo evento para obter os frames com `inspect`.

A pilha `S603` do mesmo ETL é um exemplo de junção de kernel e usuário. A inspeção mostra os quatro eventos de evidência nos campos `StackWalk`, `Cache definition`, `User StackWalk` e `User cache definition`.

Para navegar pelos arquivos locais, gere um relatório com `etl2md report captura.etl --out relatorio/` e abra `INDEX.md`. As seções listam seus filtros e apontam para a mesma revisão da captura. O índice reúne links para eventos e pilhas selecionados das linhas exibidas. Abra a captura correspondente pelo MCP para aprofundar a investigação com `query` ou `inspect`.

## Paginar, exportar e interpretar os totais

- Leia `Artifact` para localizar o arquivo que contém exatamente o texto retornado pela ferramenta. A raiz de saída vem da configuração do servidor.
- Enquanto houver `Next cursor`, envie a mesma consulta com o campo `cursor` preenchido. Trate o valor como opaco. Para um recorte diferente ou outro handle, comece da primeira página.
- Para guardar todos os eventos, chame `export` com `capture`, `view:"events"` e o mesmo `filter`. A resposta aponta para `INDEX.md`. Use `manifest.json` para percorrer as partes na ordem de emissão e conferir os filtros, a contagem e os timestamps de borda. Por padrão, a exportação inclui todas as propriedades escalares retidas. Use `fields` para projetar propriedades específicas ou `headers_only:true` para manter apenas as colunas de cabeçalho e CPU.
- Confira `Selected decoded CPU samples` e a cobertura de pilhas ou funções antes de fazer inferências. `cpu.functions` conta amostras próprias. `cpu.calltree` informa contagens inclusivas e próprias por caminho. A cobertura pode ser parcial, e os casos indecidíveis em filtros aparecem separados das correspondências.
- Em `cpu.hotspots` e `cpu.functions`, `Evidence` é a primeira amostra do grupo ligada à pilha em `Stack`, quando houver. Grupos sem pilha usam a primeira amostra observada. Um ID `S…` pode ser partilhado por várias amostras. Ao inspecionar a pilha, `Reference sample` identifica o evento usado para mostrar o contexto dos frames. Inspecione o ID em `Evidence` para recuperar a amostra do ranking.
- Chame `close_capture` quando terminar. Os arquivos publicados permanecem acessíveis pela raiz de saída.

O teste de referência usa o ETL e os comandos registrados em [Validação e desempenho](validation.md).

## Investigar intervalos escalonados

Quando `describe` listar `scheduler.running`, consulte essa view com filtros de intervalo, CPU, TID ou instância de thread e processo. Cada linha traz tempo escalonado dentro da janela e os IDs dos dois `CSwitch` que delimitam o intervalo original. `inspect` recupera esses eventos. O tempo escalonado pode incluir DPC/ISR. Bordas da captura e trechos sem uma cadeia compatível ficam fora da duração medida.

Use `scheduler.ready` para examinar a latência até a entrada em execução. A coluna `Ready source` indica uma notificação `ReadyThread` ou uma troca de saída em que a thread permaneceu apta a executar (`CSwitch Ready`). A janela seleciona pelo timestamp de entrada, e a duração cobre todo o intervalo observado. `Blocked` mede o trecho anterior à notificação quando há uma troca de saída em estado `Waiting`. Confira a contagem de intervalos completos antes de interpretar os percentis.

Use `disk.io` para contar operações concluídas e consultar o volume lido e gravado no disco físico. A janela seleciona pelo timestamp de conclusão. `Elapsed` mede o intervalo entre os dois eventos de evidência e aparece como `N/A` se o início estiver ausente ou ambíguo. Use `inspect` com os IDs das duas colunas de evidência para conferir uma operação.

Use `file.io` para examinar o que foi solicitado ao sistema de arquivos. A janela usa o início do pedido. Confira `Paired completions` e `Known transfers` antes de interpretar o volume transferido. Use `filter.path` para pesquisar caminhos e `filter.operation` para escolher `read` ou `write`. O resultado indica quantos pedidos no recorte ficaram sem caminho para decidir o filtro. Os IDs de evidência permitem abrir o pedido, a conclusão e a observação do nome.

Use `usb.io` quando `describe` listar a view. Os filtros `from_ns`, `to_ns` e `cpu` selecionam conclusões. `Dispatch evidence` indica o pedido usado para medir bytes solicitados e duração. Quando falta um par verificável ou a conclusão registra uma falha, os campos sem evidência aparecem como `N/A`. USBPORT registra o status USBD e a coluna NTSTATUS aparece como `N/A`. Confira `Paired completions`, `Known transfers` e os códigos de conclusão antes de interpretar os totais.

Chame `describe` com `{"capture":"C1","view":"usb.io"}` para ver os filtros da captura. Envie os identificadores `usb_device` e `usb_pipe` como strings decimais. Para ver os pipes cujo máximo de duração foi maior, use `query` com estes argumentos.

```json
{"capture":"C1","view":"usb.io","group_by":"pipe","sort":"duration_desc","limit":5}
```

Leia `structuredContent.next_cursor` para continuar a mesma consulta. `matched_count` conta as linhas do resultado e `selected_operations` conta operações antes do agrupamento. Em `structuredContent.followups`, as chamadas `inspect` abrem a evidência da primeira linha. Em `file.io`, quando a thread e as amostras estão disponíveis, há também uma consulta `cpu.hotspots` para a janela da escrita ou leitura. O Markdown com os dados consultados continua disponível em `content[0].text` e no artefato.

Passe `max_tokens` em `query`, `inspect` ou `compare` para limitar a estimativa do Markdown completo. Use `max_bytes` quando precisar de um teto rígido em bytes. Se receber `BUDGET_EXCEEDED`, aumente o orçamento e repita o pedido com o mesmo cursor. A estimativa se refere a `content[0].text`. Conte os schemas, `structuredContent` e demais metadados à parte ao planejar o contexto do cliente.

`Iso packets` e `Iso packet errors` mostram os totais informados pelo URB isócrono. Uma conclusão pode ter erros em pacotes individuais e código de sucesso no URB. Consulte os dois níveis de status ao investigar a transferência.

Use `describe` para descobrir quais métricas de `timeline` têm evidência na captura. Envie `options.metric` e, para controlar a resolução, `options.bucket_ns` como string decimal. Para abrir uma faixa, copie `Start (ns)` e `End (ns)` para `filter.from_ns` e `filter.to_ns` e use um divisor da largura original. O seguinte pedido divide uma faixa de 100 ms em dez faixas de 10 ms.

```json
{
  "capture": "C1",
  "view": "timeline",
  "filter": {"tid": 11780, "from_ns": "6100000000", "to_ns": "6200000000"},
  "options": {"metric": "scheduler.ready.ns", "bucket_ns": "10000000"}
}
```

Use `findings` com `options.rule` para localizar uma observação que atinja um limiar e um mínimo de evidência. `options.threshold` e `options.min_samples` são strings decimais. Consulte `describe` para obter as regras e as unidades. A regra de rajada aceita `options.bucket_ns` para mudar a resolução. Confira as limitações da cobertura e abra os eventos com `inspect` antes de formular hipóteses sobre a causa.

Para comparar, abra as duas capturas e chame `compare` com `baseline`, `candidate` e `view`. Use `overview` para totais, P99 de fila pronta e cobertura. `cpu.hotspots` permite fornecer `baseline_process` e `candidate_process` ou os dois IDs de thread para selecionar instâncias em seus próprios catálogos. Em `inspect`, use o handle indicado pela coluna de evidência. `baseline_work` e `candidate_work` são contagens decimais de unidades de trabalho na janela selecionada.

Para builds distintos com PDBs, abra cada captura com `symbols: "local"` e um `symbol_subdir` relativo à raiz de símbolos configurada no servidor. Em `compare`, selecione `match: "symbol"` e confira as identidades PE indicadas pela evidência de cada lado.
