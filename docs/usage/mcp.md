# Servidor MCP local

Para configurar um cliente Codex e executar sua primeira investigação, siga o [início rápido](../quickstart.md).

```powershell
etl2md.exe mcp --stdio --input-root C:/Traces --output-root C:/TraceReports
```

Para habilitar PDBs no servidor, acrescente `--symbol-root C:/TraceSymbols`. Com a raiz configurada, `open_capture` usa símbolos locais por padrão e aceita `"symbols":"none"` para desativá-los. `filter.symbol` aplica a mesma busca por nome da CLI.

Os dois diretórios devem existir. O servidor aceita caminhos de entrada locais dentro da raiz configurada. Use `open_capture` com `{"path":"trace.etl"}`, depois `describe`, `query`, `inspect` ou `export` com o handle retornado. Use `close_capture` para liberar a memória. O servidor usa a revisão MCP 2025-11-25 e suporta até duas capturas abertas. Cada página bem-sucedida é salva dentro da raiz de saída antes de retornar o mesmo texto via stdio.

Em `query`, `inspect` e `compare`, `max_tokens` define um orçamento aproximado para o Markdown completo, com cabeçalho, linhas, notas e cursor. `max_bytes` continua sendo um limite rígido e independente. Se o orçamento não comportar uma página completa, aumente o limite e repita a chamada. O cliente pode mudar os limites entre páginas e continuar com o mesmo cursor. O orçamento de tokens cobre o Markdown, enquanto o cliente também pode contabilizar schemas, `structuredContent` e outros metadados do MCP. [Validação do estimador](../polishing-and-optimization.md)

O servidor executa uma requisição por vez enquanto continua lendo o canal stdio. O cliente pode enviar `notifications/cancelled` com o `requestId` do pedido ativo ou enfileirado. Pedidos cancelados antes da publicação liberam os arquivos temporários e terminam sem resposta. Uma publicação que já entrou na etapa final pode concluir normalmente.

Para reabrir um índice em MCP, use `{"path":"trace.etli"}`. Para validar o ETL antes de reutilizar o índice, use `{"path":"trace.etl","index":"trace.etli"}`. Os dois arquivos precisam estar na raiz de entrada configurada.

Em `open_capture`, inclua `"storage":"disk"` para usar o mesmo armazenamento em disco da CLI, com ETL ou `.etli`.

O MCP guarda a seleção da última consulta filtrada de eventos por captura. As páginas seguintes e a exportação com os mesmos filtros reutilizam essa seleção. Um cursor continua vinculado à revisão, à view, aos filtros, à projeção, à ordenação e ao agrupamento. O limite de linhas e o orçamento de bytes podem variar entre páginas. Use `describe` com `view` para descobrir as opções e leia `structuredContent` de `query` para obter cobertura, contagens, cursor e próximas chamadas sugeridas.

`describe` informa em formato estruturado quais views estão disponíveis na captura. Para uma view específica, expõe filtros, o ponto de atribuição temporal, medidas observadas, opções de ordenação e cobertura. Em I/O, o relatório distingue operações com duração, bytes e status conhecidos.

O [guia para agentes MCP](../agent-guide.md) percorre uma amostra real, a paginação e a exportação. Os resultados de desempenho e a comparação independente com o xperf estão em [Validação e desempenho](../validation.md).
