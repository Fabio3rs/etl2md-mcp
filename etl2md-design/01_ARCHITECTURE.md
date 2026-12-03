# 01 — Arquitetura e fronteiras

## Contexto

ETW é a infraestrutura de tracing do Windows; ETL é o arquivo binário de eventos. O equivalente funcional no Linux envolve perf_events, tracepoints/ftrace e formatos como perf.data. Não assumir equivalência semântica completa. O layout ETL físico possui buffers, cabeçalhos variados, alinhamento e compressão possíveis; a leitura nativa evita depender de estruturas privadas e versões específicas do formato no MVP (ver [referências](11_REFERENCES.md)).

## Fluxo de execução

```mermaid
flowchart TD
  ETL[ETL read-only] --> Reader[ETW Reader / TDH]
  Reader --> Normalize[Normalize + correlate]
  Normalize --> Store[Capture Store / indexes]
  Store --> Query[Filter / search / sort / aggregate]
  Query --> Page[QueryResult / page / evidence]
  Page --> Render[Markdown renderer]
  Render --> Artifact[Markdown artifacts]
  Render --> CLI[CLI stdout]
  Render --> MCP[MCP text content]
  Store --> Analysis[Analysis views]
  Analysis --> Query
```

O núcleo de consultas nunca depende da CLI ou MCP. O armazenamento não conhece Markdown. Views analíticas consomem dados normalizados. O renderer recebe `QueryResult` tipado, não eventos ETW nem JSON-RPC. O adaptador MCP resolve handles de sessão, valida argumentos, chama o núcleo, persiste o documento e monta o retorno. A CLI realiza a mesma operação por argumentos de linha de comando.

## Estrutura sugerida

```text
CMakeLists.txt
src/
  core/            # tipos, IDs, erros, relógio, budgets
  backends/etw/    # SDK Windows, leitor e decoders
  model/           # eventos normalizados, catálogo de schemas
  storage/         # snapshots, cache, índices e persistência
  query/           # filtro, busca, paginação, views
  analysis/        # CPU, threads, I/O, timeline, comparação
  symbols/         # interfaces e resolvedor Windows
  format/          # renderer Markdown, escape, compactação textual
  artifacts/       # caminhos, escrita segura e manifest
  cli/
  mcp/             # adaptador, protocolo, transporte stdio
include/etl2md/
tests/
  unit/
  integration/
  fixtures/
benchmarks/
docs/
```

É uma sugestão de organização. Evitar criar dezenas de targets ou interfaces vazias antecipadamente. Manter poucos executáveis de teste, usar GoogleTest/CTest se adequado, com descoberta automática e fixtures independentes; não exigir Python no núcleo. Em Windows linkar bibliotecas do SDK necessárias (`advapi32`, `tdh`, `dbghelp` conforme os módulos). Configurar C++23 no target e verificar suporte efetivo da standard library/toolchain; dependências pequenas e pinadas, sem download implícito em execução. Escolher JSON/JSON Schema e SQLite (se usado) conforme avaliação, sem implementar parser JSON manual.

## Interfaces ilustrativas (não ABI congelada)

```cpp
struct CaptureId;
struct CaptureSnapshot;
struct QuerySpec;
struct QueryResult;
struct RenderBudget;
struct MarkdownPage;
struct Error;

// As definições concretas devem expressar ownership e lifetime.
std::expected<QueryResult, Error>
execute_query(const CaptureSnapshot&, const QuerySpec&, std::stop_token);

std::expected<MarkdownPage, Error>
render_markdown(const QueryResult&, const RenderBudget&);
```

A paginação precisa considerar o limite de bytes/tokens e o conjunto real de linhas renderizadas. Coordenar `execute_query` e `render_markdown` através de um planejador de página, para que o cursor avance apenas após a última linha emitida. `MarkdownPage` inclui texto UTF-8, contagem, cursor e qualidade. `ArtifactWriter` grava exatamente esse texto, retorna caminho/ID; um coordenador adiciona o caminho de saída ao Markdown antes da gravação, evitando divergência entre arquivo e resposta.

## Requisitos transversais

- RAII para handles ETW, arquivos, conexões e sessões de símbolos. `std::expected` ou política equivalente para erros recuperáveis. Não deixar exceções atravessarem callbacks C.
- Núcleo portátil compilável no Linux com backend de fixture. Leitura nativa ETL é Windows-only inicialmente; erro explícito quando não suportada.
- Limites configuráveis de memória, tamanho de requests, resultados, schemas, filas e arquivos gerados. Operações canceláveis; limpeza de arquivos temporários.
- Dados imutáveis por snapshot após indexação finalizada; mudança de símbolos ou dados que afete ordenação/filtros cria revisão distinta.
- Logs no stderr; nenhuma saída de diagnóstico no stdout MCP. Caminhos Unicode, separadores e nomes longos testados.
- Identificadores estáveis dentro do snapshot. Não usar PID, TID ou endereço virtual isolado como identidade global.
- Versionar modelo interno, cache e contrato de queries; não prometer compatibilidade com cache de versões incompatíveis.

## Escopo e evolução

Priorizar captura offline, consultas determinísticas, CLI e MCP stdio. Captura live, WPR controller, GUI, Streamable HTTP, backend Linux/perf, servidor remoto, parser binário ETL independente do Windows, SIMD e formatos próprios são extensões. Não introduzir backend vetorial nem depender de LLM para produzir findings.
