# 08 — MCP local: ferramentas, protocolo e custo de contexto

## Propósito

O MCP é uma camada fina do mesmo executável C++23. O agente abre uma captura uma vez, mantém estado/indexação e consulta dados relevantes. Cada consulta paginada retorna Markdown textual e grava um `.md` com o mesmo conteúdo; exportações completas retornam um índice Markdown apontando para as partes em disco. O servidor não executa LLMs, não envia ETL ao provedor do modelo e não precisa de API de IA. Os dados retornados por tools podem ser enviados ao modelo pelo cliente; localidade do servidor não implica que o conteúdo da consulta permaneça local.

## Protocolo e compatibilidade

Começar com stdio, UTF-8, JSON-RPC 2.0, uma mensagem por linha; strings com quebras de linha no Markdown são escapadas pela serialização JSON. Nada além de mensagens MCP no stdout; logs no stderr. Adotar uma versão explicitamente suportada pelo cliente alvo. A revisão `2025-11-25` é a baseline ilustrativa dos exemplos a seguir, não uma exigência de versão mais recente: a revisão `2026-07-28` possui alterações de protocolo, incluindo metadata por request e formato de resultados. Verificar a revisão real do cliente antes de fixar implementação; não misturar requisitos das duas versões (ver [referências](11_REFERENCES.md)).

Para a baseline 2025-11-25, implementar `initialize`, negociação de versão e capacidades, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, erros JSON-RPC, encerramento por EOF e cancelamento conforme revisão. Não anunciar capabilities não implementadas. Suportar requests concorrentes somente se necessário e com estado seguro, serialização da saída e controle de backpressure. Uma thread de I/O deve continuar capaz de receber cancelamento durante ingestão/exportação; respeitar semântica da revisão negociada. Se a biblioteca MCP selecionada já resolver lifecycle e framing corretamente, reutilizá-la; caso contrário implementar o subconjunto necessário seguindo spec e testes de interoperabilidade. Não construir HTTP remoto nesta fase.

## Ferramentas enxutas

| Tool | Argumentos principais | Resultado |
|---|---|---|
| `open_capture` | `path`, `retention?`, `symbols?` | Handle C01, revisão, resumo/capabilities, cache status |
| `describe` | `capture`, `view?` | Views/campos/filtros disponíveis e notas semânticas |
| `query` | `capture`, `view`, `filter?`, `fields?`, `sort?`, `limit?`, `max_tokens?`, `cursor?`, `options?` | Página Markdown filtrada + artefato |
| `inspect` | `capture`, `id`, `max_tokens?`, `cursor?` | Evidência, stack, evento, função ou finding em Markdown + artefato |
| `export` | `capture`, `view`, `filter?`, `fields?`, `sort?`, `options?`, `split_mib?`, `allow_large?` | INDEX.md de exportação completa, partes e contagem |
| `compare` | `baseline`, `candidate`, `view`, `filter?`, `limit?`, `max_tokens?`, `cursor?` | Diff em Markdown + artefato (etapa posterior) |
| `close_capture` | `capture` | Libera estado e cursores; Markdown curto de confirmação |

`overview`, `timeline`, `findings` são views de `query`, evitando schemas duplicados. `compare` só consta em `tools/list` quando realmente implementado; se ainda não há dados para certa view, `describe` explica motivo. Não expor uma tool por provider/métrica. `open_capture` e `close_capture` são controles; resultados analíticos (query, inspect, describe, compare) materializam páginas; export materializa índice e shards. Caminho de entrada autorizado pelo operador, output root fixo pelo processo. Opcionalmente `open_capture` aceita alias de arquivo já configurado.

## Schema inicial de `query`

Exemplo de definição JSON Schema. Deve ser refinado e validado conforme o contrato real; views e opções dinâmicas são documentadas por `describe`. Os limites de segurança são aplicados no servidor independentemente do schema declarado.

```json
{
  "name": "query",
  "description": "Filter or aggregate a capture. Returns and saves a Markdown page; use cursor for continuation. Describe lists available views and fields.",
  "inputSchema": {
    "type": "object",
    "required": ["capture", "view"],
    "additionalProperties": false,
    "properties": {
      "capture": {"type": "string", "maxLength": 128},
      "view": {"type": "string", "maxLength": 128},
      "filter": {
        "type": "object",
        "additionalProperties": false,
        "properties": {
          "process": {"type": "string"},
          "thread": {"type": "string"},
          "pid": {"type": "integer", "minimum": 0},
          "tid": {"type": "integer", "minimum": 0},
          "header_pid": {"type": "integer", "minimum": 0},
          "header_tid": {"type": "integer", "minimum": 0},
          "cpu": {"type": "integer", "minimum": 0},
          "from_ns": {"type": "string", "pattern": "^[0-9]+$"},
          "to_ns": {"type": "string", "pattern": "^[0-9]+$"},
          "provider": {"type": "string"},
          "event": {"type": "string"},
          "level": {"type": "integer", "minimum": 0, "maximum": 255},
          "decode_status": {"type": "string"},
          "stack": {"type": "string"},
          "module": {"type": "string"},
          "function": {"type": "string"},
          "text": {"type": "string", "maxLength": 4096},
          "fields": {"type": "array", "items": {"type": "string"}, "maxItems": 32},
          "where": {
            "type": "array", "maxItems": 32,
            "items": {
              "type": "object", "required": ["field", "op"],
              "additionalProperties": false,
              "properties": {
                "field": {"type": "string"},
                "op": {"enum": ["eq", "ne", "lt", "le", "gt", "ge", "contains", "exists"]},
                "value": {"type": ["string", "number", "boolean", "null"]}
              }
            }
          }
        }
      },
      "fields": {"type": "array", "items": {"type": "string"}, "maxItems": 32},
      "sort": {"type": "string"},
      "limit": {"type": "integer", "minimum": 1, "maximum": 500},
      "max_tokens": {"type": "integer", "minimum": 256, "maximum": 8000},
      "cursor": {"type": "string", "maxLength": 2048},
      "options": {"type": "object", "additionalProperties": false, "properties": {
        "max_depth": {"type": "integer", "minimum": 1, "maximum": 64},
        "bucket_ns": {"type": "string", "pattern": "^[0-9]+$"},
        "metric": {"type": "string"},
        "top": {"type": "integer", "minimum": 1},
        "min_percent": {"type": "number", "minimum": 0, "maximum": 100}
      }}
    }
  }
}
```

`where.value` obrigatório exceto `exists`; inteiros exatos além de 2^53-1 devem ser enviados como strings decimais com conversão orientada ao tipo do campo, sem coerção de string genérica. Validação semântica e limites de bytes em strings são adicionais. O schema inicial acima suporta seletores escalares; OR por lista é evolução opcional. `options` aceita somente campos permitidos para a view. `describe` deve orientar a seleção, não despejar todos os schemas de providers em uma única resposta. Use o mesmo `QuerySpec` internamente, sem duplicar filtros em funções independentes.

## Exemplo de chamada e retorno

A chamada abaixo é para a baseline 2025-11-25, após inicialização, com dados fictícios:

```json
{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"query","arguments":{"capture":"C01","view":"events","filter":{"thread":"T42","from_ns":"12400000000","to_ns":"13200000000"},"fields":["Operation","Bytes"],"limit":2,"max_tokens":1000}}}
```

Resposta ilustrativa em uma única linha JSON-RPC:

```json
{"jsonrpc":"2.0","id":12,"result":{"content":[{"type":"text","text":"# Events — C01 / rev 1\nArtifact: queries/C01/Q004/page-000001.md\nFilter: thread=T42; time=[12.4,13.2) s\nQuality: events_lost=0; decode complete for selected fields\n\n| Event | t(s) | Operation | Bytes |\n|---|---:|---|---:|\n| E10240 | 12.4052 | write | 8192 |\n| E10256 | 12.4078 | write | 4096 |\n\nMatched: 126; returned: 2; has_more: true\nNext cursor: opaque-Q004-2\nField truncations: 0\n"}],"isError":false}}
```

O arquivo `queries/C01/Q004/page-000001.md` contém exatamente o texto decodificado do campo `text`. O agente não precisa fazer nova leitura do arquivo para entender a página. Para continuar, repetir `query` com os mesmos filtros/ordenação/projeção e `cursor` fornecido; retorno gera outro `.md`. Para export completo, usar `export` e consumir o índice. `inspect` recupera IDs ou partes de campo que não couberam no preview. Não devolver caminho apenas; não codificar Markdown em base64; não duplicar conteúdo em `structuredContent` na configuração padrão. O cliente pode decidir como contabilizar a mensagem no contexto.

## Overhead em tokens: medir, não presumir

O custo tem quatro componentes: definições de tools, argumentos, resultados e eventual reenvio/reprocessamento do histórico pelo cliente. JSON-RPC e framing stdio são overhead de transporte; sua presença na janela depende do host. Um servidor MCP sem LLM não tem custo próprio de tokens. Tarifas e caching dependem de modelo/cliente/API. A principal economia vem de seleção/agregação anterior ao envio, aplicável igualmente à CLI.

Estimativa de projeto: seis ou sete tools com schemas curtos podem custar ~1–2 mil tokens de definições; o schema detalhado acima pode elevar esse número. Não tratar como benchmark. Exemplo: 10 consultas de 800 tokens, mais 60 tokens de argumentos por consulta, mais 1.100 tokens de definições = 9.700 tokens de conteúdo acumulado. Não representa cobrança total de API nem reprocessamento do contexto em múltiplas chamadas. Medir tokenizer do cliente, bytes UTF-8, definição real, overhead de envelope e latência; comparar com CLI entregando exatamente o mesmo texto. Usar `describe` sob demanda e evitar exemplos enormes em descrições. Ver [09_PERFORMANCE_AND_TESTS.md](09_PERFORMANCE_AND_TESTS.md).

## Segurança, erros e recursos

- Configurar `--input-root` e `--output-root`; caminhos canônicos/autorizados, rejeitar travessia, device paths, links/reparse points que escapam das raízes, UNC/network por padrão, arquivo não regular, saída sobre entrada. Mitigar TOCTOU com handles e verificação final quando viável; processo com menor privilégio. Não fornecer acesso geral ao filesystem por tool. Não aceitar comandos, scripts ou SQL arbitrários.
- Tratar ETL, schemas, nomes, strings e payloads como não confiáveis. Limitar request, JSON depth, valores, memória/disco, concorrência e logs. Redaction opcional configurada, sem prometer remoção automática de todos os segredos. Documentar que material enviado ao cliente pode conter dados sensíveis. Símbolos remotos opt-in; nenhum download/exfiltração implícita.
- Erros de protocolo usam JSON-RPC conforme spec; falhas da tool retornam `isError: true` com mensagem útil (ex.: `CAPTURE_NOT_FOUND`, `VIEW_UNAVAILABLE`, `INVALID_FILTER`, `INVALID_CURSOR`, `BUDGET_EXCEEDED`, `DECODE_PARTIAL` como diagnóstico quando consulta ainda válida, `OUTPUT_WRITE_FAILED`). Captura parcialmente lida não deve parecer completa. Cancelar não produz artefato de sucesso; limpar temporários.
- Abertura de captura longa pode exceder timeout do cliente. Permitir indexação prévia CLI e progresso/cancelamento conforme spec; se necessário, implementar jobs de ingestão explícitos posteriormente e testar suporte do cliente antes de anunciar tasks. Não bloquear a leitura do canal em processamento longo.
- Por sessão: store de capturas com handles, refcount/lifetime, cotas, eviction clara, fechamento e invalidadores de cursor. Persistência de cache não implica autorização entre sessões. Não vazar caminho absoluto ou metadata interna desnecessária. Artefatos já escritos podem continuar após `close_capture`.

## Configuração de cliente local (exemplo Codex)

```toml
[mcp_servers.etl2md]
command = "C:/Tools/etl2md.exe"
args = ["mcp", "--stdio", "--input-root", "C:/Traces", "--output-root", "C:/TraceReports"]
```

Conferir sintaxe da versão do cliente no ambiente antes de distribuir. O executável deve iniciar rapidamente e carregar ETLs sob demanda. Para clientes remotos sem shell, Streamable HTTP é expansão separada, exige segurança/autenticação/controle de acesso e protocolo apropriado. CLI permanece disponível como alternativa a MCP.
