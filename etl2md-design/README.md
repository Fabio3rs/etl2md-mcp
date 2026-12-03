# ETL2MD — especificação para implementação C++23

**Revisão:** 1.0 — 2026-12-02  
**Estado:** proposta de engenharia; nenhum código implementado ou benchmark executado neste pacote.

## Objetivo

Construir uma infraestrutura de leitura de ETL (Event Trace Log do Windows), normalização e consulta de eventos, com exportação integral ou filtrada para Markdown otimizado para agentes LLM. Expor o mesmo mecanismo por CLI e MCP local. O modelo recebe somente os dados úteis; o C++ executa leitura, filtros, busca, agregação, correlação, símbolos e formatação sem chamar um modelo de IA.

```text
ETL original (somente leitura)
  -> backend ETW / TDH
  -> eventos tipados + identidade + evidências
  -> armazenamento/cache e índices de consulta
  -> seleção integral ou filtro/busca/agregação
  -> renderer Markdown compartilhado
  -> .md paginado ou relatório integral em partes
  -> CLI / MCP (conteúdo da página + referência ao arquivo)
```

## Contrato central

- Uma consulta MCP bem-sucedida gera um artefato `.md` contendo os itens selecionados da página e devolve o Markdown em `content[].text`. O arquivo é salvo em diretório de saída autorizado e possui identificador estável dentro da captura/consulta.
- A consulta pode retornar eventos individuais, métricas agregadas ou detalhes de uma entidade. A view solicitada define o que constitui um item.
- Exportar a captura inteira é operação explícita, paginada em arquivos; a resposta MCP contém o índice, contagens, caminhos e instruções de navegação, nunca um dump gigantesco no contexto.
- Os filtros são aplicados aos dados tipados antes da formatação. Nenhum grep de Markdown como motor principal.
- O ETL permanece a fonte de verdade. A perda, ausência, limitação e aproximação de dados são declaradas.

## Ordem de leitura para o agente de código

| Arquivo | Conteúdo |
|---|---|
| [00_GOAL.md](00_GOAL.md) | Prompt /goal, prioridades e condições de conclusão |
| [01_ARCHITECTURE.md](01_ARCHITECTURE.md) | Fronteiras de módulos, CMake, API e decisões |
| [02_ETL_INGESTION.md](02_ETL_INGESTION.md) | ETW, TDH, schemas, segurança de parsing e timestamps |
| [03_STORAGE_AND_INDEX.md](03_STORAGE_AND_INDEX.md) | Modelo de dados, cache, índices, memória e consistência |
| [04_QUERY_ENGINE.md](04_QUERY_ENGINE.md) | Filtros, busca, agregação, paginação e exportação integral |
| [05_PROFILING_ANALYSIS.md](05_PROFILING_ANALYSIS.md) | Métricas, stacks, símbolos, timeline, findings e diff |
| [06_MARKDOWN_FOR_LLMS.md](06_MARKDOWN_FOR_LLMS.md) | Formato dos documentos, orçamento, exemplos e evidências |
| [07_CLI.md](07_CLI.md) | Interface de linha de comando e exemplos |
| [08_MCP.md](08_MCP.md) | Ferramentas, protocolo, schemas, segurança e overhead de tokens |
| [09_PERFORMANCE_AND_TESTS.md](09_PERFORMANCE_AND_TESTS.md) | Benchmarks, testes automatizados e validação WPA |
| [10_ROADMAP.md](10_ROADMAP.md) | Etapas, entregas verificáveis e trabalho futuro |
| [11_REFERENCES.md](11_REFERENCES.md) | Documentação técnica e projetos de referência |

Comece por `00_GOAL.md`. Use os demais como especificação de referência, implementando em fatias verticais testáveis. Os nomes `etl2md`, comandos, defaults e módulos são propostas, não APIs existentes. As amostras numéricas são fictícias. As prioridades podem ser ajustadas com evidência de testes/benchmark; preserve o contrato central.

## Decisões iniciais, passíveis de revisão

Windows nativo primeiro; C++23 + CMake; `OpenTraceW`/`ProcessTrace`/TDH como leitor inicial; modo local stdio para MCP; cache em memória para casos pequenos e persistência simples/SQLite se necessária; Markdown UTF-8 como saída padrão; zero dependência de serviços de IA. Backend Linux/perf e armazenamento colunar próprio ficam para etapas posteriores. O projeto não precisa gravar ETL inicialmente: consome arquivos já capturados por WPR/Xperf.
