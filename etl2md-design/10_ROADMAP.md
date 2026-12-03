# 10 — Roadmap incremental e prioridades

## P0 — Fatia vertical funcional

1. Inspecionar repositório/toolchain/SDK. CMake e testes mínimos; model + backend de fixture. Definir `QuerySpec`, `QueryResult`, `MarkdownPage`, errors/IDs.
2. Backend Windows nativo: metadata, loop ETW, fallback de evento opaco, contagem e seleção por header/tempo. Fixture real mínima e relatório de qualidade.
3. Store baseline, `overview`, `providers`, `events`, filtros de cabeçalho, paginação determinística e geração de `.md`. CLI `query`, `report`, `export` em partes. Testar filtro e export com referência.
4. MCP stdio mínimo com abrir/fechar captura, describe e query; materializar Markdown por página, devolver o texto exato e caminho. Testar cliente real e equivalência CLI.

**Checkpoint:** selecionar eventos em um ETL, gerar Markdown filtrado, consultar próximo cursor e exportar todos os resultados. O pipeline inteiro funciona, ainda que a decodificação seja limitada.

## P1 — MVP útil para profiling e consultas repetidas

- Schema cache correto; decodificação genérica tipada e eventos especializados. Filtros textuais e propriedades, instâncias processo/thread, módulos e contexto. Preservar fallback, coverage e índices.
- Persistência/spill para arquivos grandes, invalidadores de cache; indexação CLI; limites de RAM/disco. A capacidade é verificada com corpus representativo, não só arquivo pequeno.
- CPU sample, stack correlation, símbolos locais, hotspots, calltree, inspect/evidência e relatório navegável. Cobertura, ausência e denominadores corretos.
- Benchmarks A–I, documentação do cliente, testes de falhas, segurança de caminho, budgets e cancelamento. Registrar dados reais e limitações.

**Checkpoint:** agente encontra hotspot de um programa C++, recupera evidência/stack, refina por processo/thread/intervalo e recebe `.md` com itens selecionados; resultados reproduzíveis por CLI e comparáveis com referência WPA. P0+P1 constituem o MVP completo definido em 00_GOAL.

## P2 — Análises aprofundadas

Scheduler/ReadyThread, espera e latência, I/O disk/file/USB, timeline hierárquica, findings determinísticos, diff baseline/optimized. Introduzir `compare` no MCP quando funcional. Medir cada view e documentar métricas. Adicionar suporte progressivo a heap/fault/GPU/PMU conforme datasets, sem impor toda a lista ao primeiro release.

## P3 — Performance e portabilidade conforme evidência

Perf backend Linux normalizando métricas equivalentes, formato colunar próprio, compressão seekable por bloco, mmap, paralelismo adicional, parser ETL independente de Windows, variantes de símbolos/stack mais complexas. Streamable HTTP remoto apenas com requisitos explícitos de segurança e implantação. Manter core independente de Windows e transporte mesmo antes destas extensões.

## Entregáveis de cada fase

Código e testes, comandos reproduzíveis, changelog/decisões, resultados de benchmarks quando aplicáveis, status de capabilities, documentação das limitações. Não deixar feature anunciada como funcional antes de teste. Preferir mudanças incrementais e experimentar alternativas reversíveis. Evitar scope creep: implementar a cadeia ETL -> query -> Markdown -> MCP primeiro, usando profiling real para priorizar os demais subsistemas.
