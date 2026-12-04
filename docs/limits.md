# Compatibilidade e limites

| Entrada | Windows | Linux |
| --- | --- | --- |
| ETL finalizado | Leitura nativa com ETW e TDH | Use um ETLI produzido no Windows |
| ETLI compatível, gerado de ETL ou perf | Sim | Sim |
| `perf.data` regular e finalizado, com layouts suportados | Sim, com o leitor portátil integrado | Sim, com o mesmo leitor |

## Interpretação dos resultados

No Windows, a leitura de ETL usa `OpenTraceW` e `ProcessTrace`. O parser registra perdas declaradas, timestamps desconhecidos e inversões temporais. O TDH decodifica os campos escalares suportados, e o leitor interpreta amostras clássicas de CPU PerfInfo v2. As views `processes`, `threads` e `modules` reconstroem as instâncias e mapeamentos observados. Em capturas ETW x64 com StackWalk, `cpu.calltree` usa pilhas inline e por chave quando disponíveis. [Validação do decoder ETW](validation.md#campos-tdh-e-reuso-de-schemas)

- Uma view depende dos eventos e propriedades retidos. Consulte `describe` e confira unidade, contagem observada, perdas e cobertura antes de interpretar percentis, taxas ou rankings.
- Partes do payload ETW podem aparecer como parciais ou opacas. O índice registra o que foi retido. Recrie um índice incompatível a partir da fonte. Em capturas grandes, use `--storage disk` na CLI ou `storage: "disk"` no MCP.
- Stacks, símbolos e linhas de código dependem da coleta e dos binários correspondentes. Use [símbolos ELF locais](perf-backend.md#resolver-símbolos-elf-localmente) ou binários com PDB correspondente. O [guia de CLI](usage/cli.md) mostra como selecionar módulos e símbolos.
- O leitor perf cobre um subconjunto de registros e tracepoints. Pipe mode, dados AUX, compressão e desenrolamento avançado de pilha ficam fora do escopo deste leitor. Consulte os [layouts e métricas documentados](perf-backend.md).
- Cadência DXGI usa os intervalos observados entre chamadas Present. Atividade de GPU, intervalos Present e cadência de exibição medem etapas diferentes. [Cadência DXGI](agent-guide.md#cadência-dxgi)
- Compare janelas, unidades e denominadores equivalentes. A compatibilidade entre ETW e perf depende da semântica da métrica. Um intervalo simultâneo indica onde procurar evidências de uma relação. [Métodos de comparação](validation.md#comparação-entre-capturas)
