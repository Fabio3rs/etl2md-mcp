# 09 — Performance, testes e validação

## Baseline e experimentos

Medir antes de otimizar. Use build Release com símbolos para profiling, hardware/OS/toolchain/versão do SDK/commit e parâmetros registrados. Fixar corpus e workload; separar cache frio/quente, SSD, VM, download de símbolos e resolução local. Repetir execuções; reportar mediana, dispersão e valores individuais quando úteis. Não usar meta arbitrária de eventos/s sem medir o custo e a distribuição de eventos.

| Cenário | Isola |
|---|---|
| A: ProcessTrace + contagem | Limite do leitor nativo / I/O |
| B: A + decodificação TDH genérica | Custo de schema/payload |
| C: B + cache e fast-path tipado | Ganho de otimizações verificadas |
| D: normalizar + indexar | Ingestão e tamanho do store |
| E: consultar store pronto | Latência de filtros e agregações |
| F: formatar para sink descartável | Custo de renderer |
| G: exportar em disco | Throughput de saída e espaço |
| H: símbolos frios/quentes | PDB/DbgHelp e deduplicação |
| I: núcleo vs CLI vs MCP stdio | Overhead de processo, IPC, JSON e artefato |

Métricas: eventos/s, MB/s entrada e saída (unidade explícita), tempo total, CPU time, peak RSS/working set e commit, tamanho de cache e artefatos, latência p50/p95 de queries, cardinalidades, cache hit/miss, número de alocações quando instrumentado, cancelamento, qualidade e equivalência de resultados. Para MCP incluir bytes on-wire, tamanho de schema, tokens reais/estimados por tool e retorno (tokenizer identificado), cache/tempo do cliente quando acessível. Medir carga de 1, 10 e 30 consultas na mesma captura, diferentes seletividades e limites, comparar com CLI reutilizando índice. Não confundir tamanho acumulado com custo de API; registrar o que não puder ser medido.

## Otimizações candidatas (experimentar)

- Schema cache e mapa de enums; extrair campos tipados sem converter para texto; plano de leitura sequencial.
- Internar strings, deduplicar stacks e endereços; resolver símbolos após agregação quando semântica permitir. Medir memória dos caches e eviction.
- Reusar buffers de output e TDH; testar `std::to_chars`, `std::string::reserve`, arena/PMR por lote, escrita 1–8 MiB e buffers menores. Verificar escape Markdown e Unicode. Não impor PMR onde baseline é suficiente.
- Iniciar single-thread. Depois experimentar leitor + batches de workers + agregador/writer, filas limitadas e ownership explícito. `std::jthread`/`stop_token` úteis. Não reordenar eventos de estado de forma incorreta. DbgHelp globalmente serializado. Comparar custo de cópia de payload com decode síncrono.
- Testar SQLite vs store in-memory e, se necessário, formato colunar por blocos; medir custo de escrita, índices, query warm e cold, cardinalidade. Não adicionar SIMD, mmap ou compressão própria sem justificar.

## Testes unitários e fixtures

C++/CTest (GoogleTest sugerido), backend de fixture portátil para model/storage/query/renderer/protocolo. Fixtures pequenas, determinísticas, geradas por teste ou empacotadas com origem/licença; sem dados privados. Testes de ETL real em Windows em separado. Evitar dependência de estado global do sistema, portas, caminhos fixos ou rede externa. Usar temporários exclusivos e permitir execução paralela de testes isolados.

Casos obrigatórios:

- Parsing: tamanho insuficiente, versões desconhecidas, flags de pointer size, strings inválidas, arrays/contagens overflow, TDH ausente, eventos opacos, IDs TraceLogging iguais com schemas diferentes, colisão de hash, eventos clássicos e WPP quando suportados.
- Relógio: timestamp inválido/invertido, empate entre CPUs, domínio e conversão de unidades, recorte inclusivo/exclusivo, stack timestamp compatível, bordas e intervalos censurados.
- Identidade: reutilização PID/TID, processos/threads anteriores ao início, CSwitch com header PID distinto, módulos carregados/descarregados, VAs iguais, PDB incompatível e símbolos ausentes.
- Filtros: referência por varredura simples vs índices; AND, substring, case policy, propriedades numéricas, campos ausentes/opacos, valores além de 2^53, filtros sem correspondência, busca sem índice, cobertura de cache seletivo.
- Paginação: concatenar páginas e comparar com export completo em snapshot fixo; empates, mudança de revisão, cursor inválido, budget pequeno, linha maior que budget, truncamento explícito, limite de bytes e UTF-8. Nenhuma lacuna/duplicata. Teste property-based/fuzz onde útil.
- Renderer: golden files determinísticos; `|`, backticks, HTML, controles, quebras de linha, Unicode, texto adversarial; `.md` idêntico ao retorno MCP decodificado; missing != zero. Rotação de shards, índice e manifest consistentes.
- Qualidade: eventos perdidos, stacks não associadas, sample coverage, denominadores, self vs inclusive, recursão, percentis e agregações com ausência de dados. Comparar métricas a dataset com resultado conhecido.
- Recursos: OOM/limites, cancelamento, disco cheio/falha de escrita, ETL corrompido, cache stale/parcial, caminhos não autorizados, symlinks/reparse points, EOF, request oversized, JSON inválido, concorrência, cursores pós-close.

## Testes de integração MCP

Executar servidor como subprocesso em stdio. Validar handshake/versão/capabilities, `tools/list`, schemas, `tools/call` e retorno de erro, framing UTF-8, logs apenas stderr, cancelamento e shutdown conforme revisão suportada. Capturar `text`, ler arquivo efetivo e comparar bytes. Validar `open_capture` -> `describe` -> `query` -> cursor -> `inspect` -> `export` -> `close_capture` com fixture e ao menos uma captura ETL real. Checar equivalência com CLI usando mesmo snapshot/spec e política de metadados de artefato. Testar um cliente real (ex. Codex) e registrar versão e configuração; cliente simulado sozinho não garante compatibilidade.

## Validação independente no Windows

Gerar traces com WPR em workload conhecido (CPU, threads, I/O, custom TraceLogging se possível). Ter build com PDB correspondente, testar com e sem metadata/símbolos. Comparar contagens e métricas semanticamente equivalentes com WPA/PerfView ou `WPAExporter` CSV, usando perfil, intervalo, seleção, colunas e unidades equivalentes. A ferramenta deve funcionar sem WPA instalado; ele serve como referência de validação.

```powershell
wpaexporter.exe -i capture.etl -profile reference.wpaProfile -outputfolder reference/ -range 12s 14s -symbols
```

Sintaxe ilustrativa: requires WPA e perfil apropriado; verificar disponibilidade e resultado. Diferenças precisam de explicação (eventos perdidos, bordas, sampling interval, stacks ausentes, método de agregação). Guardar fixture e dados de referência sem informação privada. Não usar concordância visual apenas como evidência.

## Gates de aceitação

- Build C++23 e testes de núcleo no ambiente alvo; Windows ETL real validado antes de declarar backend pronto.
- Uma única ingestão para várias consultas sobre snapshot aberto; filtros comprovados; export integral com contagem e manifest.
- Resultados com limites previsíveis e qualidade explícita. Nenhum `.md` gigante devolvido no MCP por acidente.
- MCP e CLI usam o mesmo caminho de análise e renderer; integração comprova conteúdo de arquivo == retorno.
- Benchmarks documentam gargalos e trade-offs com hardware e parâmetros. Otimizações não alteram semântica ou escondem perdas.
- Documentar o que não foi validado (plataforma, provider, stack variant, cliente, tokens) e deixar testes pendentes rastreáveis.
