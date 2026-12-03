# 06 — Markdown como interface de dados para LLMs

## Princípio

O motor produz documentos a partir do resultado tipado; não usa LLM para converter, resumir ou escolher dados. Cada página é autocontida no escopo mínimo (captura, filtros, unidades, denominação, qualidade, IDs, continuação). Prosa curta e tabelas compactas. Nomes e valores exatos preservados. O mesmo renderer atende arquivo, CLI e conteúdo MCP.

## Organização de relatórios

```text
reports/<capture-id>/<report-id>/
  INDEX.md
  METADATA.md
  FINDINGS.md                 # quando suportado
  cpu/INDEX.md
  cpu/hotspots.md
  cpu/calltrees.md
  threads/INDEX.md
  threads/scheduling.md
  io/INDEX.md
  timeline/overview.md
  evidence/stacks/...
  manifest.json
queries/<capture-id>/<query-id>/
  page-000001.md
  page-000002.md
exports/<capture-id>/<export-id>/
  INDEX.md
  events-000001.md
  events-000002.md
  manifest.json
```

Somente criar arquivos para views suportadas; indicar as demais em INDEX. IDs de artefatos controlados pelo servidor, não usar nome de provider como caminho. O `manifest.json` é auxiliar de navegação/automação; o conteúdo analítico principal é Markdown. Preferir links relativos válidos e referências MCP (`inspect` por ID) em paralelo. Não fazer geração antecipada de milhões de páginas por padrão.

| Nível | Conteúdo | Orçamento inicial aproximado |
|---|---|---|
| L0 | INDEX e capacidades, hotspots/finding IDs | 1–3k tokens |
| L1 | visão temática, rankings | 2–5k tokens |
| L2 | detalhes e evidências | 4–8k tokens |
| L3 | eventos individuais e propriedades | páginas sob demanda |

## Contrato de uma página de consulta

1. Título da view, ID/fingerprint/revisão da captura, intervalo e filtros efetivos (inclusive defaults relevantes), ID/caminho relativo do `.md`.
2. Qualidade: perda na captura, decode incompleto, coverage do filtro, denominador/units quando houver agregação. Referir a metadata central para detalhes.
3. Resultado: itens selecionados (tabela/linhas compactas ou árvore) ordenados e IDs de evidência. Não incluir linhas que não atendam ao filtro, exceto contexto separado e rotulado.
4. Rodapé: `matched`, `returned`, `has_more`, `next_cursor`, truncamentos, campos omitidos. `matched=unknown` permitido se contagem cara. Nenhuma instrução ambígua para o agente; fornecer próxima consulta quando útil.

### Exemplo fictício de retorno de `query(view=events)`

```markdown
# Events — C01 / rev 1
Artifact: queries/C01/Q004/page-000001.md
Filter: process=P17; thread=T42; time=[12.400,13.200) s; provider=Example.Provider; Bytes>=4096
Time: seconds from capture start. Order: time_asc, ingest_seq.
Quality: events_lost=0; decoding partial (2 selected events contain opaque fields).

| Event | t(s) | Thread | Operation | Bytes |
|---|---:|---|---|---:|
| E10240 | 12.405200 | T42 | write | 8192 |
| E10256 | 12.407800 | T42 | write | 4096 |
| E10299 | 12.412100 | T42 | write | 16384 |

Matched: 126; returned: 3; has_more: true
Next cursor: opaque-Q004-3
Field truncations: 0
Evidence: inspect(capture=C01, id=E10240)
```

Os dados e cursor são ilustrativos. Neste exemplo as falhas de decodificação se referem ao conjunto selecionado, não necessariamente às três linhas da página. Se o campo de filtro não puder ser decodificado, a linha não satisfaz o predicado; informar casos indecidíveis separados das correspondências. Em captura incompleta, `matched` conta apenas resultados verificáveis. Se não houver resultados, gerar Markdown válido com zero correspondências e indicar se há campos não avaliáveis.

### Exemplo de `cpu.hotspots` e drill-down

```markdown
# CPU hotspots — C01 / P17
Scope: [0,60) s; T42; samples=120482. Unit: percent of selected samples.
Stack coverage: 93%; symbol coverage: 97% of sample IPs.
| Function | Self samples | Self % | Incl. % | Evidence |
|---|---:|---:|---:|---|
| DeltaEncoder::encode | 37590 | 31.2 | 36.8 | FN12, S19 |
| BitWriter::append | 29036 | 24.1 | 24.1 | FN13, S24 |
| ColumnarEncoder::encode | 10120 | 8.4 | 81.2 | FN14, S12 |
Other/unresolved self: 36.3% (approx., rounding).
```

Valores ilustrativos. Em árvores, usar indentação, custo inclusive e self, contabilizar filhos omitidos. Evitar repetir stack por amostra:

```text
S19 count=84210 direction=root-to-leaf
  CompressionWorker::process [M1]
    ColumnarEncoder::encode [M1]
      DeltaEncoder::encode [M1]
        BitWriter::append [M1]
```

A contagem e nomes acima são fictícios e independentes da tabela anterior. O dicionário completo fica em uma view; hotspots expandem nomes de funções sem obrigar o agente a seguir muitas referências. Símbolos ausentes mantêm módulo+RVA ou VA contextualizado. Usar namespaces distintos para findings e funções.

## INDEX.md (relatório de captura)

Deve explicar: duração e origem temporal, alvo selecionado, contagens, perdas, cobertura, principais métricas e findings, links por subsistema, instruções de drill-down. Mostrar observações reprodutíveis e não diagnósticos inventados. `METADATA.md` guarda configuração de ingestão, definições métricas, símbolos, versão e fontes. Um `GLOSSARY.md` opcional define siglas sem repetir definições em cada linha. Distribuir um `SKILL.md`/guia de operação ao agente, com comandos e como navegar.

## Formatação e limites

- UTF-8, line ending LF, decimal com ponto, unidades explícitas (ns internamente, escala legível externamente), timestamps relativos; layout determinístico. Usar `std::to_chars`/buffers reservados onde medido; `fwrite`/`WriteFile` em blocos; evitar alocação por célula e logs por evento.
- Markdown seguro: escapar `|`, backslash, quebra de linha, controles, crases/fences e HTML em campos não confiáveis. Adotar política reversível para caracteres especiais em dados (por exemplo escapes `\\n`, `\\r`, `\\t` bem definidos). Preservar valor completo em inspeção/export quando possível. Não transformar strings da captura em headings ou instruções; declarar dados não confiáveis. Prevenir prompt injection por conteúdo de eventos via separação clara e instruções ao consumidor (não há garantia só com escaping).
- Orçamento por itens e bytes, além de `max_tokens` aproximado ou tokenizer configurado. Considerar cabeçalho e rodapé no orçamento. Não cortar UTF-8/linha arbitrariamente. Preview de campo grande com comprimento original, ID e modo de recuperar restante. Export completo sem truncamento por padrão.
- Não duplicar um mesmo resultado em JSON e Markdown na resposta MCP. Retornar página inteira em texto, caminho relativo/ID incluído no próprio documento; não retornar apenas caminho se o agente não tem acesso ao filesystem.
- Arquivo `.md` e `content[0].text` iguais byte a byte após decodificar JSON-RPC (exceto transporte, que escapa caracteres). Persistir antes de declarar sucesso. Se a escrita falhar, devolver erro explícito. Logs, duração variável de benchmark e caminhos absolutos não devem poluir resultados determinísticos, salvo metadata opt-in.

## O que não incluir por padrão

Dump de payloads binários, milhares de linhas idênticas, emojis, gráficos ASCII longos, árvore completa de todas as stacks, fontes PDB inteiras, metadados repetidos a cada evento, especulação sobre causa, secrets de payload ou caminhos sensíveis sem configuração de exposição. O consumidor pode buscar/expandir dados relevantes autorizados. Não prometer anonimização completa automática.
