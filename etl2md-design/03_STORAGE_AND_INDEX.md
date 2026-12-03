# 03 — Modelo, cache e índices

## Modelo lógico

Separar identidade da captura (fingerprint + revisão) de handle curto MCP (`C01`, válido na sessão). Gerar IDs inequívocos por captura: `E0000123` evento, `P17` instância de processo, `T42` instância de thread, `M4` módulo/binário ou identidade de imagem, `S12` stack, `FN8` função, `F7` finding. Namespace por tipo; IDs só são estáveis no snapshot correspondente. Endereços e símbolos exigem contexto de carregamento.

| Entidade | Campos essenciais (sugestão) |
|---|---|
| Capture | fingerprint, origem temporal, duração, clock, SDK/OS conhecidos, perdas, cobertura, revisão |
| Event | ID/seq, timestamp inteiro, cpu opcional, provider, schema, tipo, PID/TID do header, entidades semânticas, flags, payload tipado ou referência, decode status |
| Process/Thread | ID da instância, PID/TID, intervalo de vida, nomes e origem da identificação |
| ImageLoad | processo, base, tamanho, vida do carregamento, identidade de binário e PDB quando disponível |
| Stack | frames deduplicados, ordenação explícita, referência a evento/amostra, qualidade |
| Schema | identidade completa, campos tipados, nomes, mapas, versão |
| Property | valores escalares, strings internadas, arrays/structs, missing/null/opaque distintos |
| Finding | regra/versionamento, métricas, escopo, evidências, limitações |

Campos comuns em representação compacta; propriedades raras em estruturas secundárias. Não materializar todas as strings formatadas de todos os eventos. Bytes brutos e metadados de decoding podem ser retidos por blocos ou referenciados de forma recuperável; `ProcessTrace` não fornece um offset físico confiável para cada evento. Um localizador por sequência de ingestão exige replay se os bytes não foram retidos. Expor o custo/cobertura dessa estratégia. Para exportação integral com dados brutos opcionais, garantir recuperação verificável ou informar a limitação.

## Estratégias de armazenamento (comparar, não construir todas)

- **Baseline:** vetor de registros compactos + tabelas internadas, índices ordenados e mapa de IDs, enquanto o orçamento comportar. Bom para testar o contrato.
- **Persistência pragmática:** SQLite com transação de ingestão em lotes, índices criados estrategicamente e consultas parametrizadas; medir escrita, consultas, espaço, peak RSS. Considerar uma camada de blocos de payload. Não abrir SQL arbitrário ao LLM.
- **Posterior:** colunar/SoA, blocos comprimidos independentes, mmap, timestamps delta, bit packing, dicionários e min/max por bloco. Só se benchmark justificar a complexidade.

Não exigir que uma captura de dezenas de GB caiba inteira em RAM. Definir orçamento explícito (sugestão inicial 512 MiB de memória de trabalho do store, ajustável; medir RSS total separadamente), mecanismos de spill/particionamento, limites para índices e caches. Um `top 20` não limita o número de chaves necessárias para calcular o ranking. Se não houver implementação de spill suficiente para uma operação, retornar erro de orçamento ou aproximação explícita, sem aparentar exatidão.

## Índices mínimos

| Consulta | Índice / estratégia |
|---|---|
| Tempo e paginação | `(timestamp_ns, ingest_seq)` |
| Provider e tipo | IDs de schema/provider -> postings/eventos |
| Processo/thread | instância semântica -> postings, intervalo de vida |
| CPU | coluna/índice seletivo quando justificado |
| Propriedades | seleção de campos por schema; índice por propriedade quando útil |
| Texto | dicionário de strings e busca literal; FTS/trigramas opcionais com semântica documentada |
| Evidências | ID -> registro, stack, símbolo, finding |

Uma busca textual completa pode precisar varrer campos não indexados. Expor esse custo e permitir cancelamento; não restringir silenciosamente a busca. Consultas comuns devem reutilizar índices sem reprocessar ETL. Para filtros combinados, escolher índice seletivo/interseção e validar resultado contra varredura de referência.

## Modos de retenção

- `full`: todos os eventos entregues pelo leitor dentro da captura (incluindo eventos opacos), propriedades disponíveis, metadados/correlações necessários. Raw payload pode estar referenciado ou retido dependendo da opção; não vender como reconstrução byte a byte do ETL. Anotar eventos de cabeçalho tratados separadamente.
- `summary`: somente agregações e evidências selecionadas. Consultas de eventos completos indisponíveis até reindexar/reler.
- `selective` (opcional): retenção de subconjunto explicitamente configurado, mais metadados de contexto; coverage registrado.

Padrão proposto para MCP interativo: `full` com store capaz de spill, ou falhar claramente se orçamento/recursos impedirem. Para report rápido, `summary` pode ser opção. Nunca usar `summary` silenciosamente no lugar de `full`.

## Cache persistente

Guardar manifest com fingerprint de entrada (identidade robusta; tamanho/mtime são fast-path, hash forte para validação quando necessário), versão do formato, versão de decoders e metadata, opções de ingestão, cobertura, revisão de símbolos e estado complete/partial. Tratar mudança de arquivo durante ingestão como erro/invalidação. Escrever em temporário e publicar apenas após sucesso. Cache incompleto não é reutilizável como completo; locks ou isolamento por processo para writers concorrentes. Não apagar ETL ou diretórios externos. Eviction/LRU configurável para capturas na RAM; `close_capture` libera recursos e invalida cursores da sessão sem apagar os relatórios.

Se a resolução de símbolos mudar campos pesquisáveis/ordenação, criar revisão ou congelar visão por consulta, invalidando cursores incompatíveis. A associação de evidências deve referenciar fingerprint/revisão, e não somente o nome do arquivo.
