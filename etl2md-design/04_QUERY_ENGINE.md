# 04 — Motor de filtros, busca, agregação e exportação

## Contrato único

Toda consulta parte de `CaptureSnapshot` imutável + `QuerySpec`. O mesmo plano atende CLI, MCP e exportação. Primeiro selecionar entidades/eventos tipados, depois ordenar/agregar, depois paginar e renderizar. Uma consulta sem predicados seleciona toda a cobertura do snapshot; isso NÃO elimina os limites padrão da página. `export` é o modo explícito de obter o conjunto completo em disco.

## Views propostas

| View | Item retornado |
|---|---|
| overview | resumo, capacidades, perdas e pontos de entrada |
| providers | provider/tipo/schema com contagens |
| processes | instâncias de processos |
| threads | instâncias de threads |
| modules | imagens carregadas e identidade |
| events | registros individuais, com propriedades selecionadas |
| cpu.hotspots | função ou endereço, self e inclusive quando disponíveis |
| cpu.calltree | nós de árvore, stacks e cobertura |
| thread.scheduling | intervalos executando/pronto/bloqueado, quando deriváveis |
| io.disk / io.files / io.usb | operações/estatísticas conforme dados disponíveis |
| memory.pagefaults / memory.allocations | eventos e estatísticas suportadas |
| timeline | buckets temporais de métrica selecionada |
| findings | observações determinísticas e evidências |

MVP implementa overview/providers/processes/threads/events e CPU conforme Roadmap; as demais aparecem como indisponíveis até implementadas. `describe` expõe views, campos, operadores e métricas realmente suportados. Não fingir que um provider qualquer garante uma análise.

## Filtros

- `from_ns` inclusivo, `to_ns` exclusivo, relativos à origem da captura; CLI pode aceitar duração com unidade (`12.4s`, `50ms`) convertida com validação. Evitar números JSON acima de precisão interoperável: usar strings decimais para ns no contrato MCP e `uint64_t`/tipo adequado no núcleo. Intervalos inválidos são erro.
- `process`, `thread`: ID de instância ou seletor de nome documentado; PID/TID brutos como filtros explícitos separados. Quando um nome corresponde a várias instâncias, devolver todas ou exigir ID conforme view; jamais escolher uma arbitrariamente.
- `pid`, `tid` por identidade semântica, `header_pid`, `header_tid` para cabeçalho; `cpu`, `provider` (nome exato/GUID), `event` (nome ou identidade inequívoca de schema), `level`, `decode_status`, `stack`, `module`, `function` quando disponíveis.
- Busca textual `text`: substring literal padrão, case policy explícita (ASCII case-insensitive inicialmente ou Unicode com biblioteca), escopo `field`/`fields` (nomes/eventos, propriedades de texto, funções, caminhos). Ausência de campo não é vazio nem match. Não procurar texto nos bytes opacos como se fossem strings válidas.
- Predicados tipados `where`: `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `contains`, `exists`, conforme tipo; validação de operador e schema. Exatidão de inteiros grandes preservada no transporte. Valores de tipos incompatíveis são erro ou non-match documentado para schemas heterogêneos; explicitar no diagnóstico. Arrays inicialmente fora dos operadores escalares, salvo política `any` explícita.
- AND entre filtros e cláusulas `where`; OR entre valores da mesma lista, quando suportado. Árvores arbitrárias de condições, regex e SQL livre ficam fora do MVP. Regex futura precisa de limite/engine seguro. Nenhum comando shell dentro de consulta.

### Exemplo de especificação JSON (argumentos internos e MCP)

```json
{
  "capture": "C01",
  "view": "events",
  "filter": {
    "process": "P17",
    "from_ns": "12400000000",
    "to_ns": "13200000000",
    "provider": "Example.Provider",
    "text": "write",
    "fields": ["Operation"],
    "where": [{"field": "Bytes", "op": "ge", "value": 4096}]
  },
  "fields": ["timestamp", "thread", "Operation", "Bytes"],
  "sort": "time_asc",
  "limit": 50,
  "max_tokens": 2000
}
```

Os nomes de provider/propriedades são fictícios. `filter.fields` limita o escopo da busca textual; `fields` no nível principal controla projeção de saída. O motor deve validar que `text` e `filter.fields` são compatíveis com a view. Filtros de entidade semântica em views agregadas definem o universo antes da agregação. `where` sobre propriedades não aplicáveis à view deve produzir erro descritivo. Campos de medida/ordenação são allowlist por view.

## Agregação e ordenação

Views analíticas são especializadas e retornam denominadores, unidades, contagem e metodologia. Para ranking, ordenar por métrica + chave estável de desempate; ordenar eventos por tempo + ingest_seq. `limit` de página é diferente de `top` global, que altera o universo apresentado: a ferramenta pode usar `limit` como paginação e permitir `top` explícito apenas em rankings. Cobertura de amostras não é a mesma coisa que cobertura de linhas; ambos podem aparecer. Não calcular percentuais com base apenas nas linhas retornadas.

## Paginação e orçamento

Defaults sugeridos para consultas MCP: 50 itens e cerca de 2.000 tokens por resposta; máximo inicial 500 itens, 8.000 tokens solicitados e 64 KiB de Markdown inline, ajustáveis pelo operador. Limite rígido em bytes sempre, incluindo cabeçalho/rodapé e cursor; estimador de tokens tem modelo declarado. Testar limites em strings Unicode e payloads enormes. Uma linha muito grande pode virar preview identificado + referência para inspeção paginada de campo; em exportação integral preservar conteúdo selecionado ou indicar erro, nunca truncar silenciosamente.

Cursor opaco de continuação vinculado à captura, revisão, filtro, projeção, view e ordenação. O cliente repete a consulta com cursor; mudança semântica produz `INVALID_CURSOR`. Permitir mudar orçamento/limit se não alterar seleção. O próximo cursor avança pelo último item realmente consumido, não pelos itens preliminarmente planejados. Paginação sem duplicata ou lacuna para snapshot fixo, com desempate determinístico. Quando nenhum item cabe no orçamento, devolver erro/budget mínimo ou representação compacta progressiva; evitar loop de cursor idêntico. `matched_count` exato se calculado; `unknown`/estimado identificado caso contrário. `returned_count`, `has_more`, `next_cursor`, `decode_failures` e truncamentos de campos explícitos.

## Exportação integral e filtrada

`export` recebe o mesmo `QuerySpec` sem limite de página de apresentação (pode existir `top` analítico explícito). Modos `events` e `report`; saída para subdiretório autorizado, shards `events-000001.md` etc. Limitar tamanho de cada arquivo por bytes (sugestão 8 MiB, configurável), terminar registros antes da rotação e definir tratamento de um registro maior que o limite. Campos muito grandes podem ser repartidos em continuação identificada; conteúdo não é omitido sem opção explícita. Escrever `INDEX.md` e manifest com filtros, contagem, shards, intervalos e estado. Para MCP devolver apenas o índice compacto, caminhos e contagens; disponibilizar navegação/consultas para ler dados adicionais. O índice informa se a exportação é completa em relação aos dados retidos, não em relação a eventos perdidos pelo sistema.

Antes de exportação enorme, permitir `estimate` ou retornar estimativa de bytes/linhas quando possível; exigir opção `allow_large` acima do limite configurado. Garantir cotas e espaço, publicação atômica do manifest final, `complete=false` para falha/cancelamento. ETL jamais modificado.
