# 07 — CLI e uso por agentes locais

Todos os comandos abaixo são uma interface proposta para implementar; não são recursos existentes. Padrões podem ser refinados sem alterar o contrato de consulta.

## Comandos

```powershell
# Informações e capacidades
etl2md report capture.etl --out report/
etl2md query capture.etl --view overview
etl2md query capture.etl --view providers
etl2md query capture.etl --view processes

# Indexação explícita (se persistência implementada)
etl2md index capture.etl --cache-dir .etl2md-cache --retention full

# Consulta detalhada com filtros
etl2md query capture.etl --view events --process P17 --thread T42 `
  --from 12.4s --to 13.2s --provider Example.Provider `
  --text write --search-field Operation --field Bytes `
  --limit 50 --max-tokens 2000 --out filtered.md

# Análise de CPU e recuperação de evidência
etl2md query capture.etl --view cpu.hotspots --process P17 --limit 20
etl2md query capture.etl --view cpu.calltree --process P17 --max-depth 6
etl2md inspect capture.etl --id S19
etl2md query capture.etl --view timeline --from 12s --to 14s --bucket 10ms

# Exportação completa ou filtrada para disco
etl2md export capture.etl --view events --out export/ --split-mib 8
etl2md export capture.etl --view events --process P17 --out filtered/

# Comparação (quando disponível)
etl2md compare baseline.etl optimized.etl --view cpu.hotspots

# MCP local
etl2md mcp --stdio --input-root C:/Traces --output-root C:/Traces/Reports
```

IDs P/T/S vêm de consultas anteriores na mesma revisão de captura; para CLI, o cache/fingerprint precisa permitir reutilização de IDs. Sem cache persistente, garantir reconstrução determinística ou declarar validade por execução. Providers/fields exemplificados são fictícios. Em Bash substituir continuadores do PowerShell pelo equivalente. Padronizar os nomes das opções e incluí-los no `--help`; não anunciar subcomandos/flags ainda não implementados.

## Opções e resultados

- `--out` escolhe arquivo para query ou diretório para report/export; `--stdout` imprime também conteúdo de query (padrão quando `--out` não fornecido). Report/export imprimem índice/resumo, não milhões de registros. MCP sempre materializa página por padrão/contrato.
- `--limit`, `--max-tokens`, `--max-bytes`, `--cursor`, `--sort`, `--field`, `--search-field`, `--where`, `--query-file` para spec JSON. Definir sintaxe `--where` inequívoca ou usar query-file para tipos complexos.
- `--symbols none|local|download`, `--memory-budget-mib`, `--cache-dir`, `--split-mib`, `--allow-large`, `--retention full|summary` conforme implementação. Downloads de símbolos jamais implícitos.
- `--format md` padrão; `json`, `csv`, `folded` como extensões para integração, não requisito MCP. Markdown da mesma `QuerySpec` e snapshot deve equivaler entre CLI e MCP, considerando a política documentada de identificador/caminho de artefato.
- Erros com exit codes documentados, mensagens no stderr, stdout sem progresso misturado aos resultados. `--help` compacto com exemplos e `describe`/capabilities via query para descobrir views e campos suportados.

## Guia de operação do agente

1. Obter captura por WPR/perfil apropriado (externo ao MVP), verificar build com símbolos.
2. Ler `INDEX.md` ou `overview`; consultar capabilities e perdas.
3. Buscar processo/thread e hotspots; refinar por intervalo, campo ou evento; recuperar stacks/evidências via ID.
4. Se resultado limitado, usar cursor ou filtro mais estreito; não tratar página como população completa.
5. Usar export se precisar de todas as linhas. Ler índice e arquivos seletivamente.
6. Examinar código-fonte e medir hipótese em workload comparável; usar diff quando disponível.

Agentes com shell já conseguem explorar por CLI. MCP acrescenta descoberta padronizada e sessão persistente; não deve substituir CLI nem duplicar lógica. Empacotar guia curto (SKILL.md ou docs) sem colocar a especificação inteira em cada chamada. Se a sessão não suporta MCP, CLI continua funcional.
