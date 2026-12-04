# Documentação do etl2md

## Configurar e usar

| Sua tarefa | Guia |
| --- | --- |
| Instalar no Windows ou usar um build Linux, configurar o Codex e abrir a primeira captura | [Início rápido](quickstart.md) |
| Compilar, executar os testes e produzir o ZIP do Windows | [Build e empacotamento](building.md) |
| Gravar CPU, disco, arquivos ou USB no Windows | [Captura ETL](capture-windows.md) |
| Gravar no Linux e conferir os eventos e layouts compatíveis | [Captura e leitura de perf.data](perf-backend.md) |
| Usar consultas, filtros, paginação, exportação e ETLI | [CLI](usage/cli.md) |
| Configurar o transporte, os diretórios, os símbolos ou os limites do servidor | [MCP](usage/mcp.md) |
| Compilar e usar o explorador Qt Quick | [GUI](usage/gui.md) |
| Ver o que a captura precisa conter | [Compatibilidade e limites](limits.md) |

## Investigar uma captura

- [CPU, pilhas e evidências](agent-guide.md#investigar-cpu-e-seguir-a-evidência)
- [Escalonamento](agent-guide.md#investigar-intervalos-escalonados) e [memória residente](perf-backend.md#investigar-memória-residente)
- [I/O em perf](perf-backend.md#investigar-io), [cadência DXGI](agent-guide.md#cadência-dxgi) e [comparação](validation.md#comparação-entre-capturas)
- [Hantek 1008C — do outlier USB à chamada de configuração](case-studies/hantek-usb-latency.md)

## Referência e histórico

O [guia para agentes](agent-guide.md) reúne chamadas MCP e explica cobertura, ordenação, métricas e atalhos. O [design original](../etl2md-design/README.md) registra as decisões de projeto.

O [registro de validação](validation.md) preserva os experimentos e as verificações independentes. Consulte também as [medições de desempenho e orçamento de tokens](polishing-and-optimization.md). A disponibilidade das consultas depende da captura. Consulte `describe` para obter o catálogo do executável em uso.
