# etl2md

**Análise offline de desempenho para agentes de programação e engenheiros.**

O etl2md lê capturas Windows ETW/ETL e Linux `perf.data` e produz relatórios compactos em Markdown. Comece pelo ranking, restrinja a investigação a um processo, thread ou intervalo e abra os eventos que sustentam o resultado. A CLI, o servidor MCP local e a interface opcional Qt Quick usam o mesmo motor.

O projeto é voltado ao uso pessoal e foi desenvolvido com apoio de agentes LLM. Entre os testes práticos está a [análise de desempenho do LibreScope com um Hantek 1008C físico](docs/case-studies/hantek-usb-latency.md).

[English README](README.md) · [Documentação](docs/README.md)

## Primeira investigação

Baixe o artefato de uma execução bem-sucedida do Windows x64 ou compile a partir do código no Linux. Coloque a captura em uma pasta de entrada, registre o servidor no Codex e abra uma nova sessão. [Instalação e configuração](docs/quickstart.md) · [Compilação](docs/building.md)

> Abra `capture.perf.data`. Ranqueie os hotspots de CPU, mostre a contagem de amostras e a cobertura, e inspecione a evidência do primeiro resultado. Se houver dados do escalonador, encontre as threads com maior tempo na fila pronta.

Para coletar material, siga o [guia de ETL no Windows](docs/capture-windows.md) ou o [guia do perf no Linux](docs/perf-backend.md). Para usar uma captura diretamente na CLI, consulte os [exemplos de consultas e exportação](docs/usage/cli.md).

## O que dá para analisar

- CPU, call trees, linhas de código, escalonamento e pilhas off-CPU.
- RSS, working set, page faults, espera em futex, USB, disco, arquivos e atividade de GPU observada.
- Percentis, histogramas, dispersão, agrupamentos compostos e comparação entre capturas com métricas compatíveis.
- Diagnóstico com evidências, paginação, teto rígido em bytes e orçamento aproximado de tokens no MCP.

Windows abre ETL, ETLI compatível e os formatos suportados de `perf.data`. Linux abre ETLI compatível e `perf.data`. A leitura de perf no Windows funciona sem WSL ou uma instalação de perf. [Compatibilidade e limites](docs/limits.md)

## Validação

Em um caso real, o etl2md isolou uma espera USB de **213,1 ms** durante a abertura da gravação do Hantek 1008C. A reprodução headless e marcadores no código associaram a leitura à configuração das faixas do dispositivo. [Estudo de caso](docs/case-studies/hantek-usb-latency.md)

As medições incluem **419 mil eventos/s** na exportação Markdown de uma captura já aberta e **1.011 tokens de Markdown** em cinco respostas MCP de uma investigação de CPU. [Exportação](docs/validation.md#vazão-da-exportação-markdown) · [Orçamento de contexto](docs/polishing-and-optimization.md#orçamento-de-tokens)
