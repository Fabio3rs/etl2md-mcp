# 11 — Referências técnicas e fontes

Links de referência consultados ou indicados para a implementação. A especificação deste pacote é uma proposta; consultar documentação atual, versão do SDK e código upstream para detalhes. Não copiar projetos inteiros nem introduzir dependência sem avaliar licença, manutenção e benefício.

## Microsoft: ETW/TDH

- [Consuming events](https://learn.microsoft.com/en-us/windows/win32/etw/consuming-events) — APIs de consumo e callbacks.
- [ProcessTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace) — bloqueio, janelas de tempo, ordem e cancelamento.
- [PEVENT_RECORD_CALLBACK](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nc-evntrace-pevent_record_callback) — processamento do evento, origem de metadados.
- [Retrieving event data using TDH](https://learn.microsoft.com/en-us/windows/win32/etw/retrieving-event-data-using-tdh) — decodificação.
- [TdhFormatProperty example](https://learn.microsoft.com/en-us/windows/win32/etw/using-tdhformatproperty-to-consume-event-data) — caminho sequencial de leitura.
- [TdhGetProperty example](https://learn.microsoft.com/en-us/windows/win32/etw/using-tdhgetproperty-to-consume-event-data) — nota de desempenho e alternativas WPP.
- [TdhFormatProperty API](https://learn.microsoft.com/en-us/windows/win32/api/tdh/nf-tdh-tdhformatproperty) — bytes consumidos, tipos e pointer size.
- [Event metadata overview](https://learn.microsoft.com/en-us/windows/win32/etw/event-metadata-overview) — manifesto, MOF, TraceLogging, WPP.
- [StackWalk event](https://learn.microsoft.com/en-us/windows/win32/etw/stackwalk-event) — associação ao timestamp original e PID/TID.
- [DbgHelp StackWalk](https://learn.microsoft.com/en-us/windows/win32/api/dbghelp/nf-dbghelp-stackwalk) — restrição global de concorrência de DbgHelp. A resolução de endereços em stacks já capturadas não requer necessariamente chamar StackWalk.
- [WPA Exporter](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/exporter) — exportar tabelas CSV para validação.

## Projetos para estudar

- [PerfView / TraceEvent](https://github.com/microsoft/perfview) — análise ETW, parsing, stacks e métricas.
- [KrabsETW](https://github.com/microsoft/krabsetw) — wrapper C++ e identidade/cache de schemas.
- [dissect.etl](https://github.com/fox-it/dissect.etl) — parser independente de Windows para eventual backend cross-platform; referência de formato e compressão.
- [Geoff Chappell: WMI_BUFFER_HEADER](https://www.geoffchappell.com/studies/windows/km/ntoskrnl/api/etw/tracelog/wmi_buffer_header.htm) — engenharia reversa de estruturas internas; referência complementar, não contrato oficial.

## MCP

- [MCP 2025-11-25 lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) — baseline ilustrativa, negociação e encerramento.
- [MCP 2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) — stdio, JSON-RPC e HTTP.
- [MCP 2025-11-25 tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) — tools/list, tools/call e conteúdo textual.
- [MCP 2026-07-28 tools (upstream)](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/server/tools.mdx) — revisão mais nova consultada, com metadata e resultados diferentes.
- [MCP 2026-07-28 stdio (upstream)](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/transports/stdio.mdx) — regras do transporte dessa revisão.
- [MCP schemas upstream](https://github.com/modelcontextprotocol/modelcontextprotocol/tree/main/schema) — escolher schema da versão implementada.

## Limites destas referências

As APIs de ETW e os requisitos MCP foram conferidos nas fontes acima para orientar o design. A escolha efetiva da versão MCP deve depender do cliente real. Os projetos open source são sugestões de estudo; não foi feita auditoria de suas implementações, benchmarks, licenças ou compatibilidade neste pacote. Os números de tokens, budgets, exemplos de métricas e performance são ilustrativos. O agente deve validar tudo que depender do ambiente de execução e não tratar exemplos como resultados medidos.
