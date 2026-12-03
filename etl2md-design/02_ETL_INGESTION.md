# 02 — Ingestão ETL e decodificação

## Backend nativo

Usar `OpenTraceW`, `ProcessTrace`, `CloseTrace`, `EVENT_TRACE_LOGFILEW`, `PROCESS_TRACE_MODE_EVENT_RECORD`, `EventRecordCallback` e `BufferCallback`. Consultar documentação Microsoft em [11_REFERENCES.md](11_REFERENCES.md). A biblioteca deve receber caminho de um ETL local finalizado, aberto para leitura. Coletar `TRACE_LOGFILE_HEADER`: duração/relógio, frequência, arquitetura, CPUs, versão, buffers, eventos perdidos e outros dados disponíveis. Contabilizar separadamente o que o leitor observa e o que a captura declarou perdido; não somar contadores cumulativos repetidos.

```text
open -> header / metadata -> ProcessTrace callback loop
     -> identify record -> decode/normalize or opaque fallback
     -> intern / index / accumulate diagnostics -> finalize -> snapshot
```

A API costuma entregar eventos em ordem cronológica, com exceções. Manter sequência de ingestão estável e detectar inversões. Para consultas ordenadas, usar `(normalized_timestamp, ingest_seq)` como chave total, sem alegar ordem causal entre CPUs em empates. O timestamp convertido e o bruto, quando disponível de modo consistente, precisam de domínio explícito: QPC, FILETIME, ciclo de CPU etc. Validar a unidade com flags, header e modo de leitura. Não multiplicar valores de 100 ns indiscriminadamente nem tratar o timestamp bruto de um StackWalk como se já estivesse convertido. Escolher estratégia consistente (por exemplo, raw + conversão validada com metadados, ou timestamps convertidos com correlação compatível). Origem temporal explícita; usar inteiros e conversão com overflow verificado.

## Ownership e segurança do parser

`EVENT_RECORD` e seus ponteiros não devem escapar do callback sem uma cópia proprietária. Decodificar sincronicamente para tipos compactos ou copiar payload, metadados estendidos necessários e apontadores referenciados em arena de lote. Não copiar apenas a struct externa. Checar tamanho, flags, versão, arquitetura e limites antes de ler. Não reinterpretar payload não alinhado como struct C++; usar `std::span<const std::byte>`, `memcpy` ou funções de leitura little-endian com checagem de bounds. Tratar arrays, estruturas aninhadas, strings contadas/terminadas, Unicode inválido, comprimentos e contagens dependentes de outros campos, valores desconhecidos, overflow e truncamento.

O callback precisa capturar exceções, armazenar o erro e solicitar parada segura da ingestão; `BufferCallback` pode cancelar a leitura de arquivo. Nenhum snapshot parcial deve aparecer como completo. Cancelamento pode ocorrer com granularidade de buffer; medir isso.

## Catálogo de schemas

TDH é a primeira referência de decodificação. Consultar `TdhGetEventInformation` uma vez por identidade real de schema e cachear o blob `TRACE_EVENT_INFO` com seu ownership. Cachear maps, nomes, enumerações e planos de leitura quando seguro. A chave não é apenas Event ID: considerar fonte de decodificação, provider/decode GUID, ID, versão, opcode/tipo para eventos clássicos e metadados específicos da tecnologia. Distinguir schemas TraceLogging por metadados completos (hash + igualdade) quando necessário, mesmo se o nome/ID coincide; considerar pointer size em planos dependentes da arquitetura. Para WPP, respeitar a identidade e fonte dos metadados WPP; testar explicitamente. Cache negativo com limites e invalidação se o contexto de manifests/símbolos mudar.

### Caminhos de decodificação

1. **Especializado:** eventos frequentes do kernel (processo, thread, image load, sample, CSwitch, ReadyThread, stack, I/O), com layouts versionados, validação e fallback.
2. **Genérico:** plano sequencial sobre `TRACE_EVENT_INFO`; usar `TdhFormatProperty` como fallback/referência de leitura e formatação, aproveitar bytes consumidos e buffers reutilizados. Quando possível, extrair tipos sem formatá-los para texto, para filtros e métricas numéricas.
3. **WPP:** `TdhGetWppProperty`/`TdhGetWppMessage`, conforme disponibilidade de metadata.
4. **Opaco:** cabeçalho + tamanho + motivo de falha + referência aos bytes originais/retidos; preview hexadecimal somente sob limite/solicitação.

Evitar `TdhGetProperty` por campo no caminho comum; a documentação indica o custo de rescans para eventos não WPP. Não presumir que TDH consegue interpretar qualquer ETL em qualquer máquina: manifests, MOF, TMF/PDB e versões podem faltar. Carregar manifests explicitamente autorizados no contexto do processo, sem instalar coisas no sistema automaticamente.

## Seleção durante ingestão

Separar filtro de estado (eventos de vida de processos/threads, módulos, stacks, metadados) do filtro de apresentação. Exemplo: CSwitch contém TIDs de entrada/saída no payload e pode estar em contexto de um terceiro processo. Filtrar somente `EventHeader.ProcessId` perde evidências essenciais. No cache de captura integral, reter todos os eventos suportados e fallback para os demais. Se modo seletivo for oferecido, catalogar a cobertura e filtros originais, preservar dependências e recusar consultas fora dessa cobertura (ou reabrir ETL explicitamente).

`ProcessTrace` aceita início/fim, mas recortar a leitura pode perder eventos de contexto anteriores e não garante seek físico rápido. Usar essa opção apenas se o algoritmo conhecer as dependências e o significado do domínio temporal. Primeiro ingira o estado necessário; recorte a apresentação pelo motor de consultas.

## Capturas e validação inicial

Gerar ETL de teste com Windows Performance Recorder em ambiente autorizado:

```powershell
wpr -profiles
wpr -start CPU -filemode
# executar workload próprio com símbolos e marcadores, se possível
wpr -stop capture.etl
```

As categorias exatas dependem do perfil. Para I/O, GPU, USB, heap ou espera, escolher perfis/providers apropriados. Testar com captura que contenha somente parte deles. Não assumir a disponibilidade de contadores PMU; depende de hardware, Windows, perfil e virtualização.

O MVP não implementa manualmente o formato físico ETL. Investigar parser multiplataforma, buffers comprimidos XPRESS, layouts privados e validação de versões somente se a necessidade aparecer. Projetos `dissect.etl`, PerfView/TraceEvent e KrabsETW são referências, não dependências obrigatórias.
