# 05 — Análise de profiling e evidências

## Capabilities primeiro

Cada view declara requisitos de providers/eventos, correlação e símbolos. Status `available`, `partial`, `unavailable` com motivo; métricas sem base são `N/A`, jamais zero. Uma captura não cobre necessariamente CPU, scheduler, I/O, heap, GPU, USB e PMU. Perdas, janelas incompletas, timestamps inválidos e stacks não associadas reduzem confiabilidade.

## CPU sampling

- Contar amostras por processo/thread/CPU, módulo, endereço, função e stack. Manter denominador explícito (captura ou seleção). Distinguir self/exclusive (leaf/IP, política de frame documentada) e inclusive (presença no caminho); recursão precisa de regra de contagem para função, e calltree é por caminho.
- Percentual de amostras não é utilização de CPU nem wall time. Converter amostras em estimativa de tempo apenas se intervalo/peso de amostragem conhecidos; PMC sampling exige metodologia própria.
- Ranking por função exato requer resolver todos os endereços que contribuem para o universo antes de agrupar. Top endereços não garante top funções. Para resultados rápidos, apresentar ranking por módulo+offset ou ranking parcial explicitamente marcado.
- Tratar amostra sem stack/símbolo como categoria não resolvida. Exibir cobertura de amostras com stack e endereços resolvidos; não excluir desconhecidos silenciosamente.

### Call stacks e símbolos

Stacks podem aparecer em dados estendidos ou eventos separados, inclusive variantes com chaves/rundown. Suportar inicialmente as variantes observadas nas fixtures e declarar as demais. `StackWalk.EventTimeStamp` referencia timestamp do evento original; associar também processo/thread, domínio de relógio e demais chaves disponíveis. Empates/ambiguidades não resolvidas ficam explícitos. Não assumir 32/64 bits sem verificar flags/metadata.

Deduplicar frames/stacks e agregar contagens antes de resolver símbolos sempre que possível. Identificar cada endereço com instância de processo + carregamento do módulo no tempo do evento; para cache de símbolos usar identidade verificável do binário/PDB + RVA. PIDs/TIDs e VAs podem ser reutilizados. PDBs devem corresponder ao binário (identidade e age, quando aplicáveis). Não usar endereço de outro módulo só porque coincide.

DbgHelp deve ter acesso serializado em toda a aplicação, por exemplo uma thread de símbolos ou lock global abrangendo todas as chamadas. Permitir `none`, `local` (padrão sugerido), `download` explicitamente autorizado. Cache de resultados positivos/negativos com identidade/invalidadores; limitar tamanho. Preservar nome C++, módulo, RVA, source file/line e inline frames quando suportados; se não houver símbolo, `module+0xoffset` ou VA contextualizado. Não atribuir tempo exclusivo a todas as funções do caminho. Tratar stack truncada e frames kernel/user.

## Scheduler

Com CSwitch, reconstruir intervalos escalonados por CPU e thread; ReadyThread e estados/razões de espera permitem estimar tempo ready-to-running vs bloqueado. Eventos no payload identificam threads envolvidas, independentemente do header. Rastrear instâncias, bordas de captura e lacunas. DPC/ISR e intervalos não observados afetam interpretação; identificar se tempo é escalonado ou CPU efetiva. Não atribuir toda espera a mutex sem evidência. Para fila pronta: quantis, contagem, total, máximo, intervalos censurados e metodologia.

## I/O e outras views

Correlacionar start/complete ou identificadores quando disponíveis e seguros; distinguir bytes solicitados/concluídos, operações e duração. I/O concorrente com spike não prova causa. Suportar disk/file/USB separadamente e documentar métrica; file paths podem conter dados pessoais. GPU, faults, heap e contadores de hardware opcionais: habilitar apenas após validação semântica.

## Timeline multirresolução

Oferecer overview com número de buckets controlado (sugestão 60–200). Drill-down por intervalo e resolução. Níveis experimentais: 60s, 10s, 1s, 100ms, 10ms e evento individual, criados sob demanda ou pré-agregados se útil. Buckets têm fronteiras `[start,end)`; armazenar contagem, soma, min/max, mean derivada, duração e sketch/histograma conforme métrica. Calcular taxas com denominador temporal correto. Não calcular P99 global pela média dos P99 locais; usar amostras ou estrutura combinável documentada. Máximo e cobertura evitam esconder spikes. Evitar expansão automática de todos os níveis.

## Findings sem IA

Detector determinístico gera observação, regra versionada, limiar, seleção, métricas, referências a evidências e limitações. Categorias candidatas: hotspots, imbalance, scheduling latency, bursts de I/O, faults, migração, memory churn, periodic stalls. Priorizar sinais que tenham cobertura suficiente; thresholds configuráveis, mínimos de amostras e falsos positivos documentados. Termos como starvation/lock contention exigem evidência adequada; caso contrário usar descrição observacional. Correlação temporal é separada de causalidade; o agente propõe hipóteses e experimentos.

Exemplo fictício:

```markdown
### F007 — Elevated ready-to-running latency
Thread: T42; interval: [12.400,13.200) s
Observations: 12406; median: 0.12 ms; P99: 8.42 ms; max: 19.31 ms
Rule: scheduling.p99.v1; threshold: 5 ms
Concurrent observation: increased disk write throughput (F012).
Causality: undetermined.
Evidence: E10240..E10780 (candidate range), timeline query [12.4s,13.2s).
Coverage: partial; 2 censored intervals excluded from completed-wait quantiles.
```

## Comparação baseline/optimized

`compare` utiliza o mesmo motor de views, duas capturas/revisões e seleção equivalente. Verificar duração, workload/unidades de trabalho, perfil, frequência de amostragem, hardware, build e cobertura. Comparar tempo absoluto e normalizado por trabalho se disponível. Alinhar símbolos por nome qualificado/módulo e identidade do build; diferenças de inline, mangling e versões exigem cautela. Não comparar IDs locais diretamente nem equiparar funções homônimas sem contexto. Percentual delta quando baseline é não zero; casos `new`, `removed`, `N/A` explícitos. Mostrar variação, metodologia e evidências para ambas as capturas. Uma única execução não estabelece significância estatística. Registrar repetição e variância quando possível.

Ciclo pretendido: compilar Release com símbolos -> workload reproduzível -> capturar ETL -> relatório -> agente investiga -> altera código -> testa -> nova captura -> diff -> manter ou revisar mudança conforme evidência. Não depender de um projeto C++ específico.
