# /goal — ETL2MD: infraestrutura de consulta de traces orientada a agentes

Implemente um projeto C++23 de alta performance para processar arquivos ETL do Windows, permitir busca, filtros e análises de profiling, e transformar o resultado em Markdown legível para humanos e LLMs. Disponibilize CLI e servidor MCP local utilizando exatamente o mesmo núcleo.

Leia o [README.md](README.md) e os documentos numerados. Antes de escolher dependências e estrutura definitiva, inspecione o repositório existente (se houver), toolchain, SDK Windows e clientes MCP disponíveis. Registre as decisões relevantes. Em um repositório vazio, use uma estrutura CMake enxuta, sem introduzir infraestrutura desnecessária.

## Requisitos que devem sobreviver à implementação

1. Ler ETL offline por API nativa ETW; preservar arquivo original e metadados da captura, identificar lacunas e perdas.
2. Normalizar eventos e correlacionar processos, threads e módulos. Preservar identidade e referências que permitam recuperar a origem.
3. Permitir pesquisa por provider, evento, processo, thread, CPU, intervalo temporal, nomes/símbolos e propriedades decodificadas, com filtros combináveis e seleção explícita de toda a captura. Disponibilizar agregações e drill-down.
4. Aplicar filtros antes de formatar e evitar rescans completos em consultas repetidas quando o índice/cache estiver pronto.
5. Gerar `.md` para cada página de uma consulta MCP bem-sucedida, contendo os itens efetivamente retornados e metadados de seleção, cobertura, truncamento e paginação. Devolver o próprio conteúdo textual dessa página no resultado MCP e informar o caminho relativo/ID do arquivo.
6. Exportar todos os eventos retidos ou todos os resultados de um filtro, sob solicitação explícita, em arquivos Markdown incrementais e indexados. A operação integral não injeta tudo na janela do modelo.
7. Oferecer CPU amostrada, ranking de funções/endereços, stacks/call trees e evidências quando a captura permitir; não inventar métricas que não possam ser derivadas.
8. Fornecer CLI e MCP stdio locais. O renderer, as regras de análise, os filtros e a semântica de paginação devem ser compartilhados.
9. Manter memória e tamanho de resposta previsíveis; evitar alocação, lookup de símbolos ou formatação de texto repetitiva no hot path. Otimizações devem ser medidas.
10. Não exigir API de LLM, embeddings, banco vetorial, rede, GUI ou instalação do WPA para o funcionamento do núcleo. Símbolos remotos somente mediante opção explícita.

## Estratégia de trabalho

- Primeiro obtenha uma fatia vertical: ETL real -> evento -> filtro -> Markdown -> CLI -> MCP com o mesmo texto. Crie fixtures sintéticas para testar em qualquer OS, além de integração ETW em Windows.
- Evolua schema cache e decodificação, índices e views de profiling. Implemente a funcionalidade suficiente para investigação prática de um programa C++ com símbolos.
- Compare alternativas de armazenamento e formatação com benchmarks. Use uma baseline simples antes de adicionar paralelismo, SIMD, cache colunar ou compressão própria.
- Faça commits pequenos, execute testes e documente comportamento real. Não confunda sugestões de implementação com resultados experimentais.
- Se um schema ou métrica não puder ser suportado, entregue fallback seguro e registre a limitação; não masque a falha com zero ou estimativa sem identificação.

## Entregas mínimas do MVP

- Biblioteca C++23 reutilizável, executável `etl2md`, CMake e testes automatizados.
- Comandos `report`, `query`, `export`, `index` (se persistência implementada) e `mcp --stdio`; implementação de abrir/fechar captura e cache durante sessão MCP.
- Views `overview`, `providers`, `processes`, `threads`, `events`, `cpu.hotspots`, `cpu.calltree`, com capabilities e fallback para dados ausentes. A entrega de CPU/calltree inclui validação da cobertura de stacks e símbolos.
- Busca por conteúdo de campos selecionados, filtros por cabeçalho e por identidade semântica, seleção integral, limite, cursor e arquivo Markdown por página.
- Relatório navegável com índice, qualidade/cobertura e evidências; exportação integral em partes.
- Testes de equivalência CLI/MCP, casos de eventos malformados, schemas ausentes e filtro contextual; benchmark reproduzível de leitura, decodificação, consultas e escrita.
- Um guia para o consumidor LLM e instruções de build/uso com exemplos executáveis de verdade.

## Condição de conclusão

O agente deve demonstrar uma sessão real ou de fixture documentada em que abre uma captura, lista as capacidades, encontra um hotspot, filtra eventos (por exemplo, intervalo e thread), recebe Markdown contendo os itens filtrados, pagina sem lacunas/duplicatas e consegue exportar todos os resultados para arquivos. Validar pelo menos um ETL real em Windows para considerar o backend ETW validado. Se não houver Windows/ETL acessível, separar explicitamente o que foi testado e o que permanece pendente.

Não marque uma feature como concluída com stub ou benchmark hipotético. Não exija desempenho numérico arbitrário sem medir e caracterizar o hardware. Para o futuro, preparar interfaces para Linux/perf, timeline hierárquica avançada, findings mais sofisticados e comparação, sem bloquear o MVP com todas essas expansões.
