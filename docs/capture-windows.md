# Capturar ETL no Windows

Se já houver um ETL finalizado da execução investigada, abra-o diretamente. Para uma nova captura, identifique o executável e o cenário, registre o comando ou a ação reproduzida e guarde o material na raiz de entrada configurada no MCP. Em comparações, mantenha a mesma configuração de aquisição e reproduza o mesmo trabalho.

## CPU, disco, arquivos e USB

Use um PowerShell elevado. Consulte `wpr -profiles` e `wpr -status` antes de iniciar, e preserve sessões de outras ferramentas. Escolha os perfis que o cenário exige. Para medir o caminho de gravação, mantenha a gravação ativa durante o teste. O exemplo coleta CPU, disco e arquivos, com USB opcional na mesma execução. [Opções do WPR](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options)

```powershell
$inputRoot = 'C:\Traces\input'   # Raiz passada ao MCP em --input-root
$captureUsb = $false              # Use $true para um dispositivo na pilha UCX
$id = 'etl2md' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$run = Join-Path $inputRoot "$(Get-Date -Format 'yyyyMMdd-HHmmss')-$id"
New-Item -ItemType Directory -Path $run -ErrorAction Stop | Out-Null
$systemEtl = Join-Path $run 'system.etl'
$usbEtl = Join-Path $run 'usb.etl'
$usbSession = "$id-usb"

wpr -start CPU -start DiskIO -start FileIO -filemode -instancename $id
if ($LASTEXITCODE -ne 0) { throw "WPR não iniciou. Código $LASTEXITCODE." }
try {
    if ($captureUsb) {
        logman create trace $usbSession -o "$usbEtl" -p Microsoft-Windows-USB-UCX 0x41 5 -ets
        if ($LASTEXITCODE -ne 0) { throw "Logman não iniciou. Código $LASTEXITCODE." }
    }
    try {
        # Substitua a espera pelo comando do projeto ou reproduza a ação em outro terminal.
        Start-Sleep -Seconds 20
    } finally {
        if ($captureUsb) {
            logman stop $usbSession -ets
            if ($LASTEXITCODE -ne 0) { throw "Logman não finalizou. Código $LASTEXITCODE." }
        }
    }
} finally {
    wpr -stop "$systemEtl" 'Reprodução do cenário' -instancename $id
    if ($LASTEXITCODE -ne 0) { throw "WPR não finalizou. Código $LASTEXITCODE." }
}
```

O exemplo usa a máscara UCX `0x41` para coletar metadados das transferências. Em uma pilha legada, confirme o provedor em `logman query providers` e adapte a sessão para `Microsoft-Windows-USB-USBPORT`. Se precisar apenas de USB, execute a parte do Logman com a mesma preparação de pasta e ID. [Captura USB com Logman](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/how-to-capture-a-usb-event-trace)

Se as duas sessões capturaram o mesmo cenário em paralelo, use o xperf do Windows Performance Toolkit para colocar as fontes no mesmo eixo temporal. Abra o ETL mesclado depois de o comando concluir com sucesso. [Mesclagem de ETLs com xperf](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/merge)

```powershell
$mergedEtl = Join-Path $run 'merged.etl'
xperf -merge "$systemEtl" "$usbEtl" "$mergedEtl"
if ($LASTEXITCODE -ne 0) { throw "xperf não mesclou as capturas. Código $LASTEXITCODE." }
```

## RAM por processo

O provedor `Microsoft-Windows-Kernel-Memory` com a máscara `0x40` emite snapshots de memória por PID. Para coletá-los em uma sessão separada, use o diretório `$run` criado acima.

```powershell
$memoryEtl = Join-Path $run 'memory.etl'
$memorySession = "$id-memory"
logman create trace $memorySession -p Microsoft-Windows-Kernel-Memory 0x40 5 -bs 128 -nb 16 48 -f bincirc -max 64 -o $memoryEtl -ets
if ($LASTEXITCODE -ne 0) { throw "Logman não iniciou a captura de memória. Código $LASTEXITCODE." }
try {
    Start-Sleep -Seconds 10 # Reproduza o cenário na janela da captura.
} finally {
    logman stop $memorySession -ets
    if ($LASTEXITCODE -ne 0) { throw "Logman não finalizou a captura de memória. Código $LASTEXITCODE." }
}
```

Registre o PID e o intervalo da execução. A consulta abaixo projeta as leituras desse PID no evento 2. O PID do cabeçalho identifica o emissor do evento, e a propriedade entre colchetes identifica o processo medido. Para converter os contadores de páginas em bytes, use o tamanho de página da máquina que gravou o ETL, disponível em `[Environment]::SystemPageSize`. [Schema de referência do PerfView](https://raw.githubusercontent.com/microsoft/perfview/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs) · [Working set no Windows](https://learn.microsoft.com/en-us/windows/win32/memory/working-set)

```powershell
$processId = 1234 # PID do processo observado.
$prefix = "WSCommitInfo[pid=$processId]"
etl2md query $memoryEtl --view events --provider d1d93ef7-e1f2-4f45-9943-03d245fe6c00 --event-id 2 `
    --where "${prefix}.WorkingSetPageCount:exists" --field "${prefix}.WorkingSetPageCount" `
    --field "${prefix}.PrivateWorkingSetPageCount" --field "${prefix}.CommitPageCount"
```

No MCP, passe o GUID e o ID como `filter.provider` e `filter.event_id`, use `filter.where` com `op: "exists"` e os mesmos nomes em `fields`. Use os limites de tempo da execução quando a captura abranger várias instâncias do mesmo PID. Recrie ETLIs anteriores a esse decoder a partir do ETL para carregar as propriedades de memória. Para uma medição externa, amostre `WorkingSet64` e `PrivateMemorySize64` com timestamps e guarde o CSV junto do ETL.

Para ranquear janelas, use `memory.windows.working_set.pages`, `memory.windows.private_working_set.pages` ou `memory.windows.commit.pages` na timeline. O PID identifica o processo medido. Os percentis dão o mesmo peso a cada snapshot. Use um recorte dentro de uma única vida do processo, e guarde o tamanho de página da máquina que gravou a captura.

```powershell
etl2md query $memoryEtl --view timeline --metric memory.windows.working_set.pages --pid $processId `
    --bucket 2s --metrics observed,p1,p25,p50,p75,p95,p99,max --sort p99:desc --limit 5
```

No MCP, envie a métrica e o PID a `describe` com `view: "timeline"` e execute a ação devolvida. A consulta usa `filter.pid`, informa a unidade `pages` e oferece a inspeção da amostra que sustenta o ranking.

Para comparar duas execuções, use a mesma métrica e o PID medido de cada captura. Escolha janelas equivalentes da carga, dentro de uma vida do processo de cada lado. O resultado compara páginas. Para interpretar a diferença em bytes, compare capturas com o mesmo tamanho de página.

```powershell
etl2md compare baseline.etl candidate.etl --metric memory.windows.working_set.pages --percentile p99 `
    --baseline-pid 1234 --candidate-pid 5678 --window independent `
    --baseline-from 4s --baseline-to 6s --candidate-from 4s --candidate-to 6s
```

No MCP, use `baseline_pid` e `candidate_pid`, com tempos em nanossegundos nos campos por lado. A resposta informa quantos snapshots sustentam cada percentil e abre a propriedade do PID correspondente em cada evidência.

## Entregar o relatório

1. Passe o caminho do ETL relativo à raiz de entrada para `open_capture`. Use `storage: "disk"` para uma captura grande e guarde o handle e a revisão.
2. Consulte `describe` e selecione os dados disponíveis. Comece com um ranking de `cpu.hotspots`, `file.io`, `disk.io` ou `usb.io` com poucos grupos. Confira perdas, quantidade de medições e a cobertura da captura.
3. Abra os IDs de evidência pelos atalhos devolvidos pelo MCP e entregue o Markdown publicado na raiz de saída. Inclua a revisão, o intervalo analisado, a configuração do cenário e o caminho relativo ao ETL. O [guia de investigação pelo MCP](agent-guide.md) descreve os filtros e o refinamento.
