# Início rápido

## Obter o executável

No GitHub, abra uma execução bem-sucedida do workflow Windows x64 e baixe o artefato `etl2md-windows-x64-*`. Ao descompactar o artefato do Actions, você recebe o ZIP do etl2md e o arquivo `.sha256`. Confira o checksum antes de extrair o ZIP interno. [Execuções Windows x64](https://github.com/Fabio3rs/etl2md-mcp/actions/workflows/windows-build.yml)

```powershell
$zip = 'etl2md-0.1.0-win64.zip'
$expected = ((Get-Content -LiteralPath "$zip.sha256" -TotalCount 1) -split '\s+')[0]
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
    throw 'O ZIP não corresponde ao SHA-256 publicado'
}
Expand-Archive -LiteralPath $zip -DestinationPath 'C:/Tools'
C:/Tools/etl2md-0.1.0-win64/bin/etl2md.exe --version
```

O ZIP usa uma pasta de nível superior com a versão. Para usar o caminho simplificado dos exemplos, renomeie a pasta recém-extraída para `C:/Tools/etl2md` ou ajuste o caminho nos comandos. No Linux, use o executável do [build local](building.md). O pacote Windows inclui CLI e MCP. A [GUI Qt Quick](usage/gui.md) tem instruções de compilação separadas.

## Registrar no Codex

No PowerShell, com a pasta de extração ajustada ao comando.

```powershell
New-Item -ItemType Directory -Force C:/Traces/input, C:/Traces/output | Out-Null
codex mcp add etl2md -- C:/Tools/etl2md/bin/etl2md.exe mcp --stdio --input-root C:/Traces/input --output-root C:/Traces/output
codex mcp get etl2md
```

Se tiver os binários e símbolos locais da captura, crie uma pasta para eles e acrescente `--symbol-root C:/Traces/symbols` aos argumentos do servidor. A mesma configuração em TOML.

```toml
[mcp_servers.etl2md]
command = "C:/Tools/etl2md/bin/etl2md.exe"
args = ["mcp", "--stdio", "--input-root", "C:/Traces/input", "--output-root", "C:/Traces/output"]
```

No Linux, substitua o executável e as raízes por caminhos locais existentes. Cada captura deve ficar dentro de `input`. Os relatórios Markdown são gravados em `output`.

## Analisar a primeira captura

Coloque um `capture.perf.data`, `capture.etl` ou `capture.etli` em `input` e inicie uma sessão nova. Se for preciso gravar a captura, use os guias de [Windows ETW](capture-windows.md) ou [Linux perf](perf-backend.md).

> Abra `capture.perf.data`. Descubra as métricas disponíveis e ranqueie os cinco hotspots de CPU. Confira o denominador e a cobertura. Abra apenas a evidência da primeira linha e destaque o intervalo mais útil para uma investigação posterior.

1. `open_capture` recebe o caminho relativo a `input` e devolve um handle. Use `storage: "disk"` para capturas grandes.
2. `describe` informa as views disponíveis e, para uma view, os filtros, o ponto de atribuição temporal e as métricas.
3. `query` restringe a janela e agrega os registros antes de ranquear. Leia a unidade, o denominador e a cobertura.
4. Use os `followups` para refinar o recorte ou chame `inspect` com os IDs de evidência do relatório. Use `close_capture` ao terminar.

O [guia para agentes](agent-guide.md) tem exemplos com estatísticas, comparações e exportação. O [guia do servidor](usage/mcp.md) explica o teto independente em bytes e o orçamento aproximado de Markdown em tokens.
