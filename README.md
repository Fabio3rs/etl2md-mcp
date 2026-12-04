# etl2md

**Offline performance trace analysis for coding agents and performance engineers.**

etl2md turns Windows ETW/ETL and Linux `perf.data` captures into compact Markdown reports. Start with a ranking or a comparison, narrow it to a process, thread or time window, and open the trace events behind the result. The CLI, local MCP server and optional Qt Quick GUI share the same query engine.

This is a personal-use project developed with help from LLM agents. Its hands-on testing includes [profiling LibreScope with a physical Hantek 1008C](docs/case-studies/hantek-usb-latency.md).

[Português (Brasil)](README.pt-BR.md) · [Documentation](docs/README.md) · [Windows CI](https://github.com/Fabio3rs/etl2md-mcp/actions/workflows/windows-build.yml) · [Linux CI](https://github.com/Fabio3rs/etl2md-mcp/actions/workflows/linux-test.yml)

## Quick start

1. On Windows, download the ZIP and checksum from **Artifacts** in a successful Windows x64 run. Extract the inner ZIP into `C:\Tools` and rename the versioned directory to `etl2md`. On Linux, build from source. [Windows downloads and verification](docs/quickstart.md) · [Build instructions](docs/building.md)
2. Put a finalized capture in `C:\Traces\input`. Follow the [Windows ETL capture guide](docs/capture-windows.md) or the [Linux perf capture guide](docs/perf-backend.md) if you need to record one.
3. Register the MCP server from PowerShell.

```powershell
New-Item -ItemType Directory -Force C:/Traces/input, C:/Traces/output | Out-Null
codex mcp add etl2md -- C:/Tools/etl2md/bin/etl2md.exe mcp --stdio --input-root C:/Traces/input --output-root C:/Traces/output
```

Start a new Codex session and ask it to investigate the capture by filename.

> Open `capture.perf.data`. Rank the main CPU hotspots, show the sample counts and coverage, and inspect the evidence for the top result. If scheduler data is available, find which threads spent the longest in the ready queue.

For two USB captures, ask for P99 and maximum transfer latency in equivalent windows, then follow the worst transfer into concurrent file, disk and scheduler activity. The [MCP guide](docs/agent-guide.md) shows the underlying calls and how to paginate or request an export.

The CLI can run the same investigation. Run these commands from a directory containing your capture, with `etl2md` on your `PATH`.

```text
etl2md describe capture.perf.data --view cpu.hotspots
etl2md query capture.perf.data --view cpu.hotspots --limit 5
```

## What you can investigate

| Area | Examples |
| --- | --- |
| CPU and scheduling | Hotspots, functions, source lines, call trees, ready and blocked intervals, migrations, wakeups and off-CPU stacks |
| Memory and contention | Linux RSS and page faults, Windows working set and commit, futex waits |
| I/O and graphics | USB, disk and file operations, file synchronization, observed GPU activity and DXGI Present cadence |
| Queries | Typed filters, compound grouping, multi-key sorting, metric projection, percentiles, histograms, mean, variance and standard deviation |
| Diagnosis and comparison | Deterministic findings, time-window drill-down, ranked coverage and baseline comparisons with workload normalization where applicable |
| Agent output | Paginated Markdown, a hard byte limit, an approximate token budget and executable follow-up calls |

Availability depends on the events, stacks and symbols present in the capture. Use `describe` to discover supported views, filters and metrics. PDB and ELF symbol resolution use matching local files. [Capture support and limits](docs/limits.md)

| Input | Open on Windows | Open on Linux |
| --- | --- | --- |
| Finalized ETL | Yes | — |
| Compatible ETLI index made from ETL | Yes | Yes |
| Supported finalized `perf.data` | Yes | Yes |
| Compatible ETLI index made from `perf.data` | Yes | Yes |

The Windows executable reads supported `perf.data` files directly, without WSL or a local `perf` installation. The [optional Qt Quick GUI](docs/usage/gui.md) explores the same captures and exports the current page as Markdown.

<details>
<summary>Qt Quick screenshot</summary>

![Qt Quick explorer showing CPU hotspot rankings and evidence IDs from a Linux perf capture opened on Windows](docs/assets/qt-quick-cpu-hotspots.jpg)

</details>

## Real investigation · Hantek 1008C

During recording startup, an ETW trace showed a **213.1 ms** USB read. A latency ranking isolated the transfer, and its dispatch and completion events identified the sixth IN read. Headless reproduction and source markers traced it to the range configuration in `UsbDevice::sync_hardware_configuration`. The capture locates the wait on the synchronous WinUSB/device path. It leaves the split between driver and device time unresolved. [Read the case study](docs/case-studies/hantek-usb-latency.md)

## Measured performance

| Measurement | Result | Scope |
| --- | ---: | --- |
| ETW ingestion baseline | **12.67 million records/s** | Synthetic ETL, reading and counting only. [Method](docs/validation.md#linha-de-base-da-leitura-etw) |
| Markdown export | **419,405 events/s** | 550,000 selected headers, capture already open, median with 64 KiB parts. [Method](docs/validation.md#vazão-da-exportação-markdown) |
| CPU investigation via MCP | **1,011 Markdown tokens** | Five responses on one real WSL2 perf capture, measured with `o200k_base`. [Method](docs/polishing-and-optimization.md#orçamento-de-tokens) |
| Windows Release ZIP | **about 1.85 MB** | CLI and MCP, with the MinGW runtimes linked statically. [Packaging measurements](docs/validation.md#perfis-de-compilação-após-a-integração-do-backend-perf) |

The lexical token estimator had **12.0% mean absolute error** and **4.8% worst underestimation** on 45 held-out Markdown pages. The isolated scan reached a median of **771 MiB/s**. The estimate covers Markdown. The client can count schemas, JSON and structured content separately. [Estimator validation](docs/polishing-and-optimization.md#corpus-e-alternativas)
