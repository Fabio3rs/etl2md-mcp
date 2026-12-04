import argparse
import asyncio
import csv
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time


QUERY_COUNTS = (1, 10, 30)
FILE_METRICS = ("count", "p99", "known_durations", "bytes")
SCHEDULER_METRICS = ("observed", "sum", "max")
SCHEDULER_BUCKET_NS = "10000000"
USB_BUCKET_NS = "100000000"
USB_THRESHOLD_NS = "100000000"
USB_METRICS = ("observed", "at_or_above_threshold", "p99", "max")
PEAK_COLUMNS = ("peak_resident_bytes", "peak_commit_bytes")
OPEN_PEAK_COLUMNS = tuple("open_" + name for name in PEAK_COLUMNS)


def process_peak_reader(*, include_current=False):
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in (
                    "peak_working_set", "working_set", "peak_paged_pool", "paged_pool",
                    "peak_nonpaged_pool", "nonpaged_pool", "commit", "peak_commit", "private_usage",
                )
            ]

        system = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = system.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE
        close_handle = system.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL
        get_memory = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
        get_memory.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        get_memory.restype = wintypes.BOOL

        def read_windows(pid):
            query_information_and_vm_read = 0x0400 | 0x0010
            handle = open_process(query_information_and_vm_read, False, pid)
            if not handle:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                memory = Counters()
                if not get_memory(handle, ctypes.byref(memory), ctypes.sizeof(memory)):
                    raise ctypes.WinError(ctypes.get_last_error())
                result = dict(zip(PEAK_COLUMNS, (memory.peak_working_set, memory.peak_commit)))
                if include_current:
                    result.update(resident_bytes=memory.working_set, private_bytes=memory.private_usage)
                return result
            finally:
                close_handle(handle)

        return read_windows

    if sys.platform.startswith("linux"):
        def read_linux(pid):
            counters = {"VmHWM:": "peak_resident_bytes"}
            if include_current:
                counters["VmRSS:"] = "resident_bytes"
            result = {}
            try:
                with Path(f"/proc/{pid}/status").open() as status:
                    for line in status:
                        key, *values = line.split()
                        if key in counters:
                            result[counters[key]] = int(values[0]) * 1024
                            if len(result) == len(counters):
                                break
            except OSError:
                pass
            return result

        return read_linux
    return lambda pid: {}


def rows(case, layer, opening, timings, wire=(), metadata=None, peaks=None):
    metadata = metadata or {}
    peaks = peaks or {}
    for count in QUERY_COUNTS:
        subset = timings[:count]
        yield {
            "case": case, "layer": layer, "queries": count,
            "open_ms": f"{opening / 1e6:.3f}",
            "p50_us": f"{statistics.median(subset) / 1e3:.1f}",
            "p95_us": f"{sorted(subset)[math.ceil(count * 0.95) - 1] / 1e3:.1f}",
            "p99_us": f"{sorted(subset)[math.ceil(count * 0.99) - 1] / 1e3:.1f}",
            "total_ms": f"{(opening + sum(subset)) / 1e6:.3f}",
            "request_bytes": sum(lengths[0] for lengths in wire[:count]) if wire else "",
            "response_bytes": sum(lengths[1] for lengths in wire[:count]) if wire else "",
            **metadata,
            **peaks.get(count, {}),
        }


async def measure(executable, core, trace, index, output, limit, thread, tokenizer, scenario):
    case = f"limit={limit},tid={thread if thread is not None else 'all'}" if scenario == "cpu" else f"{scenario},limit={limit}"
    reference_file = output / "core.md"
    measured = subprocess.run([
        core, trace, index, reference_file, str(limit), str(thread) if thread is not None else "all", scenario,
    ], check=True, capture_output=True, text=True, timeout=60)
    core_marks = list(csv.DictReader(measured.stdout.splitlines()))
    reference = reference_file.read_bytes()
    selected = re.search(rb"^Selected decoded CPU samples: (\d+)$", reference, re.MULTILINE)
    counts = re.search(rb"^Matched: (\d+) \| Returned: (\d+) \|", reference, re.MULTILINE)
    if len(core_marks) != max(QUERY_COUNTS) or not counts or int(counts[2]) == 0:
        raise RuntimeError(f"benchmark needs a nonempty {scenario} selection")
    cardinality = {"matched": int(counts[1]), "returned": int(counts[2]),
                   "markdown_bytes": len(reference), "trace_bytes": trace.stat().st_size,
                   "index_bytes": index.stat().st_size}
    if selected:
        cardinality["selected_samples"] = int(selected[1])
    opening = int(core_marks[0]["open_ns"])
    core_peaks = {count: {name: core_marks[count - 1].get(name, "")
                          for name in (*OPEN_PEAK_COLUMNS, *PEAK_COLUMNS)} for count in QUERY_COUNTS}
    query = [int(mark["query_ns"]) for mark in core_marks]
    render = [int(mark["render_ns"]) for mark in core_marks]
    core_total = [select + format_page for select, format_page in zip(query, render)]

    root = Path(os.path.commonpath([trace.parent, index.parent]))
    cli_output = output / "cli.md"
    view = {"cpu": "cpu.hotspots", "cpu-process": "cpu.hotspots", "cpu-buckets": "cpu.hotspots",
            "file": "file.io", "scheduler": "timeline",
            "usb-threshold": "timeline", "usb-findings": "findings"}[scenario]
    cli_args = [executable, "query", trace, "--index", index, "--view", view,
                "--limit", str(limit), "--out", cli_output]
    arguments = dict(view=view, limit=limit)
    if thread is not None:
        cli_args.extend(["--sample-tid", str(thread)])
        arguments["filter"] = {"sample_tid": thread}
    if scenario == "cpu-process":
        cli_args.extend(["--group-by", "process", "--sort", "count:desc", "--metrics", "count"])
        arguments.update(group_by=["process"], sort=[{"field": "count", "order": "desc"}], metrics=["count"])
    elif scenario == "cpu-buckets":
        cli_args.extend(["--group-by", "time_bucket,cpu", "--bucket-ns", "10", "--sort", "count:desc",
                         "--metrics", "count"])
        arguments.update(group_by=["time_bucket", "cpu"], options={"bucket_ns": "10"},
                         sort=[{"field": "count", "order": "desc"}], metrics=["count"])
    elif scenario == "file":
        cli_args.extend(["--group-by", "fd", "--sort", "p99_desc", "--metrics", ",".join(FILE_METRICS)])
        arguments.update(group_by=["fd"], sort="p99_desc", metrics=FILE_METRICS)
    elif scenario == "scheduler":
        cli_args.extend(["--metric", "scheduler.running.ns", "--bucket-ns", SCHEDULER_BUCKET_NS,
                         "--sort", "sum:desc", "--metrics", ",".join(SCHEDULER_METRICS)])
        arguments.update(options={"metric": "scheduler.running.ns", "bucket_ns": SCHEDULER_BUCKET_NS},
                         sort=[{"field": "sum", "order": "desc"}], metrics=SCHEDULER_METRICS)
    elif scenario == "usb-threshold":
        cli_args.extend(["--metric", "usb.transfer.ns", "--bucket-ns", USB_BUCKET_NS,
                         "--threshold", USB_THRESHOLD_NS, "--group-by", "pipe",
                         "--sort", "at_or_above_threshold:desc", "--metrics", ",".join(USB_METRICS)])
        arguments.update(options={"metric": "usb.transfer.ns", "bucket_ns": USB_BUCKET_NS,
                                  "threshold": USB_THRESHOLD_NS},
                         group_by=["pipe"], sort=[{"field": "at_or_above_threshold", "order": "desc"}],
                         metrics=USB_METRICS, include_rows=True)
    elif scenario == "usb-findings":
        cli_args.extend(["--rule", "usb.transfer.latency.v1", "--threshold", USB_THRESHOLD_NS])
        arguments.update(options={"rule": "usb.transfer.latency.v1", "threshold": USB_THRESHOLD_NS})

    read_peak_memory = process_peak_reader()
    mcp_peaks = {}
    start = time.perf_counter_ns()
    process = await asyncio.create_subprocess_exec(
        executable, "mcp", "--stdio", "--input-root", root, "--output-root", output,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
    request_id = 0

    async def invoke(method, params, notification=False):
        nonlocal request_id
        message = dict(jsonrpc="2.0", method=method, params=params)
        if not notification:
            request_id += 1
            message["id"] = request_id
        payload = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        begin = time.perf_counter_ns()
        process.stdin.write(payload)
        await process.stdin.drain()
        if notification:
            return
        received = await asyncio.wait_for(process.stdout.readline(), timeout=45)
        elapsed = time.perf_counter_ns() - begin
        response = json.loads(received)
        if response.get("id") != request_id or "error" in response:
            raise RuntimeError(response)
        return response["result"], elapsed, (len(payload), len(received)), payload

    async def tool(name, **arguments):
        result, elapsed, wire, raw = await invoke("tools/call", dict(name=name, arguments=arguments))
        if result["isError"]:
            raise RuntimeError(result["content"])
        return result["content"][0]["text"], elapsed, wire, raw, result.get("structuredContent")

    cli_times, mcp_times, wire_sizes = [], [], []

    def measure_cli():
        begin = time.perf_counter_ns()
        subprocess.run(cli_args, check=True, capture_output=True, timeout=45)
        elapsed = time.perf_counter_ns() - begin
        if cli_output.read_bytes() != reference:
            raise RuntimeError("CLI Markdown differs from the core")
        cli_times.append(elapsed)

    try:
        initialized, *_ = await invoke("initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "etl2md-bench", "version": "1"},
        })
        if initialized["protocolVersion"] != "2025-11-25":
            raise RuntimeError(initialized)
        await invoke("notifications/initialized", {}, notification=True)
        tools, _, schema_wire, _ = await invoke("tools/list", {})
        before_open = time.perf_counter_ns()
        opened, capture_opening, *_ = await tool("open_capture", path=trace.relative_to(root).as_posix(),
                                                index=index.relative_to(root).as_posix())
        mcp_opening = time.perf_counter_ns() - start
        open_peaks = {"open_" + name: value for name, value in read_peak_memory(process.pid).items()}
        handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
        arguments["capture"] = handle

        for i in range(max(QUERY_COUNTS)):
            if scenario != "cpu-process" and i % 2 == 0:
                measure_cli()
            page, elapsed, wire, request, structured = await tool("query", **arguments)
            artifact = re.search(r"^Artifact: (.+)$", page, re.MULTILINE)[1]
            if (output / artifact).read_bytes() != page.encode():
                raise RuntimeError("MCP response differs from its Markdown file")
            normalized = re.sub(r"^Artifact: .+\n", "", page, flags=re.MULTILINE)
            normalized = re.sub(r"^Next cursor: C\d+\.[^:\n]+:", "Next cursor: ",
                                normalized, flags=re.MULTILINE)
            if normalized.encode() != reference:
                raise RuntimeError("MCP Markdown differs from the core")
            if scenario == "usb-threshold":
                if len(structured["rows"]) != int(counts[2]):
                    raise RuntimeError("MCP structured row count differs from the Markdown")
                if int(structured["rows"][0]["metrics"]["at_or_above_threshold"]) == 0:
                    raise RuntimeError("benchmark fixture needs a USB transfer that meets the threshold")
            mcp_times.append(elapsed)
            wire_sizes.append(wire)
            if i + 1 in QUERY_COUNTS:
                mcp_peaks[i + 1] = open_peaks | read_peak_memory(process.pid)
            if scenario != "cpu-process" and i % 2:
                measure_cli()
        await tool("close_capture", capture=handle)
        process.stdin.close()
        if await asyncio.wait_for(process.wait(), timeout=10):
            raise RuntimeError("MCP server exited unsuccessfully")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    if scenario == "cpu-process":
        for _ in range(max(QUERY_COUNTS)):
            measure_cli()

    metadata = {**cardinality, "schema_response_bytes": schema_wire[1],
                "mcp_setup_ms": f"{(before_open - start) / 1e6:.3f}",
                "capture_open_ms": f"{capture_opening / 1e6:.3f}"}
    if tokenizer:
        schema = json.dumps(tools["tools"], separators=(",", ":"), ensure_ascii=False)
        structured_json = json.dumps(structured, separators=(",", ":"), ensure_ascii=False)
        metadata.update(encoding=tokenizer.name,
                        schema_tokens=len(tokenizer.encode_ordinary(schema)),
                        request_tokens=len(tokenizer.encode_ordinary(request.decode())),
                        markdown_tokens=len(tokenizer.encode_ordinary(page)),
                        structured_tokens=len(tokenizer.encode_ordinary(structured_json)) if structured is not None else 0)
    yield_rows = (
        rows(case, "core_query", 0, query, metadata=cardinality),
        rows(case, "core_render", 0, render, metadata=cardinality),
        rows(case, "core", opening, core_total, metadata=cardinality, peaks=core_peaks),
        rows(case, "cli", 0, cli_times, metadata=cardinality),
        rows(case, "mcp", mcp_opening, mcp_times, wire_sizes, metadata, mcp_peaks),
    )
    return [row for measurement in yield_rows for row in measurement]


async def main(args):
    tokenizer = None
    if args.encoding:
        import tiktoken

        tokenizer = tiktoken.get_encoding(args.encoding)
    writer = csv.DictWriter(sys.stdout, fieldnames=[
        "case", "layer", "queries", "selected_samples", "matched", "returned", "open_ms",
        "p50_us", "p95_us", "p99_us", "total_ms", "trace_bytes", "index_bytes", "markdown_bytes",
        "request_bytes", "response_bytes",
        "schema_response_bytes", "mcp_setup_ms", "capture_open_ms", "encoding", "schema_tokens",
        "request_tokens", "markdown_tokens", "structured_tokens",
        *OPEN_PEAK_COLUMNS, *PEAK_COLUMNS,
    ], lineterminator="\n")
    writer.writeheader()
    cases = ((8, args.sample_tid), (50, None)) if args.scenario == "cpu" else ((8, None),)
    for limit, thread in cases:
        with tempfile.TemporaryDirectory(prefix="etl2md-query-layers-") as directory:
            result = await measure(args.executable, args.core, args.trace, args.index,
                                   Path(directory), limit, thread, tokenizer, args.scenario)
            writer.writerows(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare core, CLI and MCP using an ETL or perf capture and index.")
    for name in ("executable", "core", "trace", "index"):
        parser.add_argument(name, type=lambda value: Path(value).resolve())
    parser.add_argument("sample_tid", type=int, nargs="?", help="TID for the filtered CPU case")
    parser.add_argument("--scenario", choices=["cpu", "cpu-process", "cpu-buckets", "file", "scheduler",
                                               "usb-threshold", "usb-findings"], default="cpu")
    parser.add_argument("--encoding", help="Optional tiktoken encoding for sample token counts")
    args = parser.parse_intermixed_args()
    if (args.sample_tid is not None) != (args.scenario == "cpu"):
        parser.error("sample_tid is required for cpu and applies only to cpu")
    asyncio.run(main(args))
