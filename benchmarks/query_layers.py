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


def rows(case, layer, opening, timings, wire=(), metadata=None):
    metadata = metadata or {}
    for count in QUERY_COUNTS:
        subset = timings[:count]
        yield {
            "case": case, "layer": layer, "queries": count,
            "open_ms": f"{opening / 1e6:.3f}",
            "p50_us": f"{statistics.median(subset) / 1e3:.1f}",
            "p95_us": f"{sorted(subset)[math.ceil(count * 0.95) - 1] / 1e3:.1f}",
            "total_ms": f"{(opening + sum(subset)) / 1e6:.3f}",
            "request_bytes": sum(lengths[0] for lengths in wire[:count]) if wire else "",
            "response_bytes": sum(lengths[1] for lengths in wire[:count]) if wire else "",
            **metadata,
        }


async def measure(executable, core, trace, index, output, limit, thread, tokenizer):
    case = f"limit={limit},tid={thread if thread is not None else 'all'}"
    reference_file = output / "core.md"
    measured = subprocess.run([
        core, trace, index, reference_file, str(limit), str(thread) if thread is not None else "all",
    ], check=True, capture_output=True, text=True, timeout=60)
    core_marks = list(csv.DictReader(measured.stdout.splitlines()))
    reference = reference_file.read_bytes()
    selected = re.search(rb"^Selected decoded CPU samples: (\d+)$", reference, re.MULTILINE)
    returned = re.search(rb"\| Returned: (\d+) \|", reference)
    if len(core_marks) != max(QUERY_COUNTS) or not selected or not returned or int(returned[1]) == 0:
        raise RuntimeError("benchmark needs a capture with CPU samples for both selections")
    cardinality = {"selected_samples": int(selected[1]), "returned": int(returned[1])}
    opening = int(core_marks[0]["open_ns"])
    query = [int(mark["query_ns"]) for mark in core_marks]
    render = [int(mark["render_ns"]) for mark in core_marks]
    core_total = [select + format_page for select, format_page in zip(query, render)]

    root = Path(os.path.commonpath([trace.parent, index.parent]))
    cli_output = output / "cli.md"
    cli_args = [executable, "query", trace, "--index", index, "--view", "cpu.hotspots",
                "--limit", str(limit), "--out", cli_output]
    if thread is not None:
        cli_args.extend(["--sample-tid", str(thread)])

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
        return result["content"][0]["text"], elapsed, wire, raw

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
        opened, *_ = await tool("open_capture", path=trace.relative_to(root).as_posix(),
                                index=index.relative_to(root).as_posix())
        mcp_opening = time.perf_counter_ns() - start
        handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
        arguments = dict(capture=handle, view="cpu.hotspots", limit=limit)
        if thread is not None:
            arguments["filter"] = {"sample_tid": thread}

        for i in range(max(QUERY_COUNTS)):
            if i % 2 == 0:
                measure_cli()
            page, elapsed, wire, request = await tool("query", **arguments)
            artifact = re.search(r"^Artifact: (.+)$", page, re.MULTILINE)[1]
            if (output / artifact).read_bytes() != page.encode():
                raise RuntimeError("MCP response differs from its Markdown file")
            normalized = re.sub(r"^Artifact: .+\n", "", page, flags=re.MULTILINE)
            normalized = re.sub(r"^Next cursor: C\d+\.[^:\n]+:", "Next cursor: ",
                                normalized, flags=re.MULTILINE)
            if normalized.encode() != reference:
                raise RuntimeError("MCP Markdown differs from the core")
            mcp_times.append(elapsed)
            wire_sizes.append(wire)
            if i % 2:
                measure_cli()
        await tool("close_capture", capture=handle)
        process.stdin.close()
        if await asyncio.wait_for(process.wait(), timeout=10):
            raise RuntimeError("MCP server exited unsuccessfully")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()

    metadata = {**cardinality, "schema_response_bytes": schema_wire[1]}
    if tokenizer:
        schema = json.dumps(tools["tools"], separators=(",", ":"), ensure_ascii=False)
        metadata.update(encoding=tokenizer.name,
                        schema_tokens=len(tokenizer.encode_ordinary(schema)),
                        request_tokens=len(tokenizer.encode_ordinary(request.decode())),
                        markdown_tokens=len(tokenizer.encode_ordinary(page)))
    yield_rows = (
        rows(case, "core_query", 0, query, metadata=cardinality),
        rows(case, "core_render", 0, render, metadata=cardinality),
        rows(case, "core", opening, core_total, metadata=cardinality),
        rows(case, "cli", 0, cli_times, metadata=cardinality),
        rows(case, "mcp", mcp_opening, mcp_times, wire_sizes, metadata),
    )
    return [row for measurement in yield_rows for row in measurement]


async def main(args):
    tokenizer = None
    if args.encoding:
        import tiktoken

        tokenizer = tiktoken.get_encoding(args.encoding)
    writer = csv.DictWriter(sys.stdout, fieldnames=[
        "case", "layer", "queries", "selected_samples", "returned", "open_ms",
        "p50_us", "p95_us", "total_ms", "request_bytes", "response_bytes",
        "schema_response_bytes", "encoding", "schema_tokens",
        "request_tokens", "markdown_tokens",
    ], lineterminator="\n")
    writer.writeheader()
    for limit, thread in ((8, args.sample_tid), (50, None)):
        with tempfile.TemporaryDirectory(prefix="etl2md-query-layers-") as directory:
            result = await measure(args.executable, args.core, args.trace, args.index,
                                   Path(directory), limit, thread, tokenizer)
            writer.writerows(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare core, CLI and MCP queries against one ETL index.")
    for name in ("executable", "core", "trace", "index"):
        parser.add_argument(name, type=lambda value: Path(value).resolve())
    parser.add_argument("sample_tid", type=int, help="TID for the filtered case")
    parser.add_argument("--encoding", help="Optional tiktoken encoding for sample token counts")
    asyncio.run(main(parser.parse_args()))
