import argparse
import asyncio
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import sys
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


EVENTS = 2_200_000
EVENT_ID = 3
PROVIDER = "0a2ec020-5ab3-4317-9591-fa03dce63844"
SELECTED = EVENTS // 4
ROW = re.compile(rb"^\| E(\d+) \| [^\r\n]*", re.MULTILINE)


def verify(output, result, revision, budget):
    relative = re.search(r"^Artifact: (.+)$", result, re.MULTILINE)
    if not relative:
        raise RuntimeError("export did not return an index artifact")
    index = output / relative[1]
    if index.read_bytes() != result.encode():
        raise RuntimeError("export index differs from the MCP response")
    manifest_file = index.with_name("manifest.json")
    manifest_bytes = manifest_file.read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest["items"] != SELECTED or manifest["capture_revision"] != revision:
        raise RuntimeError("export manifest describes a different selection or capture")

    expected = range(EVENT_ID, EVENTS + 1, 4)
    digest = hashlib.sha256()
    rows, written = 0, len(result.encode()) + len(manifest_bytes)
    for number, part in enumerate(manifest["parts"], 1):
        if part["file"] != f"events-{number}.md":
            raise RuntimeError("export parts are out of order")
        data = index.with_name(part["file"]).read_bytes()
        if len(data) != part["bytes"] or len(data) > budget:
            raise RuntimeError("export part size differs from the manifest or exceeds the budget")
        count = 0
        for match in ROW.finditer(data):
            if rows >= SELECTED or int(match[1]) != expected[rows]:
                raise RuntimeError(f"export emitted an unexpected event at row {rows + 1}")
            digest.update(match[0] + b"\n")
            rows += 1
            count += 1
        if count != part["items"]:
            raise RuntimeError("export part row count differs from the manifest")
        written += len(data)
    if rows != SELECTED:
        raise RuntimeError("export omitted events")
    return written, len(manifest["parts"]), digest.hexdigest()


async def run(executable, trace, index, budget):
    root = Path(os.path.commonpath([trace.parent, index.parent]))
    with tempfile.TemporaryDirectory(prefix="etl2md-export-bench-") as folder:
        output = Path(folder)
        server = StdioServerParameters(command=str(executable), args=[
            "mcp", "--stdio", "--input-root", str(root), "--output-root", str(output),
        ])
        async with stdio_client(server) as (source, sink):
            async with ClientSession(source, sink) as client:
                await client.initialize()

                async def call(name, arguments):
                    response = await client.call_tool(name, arguments)
                    if response.isError:
                        raise RuntimeError(response.content[0].text)
                    return response.content[0].text

                opened = await call("open_capture", dict(path=trace.relative_to(root).as_posix(),
                                    index=index.relative_to(root).as_posix(), storage="disk"))
                if f"Retained event headers: {EVENTS}\n" not in opened:
                    raise RuntimeError("benchmark requires the --large ETL test fixture")
                capture = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
                revision = re.search(r"^Revision: (\w+)$", opened, re.MULTILINE)[1]
                start = time.perf_counter()
                result = await call("export", dict(capture=capture, view="events",
                                    max_bytes=budget,
                                    headers_only=True,
                                    filter=dict(event_id=EVENT_ID, provider=PROVIDER)))
                elapsed = time.perf_counter() - start
                await call("close_capture", dict(capture=capture))
                written, parts, digest = verify(output, result, revision, budget)
                return elapsed, written, parts, digest


async def main(executable, trace, index):
    sizes = (32 * 1024, 64 * 1024)
    measurements = {size: [] for size in sizes}
    reference = None
    for iteration in range(6):
        for budget in sizes if iteration % 2 == 0 else reversed(sizes):
            elapsed, written, parts, digest = await asyncio.wait_for(
                run(executable, trace, index, budget), timeout=90)
            if reference is None:
                reference = digest
            elif digest != reference:
                raise RuntimeError("exported Markdown rows changed between runs")
            if iteration:
                measurements[budget].append((elapsed, written, parts))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["part_budget_bytes", "events", "parts", "output_bytes", "p50_ms",
                     "min_ms", "max_ms", "events_per_second", "output_mib_per_second",
                     "rows_sha256"])
    for budget, samples in measurements.items():
        elapsed, written, parts = zip(*samples)
        p50 = statistics.median(elapsed)
        writer.writerow([budget, SELECTED, statistics.median(parts), statistics.median(written),
                         f"{p50 * 1000:.1f}", f"{min(elapsed) * 1000:.1f}",
                         f"{max(elapsed) * 1000:.1f}", round(SELECTED / p50),
                         f"{statistics.median(b / t / (1024 ** 2) for t, b, _ in samples):.2f}",
                         reference])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Benchmark export of event ID 3 from the large ETL fixture.")
    for name in ("executable", "trace", "index"):
        parser.add_argument(name, type=lambda value: Path(value).resolve())
    args = parser.parse_args()
    asyncio.run(main(args.executable, args.trace, args.index))
