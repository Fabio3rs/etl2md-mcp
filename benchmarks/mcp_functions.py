import argparse
import asyncio
import math
from pathlib import Path
import re
import statistics
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def measure(executable, trace, symbols):
    with tempfile.TemporaryDirectory(prefix="etl2md-mcp-bench-") as output:
        server = StdioServerParameters(command=str(executable), args=[
            "mcp", "--stdio", "--input-root", str(trace.parent), "--output-root",
            output, "--symbol-root", str(symbols),
        ])
        async with stdio_client(server) as (source, sink):
            async with ClientSession(source, sink) as client:
                await client.initialize()

                async def call(tool, args):
                    result = await client.call_tool(tool, args)
                    if result.isError:
                        raise RuntimeError(result.content[0].text)
                    return result.content[0].text

                modes = ("none", "local")
                handles = {}
                times = {mode: [] for mode in modes}
                for mode in modes:
                    opened = await call("open_capture", {"path": trace.name, "symbols": mode})
                    handles[mode] = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                expected = {}
                for iteration in range(34):
                    for mode in (modes if iteration % 2 == 0 else reversed(modes)):
                        start = time.perf_counter_ns()
                        page = await call("query", {"capture": handles[mode],
                                                    "view": "cpu.functions", "limit": 50})
                        micros = (time.perf_counter_ns() - start) / 1_000
                        artifact = re.search(r"^Artifact: (.+)$", page, re.M)[1]
                        if (Path(output) / artifact).read_bytes() != page.encode():
                            raise RuntimeError("saved Markdown differs from tool output")
                        normalized = re.sub(r"^(Artifact|Next cursor): .+\n", "", page, flags=re.M)
                        if normalized != expected.setdefault(mode, normalized):
                            raise RuntimeError(f"query result changed in mode {mode}")
                        if iteration >= 3:
                            times[mode].append(micros)
                print("symbols,sampled,resolved,p50_us,p95_us")
                for mode in modes:
                    counts = re.search(r"^Selected samples with a function: (\d+)/(\d+)$",
                                       expected[mode], re.M)
                    p95 = sorted(times[mode])[math.ceil(0.95 * len(times[mode])) - 1]
                    print(f"{mode},{counts[2]},{counts[1]},{statistics.median(times[mode]):.1f},{p95:.1f}")
                    await call("close_capture", {"capture": handles[mode]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Benchmark warmed MCP function queries and page writes.")
    parser.add_argument("executable", type=Path)
    parser.add_argument("trace", type=Path)
    parser.add_argument("symbols", type=Path)
    args = parser.parse_args()
    asyncio.run(measure(args.executable.resolve(), args.trace.resolve(), args.symbols.resolve()))
