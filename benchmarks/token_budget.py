"""Collect real MCP Markdown with optional token budgets and score it with tiktoken."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time


CAPTURES = {
    "calibration": (
        ("public-etl/SimpleAllocator-dotnet6.etl",
         ("overview", "events", "cpu.hotspots", "cpu.functions", "cpu.calltree", "timeline"),
         ("S570", "S575", "E118150")),
        ("scheduler-fixtures/slowppt.etl", ("scheduler.running", "scheduler.ready"), ()),
        ("scheduler-fixtures/netcore.3.1.x64.twocontainers.etl", ("disk.io",), ()),
        ("scheduler-fixtures/jumplist.etl", ("file.io",), ()),
    ),
    "validation": (
        ("hantek-physical-20261203-121327/system.etli",
         ("overview", "events", "cpu.hotspots", "scheduler.running", "scheduler.ready",
          "disk.io", "file.io", "timeline"), ("E42",)),
        ("hantek-physical-20261203-121327/usb.etl", ("usb.io", "events"), ("E169",)),
        ("tdh-validation/typed.etl", ("events", "overview"), ("E3",)),
    ),
}


def collect(executable, root, split, budgets, repeats, tokenizer):
    with tempfile.TemporaryDirectory(prefix="etl2md-token-bench-") as folder:
        output = Path(folder)
        command = [executable, "mcp", "--stdio", "--input-root", root, "--output-root", output]
        symbols = root / "public-etl/coreclr-6.0.2"
        if split == "calibration" and symbols.is_dir():
            command.extend(["--symbol-root", symbols])
        server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        request = 0

        def send(method, params, notification=False):
            nonlocal request
            message = dict(jsonrpc="2.0", method=method, params=params)
            if not notification:
                request += 1
                message["id"] = request
            server.stdin.write(json.dumps(message, ensure_ascii=False).encode() + b"\n")
            server.stdin.flush()
            if not notification:
                reply = json.loads(server.stdout.readline())
                if reply.get("id") != request or "error" in reply:
                    raise RuntimeError(reply)
                return reply["result"]

        def tool(name, **arguments):
            begin = time.perf_counter_ns()
            result = send("tools/call", dict(name=name, arguments=arguments))
            return result["isError"], result["content"][0]["text"], time.perf_counter_ns() - begin

        def sample(capture, case, tool_name, arguments):
            for limit in (4, 16, 64):
                for budget in (budgets or (None,)):
                    options = dict(arguments, limit=limit, max_bytes=65536)
                    if budget is not None:
                        options["max_tokens"] = budget
                    for repeat in range(repeats):
                        error, markdown, duration = tool(tool_name, **options)
                        data = dict(split=split, capture=capture, case=case, limit=limit,
                                    budget=budget, repeat=repeat, elapsed_ns=duration)
                        if error:
                            if not budget or not markdown.startswith("BUDGET_EXCEEDED:"):
                                raise RuntimeError((capture, case, markdown))
                            yield dict(data, error=markdown)
                            continue
                        encoded = markdown.encode()
                        artifact = re.search(r"^Artifact: (.+)$", markdown, re.MULTILINE)[1]
                        if (output / artifact).read_bytes() != encoded:
                            raise RuntimeError("MCP Markdown differs from its artifact")
                        yield dict(data, markdown=markdown, bytes=len(encoded),
                                   tokens=len(tokenizer.encode_ordinary(markdown)))

        def open_capture(path):
            error, opened, _ = tool("open_capture", path=path, storage="disk")
            if error:
                raise RuntimeError((path, opened))
            handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
            return handle, re.search(r"^Views: (.+)$", opened, re.MULTILINE)[1].split(", ")

        try:
            send("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                    clientInfo=dict(name="token-budget-bench", version="1")))
            send("notifications/initialized", {}, notification=True)
            for capture, views, evidence in CAPTURES[split]:
                handle, available = open_capture(capture)
                for view in views:
                    if view in available:
                        yield from sample(capture, view, "query", dict(capture=handle, view=view))
                for identity in evidence:
                    yield from sample(capture, "inspect." + identity[0], "inspect",
                                      dict(capture=handle, id=identity))
                if capture.endswith("/usb.etl"):
                    other, _ = open_capture(capture)
                    yield from sample(capture, "compare", "compare",
                                      dict(baseline=handle, candidate=other, view="overview",
                                           workload="Gravação USB 漢字 📈 – aquisição_μs"))
                    tool("close_capture", capture=other)
                tool("close_capture", capture=handle)
            server.stdin.close()
            if server.wait(timeout=10):
                raise RuntimeError("MCP server exited unsuccessfully")
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()


if __name__ == "__main__":
    import tiktoken

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("root", type=Path, help="Build directory containing the capture corpus")
    parser.add_argument("--split", choices=CAPTURES, required=True)
    parser.add_argument("--budgets", type=int, nargs="+")
    parser.add_argument("--include-unbounded", action="store_true",
                        help="Also measure calls that omit max_tokens")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--encoding", default="o200k_base")
    args = parser.parse_args()
    budgets = args.budgets or []
    if args.repeats < 1 or any(not 1 <= budget <= 8000 for budget in budgets):
        parser.error("expected at least one repetition and budgets between 1 and 8000")
    if args.include_unbounded:
        budgets = [None, *budgets]
    for record in collect(args.executable.resolve(), args.root.resolve(), args.split, budgets,
                          args.repeats, tiktoken.get_encoding(args.encoding)):
        print(json.dumps(record))
