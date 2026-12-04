"""Measure MCP context costs and check Markdown budgets with tiktoken."""

import argparse
from contextlib import contextmanager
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


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def context_tokens(tokenizer, result, *, markdown="", arguments=None, client_instructions=""):
    def count(text):
        return len(tokenizer.encode_ordinary(text))

    def count_json(value):
        return count(compact(value)) if value is not None else 0

    return dict(arguments_tokens=count_json(arguments), markdown_tokens=count(markdown),
                structured_tokens=count_json(result.get("structuredContent")),
                schema_tokens=count_json(result.get("tools")),
                server_instructions_tokens=count(result.get("instructions", "")),
                client_instructions_tokens=count(client_instructions))


@contextmanager
def session(command, *, cwd=None, on_start=None):
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=cwd)
    request_id = 0

    def send(method, params, notification=False):
        nonlocal request_id
        message = dict(jsonrpc="2.0", method=method, params=params)
        if not notification:
            request_id += 1
            message["id"] = request_id
        payload = compact(message).encode() + b"\n"
        begin = time.perf_counter_ns()
        server.stdin.write(payload)
        server.stdin.flush()
        if notification:
            return {}, time.perf_counter_ns() - begin, len(payload), 0
        received = server.stdout.readline()
        elapsed = time.perf_counter_ns() - begin
        reply = json.loads(received)
        if reply.get("id") != request_id or "error" in reply:
            raise RuntimeError(reply)
        return reply["result"], elapsed, len(payload), len(received)

    try:
        if on_start is not None:
            on_start(server.pid)
        yield send
        server.stdin.close()
        if server.wait(timeout=10):
            raise RuntimeError("MCP server exited unsuccessfully")
    finally:
        if server.poll() is None:
            server.kill()
            server.wait()


def initialize(send):
    return send("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                   clientInfo=dict(name="token-budget-bench", version="1")))


def verify_artifact(output, markdown):
    artifact = re.search(r"^Artifact: (.+)$", markdown, re.MULTILINE)
    if artifact and (output / artifact[1]).read_bytes() != markdown.encode():
        raise RuntimeError("MCP Markdown differs from its artifact")
    return artifact is not None


def investigation(command, output, scenario, capture, tokenizer, instructions, include_rows):
    with session(command) as send:
        records = []

        def record(step, reply, arguments=None):
            result, elapsed, sent, received = reply
            markdown = "\n".join(item["text"] for item in result.get("content", [])
                                 if item["type"] == "text")
            if result.get("isError"):
                raise RuntimeError((step, markdown))
            published = verify_artifact(output, markdown)
            if step in {"ranking", "transfer", "evidence"} and not published:
                raise RuntimeError((step, "missing Markdown artifact"))
            markdown_bytes = len(markdown.encode())
            if arguments and markdown_bytes > arguments.get("max_bytes", markdown_bytes):
                raise RuntimeError((step, "Markdown exceeds max_bytes"))
            structured = result.get("structuredContent")
            records.append(dict(step=step, elapsed_ns=elapsed, request_bytes=sent,
                                response_bytes=received, markdown_bytes=markdown_bytes,
                                **context_tokens(tokenizer, result, markdown=markdown, arguments=arguments,
                                                 client_instructions=instructions if step == "initialize" else "")))
            return markdown, structured or {}

        def tool(step, name, **arguments):
            return record(step, send("tools/call", dict(name=name, arguments=arguments)), arguments)

        record("initialize", initialize(send))
        record("notifications/initialized", send("notifications/initialized", {}, notification=True))
        record("tools/list", send("tools/list", {}))
        opened, _ = tool("open", "open_capture", path=capture)
        handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
        view = "cpu.hotspots" if scenario == "cpu" else "usb.io"
        _, catalog = tool("discovery", "describe", capture=handle, view=view)
        options = dict(capture=handle, view=view, limit=4, max_bytes=4096, max_tokens=1400)
        if scenario == "cpu":
            metrics = [event for event in catalog.get("perf_events", []) if event["cpu_samples"] > 0]
            if metrics:
                metric = metrics[0]
                options["filter"] = {"perf_event": metric["perf_event"]}
                if "sampled_period_unit" in metric:
                    options["sort"] = "period_desc"
            _, ranked = tool("ranking", "query", **options)
        else:
            _, groups = tool("ranking", "query", **options, group_by=["pipe"],
                             sort=[dict(field="p99", order="desc")],
                             metrics=["count", "p99", "max", "known_durations"],
                             include_rows=include_rows)
            if ("rows" in groups) != include_rows:
                raise RuntimeError("structured rows do not match the requested mode")
            if include_rows and len(groups["rows"]) != groups["returned_count"]:
                raise RuntimeError("structured row count differs from the Markdown page")
            _, ranked = tool("transfer", "query", **dict(options, limit=1, sort="duration_desc"))
        evidence = [action for action in ranked.get("followups", []) if action["tool"] == "inspect"]
        if not evidence:
            raise RuntimeError("ranking returned no inspect action")
        for action in evidence:
            tool("evidence", action["tool"], **action["arguments"], max_bytes=4096, max_tokens=1400)
        tool("close", "close_capture", capture=handle)
        return records


def collect(executable, root, split, budgets, repeats, tokenizer):
    with tempfile.TemporaryDirectory(prefix="etl2md-token-bench-") as folder:
        output = Path(folder)
        command = [executable, "mcp", "--stdio", "--input-root", root, "--output-root", output]
        symbols = root / "public-etl/coreclr-6.0.2"
        if split == "calibration" and symbols.is_dir():
            command.extend(["--symbol-root", symbols])
        def tool(name, **arguments):
            result, elapsed, *_ = send("tools/call", dict(name=name, arguments=arguments))
            return result["isError"], result["content"][0]["text"], elapsed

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
                        if not verify_artifact(output, markdown):
                            raise RuntimeError("missing Markdown artifact")
                        yield dict(data, markdown=markdown, bytes=len(markdown.encode()),
                                   tokens=len(tokenizer.encode_ordinary(markdown)))

        def open_capture(path):
            error, opened, _ = tool("open_capture", path=path, storage="disk")
            if error:
                raise RuntimeError((path, opened))
            handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
            return handle, re.search(r"^Views: (.+)$", opened, re.MULTILINE)[1].split(", ")

        with session(command) as send:
            initialize(send)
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


if __name__ == "__main__":
    import tiktoken

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("root", type=Path, help="Build directory containing the capture corpus")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--split", choices=CAPTURES)
    mode.add_argument("--investigation", choices=("cpu", "usb"))
    mode.add_argument("--catalog-only", action="store_true", help="Measure tools/list without opening a capture")
    parser.add_argument("--capture", help="Investigation capture relative to root")
    parser.add_argument("--instructions", type=Path, help="Optional UTF-8 client instructions to measure")
    parser.add_argument("--include-rows", action="store_true", help="Include structured rows in the USB ranking")
    parser.add_argument("--budgets", type=int, nargs="+")
    parser.add_argument("--include-unbounded", action="store_true",
                        help="Also measure calls that omit max_tokens")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--encoding", default="o200k_base")
    args = parser.parse_args()
    budgets = args.budgets or []
    if args.repeats < 1 or any(not 1 <= budget <= 8000 for budget in budgets):
        parser.error("expected at least one repetition and budgets between 1 and 8000")
    if args.investigation and (not args.capture or args.budgets or args.include_unbounded):
        parser.error("investigation requires --capture and uses its own page budgets")
    if args.split and (args.capture or args.instructions):
        parser.error("--capture and --instructions require an investigation")
    if args.include_rows and args.investigation != "usb":
        parser.error("--include-rows requires an investigation of USB")
    if args.catalog_only and (args.capture or args.instructions or args.budgets or args.include_unbounded):
        parser.error("--catalog-only does not take capture, instructions or page budgets")
    executable, root = args.executable.resolve(), args.root.resolve()
    tokenizer = tiktoken.get_encoding(args.encoding)
    if args.catalog_only:
        for repeat in range(args.repeats):
            with tempfile.TemporaryDirectory(prefix="etl2md-catalog-") as folder:
                command = [executable, "mcp", "--stdio", "--input-root", root, "--output-root", folder]
                with session(command) as send:
                    initialize(send)
                    send("notifications/initialized", {}, notification=True)
                    listing, elapsed, sent, received = send("tools/list", {})
            payload = compact(listing)
            print(json.dumps(dict(repeat=repeat, encoding=tokenizer.name,
                                  schema_bytes=len(payload.encode()),
                                  schema_tokens=len(tokenizer.encode_ordinary(payload)),
                                  tool_tokens={tool["name"]: len(tokenizer.encode_ordinary(compact(tool)))
                                               for tool in listing["tools"]},
                                  sent_bytes=sent, received_bytes=received, elapsed_ns=elapsed)))
        raise SystemExit(0)
    if args.investigation:
        instructions = args.instructions.read_text(encoding="utf-8-sig") if args.instructions else ""
        for repeat in range(args.repeats):
            with tempfile.TemporaryDirectory(prefix="etl2md-investigation-") as folder:
                output = Path(folder)
                command = [executable, "mcp", "--stdio", "--input-root", root, "--output-root", output]
                for record in investigation(command, output, args.investigation, args.capture,
                                            tokenizer, instructions, args.include_rows):
                    print(json.dumps(dict(record, scenario=args.investigation, capture=args.capture,
                                          repeat=repeat, encoding=tokenizer.name,
                                          include_rows=args.include_rows)))
        raise SystemExit(0)
    if args.include_unbounded:
        budgets = [None, *budgets]
    for record in collect(executable, root, args.split, budgets, args.repeats, tokenizer):
        print(json.dumps(record))
