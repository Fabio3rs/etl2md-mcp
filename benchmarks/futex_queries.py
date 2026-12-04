"""Compare sparse futex queries between two builds over a persistent MCP session."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics
import tempfile

from token_budget import initialize, session, verify_artifact


def call(send, name, **arguments):
    result, elapsed, _, _ = send("tools/call", {"name": name, "arguments": arguments})
    markdown = result["content"][0]["text"]
    if result.get("isError"):
        raise RuntimeError(markdown)
    return markdown, result.get("structuredContent", {}), elapsed / 1_000_000


def run(executable, trace, filters, repeats):
    with tempfile.TemporaryDirectory(prefix="etl2md-futex-bench-") as directory:
        output = Path(directory)
        command = [executable, "mcp", "--stdio", "--input-root", trace.parent, "--output-root", output]
        with session(command) as send:
            initialize(send)
            send("notifications/initialized", {}, notification=True)
            opened, _, open_ms = call(send, "open_capture", path=trace.name, symbols="none", storage="disk")
            capture = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
            queries = {
                "timeline": dict(view="timeline", metrics=["observed", "p50", "p95", "p99"],
                                 options={"metric": "futex.wait.ns", "bucket_ns": "100000000"},
                                 sort=[{"field": "p99", "order": "desc"}], include_rows=True),
                "findings": dict(view="findings", options={"rule": "futex.wait.latency.v1",
                                                           "threshold": "1", "min_samples": "1"}),
            }
            timings = {name: [] for name in queries}
            signatures = {}
            for _ in range(repeats + 1):
                for name, query in queries.items():
                    markdown, details, elapsed = call(send, "query", capture=capture, filter=filters,
                                                       limit=8, **query)
                    if not verify_artifact(output, markdown):
                        raise RuntimeError("Query omitted its Markdown artifact")
                    if not details["returned_count"] or not int(details["futex_coverage"]["successful_pairs"]):
                        raise RuntimeError("Futex selection returned no paired observations")
                    timings[name].append(elapsed)
                    content = re.sub(r"^(Artifact|Next cursor): .+\n", "", markdown, flags=re.M)
                    details.pop("artifact", None)
                    details.pop("next_cursor", None)
                    digest = hashlib.sha256((content + json.dumps(details, sort_keys=True)).encode()).hexdigest()
                    if signatures.setdefault(name, digest) != digest:
                        raise RuntimeError(f"{name} returned different content within a session")
            call(send, "close_capture", capture=capture)
    return open_ms, timings, signatures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("trace", type=Path, help="Real perf.data or ETLI with futex entry and exit events")
    parser.add_argument("--pid", required=True, type=int, help="Perf header PID")
    parser.add_argument("--tid", type=int, help="Perf header TID")
    parser.add_argument("--repeats", type=int, default=30, help="Repeated requests per view in each session")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    filters = {"header_pid": args.pid}
    if args.tid is not None:
        filters["header_tid"] = args.tid
    trace = args.trace.resolve()
    data = {"before": [], "after": []}
    expected = None
    for name in ("before", "after", "after", "before"):
        opened, times, signatures = run(getattr(args, name).resolve(), trace, filters, args.repeats)
        if expected is None:
            expected = signatures
        if expected != signatures:
            raise RuntimeError("Builds returned different Markdown or structured results")
        data[name].append((opened, times))

    def report(sessions):
        result = {"open_p50_ms": statistics.median(opened for opened, _ in sessions)}
        for query in ("timeline", "findings"):
            repeated = sorted(elapsed for _, times in sessions for elapsed in times[query][1:])
            result[query] = {
                "first_p50_ms": statistics.median(times[query][0] for _, times in sessions),
                "repeated_p50_ms": statistics.median(repeated),
                "repeated_p95_ms": repeated[(95 * len(repeated) + 99) // 100 - 1],
                "repeated_p99_ms": repeated[(99 * len(repeated) + 99) // 100 - 1],
            }
        return result

    print(json.dumps({name: report(sessions) for name, sessions in data.items()}, indent=2))


if __name__ == "__main__":
    main()
