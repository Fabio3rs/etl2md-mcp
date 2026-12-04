"""Measure repeated mixed analysis in one MCP process with two captures left open."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
from tempfile import TemporaryDirectory
import time

from index_reopen import identity, summary
from query_layers import process_peak_reader
from token_budget import initialize, session, verify_artifact


class ArtifactQuotaReached(Exception):
    pass


def investigation(args, output):
    command = [args.executable, "mcp", "--stdio", "--input-root", args.root, "--output-root", output]
    pid = []
    peaks = []
    reference = {}
    timings = {}
    pages = set()
    quota = None
    completed = 0
    read_peaks = process_peak_reader(include_current=True)
    start = time.perf_counter_ns()

    with session(command, on_start=pid.append) as send:
        initialize(send)
        startup_ms = (time.perf_counter_ns() - start) / 1e6
        send("notifications/initialized", {}, True)

        def call(label, name, **arguments):
            result, elapsed, request_bytes, response_bytes = send(
                "tools/call", {"name": name, "arguments": arguments})
            if result.get("isError"):
                message = result["content"][0]["text"]
                if message in {"BUDGET_EXCEEDED: session artifact limit reached",
                               "BUDGET_EXCEEDED: session artifact byte limit reached"}:
                    raise ArtifactQuotaReached(label, message, elapsed / 1e6)
                raise RuntimeError((label, arguments, result))
            timings.setdefault(label, []).append({"ms": elapsed / 1e6, "request_bytes": request_bytes,
                                                  "response_bytes": response_bytes})
            return result

        def check_page(label, name, **arguments):
            result = call(label, name, **arguments)
            markdown = result["content"][0]["text"]
            if not verify_artifact(output, markdown):
                raise RuntimeError(f"Missing Markdown artifact for {label}")
            relative = re.search(r"^Artifact: (.+)$", markdown, re.M)[1]
            pages.add(relative)
            normalized = re.sub(r"^Artifact: .+\n", "", markdown, flags=re.M)
            if normalized != reference.setdefault(label, normalized):
                raise RuntimeError(f"Markdown changed for {label}")
            return result.get("structuredContent"), markdown

        def analyze(i, cpu, usb):
            event_filter = {"event_id": 9}
            suffix = ""
            if args.alternate_to_ns and i % 2 == 0:
                event_filter["to_ns"] = args.alternate_to_ns
                suffix = "_bounded"
            events, page = check_page("events" + suffix, "query", capture=cpu, view="events",
                                      filter=event_filter, limit=8)
            check_page("events_next" + suffix, "query", capture=cpu, view="events", filter=event_filter,
                       limit=8, cursor=events["next_cursor"])
            check_page("cpu_process", "query", capture=cpu, view="cpu.hotspots", group_by=["process"],
                       sort=[{"field": "count", "order": "desc"}], metrics=["count"], limit=8)
            check_page("cpu_timeline", "query", capture=cpu, view="timeline", limit=8,
                       options={"metric": "cpu.samples", "bucket_ns": args.bucket_ns})
            check_page("usb_diagnose", "query", capture=usb, view="diagnose")
            check_page("usb_compare", "compare", baseline=usb, candidate=usb, view="overview",
                       metric="usb.transfer.ns", percentile="p99")
            event = re.search(r"^\| (E\d+) \|", page, re.M)[1]
            check_page("evidence" + suffix, "inspect", capture=cpu, id=event, include_event=True)
            if args.export_every and i % args.export_every == 0:
                check_page("export", "export", capture=usb, view="events", headers_only=True,
                           max_bytes=65536, filter={"event_id": args.usb_event})

        cpu = call("open_cpu", "open_capture", path=args.cpu)["structuredContent"]["capture"]
        usb = call("open_usb", "open_capture", path=args.usb, storage=args.usb_storage)["structuredContent"]["capture"]
        peaks.append({"round": 0, **read_peaks(pid[0])})
        steady_from_ns = time.monotonic_ns()
        for i in range(1, args.rounds + 1):
            try:
                analyze(i, cpu, usb)
            except ArtifactQuotaReached as error:
                step, message, elapsed = error.args
                quota = {"round": i, "step": step, "error": message, "ms": elapsed}
                peaks.append({"round": i, **read_peaks(pid[0])})
                break
            completed = i
            if i % args.sample_every == 0 or i == args.rounds:
                peaks.append({"round": i, **read_peaks(pid[0])})
        steady_to_ns = time.monotonic_ns()

        for label, capture in (("close_usb", usb), ("close_cpu", cpu)):
            call(label, "close_capture", capture=capture)
        peaks.append({"round": completed, "closed": True, **read_peaks(pid[0])})

    files = [path.stat().st_size for path in output.rglob("*") if path.is_file()]
    semantic_hashes = {
        label: hashlib.sha256(re.sub(r"^Next cursor: C\d+\.[^:\n]+:", "Next cursor: ", markdown,
                                     flags=re.M).encode()).hexdigest()
        for label, markdown in reference.items()
    }
    return {"startup_ms": startup_ms, "memory": peaks, "verified_pages": len(pages),
            "completed_rounds": completed, "quota": quota,
            "steady_from_ns": steady_from_ns, "steady_to_ns": steady_to_ns,
            "semantic_sha256": semantic_hashes,
            "published_files": len(files), "published_bytes": sum(files),
            "calls": {label: {"first": values[0],
                              "first_steady_third": summary([value["ms"] for value in values[1:1 + len(values) // 3]]),
                              "last_third": summary([value["ms"] for value in values[-(len(values) // 3):]])}
                      if len(values) >= 3 else {"first": values[0]} for label, values in timings.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("root", type=Path)
    parser.add_argument("cpu", help="Single-metric CPU ETLI with more than eight samples, relative to root")
    parser.add_argument("usb", help="ETLI containing paired USB transfers, relative to root")
    parser.add_argument("--usb-storage", choices=("memory", "disk"), default="memory")
    parser.add_argument("--bucket-ns", default="100000000")
    parser.add_argument("--alternate-to-ns", help="Apply this time bound on every second events query and page")
    parser.add_argument("--rounds", type=int, default=120)
    parser.add_argument("--sample-every", type=int, default=10)
    parser.add_argument("--artifact-root", type=Path, help="Parent for a temporary output directory")
    parser.add_argument("--export-every", type=int, default=0)
    parser.add_argument("--usb-event", type=int, help="Event ID to export when --export-every is set")
    args = parser.parse_args()
    if min(args.rounds, args.sample_every) < 1 or args.export_every < 0:
        parser.error("use positive rounds and sample interval, and a nonnegative export interval")
    if bool(args.export_every) != (args.usb_event is not None):
        parser.error("pass --usb-event together with --export-every")
    args.executable, args.root = args.executable.resolve(), args.root.resolve()

    with TemporaryDirectory(prefix="etl2md-mcp-persistent-", dir=args.artifact_root) as directory:
        output = Path(directory).resolve()
        result = investigation(args, output)
    print(json.dumps({"platform": platform.platform(), "rounds": args.rounds, "usb_storage": args.usb_storage,
                      "artifact_location": str(output.parent), "executable": identity(args.executable),
                      "inputs": [identity(args.root / path) for path in (args.cpu, args.usb)], **result}, indent=2))


if __name__ == "__main__":
    main()
