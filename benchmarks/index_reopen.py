"""Measure first opens and content-cache reuse across ETLI paths through MCP stdio."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
from statistics import median
from tempfile import TemporaryDirectory
import time

from token_budget import initialize, session, verify_artifact


def identity(path):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": digest}


def call(send, name, **arguments):
    result, elapsed, *_ = send("tools/call", {"name": name, "arguments": arguments})
    if result.get("isError"):
        raise RuntimeError((name, arguments, result))
    return result, elapsed / 1e6


def run(executable, root, output, args, verify):
    command = [executable, "mcp", "--stdio", "--input-root", root, "--output-root", output]
    start = time.perf_counter_ns()
    with session(command) as send:
        initialize(send)
        measurements = {"spawn_and_initialize": (time.perf_counter_ns() - start) / 1e6}
        send("notifications/initialized", {}, notification=True)
        modes = {"first": args.index, "same_path": args.index, "same_bytes": args.alias}
        for name, index in modes.items():
            arguments = {"path": index, "storage": args.storage}
            if args.source:
                arguments.update(path=args.source, index=index)
            opened, measurements[name] = call(send, "open_capture", **arguments)
            details = opened["structuredContent"]
            mode = "verified_index" if args.source else "standalone_index"
            if details["input_mode"] != mode or details["storage"] != args.storage:
                raise RuntimeError(f"Unexpected open mode: {details}")
            handle = details["capture"]
            page, _ = call(send, "query", capture=handle, view="overview")
            markdown = page["content"][0]["text"]
            if not verify_artifact(output, markdown):
                raise RuntimeError("Missing overview artifact")
            verify(details["revision"], re.sub(r"^Artifact: .+\n", "", markdown, flags=re.M))
            call(send, "close_capture", capture=handle)
    return measurements


def summary(values):
    ordered = sorted(values)
    result = {"p50_ms": median(values), "min_ms": ordered[0], "max_ms": ordered[-1], "samples_ms": values}
    for name, fraction, minimum in (("p95_ms", .95, 20), ("p99_ms", .99, 100)):
        if len(ordered) >= minimum:
            result[name] = ordered[math.ceil(fraction * len(ordered)) - 1]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Directory containing all input files")
    parser.add_argument("index", help="First ETLI path relative to root")
    parser.add_argument("alias", help="Path to a byte-identical ETLI copy relative to root")
    parser.add_argument("executable", type=Path, nargs="+", help="One or more builds, measured in alternating order")
    parser.add_argument("--source", help="Raw capture relative to root, for verified opens")
    parser.add_argument("--storage", choices=("memory", "disk"), default="memory")
    parser.add_argument("--repeats", type=int, default=21)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    root = args.root.resolve()
    index, alias = ((root / name).resolve() for name in (args.index, args.alias))
    if index == alias:
        parser.error("index and alias must use distinct paths")
    files = {"index": identity(index), "alias": identity(alias)}
    if files["index"]["sha256"] != files["alias"]["sha256"]:
        parser.error("index and alias must contain identical bytes")
    if args.source:
        files["source"] = identity(root / args.source)

    reference = None

    def verify(revision, overview):
        nonlocal reference
        if reference is None:
            reference = revision, overview
        elif reference != (revision, overview):
            raise RuntimeError("ETLI reopen changed the revision or overview")

    builds = [identity(path.resolve()) for path in args.executable]
    measurements = [{} for _ in builds]
    for repeat in range(args.repeats):
        for i in ((repeat + position) % len(builds) for position in range(len(builds))):
            with TemporaryDirectory(prefix="etl2md-index-reopen-") as output:
                elapsed = run(builds[i]["path"], root, Path(output), args, verify)
            for name, duration in elapsed.items():
                measurements[i].setdefault(name, []).append(duration)
    for build, observations in zip(builds, measurements, strict=True):
        build["measurements"] = {name: summary(values) for name, values in observations.items()}
    print(json.dumps({"platform": platform.platform(), "logical_cpus": os.cpu_count(),
                      "repeats": args.repeats, "storage": args.storage, "files": files,
                      "revision": reference[0], "builds": builds}, indent=2))


if __name__ == "__main__":
    main()
