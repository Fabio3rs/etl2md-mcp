"""Compare packaged Windows builds with identical CLI and MCP queries."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from token_budget import initialize, session, verify_artifact


def normalize(markdown):
    return re.sub(r"^(?:Artifact|Next cursor): .+\n", "", markdown, flags=re.M)


def statistics_ms(samples):
    ordered = sorted(samples)
    return {"p50": statistics.median(ordered), "p95": ordered[math.ceil(.95 * len(ordered)) - 1],
            "p99": ordered[math.ceil(.99 * len(ordered)) - 1], "samples": samples}


def run_case(profiles, root, source, view, sort, limit, extra_filter):
    cli_options = ["--view", view, "--sort", sort, "--limit", str(limit), "--storage", "disk", "--symbols", "none"]
    for field, value in extra_filter.items():
        cli_options.extend(("--" + field.replace("_", "-"), str(value)))
    args = dict(view=view, sort=sort, limit=limit, filter=extra_filter)
    names = list(profiles)
    measurements = {name: {"cli_new_process": [], "mcp_open_capture": []} for name in names}
    expected = None
    for repetition in range(16):
        rotation = repetition % len(names)
        for name in names[rotation:] + names[:rotation]:
            begin = perf_counter_ns()
            report = subprocess.check_output([profiles[name], "query", root / source, *cli_options],
                                             encoding="utf-8", timeout=30)
            elapsed = perf_counter_ns() - begin
            if expected is None:
                expected = normalize(report)
            if normalize(report) != expected:
                raise RuntimeError(f"{name}: CLI output differs on {source}")
            if repetition:
                measurements[name]["cli_new_process"].append(elapsed / 1e6)

    with ExitStack() as stack:
        sessions = {}
        for name in names:
            artifacts = Path(stack.enter_context(TemporaryDirectory(prefix="etl2md-package-profiles-")))
            send = stack.enter_context(session([profiles[name], "mcp", "--stdio", "--input-root", root,
                                                 "--output-root", artifacts]))
            initialize(send)
            send("notifications/initialized", {}, notification=True)
            opened, *_ = send("tools/call", {"name": "open_capture",
                "arguments": {"path": source, "storage": "disk", "symbols": "none"}})
            if opened["isError"]:
                raise RuntimeError(f"{name}: opening {source} failed: {opened}")
            sessions[name] = (send, artifacts, opened["structuredContent"]["capture"])
        for repetition in range(33):
            rotation = repetition % len(names)
            for name in names[rotation:] + names[:rotation]:
                send, artifacts, capture = sessions[name]
                result, elapsed, *_ = send("tools/call", {"name": "query", "arguments": dict(args, capture=capture)})
                report = result["content"][0]["text"]
                if result["isError"] or normalize(report) != expected or not verify_artifact(artifacts, report):
                    raise RuntimeError(f"{name}: MCP output differs on {source}: {report}")
                if repetition >= 2:
                    measurements[name]["mcp_open_capture"].append(elapsed / 1e6)
    return {name: {layer: statistics_ms(samples) for layer, samples in layers.items()}
            for name, layers in measurements.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_root", type=Path)
    parser.add_argument("--usb", required=True, help="Raw Hantek USB ETL, relative to input_root")
    parser.add_argument("--file", required=True, help="System ETLI with LibreScope file events, relative to input_root")
    parser.add_argument("--cpu", required=True, help="Linux CPU perf.data, relative to input_root")
    parser.add_argument("--profile", action="append", required=True, metavar="NAME=EXE",
                        help="Name and absolute or relative path to an executable extracted from its ZIP")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Package profiles require Windows")
    profiles = {}
    for value in args.profile:
        name, separator, path = value.partition("=")
        executable = Path(path).resolve()
        if not separator or not name or name in profiles or not executable.is_file():
            parser.error(f"invalid or repeated profile {value}")
        profiles[name] = executable
    if len(profiles) < 2:
        parser.error("at least two profiles are required")
    system_root = Path(os.environ["SystemRoot"])
    os.environ["PATH"] = os.pathsep.join((str(system_root / "System32"), str(system_root)))
    root = args.input_root.resolve()
    data = {
        "executables": {name: {"bytes": executable.stat().st_size,
                               "sha256": hashlib.sha256(executable.read_bytes()).hexdigest()}
                        for name, executable in profiles.items()},
        "usb": run_case(profiles, root, args.usb, "usb.io", "duration_desc", 5, {}),
        "file_io": run_case(profiles, root, args.file, "file.io", "duration_desc", 5, {"path": ".lsrec"}),
        "perf_cpu": run_case(profiles, root, args.cpu, "cpu.hotspots", "period_desc", 50, {"perf_event": 1}),
    }
    args.out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    for case in ("usb", "file_io", "perf_cpu"):
        for name, layers in data[case].items():
            print(f"{case} {name}: {layers['cli_new_process']['p50']:.3f} ms CLI, "
                  f"{layers['mcp_open_capture']['p50']:.3f} ms MCP")


if __name__ == "__main__":
    main()
