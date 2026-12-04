"""Profile the etl2md MCP server and verify a second server's source-line drill-down."""

import argparse
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import re
import shutil
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
import time

from token_budget import initialize, session, verify_artifact
from triage_mcp import Replay, require


def capture_profile(executable, index, perf, output):
    output.mkdir(parents=True)
    symbols = output / "symbols"
    symbols.mkdir()
    shutil.copyfile(executable, symbols / executable.name)
    with TemporaryDirectory(prefix="etl2md-source-profile-") as directory:
        work = Path(directory)
        capture = work / "mcp.perf.data"
        shutil.copyfile(index, work / index.name)
        command = [perf, "record", "-e", "cpu-clock:u", "-F", "999", "--clockid", "mono",
                   "--sample-cpu", "--buildid-mmap", "-o", capture, "--", executable, "mcp", "--stdio",
                   "--input-root", work, "--output-root", work]
        with session(command) as send:
            initialize(send)
            send("notifications/initialized", {}, True)

            def call(tool, **arguments):
                result, elapsed, *_ = send("tools/call", {"name": tool, "arguments": arguments})
                require(not result.get("isError"), str(result))
                return result, elapsed

            marks = {"open_from": time.monotonic_ns()}
            opened, elapsed = call("open_capture", path=index.name)
            marks["open_to"] = time.monotonic_ns()
            marks["open_ms"] = elapsed / 1e6
            handle = opened["structuredContent"]["capture"]
            query = dict(capture=handle, view="cpu.hotspots", group_by=["process"], metrics=["count"],
                         sort=[{"field": "count", "order": "desc"}], limit=8)
            first, _ = call("query", **query)
            first = first["content"][0]["text"]
            reference = re.sub(r"^(?:Artifact|Next cursor): .+\n", "", first, flags=re.M)
            (output / "workload.md").write_text(reference, encoding="utf-8")
            timings = []
            marks["warm_from"] = time.monotonic_ns()
            for _ in range(401):
                result, elapsed = call("query", **query)
                last = result["content"][0]["text"]
                require(re.sub(r"^(?:Artifact|Next cursor): .+\n", "", last, flags=re.M) == reference,
                        "The repeated query changed its result")
                timings.append(elapsed / 1e6)
            marks["warm_to"] = time.monotonic_ns()
            require(verify_artifact(work, first) and verify_artifact(work, last), "Missing query artifact")
            call("close_capture", capture=handle)
        shutil.copyfile(capture, output / capture.name)
        with (output / "perf-lines.txt").open("w", encoding="utf-8") as stream:
            subprocess.run([perf, "script", "--ns", "-i", capture, "-F", "time,ip,sym,dso,srcline"],
                           stdout=stream, check=True, timeout=60)
        with (output / "perf-buildids.txt").open("w", encoding="utf-8") as stream:
            subprocess.run([perf, "buildid-list", "-i", capture], stdout=stream, check=True, timeout=30)
    marks.update(warm_queries=len(timings), warm_median_ms=median(timings))
    (output / "measurements.json").write_text(json.dumps(marks, indent=2), encoding="utf-8")
    print(json.dumps(marks))


def read_perf_lines(path):
    header = re.compile(r"^\s*(\d+)\.(\d{9}):\s+([0-9a-f]+)\s+(.+) \(([^()]+)\)\s*$")
    source = re.compile(r"^\s*(.+):(\d+)\s*$")
    samples = {}
    current = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if match := header.match(line):
            seconds, ns, ip, symbol, module = match.groups()
            current = (int(seconds) * 10**9 + int(ns), int(ip, 16))
            require(current not in samples, f"Repeated sample timestamp and IP {current}")
            samples[current] = (symbol, PurePosixPath(module).name, None)
        elif current and (match := source.match(line)):
            file, number = match.groups()
            if int(number) and samples[current][2] is None:
                samples[current] = (*samples[current][:2], (PurePosixPath(file).name, int(number)))
    return samples


def replay_profile(executable, profile, output, encoding):
    output.mkdir(parents=True, exist_ok=True)
    samples = read_perf_lines(profile / "perf-lines.txt")
    marks = json.loads((profile / "measurements.json").read_text(encoding="utf-8"))
    command = [executable, "mcp", "--stdio", "--input-root", profile, "--output-root", output,
               "--symbol-root", profile / "symbols"]
    summary = {}
    with session(command) as send:
        initialize(send)
        send("notifications/initialized", {}, True)
        replay = Replay(send, output, encoding)
        capture = replay.open(path="mcp.perf.data")
        _, catalogue = replay.call("describe", "catalog", capture=capture, view="cpu.functions")
        origin = int(catalogue["clock_origin_ns"])
        cpu, = (event for event in catalogue["perf_events"] if event["name"] == "cpu-clock:u")
        require(cpu["cpu_samples"] == len(samples), "perf script and etl2md decoded different sample totals")
        for phase in ("open", "warm"):
            start, end = marks[f"{phase}_from"], marks[f"{phase}_to"]
            scoped = {key: value for key, value in samples.items() if start <= key[0] < end}
            _, diagnosis = replay.call("query", f"{phase}-diagnosis", capture=capture, view="diagnose",
                                       filter={"perf_event": cpu["perf_event"],
                                               "from_ns": str(max(0, start - origin)), "to_ns": str(end - origin)})
            row, = (row for row in diagnosis["diagnosis"] if row["rule"] == "cpu.function.share.v1")
            require(row["state"] == "observation" and int(row["observations"]) == len(scoped),
                    f"Unexpected {phase} function concentration or sample count")
            leader = row["cpu_function_coverage"]["leader"]
            _, by_line = replay.follow(diagnosis, f"{phase}-lines", view="cpu.hotspots", group_by=["source_line"])
            top = by_line["rows"][0]
            _, inspected = replay.call("inspect", f"{phase}-source", capture=capture, id=top["evidence"], include_event=True)
            event = inspected["event"]
            key = (origin + int(event["time_ns"]), int(event["sample"]["instruction_pointer"]))
            identity = scoped[key][:2]
            independent = Counter(sample[:2] for sample in scoped.values())
            reference = Counter(source for symbol, module, source in scoped.values() if (symbol, module) == identity)
            require(independent[identity] == max(independent.values()) == int(leader["samples"]),
                    f"{phase}: perf script did not confirm the top function")
            require(by_line["source_line_coverage"] == {
                        "selected": leader["samples"], "observed": leader["samples_with_source_lines"]} and
                    int(leader["samples_with_source_lines"]) == sum(reference.values()) - reference[None],
                    f"{phase}: source-line coverage does not match perf script")
            counts = []
            for row in by_line["rows"]:
                site = row.get("source")
                location = (PurePosixPath(site["file"].replace("\\", "/")).name, site["line"]) if site else None
                count = int(row["metrics"]["samples"])
                require(reference[location] == count and count, f"{phase}: unexpected source-line count {row}")
                counts.append((location, count))
            require([count for _, count in counts] == sorted(reference.values(), reverse=True)[:len(counts)] and
                    scoped[key][2] == counts[0][0], f"{phase}: ranked lines or leading evidence do not match perf script")
            summary[phase] = {"samples": len(scoped), "function": leader["name"],
                              "function_samples": int(leader["samples"]), "lines": counts, "evidence": top["evidence"]}
        replay.call("close_capture", "close", capture=capture)
    (output / "result.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (output / "cost.json").write_text(json.dumps(replay.calls, indent=2), encoding="utf-8")
    print(json.dumps(summary))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    record = actions.add_parser("record")
    record.add_argument("executable", type=Path)
    record.add_argument("index", type=Path)
    record.add_argument("perf", type=Path)
    record.add_argument("output", type=Path)
    replay = actions.add_parser("replay")
    replay.add_argument("executable", type=Path)
    replay.add_argument("profile", type=Path)
    replay.add_argument("output", type=Path)
    replay.add_argument("--encoding", help="Optional tiktoken encoding")
    args = parser.parse_args()
    if args.action == "record":
        capture_profile(args.executable.resolve(), args.index.resolve(), args.perf.resolve(), args.output.resolve())
    else:
        encoding = None
        if args.encoding:
            import tiktoken

            encoding = tiktoken.get_encoding(args.encoding)
        replay_profile(args.executable.resolve(), args.profile.resolve(), args.output.resolve(), encoding)


if __name__ == "__main__":
    main()
