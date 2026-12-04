"""Verify CPU-side DXGI Present cadence against an independent xperf dump."""

import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal
import json
from pathlib import Path
import re

from token_budget import initialize, session
from triage_mcp import Replay, require, table


DXGI = "ca11c036-0102-4a2d-a6ad-f03cfed5d3c9"
PRESENT_START = "Microsoft-Windows-DXGI/Present/win:Start"
DXGI_PRESENT_TEST = 1
PERCENTILES = (1, 25, 50, 75, 95, 99)


def xperf_rows(path, pid):
    rows = []
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as source:
        for columns in csv.reader(source, skipinitialspace=True):
            if len(columns) < 11 or columns[0] != PRESENT_START or not columns[1].isdigit():
                continue
            origin = int(re.search(r"\(\s*(\d+)\)$", columns[2])[1])
            if pid is not None and origin != pid:
                continue
            chain = int(re.search(r"0x[0-9a-fA-F]+", columns[9])[0], 16)
            flags = int(columns[10].split(":", 1)[1].strip(), 0)
            rows.append((int(columns[1]) * 1000, origin, chain, flags))
    return rows


def checked_rows(replay, capture, pid, reference):
    filters = {"provider": DXGI, "event_id": 42, "opcode": 1}
    if pid is not None:
        filters["header_pid"] = pid
    actual = []
    continuation = {}
    page_number = 0
    while True:
        page_number += 1
        markdown, result = replay.call(
            "query", f"starts-{page_number}", capture=capture, view="events", filter=filters,
            fields=["pIDXGISwapChain", "Flags"], limit=200,
            max_bytes=64 * 1024, **continuation,
        )
        require("events lost=0, buffers lost=0" in markdown, "Expected a capture with zero ETW losses")
        actual.extend(table(markdown))
        if not result["has_more"]:
            break
        next_cursor = result["next_cursor"]
        require(next_cursor != continuation.get("cursor"), "Event cursor did not advance")
        continuation = {"cursor": next_cursor}
    require(len(actual) == len(reference) > 0, "DXGI start counts differ from xperf")
    require(len({row["Event"] for row in actual}) == len(actual), "MCP pagination duplicated evidence")
    for row, (when, origin, chain, flags) in zip(actual, reference):
        require(row["pIDXGISwapChain"].isdecimal() and row["Flags"].isdecimal(),
                f"DXGI properties unavailable at {row['Event']} (payload: {row['Payload']})")
        require(abs(int(row["Time (ns)"]) - when) <= 1000 and
                (int(row["Header PID"]), int(row["pIDXGISwapChain"]), int(row["Flags"])) ==
                (origin, chain, flags), f"DXGI properties differ from xperf at {row['Event']}")
    return actual


def nearest_ranks(values):
    ordered = sorted(values, key=lambda value: value[0])
    return {f"p{pct}": ordered[(pct * len(ordered) + 99) // 100 - 1] for pct in PERCENTILES}


def summarize(rows):
    previous = {}
    intervals = defaultdict(list)
    ignored = Counter()
    for row in rows:
        pid = int(row["Header PID"])
        chain = int(row["pIDXGISwapChain"])
        if int(row["Flags"]) & DXGI_PRESENT_TEST:
            ignored["test"] += 1
            continue
        if chain == 0:
            ignored["null_swap_chain"] += 1
            continue
        key = (pid, row["Process"], chain)
        current = (int(row["Time (ns)"]), row["Event"])
        earlier = previous.get(key)
        previous[key] = current
        if earlier is None:
            ignored["first_per_chain"] += 1
        elif current[0] == earlier[0]:
            ignored["zero_interval"] += 1
        else:
            require(current[0] > earlier[0], "Present timestamps went backward")
            intervals[key].append((current[0] - earlier[0], earlier[1], current[1]))
    summaries = []
    for (pid, process, chain), samples in sorted(intervals.items()):
        ranked = nearest_ranks(samples)
        summaries.append({
            "pid": pid, "process": process if process != "N/A" else None,
            "swap_chain": f"0x{chain:x}", "intervals": len(samples),
            "interval_ns": {label: point[0] for label, point in ranked.items()},
            "inverse_p99_fps": 1_000_000_000 / ranked["p99"][0],
            "p99_evidence": list(ranked["p99"][1:]),
        })
    return sorted(summaries, key=lambda row: -row["intervals"]), dict(ignored)


def presentmon_summary(path, summaries):
    scope = {(row["pid"], int(row["swap_chain"], 16)) for row in summaries}
    columns = ("MsBetweenPresents", "MsBetweenDisplayChange", "MsGPUBusy")
    samples = defaultdict(lambda: defaultdict(list))
    with path.open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            key = int(row["ProcessID"]), int(row["SwapChainAddress"], 16)
            if key not in scope or row["PresentRuntime"] != "DXGI":
                continue
            for column in columns:
                if row[column] not in {"", "NA", "N/A"}:
                    samples[key][column].append((int(Decimal(row[column]) * 1_000_000),))
    return [{"pid": pid, "swap_chain": f"0x{chain:x}",
             "metrics": {name: {"observed": len(values),
                                "ns": {label: sample[0] for label, sample in nearest_ranks(values).items()}}
                         for name, values in metrics.items()}}
            for (pid, chain), metrics in sorted(samples.items())]


def verify_timeline(replay, capture, summaries, width):
    for index, summary in enumerate(summaries):
        scope = {"header_pid": summary["pid"], "where": [
            {"field": "pIDXGISwapChain", "op": "eq", "value": int(summary["swap_chain"], 16)},
        ]}
        if summary["process"]:
            scope["process"] = summary["process"]
        _, result = replay.call(
            "query", f"timeline-{index}", capture=capture, view="timeline", filter=scope,
            options={"metric": "dxgi.present.interval.ns", "bucket_ns": str(width)},
            metrics=["observed", *summary["interval_ns"]], sort=[{"field": "p99", "order": "desc"}],
            include_rows=True, limit=1,
        )
        row, = result["rows"]
        expected = {key: str(value) for key, value in summary["interval_ns"].items()}
        expected["observed"] = str(summary["intervals"])
        require(row["metrics"] == expected and
                [row["previous_present_evidence"], row["evidence"]] == summary["p99_evidence"],
                f"Native cadence diverged for {scope}")


def verify_relative_rule(replay, capture, reference, summary):
    scope = {"header_pid": summary["pid"]}
    chain = int(summary["swap_chain"], 16)
    starts = [when for when, pid, swap, flags in reference
              if pid == summary["pid"] and swap == chain and not flags & DXGI_PRESENT_TEST]
    intervals = [end - begin for begin, end in zip(starts, starts[1:]) if end > begin]
    require(len(intervals) == summary["intervals"] >= 100, "Expected one eligible chain with comparable xperf intervals")
    median = nearest_ranks([(span,) for span in intervals])["p50"][0]
    # Two rounded timestamps may shift each interval by 1 us. The test also uses twice the median.
    certain = sum(span >= 2 * median + 3_000 for span in intervals)
    possible = sum(span >= 2 * median - 3_000 for span in intervals)
    rule = "dxgi.present.relative_spike.v1"
    _, diagnosis = replay.call("query", "relative-diagnosis", capture=capture, view="diagnose", filter=scope)
    row, = diagnosis["diagnosis"]
    require(row["rule"] == rule and int(row["observations"]) == len(intervals) and
            certain <= row["matches"] <= possible, f"Relative diagnosis disagrees with xperf: {row}")
    peak = row["relative_present_peak"]
    require(abs(int(peak["median_ns"]) - median) <= 1_000 and
            int(peak["threshold_ns"]) == 2 * int(peak["median_ns"]) and
            abs(int(peak["interval_ns"]) - max(intervals)) <= 1_000,
            f"Median, threshold or peak disagrees with xperf: {peak}")
    if row["matches"]:
        _, findings = replay.follow(diagnosis, "relative-findings", view="findings", options={"rule": rule})
        require(findings["matched_count"] == row["matches"] and findings["present_spikes"][0] == peak,
                "The suggested findings did not preserve the selected peak")
    else:
        _, timeline = replay.follow(diagnosis, "relative-timeline", view="timeline")
        [bucket] = timeline["rows"]
        require(bucket["metrics"]["max"] == peak["interval_ns"] and bucket["evidence"] == peak["evidence"],
                "The suggested timeline did not preserve the peak below the threshold")
    return {"matches": row["matches"], "state": row["state"], "peak": peak}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("capture", type=Path, help="ETL or ETLI for the same recording as the xperf dump")
    parser.add_argument("xperf_csv", type=Path, help="DXGI CSV created by xperf -a dumper -add_fieldnames")
    parser.add_argument("output", type=Path)
    parser.add_argument("--pid", type=int)
    parser.add_argument("--presentmon-csv", type=Path, help="Optional per-frame PresentMon CSV from the same ETL")
    parser.add_argument("--verify-timeline", action="store_true", help="Check the native percentiles and evidence")
    parser.add_argument("--verify-relative", action="store_true", help="For a PID with one swap chain, check relative findings")
    args = parser.parse_args()
    capture_file = args.capture.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    reference = xperf_rows(args.xperf_csv, args.pid)
    command = [args.executable.resolve(), "mcp", "--stdio", "--input-root", capture_file.parent,
               "--output-root", output]
    with session(command) as send:
        initialize(send)
        send("notifications/initialized", {}, True)
        replay = Replay(send, output, encoding=None)
        opened = replay.open(path=capture_file.name, storage="disk", symbols="none")
        rows = checked_rows(replay, opened, args.pid, reference)
        summaries, ignored = summarize(rows)
        require(summaries, "No intervals from repeated non-test Presents")
        if args.verify_timeline:
            verify_timeline(replay, opened, summaries, int(rows[-1]["Time (ns)"]) + 1)
        relative = None
        if args.verify_relative:
            require(args.pid is not None and len(summaries) == 1, "Select a PID with one swap chain")
            relative = verify_relative_rule(replay, opened, reference, summaries[0])
        for index, summary in enumerate(summaries):
            for evidence in summary["p99_evidence"]:
                page, _ = replay.call("inspect", f"chain-{index}-{evidence}", capture=opened, id=evidence)
                row, = table(page)
                require(row["Event"] == evidence and int(row["Header PID"]) == summary["pid"],
                        f"Could not recover the evidence for {summary['swap_chain']}")
        replay.call("close_capture", "close", capture=opened)
    report = {
        "metric": "CPU-side time between observed DXGI Present starts",
        "identity": "Process instance when available; PID and swap-chain address otherwise",
        "starts": len(rows), "excluded": ignored, "swap_chains": summaries,
        "calls": len(replay.calls),
        "reply_bytes": sum(call["response_bytes"] for call in replay.calls.values()),
    }
    if args.presentmon_csv:
        report["presentmon_reference"] = presentmon_summary(args.presentmon_csv, summaries)
    if relative is not None:
        report["relative"] = relative
    result = json.dumps(report, indent=2) + "\n"
    (output / "cadence.json").write_text(result, encoding="utf-8")
    print(result, end="")


if __name__ == "__main__":
    main()
