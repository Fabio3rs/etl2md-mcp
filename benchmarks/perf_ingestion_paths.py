"""Compare sample export with perf script and the dlfilter prototype on Linux."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess
import time


HEADER = struct.Struct("=11Q")
TEXT_ROW = re.compile(
    rb"^\s*(-?\d+)/(-?\d+)\s+\[(\d+)\]\s+(\d+)\.(\d{9}):\s+(\d+)\s+(.+?):(?:\s+([0-9a-f]+))?\s*$",
    re.M,
)


def verify(text, binary):
    offset = 0
    counts = Counter()
    events = {}
    chain_entries = raw_bytes = period_sum = 0
    for row in TEXT_ROW.finditer(text):
        if offset + HEADER.size > len(binary):
            raise ValueError("truncated binary header")
        ip, pid, tid, cpu, ns, event_id, period, _, _, chain_size, raw_size = HEADER.unpack_from(binary, offset)
        offset += HEADER.size + 8 * chain_size + raw_size
        if offset > len(binary):
            raise ValueError("truncated binary payload")
        expected_pid, expected_tid, expected_cpu, sec, fraction, expected_period = map(int, row.groups()[:6])
        expected = (expected_pid & 0xffffffff, expected_tid & 0xffffffff, expected_cpu,
                    sec * 1_000_000_000 + fraction, expected_period)
        if (pid, tid, cpu, ns, period) != expected or (row[8] and ip != int(row[8], 16)):
            raise ValueError(f"dlfilter and script disagree for {row[0]!r}")
        event = row[7].decode()
        if events.setdefault(event_id, event) != event:
            raise ValueError(f"inconsistent event ID {event_id}")
        counts[event] += 1
        period_sum += period
        chain_entries += chain_size
        raw_bytes += raw_size
    if not counts or offset != len(binary):
        raise ValueError("text and binary sample counts differ")
    return dict(samples=sum(counts.values()), samples_by_event=counts, event_ids=events,
                period_sum=period_sum, callchain_entries=chain_entries, raw_bytes=raw_bytes)


def measure(commands):
    env = dict(os.environ, LC_ALL="C")

    def run(command, stdout):
        return subprocess.run(command, stdout=stdout, env=env, timeout=90, check=True).stdout

    outputs = {mode: run(command, subprocess.PIPE) for mode, command in commands.items()}
    verified = verify(outputs["text"], outputs["dlfilter"])
    if "native_describe" in outputs:
        retained = re.search(rb"^Selected event headers: (\d+)$", outputs["native_describe"], re.M)
        if not retained or int(retained[1]) < verified["samples"]:
            raise ValueError("native overview did not retain at least the reported sample count")
        verified["native_headers"] = int(retained[1])
    samples = {mode: [] for mode in commands}
    order = list(commands)
    for repetition in range(12):
        start = repetition % len(order)
        for mode in order[start:] + order[:start]:
            begin = time.perf_counter_ns()
            run(commands[mode], subprocess.DEVNULL)
            samples[mode].append((time.perf_counter_ns() - begin) / 1e6)
    return dict(verified=verified, commands={
        mode: dict(output_bytes=len(outputs[mode]), median_ms=statistics.median(samples[mode]),
                   elapsed_ms=samples[mode]) for mode in commands
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--perf", default="perf")
    parser.add_argument("--plugin", required=True, type=Path)
    parser.add_argument("--etl2md", type=Path, help="Also time a native capture open with describe")
    parser.add_argument("capture", nargs="+", type=Path)
    args = parser.parse_args()
    results = []
    for path in args.capture:
        capture = path.resolve()
        base = [args.perf, "script", "-i", capture]
        commands = {
            "text": [*base, "--ns", "-F", "pid,tid,cpu,time,event,ip,period"],
            "dlfilter": [*base, "--dlfilter", args.plugin.resolve()],
        }
        if args.etl2md:
            commands["native_describe"] = [args.etl2md.resolve(), "describe", capture, "--symbols", "none"]
        results.append(dict(capture=str(capture), **measure(commands)))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
