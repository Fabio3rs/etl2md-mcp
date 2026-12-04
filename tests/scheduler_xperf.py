import csv
import os
import pathlib
import re
import subprocess
import sys
import tempfile


def run(*args, env=None):
    return subprocess.run(args, check=True, capture_output=True, timeout=40, env=env).stdout


def main(etl2md, xperf, trace):
    # This is the busy PowerPoint thread and time window selected by the
    # publisher of the slowppt trace.
    tid, start_us, stop_us = 11780, 5_650_000, 6_400_000
    with tempfile.TemporaryDirectory(prefix="etl2md-scheduler-xperf-") as folder:
        output = pathlib.Path(folder) / "switches.csv"
        run(xperf, "-i", trace, "-o", output, "-a", "dumper", "-provider",
            "{3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c}")
        previous = {}
        expected = []
        expected_ready = []
        expected_blocked = []
        pending = blocked = left_ready = None
        blocked_cpu = None
        switches = 0
        notices = 0
        with output.open(encoding="utf-8-sig", errors="replace", newline="") as source:
            for fields in csv.reader(source, skipinitialspace=True):
                if len(fields) > 5 and fields[0] == "ReadyThread" and fields[1].isdigit():
                    notices += 1
                    if int(fields[5]) == tid:
                        wake = int(fields[1])
                        if pending is None and blocked is not None and start_us <= wake < stop_us:
                            expected_blocked.append((blocked * 1000, wake * 1000, blocked_cpu))
                        pending = int(fields[1]) if pending is None else -1
                    continue
                if len(fields) <= 16 or fields[0] != "CSwitch" or not fields[1].isdigit():
                    continue
                time, incoming, outgoing, cpu = map(int, (fields[1], fields[3],
                                                          fields[9], fields[16]))
                switches += 1
                if cpu in previous:
                    began, running = previous[cpu]
                    first, last = max(began, start_us), min(time, stop_us)
                    if running == outgoing == tid and first < last:
                        expected.append((first * 1000, last * 1000, cpu))
                previous[cpu] = (time, incoming)
                if outgoing == tid:
                    blocked = time if fields[12] == "Waiting" else None
                    blocked_cpu = cpu
                    left_ready = time if fields[12] == "Ready" and incoming != tid else None
                    pending = None
                if incoming == tid:
                    if start_us <= time < stop_us:
                        if pending is not None and pending >= 0:
                            wait = None if blocked is None else (pending - blocked) * 1000
                            expected_ready.append((pending * 1000, time * 1000, cpu, wait,
                                                   "ReadyThread"))
                        elif pending is None and left_ready is not None:
                            expected_ready.append((left_ready * 1000, time * 1000, cpu, None,
                                                   "CSwitch Ready"))
                    pending = blocked = left_ready = None

        selection = ("--view", "scheduler.running", "--tid", str(tid),
                     "--from-ns", str(start_us * 1000), "--to-ns", str(stop_us * 1000),
                     "--limit", "100")
        text = run(etl2md, "query", trace, *selection).decode()
        reduced_env = {name: value for name, value in os.environ.items()
                       if name.casefold() != "windir"}
        assert run(etl2md, "query", trace, *selection, env=reduced_env).decode() == text
        expected.sort()
        assert expected and f"CSwitch records: {switches} |" in text, text
        assert "Retained records before budget" not in text, text
        rows = re.findall(r"^\| (\d+) \| (\d+) \| \d+ \| (\d+) \| 11780 \| "
                          r"[^\n]+ \| E\d+ \| E\d+ \|$", text, re.MULTILINE)
        actual = [tuple(map(int, row)) for row in rows]
        assert len(actual) == len(expected) and "Has more: false" in text, (actual, expected, text)
        for (first, last, cpu), (ref_first, ref_last, ref_cpu) in zip(actual, expected):
            # xperf serializes timestamps in whole microseconds.
            assert cpu == ref_cpu and abs(first - ref_first) <= 1000 and abs(last - ref_last) <= 1000, (
                (first, last, cpu), (ref_first, ref_last, ref_cpu))

        ready_selection = ("--view", "scheduler.ready", *selection[2:])
        ready = run(etl2md, "query", trace, *ready_selection).decode()
        assert f"ReadyThread records: {notices} | Retained: {notices} |" in ready, ready
        ready_rows = re.findall(
            r"^\| (\d+) \| (\d+) \| \d+ \| (\d+|N/A) \| (?:\d+|N/A) "
            r"\| (\d+) \| 11780 \| [^\n]+ \| (ReadyThread|CSwitch Ready) \| E\d+ \| E\d+ \|$",
            ready, re.MULTILINE)
        assert len(ready_rows) == len(expected_ready) > 0, (ready, expected_ready)
        assert {row[-1] for row in ready_rows} == {"ReadyThread", "CSwitch Ready"}, ready
        for (first, last, wait, cpu, source), (ref_first, ref_last, ref_cpu, ref_wait, ref_source) in zip(
                ready_rows, expected_ready):
            assert source == ref_source, (source, ref_source)
            assert int(cpu) == ref_cpu and abs(int(first) - ref_first) <= 1000, ready
            assert abs(int(last) - ref_last) <= 1000, ready
            if ref_wait is None:
                assert wait == "N/A", ready
            else:
                assert abs(int(wait) - ref_wait) <= 2000, ready

        index = pathlib.Path(folder) / "schedule.etli"
        run(etl2md, "index", trace, "--out", index)
        with index.open("rb") as source:
            assert source.read(8) == b"ETL2MDI4"
        restored = run(etl2md, "query", trace, "--index", index, "--storage", "disk",
                       *selection).decode()
        assert restored == text, restored
        restored_ready = run(etl2md, "query", index, *ready_selection).decode()
        assert restored_ready == ready, restored_ready
        blocked_selection = ("--view", "scheduler.blocked", *selection[2:])
        blocked_page = run(etl2md, "query", trace, *blocked_selection).decode()
        restored_blocked = run(etl2md, "query", index, "--storage", "disk", *blocked_selection).decode()
        assert restored_blocked == blocked_page
        actual_blocked = [tuple(map(int, row)) for row in re.findall(
            r"^\| (\d+) \| (\d+) \| \d+ \| (\d+) \| 11780 \| [^\n]+ \| E\d+ \| E\d+ \|$",
            blocked_page, re.MULTILINE)]
        assert len(actual_blocked) == len(expected_blocked) > 0, (actual_blocked, expected_blocked)
        for (start, wake, cpu), (ref_start, ref_wake, ref_cpu) in zip(actual_blocked, expected_blocked):
            assert cpu == ref_cpu and abs(start - ref_start) <= 1000 and abs(wake - ref_wake) <= 1000
        finding = run(etl2md, "query", index, "--view", "findings",
                      "--rule", "scheduler.ready.p99.v1", "--threshold", "700000",
                      "--min-samples", "10", *selection[2:]).decode()
        match = re.search(r"^\| (\d+) \| \d+ \| \d+ \| (\d+) \| \d+ \| (E\d+) \| (E\d+) \|$",
                          finding, re.MULTILINE)
        assert match and int(match[1]) == len(expected_ready), finding
        durations = sorted(last - first for first, last, *_ in expected_ready)
        p99 = durations[(len(durations) * 99 + 99) // 100 - 1]
        assert abs(int(match[2]) - p99) <= 2000, finding
        evidence = rf"^\| \d+ \| \d+ \| {match[2]} \| .* \| {match[3]} \| {match[4]} \|$"
        assert re.search(evidence, ready, re.MULTILINE), (finding, ready)
        timeline_selection = ("--view", "timeline", "--metric", "scheduler.running.ns",
                              "--bucket", "100ms", *selection[2:])
        timeline = run(etl2md, "query", trace, *timeline_selection).decode()
        assert run(etl2md, "query", index, *timeline_selection).decode() == timeline
        buckets = re.findall(r"^\| (\d+) \| (\d+) \| (\d+) \| \d+ \| (\d+|N/A) \|",
                             timeline, flags=re.M)
        assert len(buckets) == 8 and "Has more: false" in timeline, timeline
        for first, last, count, total in buckets:
            bounds = [min(int(last), end) - max(int(first), start) for start, end, _ in expected]
            overlap = [duration for duration in bounds if duration > 0]
            assert int(count) == len(overlap), (count, overlap, timeline)
            if overlap:
                assert abs(int(total) - sum(overlap)) <= len(overlap) * 2000, timeline
            else:
                assert total == "N/A", timeline
        assert sum(int(total) for _, _, _, total in buckets if total != "N/A") == sum(
            end - start for start, end, _ in actual), timeline
        print(f"Matched {len(actual)} PowerPoint intervals and all {switches} CSwitch records with xperf.")
        print(f"Matched {len(ready_rows)} ready intervals and their evidence sources with xperf.")
        print(f"Matched {len(actual_blocked)} blocked intervals and their switch-out CPUs with xperf.")


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
