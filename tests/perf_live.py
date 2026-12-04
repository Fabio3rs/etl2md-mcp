"""Collect bounded Linux perf traces and compare etl2md with perf script."""

from collections import Counter, defaultdict
from contextlib import contextmanager
from itertools import accumulate
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))
from token_budget import initialize, session, verify_artifact


UNAVAILABLE = re.compile(
    r"no permission to enable|access to performance monitoring.*limited|"
    r"perf_event_open.*(?:operation not permitted|permission denied|not implemented|not supported)|"
    r"unknown tracepoint|tracepoint (?:not found|is not available)|"
    r"unable to find (?:debugfs|tracefs)|no permissions? to read /sys/kernel/",
    re.IGNORECASE)


def command(*args):
    run = subprocess.run(args, text=True, capture_output=True, timeout=25,
                         env={**os.environ, "LC_ALL": "C"})
    if run.returncode:
        raise RuntimeError(f"{args}\n{run.stdout}\n{run.stderr}")
    return run.stdout


def capture(perf, trace, options, *workload):
    try:
        return command(perf, "record", "-q", "--no-buildid-cache", *options, "-o", trace,
                       "--", *workload)
    except RuntimeError as error:
        if UNAVAILABLE.search(str(error)):
            print(error)
            raise SystemExit(77) from None
        raise


def rows(markdown):
    return [[cell.strip() for cell in row.strip("|").split("|")]
            for row in markdown.splitlines() if re.match(r"^\| (?:E)?\d+ \|", row)]


def query_rows(exe, trace, view, *args):
    cursor = ()
    for _ in range(100):
        page = command(exe, "query", trace, "--view", view, "--limit", "128",
                       "--max-bytes", "32768", *args, *cursor)
        yield from rows(page)
        more = re.search(r"^Next cursor: (.+)$", page, re.MULTILINE)
        if not more:
            return
        cursor = "--cursor", more[1]
    raise AssertionError("real trace exceeded the expected pagination bound")


def clock_origin(exe, trace):
    catalog = command(exe, "describe", trace, "--view", "events")
    return int(re.search(r"^Clock origin \(source ns\): (\d+)$", catalog, re.MULTILINE)[1])


def time_ns(stamp):
    return int(stamp.replace(".", ""))  # perf script --ns prints exactly nine decimals.


def check_cpu(perf, exe, trace):
    script = command(perf, "script", "--ns", "-F", "tid,time,period,ip", "-i", trace)
    if not script.strip():
        # Some perf builds succeed after recording an empty file when
        # perf_event_open is unavailable. Confirm this independently.
        probe = subprocess.run([perf, "stat", "-x,", "-e", "cpu-clock:u", "--", "true"],
                               text=True, capture_output=True, timeout=10,
                               env={**os.environ, "LC_ALL": "C"})
        if UNAVAILABLE.search(probe.stderr) or "<not supported>" in probe.stderr:
            print("No CPU samples recorded and perf stat reports cpu-clock:u unavailable")
            print(probe.stderr.strip())
            raise SystemExit(77)
        raise AssertionError("perf recorded no CPU samples with cpu-clock:u available")
    counts, periods, samples = Counter(), Counter(), {}
    for section in re.split(r"\n\s*\n", script.strip()):
        header, *chain = section.splitlines()
        tid, time, period = header.split()
        frames = [int(line, 16) for line in chain]
        key = int(tid), frames[0]
        counts[key] += 1
        periods[key] += int(period)
        samples[(int(tid), time_ns(time.removesuffix(":")), frames[0])] = frames
    assert counts, script
    results = list(query_rows(exe, trace, "cpu.hotspots", "--sort", "period_desc"))
    keys = [(int(row[0]), int(row[1], 16)) for row in results]
    assert len(keys) == len(set(keys))
    assert dict(zip(keys, (int(row[2]) for row in results))) == counts
    assert dict(zip(keys, (int(row[3]) for row in results))) == periods
    assert [periods[key] for key in keys] == sorted(periods.values(), reverse=True)
    evidence, stack = results[0][4:6]
    [event] = rows(command(exe, "inspect", trace, "--id", evidence))
    assert event[10] == stack and event[12].startswith("T") and event[14].startswith("M")
    origin = clock_origin(exe, trace)
    recorded = samples[(int(event[5]), int(event[1]) + origin, int(event[8], 16))]
    observed = [int(row[1], 16) for row in rows(command(exe, "inspect", trace, "--id", stack))]
    assert len(recorded) > 1 and observed == recorded
    print(f"Verified {sum(counts.values())} CPU samples, periods, ranking and one callchain")
    times = [time - origin for (_, time, _) in samples]
    assert len(times) == sum(counts.values())
    return lambda start, end: sum(start <= time < end for time in times)


def check_scheduler(perf, exe, trace):
    script = command(perf, "script", "--ns", "-F", "cpu,time,event,trace", "-i", trace)
    origin = clock_origin(exe, trace)
    starts, expected = {}, []
    for line in script.splitlines():
        cpu, time, previous, incoming = re.fullmatch(
            r"\[(\d+)\]\s+(\d+\.\d+):\s+sched:sched_switch:.*?prev_pid=(\d+).*?next_pid=(\d+).*", line).groups()
        tick, cpu = time_ns(time) - origin, int(cpu)
        if cpu in starts:
            start, thread = starts[cpu]
            if thread == int(previous) and start < tick:
                expected.append((start, tick, tick - start, cpu, thread))
        starts[cpu] = tick, int(incoming)
    observed = [tuple(map(int, row[:5])) for row in query_rows(exe, trace, "scheduler.running")]
    assert expected and sorted(observed) == sorted(expected)
    print(f"Verified {len(expected)} bounded scheduler intervals")
    return lambda start, end: sum(max(0, min(end, finish) - max(start, begin))
                                  for begin, finish, *_ in expected)


def check_file_io(perf, exe, trace):
    script = command(perf, "script", "--ns", "-F", "pid,tid,cpu,time,event,trace", "-i", trace)
    origin = clock_origin(exe, trace)
    starts, expected = {}, []
    for line in script.splitlines():
        pid, tid, cpu, time, direction, syscall, data = re.fullmatch(
            r"\s*(\d+)/(\d+)\s+\[(\d+)\]\s+(\d+\.\d+):\s+syscalls:sys_(enter|exit)_(writev?):\s+(.*)", line).groups()
        key, tick = (int(pid), int(tid)), time_ns(time) - origin
        if direction == "enter":
            fd = int(re.search(r"fd: (0x[0-9a-f]+)", data)[1], 16)
            count = int(re.search(r"count: (0x[0-9a-f]+)", data)[1], 16) if syscall == "write" else None
            assert key not in starts
            starts[key] = syscall, tick, fd, count, int(cpu)
        else:
            family, start, fd, count, cpu = starts.pop(key)
            assert syscall == family
            expected.append((start, count, int(data, 16), tick, tick - start, 0, cpu, key[1], key[0], fd))
    assert not starts and sum(row[2] == 65536 for row in expected) == 16
    observed = [tuple(None if row[i] == "N/A" else int(row[i]) for i in (0, 2, 3, 4, 5, 6, 7, 8, 9, 12))
                for row in query_rows(exe, trace, "file.io")]
    assert sorted(observed) == sorted(expected)
    print(f"Verified {len(expected)} syscall pairs with counts, descriptors and durations")
    return lambda start, end: sum(returned for time, _, returned, *_ in expected if start <= time < end)


def check_disk_io(perf, exe, trace):
    script = command(perf, "script", "--ns", "-F", "cpu,time,event,trace", "-i", trace)
    origin = clock_origin(exe, trace)
    expected = Counter()
    writes = []
    for line in script.splitlines():
        if "block:block_rq_complete:" not in line:
            continue
        completion = re.fullmatch(
            r"\s*\[(\d+)\]\s+(\d+\.\d+):\s+block:block_rq_complete:\s+"
            r"(\d+),(\d+)\s+(\S+)\s+(?:\([^)]*\)\s+)?\d+\s+\+\s+(\d+)\b.*?\[(-?\d+)\]", line
        )
        assert completion is not None, line
        cpu, stamp, major, minor, flags, sectors, error = completion.groups()
        tick = time_ns(stamp) - origin
        if len(flags) > 1 and flags[0] == "F" and flags[1] in "WRFDZN":
            flags = flags[1:]
        operation = re.match(r"R|W(?!Z)|F", flags)
        if operation is None:
            continue
        kind = {"R": "Read", "W": "Write", "F": "Flush"}[operation[0]]
        transferred = kind != "Flush" and int(error) == 0
        size = str(int(sectors) * 512) if transferred else "N/A"
        expected[tick, kind, f"{major}:{minor}", size, int(error), int(cpu)] += 1
        if kind == "Write" and transferred:
            writes.append((tick, int(size)))
    if not any(size for _, size in writes):
        print("No positive block write completions observed on the temporary filesystem")
        raise SystemExit(77)
    observed = Counter((int(tick), kind, device, size, int(error), int(cpu))
                       for tick, kind, device, size, error, _, cpu, _
                       in query_rows(exe, trace, "disk.io"))
    assert observed == expected, (observed - expected, expected - observed)
    print(f"Verified {sum(expected.values())} block completions and {sum(size for _, size in writes)} write bytes")
    return lambda start, end: sum(size for tick, size in writes if start <= tick < end)


@contextmanager
def live_session(exe, root):
    output = root / "reports"
    output.mkdir()
    calls = sent = received = elapsed_ns = 0

    with session([exe, "mcp", "--stdio", "--input-root", root, "--output-root", output]) as send:
        initialize(send)
        send("notifications/initialized", {}, notification=True)

        def tool(name, **args):
            nonlocal calls, sent, received, elapsed_ns
            result, duration, request_bytes, response_bytes = send(
                "tools/call", dict(name=name, arguments=args))
            calls += 1
            sent += request_bytes
            received += response_bytes
            elapsed_ns += duration
            assert not result.get("isError"), (name, args, result)
            markdown = result["content"][0]["text"]
            if name in {"describe", "query", "inspect", "compare"}:
                assert verify_artifact(output, markdown)
            if "max_bytes" in args:
                assert len(markdown.encode()) <= args["max_bytes"]
            return result.get("structuredContent", {}), markdown

        yield tool

    print(f"Verified MCP results in {calls} tool calls ({sent} bytes sent, "
          f"{received} bytes received, {elapsed_ns / 1e6:.1f} ms round trip total)")


def check_mcp(exe, trace, index, scenario, window_total):
    view, sort, metric, evidence_columns = {
        "cpu": ("cpu.hotspots", "period_desc", "cpu.samples", (4,)),
        "scheduler": ("scheduler.running", "native", "scheduler.running.ns", (8, 9)),
        "file_io": ("file.io", "duration_desc", "file.write.bytes", (13, 14)),
        "disk_io": ("disk.io", "bytes_desc", "disk.write.bytes", (7,)),
    }[scenario]
    expected = list(query_rows(exe, trace, view, "--sort", sort))
    assert expected == list(query_rows(exe, index, view, "--sort", sort))
    with live_session(exe, trace.parent) as tool:
        handles = []
        for path, storage in ((trace, "memory"), (index, "disk")):
            opened, _ = tool("open_capture", path=path.name, storage=storage)
            assert opened["input_mode"] == ("raw" if path == trace else "standalone_index")
            handle = opened["capture"]
            handles.append(handle)
            catalog, _ = tool("describe", capture=handle, view=view)
            assert catalog["source"] == "perf" and catalog["available"] and sort in catalog["sort"]
            if scenario == "cpu":
                [attribute] = [event for event in catalog["perf_events"] if event["cpu_samples"]]
                assert attribute["sampled_period_unit"] == "ns"
            args = dict(capture=handle, view=view, sort=sort, limit=3, max_bytes=4096)
            first, markdown = tool("query", **args)
            assert first["matched_count"] == len(expected)
            assert rows(markdown) == expected[:first["returned_count"]]
            if first["has_more"]:
                second, markdown = tool("query", **args, cursor=first["next_cursor"])
                start = first["returned_count"]
                assert second["matched_count"] == len(expected)
                assert rows(markdown) == expected[start:start + second["returned_count"]]
            inspect_steps = [step for step in first["followups"] if step["tool"] == "inspect"]
            assert [step["arguments"]["id"] for step in inspect_steps] == [expected[0][i] for i in evidence_columns]
            for step in inspect_steps:
                assert step["arguments"]["capture"] == handle
                details, _ = tool(step["tool"], **step["arguments"], include_event=True, max_bytes=4096)
                event = details["event"]
                [reference] = rows(command(exe, "inspect", trace, "--id", event["id"]))
                assert event["id"] == step["arguments"]["id"] == reference[0]
                assert int(event["time_ns"]) == int(reference[1])
                if scenario == "cpu":
                    assert int(event["sample"]["instruction_pointer"]) == int(expected[0][1], 16)
                    assert event["stack"] == expected[0][5]

        baseline, candidate = handles
        timeline, markdown = tool("query", capture=baseline, view="timeline", limit=1, max_bytes=4096,
                                  sort=[dict(field="sum", order="desc")],
                                  options=dict(metric=metric, bucket_ns="250000000"))
        [peak] = rows(markdown)
        cli_peak = next(query_rows(exe, trace, "timeline", "--sort", "sum:desc",
                                    "--metric", metric, "--bucket-ns", "250000000"))
        assert peak == cli_peak and int(peak[4]) == window_total(int(peak[0]), int(peak[1])) > 0
        [refine] = [step["arguments"] for step in timeline["followups"] if step["tool"] == "query"]
        assert refine["filter"] == dict(from_ns=peak[0], to_ns=peak[1])
        _, markdown = tool("query", **refine)
        [detail] = rows(markdown)
        assert int(peak[0]) <= int(detail[0]) < int(detail[1]) <= int(peak[1])
        assert int(detail[4]) == window_total(int(detail[0]), int(detail[1])) > 0

        _, markdown = tool("compare", baseline=baseline, candidate=candidate, view="overview")
        comparison = command(exe, "compare", trace, index, "--view", "overview")
        assert re.sub(r"^Artifact: .+\n", "", markdown, flags=re.MULTILINE) == comparison
        for handle in handles:
            tool("close_capture", capture=handle)


def check_memory(perf, exe, trace, pid):
    script = command(perf, "script", "--ns", "-F", "pid,time,event,trace", "-i", trace)
    origin = clock_origin(exe, trace)
    series = defaultdict(list)
    for line in script.splitlines():
        recorded_pid, stamp, mm_id, current, member, size = re.fullmatch(
            r"\s*(\d+)\s+(\d+\.\d+):\s+kmem:rss_stat:\s+"
            r"mm_id=(\d+) curr=(\d+) type=(\S+) size=(-?\d+)B", line
        ).groups()
        if (int(recorded_pid) == pid and current == "1" and member == "MM_ANONPAGES"
                and int(mm_id) > 0 and int(size) >= 0):
            series[int(mm_id)].append((time_ns(stamp) - origin, int(size)))

    assert series, ("No anonymous RSS observations for", pid)
    mm_id, observations = max(series.items(), key=lambda item: max(size for _, size in item[1]))
    ticks, sizes = zip(*observations)
    deltas = [size - low for size, low in zip(sizes, accumulate(sizes, min))]
    growth = max(deltas)
    peak = deltas.index(growth)
    low = sizes.index(sizes[peak] - growth)
    assert len(sizes) >= 10 and growth >= 16 * 1024 * 1024
    ordered = sorted(sizes)
    metrics = {f"p{p}": str(ordered[(len(ordered) * p + 99) // 100 - 1])
               for p in (1, 25, 50, 75, 95, 99)}
    metrics.update(observed=str(len(sizes)), max=str(ordered[-1]))

    metric = "memory.rss.anon.bytes"
    groups = ["process", "property:mm_id"]
    bucket = "1000000000000"
    rule = "memory.rss.anon.growth.v1"
    timeline_args = ("--view", "timeline", "--metric", metric, "--pid", str(pid),
                     "--where", f"mm_id:eq:{mm_id}", "--group-by", ",".join(groups),
                     "--bucket-ns", bucket, "--metrics", ",".join(metrics))
    finding_scope = ("--view", "findings", "--rule", rule, "--pid", str(pid))
    cli_timeline = command(exe, "query", trace, *timeline_args)
    cli_starter = command(exe, "describe", trace, *finding_scope)
    cli_findings = command(exe, "query", trace, *finding_scope, "--limit", "5")
    index = trace.with_suffix(".etli")
    command(exe, "index", trace, "--out", index)
    with live_session(exe, trace.parent) as tool:
        for path, storage in ((trace, "memory"), (index, "disk")):
            opened, _ = tool("open_capture", path=path.name, storage=storage)
            handle = opened["capture"]
            catalog, _ = tool("describe", capture=handle, view="timeline")
            assert catalog["timeline_required_group_by"][metric] == groups
            timeline, markdown = tool(
                "query", capture=handle, view="timeline", include_rows=True, group_by=groups,
                filter={"pid": pid, "where": [{"field": "mm_id", "op": "eq", "value": mm_id}]},
                options={"metric": metric, "bucket_ns": bucket}, metrics=list(metrics))
            [row] = timeline["rows"]
            assert row["metrics"] == metrics, (row, metrics)
            assert re.sub(r"^Artifact: .+\n", "", markdown, flags=re.M) == cli_timeline, (markdown, cli_timeline)

            starter, description = tool("describe", capture=handle, view="findings", rule=rule, pid=pid)
            assert re.sub(r"^Artifact: .+\n", "", description, flags=re.M) == cli_starter
            [action] = starter["followups"]
            assert action["arguments"]["filter"] == {"pid": pid}
            findings, markdown = tool(action["tool"], **action["arguments"])
            assert re.sub(r"^Artifact: .+\n", "", markdown, flags=re.M) == cli_findings, (markdown, cli_findings)
            result = findings["rss_growth"]
            expected = {"mm_id": mm_id, "observations": str(len(sizes)),
                        "growth_bytes": str(growth), "low_bytes": str(sizes[low]),
                        "peak_bytes": str(sizes[peak]), "from_ns": str(ticks[low]),
                        "peak_ns": str(ticks[peak])}
            assert {field: result[field] for field in expected} == expected, result
            detail, first, last = findings["followups"]
            assert detail["arguments"]["filter"]["pid"] == pid
            assert detail["arguments"]["filter"]["where"] == [
                {"field": "mm_id", "op": "eq", "value": mm_id}]
            tool(detail["tool"], **detail["arguments"])
            for action, field, position in ((first, "low_evidence", low), (last, "evidence", peak)):
                info, _ = tool(action["tool"], **action["arguments"], include_event=True)
                event = info["event"]
                assert event["id"] == result[field] and int(event["time_ns"]) == ticks[position]
                assert event["process"] == result["process"] and event["perf_event"] == result["perf_event"]
            tool("close_capture", capture=handle)
    print(f"Verified {len(sizes)} RSS updates, six percentiles and {growth} bytes of growth")


def main(scenario, perf, exe, workload):
    cpu = min(os.sched_getaffinity(0))
    options = {
        "cpu": ("-e", "cpu-clock:u", "-F", "499", "--sample-cpu", "--call-graph", "fp"),
        "scheduler": ("-a", "-C", str(cpu), "-e", "sched:sched_switch"),
        "file_io": ("-e", "syscalls:sys_enter_write", "-e", "syscalls:sys_exit_write",
                    "-e", "syscalls:sys_enter_writev", "-e", "syscalls:sys_exit_writev"),
        "disk_io": ("-a", "-e", "block:block_rq_complete"),
    }
    checks = {"cpu": check_cpu, "scheduler": check_scheduler,
              "file_io": check_file_io, "disk_io": check_disk_io}
    if scenario == "scheduler":
        # Keep the workload and recording on the same allowed CPU.
        os.sched_setaffinity(0, {cpu})
    with tempfile.TemporaryDirectory(prefix="etl2md-perf-live-") as directory:
        trace = Path(directory) / "run.perf.data"
        output = Path(directory) / "workload.bin"
        if scenario == "memory":
            pid = int(capture(perf, trace, ("-e", "kmem:rss_stat"), workload, "--grow-rss"))
            check_memory(perf, exe, trace, pid)
            return
        task = (workload, output)
        if scenario == "disk_io":
            # Force writeback of the test file without flushing unrelated files.
            task = (sys.executable, "-c",
                    "import os, subprocess, sys; subprocess.run(sys.argv[1:], check=True)\n"
                    "with open(sys.argv[2], 'rb+') as output: os.fdatasync(output.fileno())",
                    *task)
        capture(perf, trace, options[scenario], *task)
        assert output.stat().st_size == 16 * 65536
        window_total = checks[scenario](perf, exe, trace)
        index = trace.with_suffix(".etli")
        command(exe, "index", trace, "--out", index)
        check_mcp(exe, trace, index, scenario, window_total)


if __name__ == "__main__":
    main(*sys.argv[1:])
