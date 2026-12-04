"""Validate USB and file evidence on the merged physical Hantek recording."""

import csv
from collections import defaultdict
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))
from token_budget import initialize, session
from triage_mcp import Replay, table


UCX = "Microsoft-Windows-USB-UCX/"
BULK = UCX + "UCX_URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER/win:"
SEGMENT = re.compile(r"physical_part(\d+)\.lsrec$")


def hex_field(cell):
    return int(re.search(r"0x[0-9a-fA-F]+", cell)[0], 16)


def reference(dump):
    flushes = defaultdict(dict)
    endpoints = {}
    dispatches = {}
    transfers = defaultdict(list)
    with dump.open(encoding="utf-8-sig", errors="replace", newline="") as source:
        for row in csv.reader(source, skipinitialspace=True):
            if len(row) < 3 or not row[1].isdigit():
                continue
            name = row[0].strip()
            if name == "FileIoFlush" or (name == "FileIoOpEnd" and row[-2] == "FileIoFlush"):
                if segment := SEGMENT.search(row[-1]):
                    flushes[int(segment[1])][name] = (int(row[1]), row[7], row[2])
            elif name.startswith(UCX + "UCX_ENDPOINT_RUNDOWN/"):
                endpoint = re.search(r"fid_bEndpointAddress : (0x[0-9a-fA-F]+)", row[12])
                if endpoint:
                    endpoints[hex_field(row[11])] = int(endpoint[1], 16)
            elif name.startswith(BULK):
                when = int(row[1])
                key = tuple(row[9:14])
                if name == BULK + "Start":
                    assert key not in dispatches, key
                    dispatches[key] = (when, row[2])
                elif name == BULK + "Stop":
                    start, submitter = dispatches.pop(key)
                    status = re.search(r"fid_URB_Hdr_Status : (0x[0-9a-fA-F]+)", row[14])
                    assert status is not None, row
                    transfers[(submitter, hex_field(key[2]))].append((when, when - start, int(status[1], 16)))
    assert set(flushes) == {1, 2, 3, 4}, flushes
    submitters = {entries["FileIoFlush"][2] for entries in flushes.values()}
    assert len(submitters) == 1, submitters
    submitter = submitters.pop()
    pipes = {pipe: rows for (process, pipe), rows in transfers.items() if process == submitter}
    assert {endpoints[pipe] for pipe in pipes} == {0x02, 0x81}, pipes.keys()
    assert len(pipes) == 2 and sum(map(len, pipes.values())) == 8776
    assert all(status == 0 for rows in pipes.values() for _, _, status in rows)
    return flushes, pipes, endpoints


def completion_gap(times, start, end):
    """Measure silence inside the window using only gaps bounded by completions."""
    covered = max(0, min(end, times[-1]) - max(start, times[0])) if times else 0
    longest, edges = 0, None
    for index, (left, right) in enumerate(zip(times, times[1:])):
        overlap = min(end, right) - max(start, left)
        if overlap > longest:
            longest, edges = overlap, index
    return covered, longest, edges


def check_boundary_gaps(replay, capture, segment, pipe, expected, windows):
    # Context includes completions before and after the three adjacent windows.
    start, end = windows["before"][0], windows["after"][1]
    lower, upper = max(0, start - 50_000_000), end + 50_000_000
    label = f"{segment}-{pipe}-gap-context"
    arguments = dict(capture=capture, view="usb.io", limit=100, sort="time_asc",
                     filter={"usb_provider": "ucx", "usb_pipe": str(pipe),
                             "from_ns": str(lower), "to_ns": str(upper)})
    rows, page_number = [], 1
    while True:
        page, info = replay.call("query", f"{label}-{page_number}", **arguments)
        rows.extend(table(page))
        if not info["has_more"]:
            break
        arguments["cursor"] = info["next_cursor"]
        page_number += 1
    times = [int(row["Completed (ns)"]) for row in rows]
    reference_times = [time * 1000 for time, _, _ in expected]
    reference_context = [time for time in reference_times if lower <= time < upper]
    assert len(times) == len(reference_context), (label, times, reference_context)
    assert all(abs(actual - ref) <= 1000 for actual, ref in zip(times, reference_context)), label
    results = {}
    for phase, (start, end) in windows.items():
        covered, longest, edges = completion_gap(times, start, end)
        ref_covered, ref_longest, _ = completion_gap(reference_times, start, end)
        assert abs(covered - ref_covered) <= 2000 and abs(longest - ref_longest) <= 2000, (label, phase)
        _, clipped = replay.call(
            "query", f"{label}-{phase}-clipped", capture=capture, view="timeline", include_rows=True,
            options={"metric": "usb.completion.overlap.ns", "bucket_ns": "100000000000"},
            filter=arguments["filter"] | {"from_ns": str(start), "to_ns": str(end)},
            metrics=["observed", "sum", "max"], sort=[{"field": "max", "order": "desc"}])
        measured = [min(end, right) - max(start, left) for left, right in zip(times, times[1:])
                    if max(start, left) < min(end, right)]
        clipped_row, = clipped["rows"]
        assert int(clipped_row["metrics"]["observed"]) == len(measured), clipped_row
        evidence = None
        if edges is not None:
            evidence = tuple(row["Completion evidence"] for row in rows[edges:edges + 2])
            assert clipped_row["metrics"]["sum"] == str(covered), clipped_row
            assert clipped_row["metrics"]["max"] == str(longest), clipped_row
            assert (clipped_row["previous_completion_evidence"], clipped_row["evidence"]) == evidence, clipped_row
            if phase == "during":
                for event in evidence:
                    md, _ = replay.call("inspect", f"{label}-{event}", capture=capture, id=event)
                    inspected, = table(md)
                    assert inspected["Event"] == event, md
        results[phase] = (covered, longest, evidence)
    start, end = windows["during"]
    _, info = replay.call("query", f"{label}-cadence", capture=capture, view="timeline", include_rows=True,
                          options={"metric": "usb.completion.interval.ns", "bucket_ns": "100000000000"},
                          filter=arguments["filter"] | {"from_ns": str(start), "to_ns": str(end)},
                          metrics=["count", "observed", "max"], sort=[{"field": "max", "order": "desc"}])
    native, = info["rows"]
    complete_gaps = [(right - left, index) for index, (left, right) in enumerate(zip(times, times[1:]))
                     if start <= right < end]
    reference_gaps = [right - left for left, right in zip(reference_times, reference_times[1:])
                      if start <= right < end]
    assert int(native["metrics"]["observed"]) == len(complete_gaps) == len(reference_gaps), native
    if complete_gaps:
        longest, edges = max(complete_gaps, key=lambda gap: gap[0])
        pair = [row["Completion evidence"] for row in rows[edges:edges + 2]]
        assert abs(longest - max(reference_gaps)) <= 1000, (label, longest, reference_gaps)
        assert native["metrics"]["max"] == str(longest), native
        assert [native["previous_completion_evidence"], native["evidence"]] == pair, native
        results["whole_gap_during"] = (len(complete_gaps), longest, tuple(pair))
    return results


def check_windows(replay, capture, source):
    flushes, pipes, endpoints = source
    md, _ = replay.call("query", "all-usb", capture=capture, view="usb.io", group_by=["pipe"],
                        metrics=["count", "known_durations", "failures"], limit=4)
    coverage = sorted((int(row["Records"]), int(row["Known durations"]), int(row["Failures"]))
                      for row in table(md))
    assert coverage == sorted((len(rows), len(rows), 0) for rows in pipes.values()), md

    md, peak = replay.call("query", "usb-latency-peak", capture=capture, view="findings",
                           options={"rule": "usb.transfer.latency.v1"}, limit=1)
    usb = table(md)[0]
    last = int(usb["Completed (ns)"])
    first = last - int(usb["Elapsed (ns)"])
    ref_end, ref_duration, _ = max((row for rows in pipes.values() for row in rows),
                                   key=lambda row: row[1])
    assert abs(last - ref_end * 1000) <= 1000 and abs(first - (ref_end - ref_duration) * 1000) <= 1000
    overlap = {}
    for view, anchor in (("file.io", "Start (ns)"), ("disk.io", "Completed (ns)"),
                         ("scheduler.ready", "Switch in (ns)")):
        [action] = [step["arguments"] for step in peak["followups"]
                    if step["arguments"].get("view") == view]
        assert action["filter"] == {"from_ns": str(first), "to_ns": str(last)}, action
        page, info = replay.follow(peak, f"usb-overlap-{view}", view=view)
        rows = table(page)
        assert 0 < len(rows) <= 3 and all(first <= int(row[anchor]) < last for row in rows), page
        overlap[view] = (info["matched_count"], rows)

    md, _ = replay.call("query", "flushes", capture=capture, view="file.io",
                        filter={"path": "physical_part", "operation": "sync"}, limit=8)
    report = {}
    for entry in table(md):
        segment = int(SEGMENT.search(entry["Path"])[1])
        assert segment not in report, entry
        start, end = int(entry["Start (ns)"]), int(entry["End (ns)"])
        ref_start, request_irp, _ = flushes[segment]["FileIoFlush"]
        ref_end, completion_irp, _ = flushes[segment]["FileIoOpEnd"]
        assert request_irp == completion_irp and entry["NTSTATUS"] == "0x0", entry
        assert abs(start - ref_start * 1000) <= 1000 and abs(end - ref_end * 1000) <= 1000, entry
        width = end - start
        windows = {"before": (start - width, start), "during": (start, end), "after": (end, end + width)}
        summaries = {}
        boundary_gaps = {}
        for pipe, expected in pipes.items():
            endpoint = f"0x{endpoints[pipe]:02x}"
            boundary_gaps[endpoint] = check_boundary_gaps(replay, capture, segment, pipe, expected, windows)
            for phase, (lower, upper) in windows.items():
                label = f"{segment}-{endpoint}-{phase}"
                page, info = replay.call("query", label, capture=capture, view="usb.io", limit=100,
                                         filter={"usb_provider": "ucx", "usb_pipe": str(pipe),
                                                 "from_ns": str(lower), "to_ns": str(upper)}, sort="time_asc")
                assert not info["has_more"], page
                rows = table(page)
                window = [(t, duration) for t, duration, _ in expected if lower <= t * 1000 < upper]
                assert len(rows) == len(window), (label, rows, window)
                for row, (when, duration) in zip(rows, window):
                    assert row["USBD status"] == "0x0" and row["NTSTATUS"] == "0x0", row
                    assert abs(int(row["Completed (ns)"]) - when * 1000) <= 1000, row
                    assert abs(int(row["Elapsed (ns)"]) - duration * 1000) <= 1000, row
                intervals = [int(b["Completed (ns)"]) - int(a["Completed (ns)"])
                             for a, b in zip(rows, rows[1:])]
                summaries[(endpoint, phase)] = (len(rows), max(intervals, default=None))
                if phase == "during" and intervals:
                    at = intervals.index(max(intervals))
                    for row in rows[at:at + 2]:
                        evidence = row["Completion evidence"]
                        page, _ = replay.call("inspect", f"{label}-{evidence}", capture=capture, id=evidence)
                        inspected, = table(page)
                        assert inspected["Event"] == evidence, page
        _, detail = replay.call("query", f"{segment}-flush-detail", capture=capture, view="file.io", limit=1,
                                filter={"path_exact": entry["Path"], "operation": "sync"})
        cadence_actions = [step for step in detail["followups"]
                           if step["arguments"].get("options", {}).get("metric") == "usb.completion.overlap.ns"]
        if segment == 4:
            assert not cadence_actions, cadence_actions
        else:
            [action] = cadence_actions
            assert action["arguments"]["filter"] == {"from_ns": str(start - width), "to_ns": str(end + width)}, action
            assert action["arguments"]["options"]["bucket_alignment"] == "selection", action
            _, cadence = replay.call(action["tool"], f"{segment}-flush-cadence", **action["arguments"])
            expected = {(lower, upper, *phases[phase]) for phases in boundary_gaps.values()
                        for phase, (lower, upper) in windows.items()}
            ranked = cadence["rows"]
            assert len(ranked) == len(expected) and not cadence["has_more"], ranked
            assert {(int(row["from_ns"]), int(row["to_ns"]), int(row["metrics"]["sum"]), int(row["metrics"]["max"]),
                     (row["previous_completion_evidence"], row["evidence"])) for row in ranked} == expected, ranked
            assert [int(row["from_ns"]) for row in ranked] == sorted(int(row["from_ns"]) for row in ranked), ranked
            ids = [step["arguments"]["id"] for step in cadence["followups"] if step["tool"] == "inspect"]
            assert ids == [ranked[0]["previous_completion_evidence"], ranked[0]["evidence"]], ids
        report[segment] = (entry, summaries, boundary_gaps)
    assert set(report) == set(flushes), report
    assert all(report[i][1][("0x81", "during")][0] > 1 for i in (1, 2, 3)), report
    assert report[4][1][("0x81", "during")][0] == 0, report
    return overlap, report


def check_switch_in_stack(replay, capture, xperf, trace, entry, work):
    blocked_page, blocked = replay.call(
        "query", "flush-blocked", capture=capture, view="scheduler.blocked", sort="duration_desc", limit=1,
        filter={"thread": entry["Thread"], "from_ns": entry["Start (ns)"], "to_ns": entry["End (ns)"]})
    ready = blocked["resumption"]
    [blocked_row] = table(blocked_page)
    assert ready["ready_ns"] == "37300", ready
    [action] = [step["arguments"] for step in blocked["followups"] if step["arguments"].get("request_stack")]
    assert action["id"] == ready["switch_in"], action
    _, inspected = replay.call("inspect", "flush-switch-in-event", capture=capture, id=action["id"], include_event=True)
    time_us = int(inspected["event"]["time_ns"]) // 1000
    dump = work / "switch-in.csv"
    # xperf applies -range to the StackWalk event header, then prints its target timestamp.
    subprocess.run([xperf, "-i", trace, "-o", dump, "-a", "dumper", "-range", str(time_us - 5000), str(time_us + 5000),
                    "-provider", "{def2fe46-7bd6-4b80-bd94-f57fe20d0ce3}"], check=True, timeout=45)
    with dump.open(encoding="utf-8-sig", errors="replace", newline="") as stream:
        frames = [int(row[4], 16) for row in csv.reader(stream, skipinitialspace=True)
                  if len(row) > 4 and row[0] == "Stack" and row[2] == blocked_row["TID"]
                  and abs(int(row[1]) - time_us) <= 1]
    page, stack = replay.call("inspect", "flush-switch-in-stack", **(action | {"max_depth": 64, "limit": 64}))
    assert stack["switch_in"] == action["id"]
    assert len(frames) == stack["frames"] == 76 and stack["returned_frames"] == 64, (len(frames), stack, time_us)
    actual = [int(row["Address"], 16) for row in table(page)]
    assert actual == frames[:64], (actual, frames)
    assert "Additional frames omitted." in page and "disk.sys" in page.lower(), page


def main(exe, xperf, trace):
    with tempfile.TemporaryDirectory(prefix="etl2md-hantek-rotation-") as work:
        work = Path(work)
        dump, index = work / "merged.csv", work / "merged.etli"
        subprocess.run([xperf, "-i", trace, "-o", dump, "-a", "dumper", "-provider",
                        "{36da592d-e43a-4e28-af6f-4bc57c5a11e8}",
                        "{90cbdc39-4a3e-11d1-84f4-0000f80464e3}", "-add_fieldnames"],
                       check=True, timeout=45)
        source = reference(dump)
        subprocess.run([exe, "index", trace, "--out", index, "--storage", "disk"], check=True, timeout=45)
        reports = []
        for capture_source in (trace, index):
            output = work / capture_source.suffix[1:]
            output.mkdir()
            command = [exe, "mcp", "--stdio", "--input-root", capture_source.parent, "--output-root", output]
            with session(command) as send:
                initialize(send)
                send("notifications/initialized", {}, True)
                replay = Replay(send, output, encoding=None)
                md, _ = replay.call("open_capture", "open", path=capture_source.name, storage="disk")
                capture = re.search(r"^Capture: (C\d+)$", md, re.M)[1]
                overlap, report = check_windows(replay, capture, source)
                if capture_source == trace:
                    check_switch_in_stack(replay, capture, xperf, trace, report[1][0], work)
                reports.append((overlap, report))
                replay.call("close_capture", "close", capture=capture)
        raw, indexed = reports
        assert raw == indexed, "USB or flush results changed after reopening the index"
        for view, (matched, rows) in raw[0].items():
            print(f"USB peak overlap in {view}: matched={matched}, highest={rows[0]}")
        for segment, (_, _, boundary_gaps) in raw[1].items():
            for endpoint, phases in boundary_gaps.items():
                print(f"Segment {segment}, endpoint {endpoint} (covered ns, maximum gap ns, event pair): {phases}")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
