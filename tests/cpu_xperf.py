import collections
import csv
import json
import pathlib
import re
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=60).stdout


def main(etl2md, xperf, trace):
    with tempfile.TemporaryDirectory(prefix="etl2md-xperf-") as temporary:
        output = pathlib.Path(temporary) / "samples.csv"
        run(xperf, "-i", trace, "-o", output, "-a", "dumper", "-provider",
            "{ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}")
        with output.open(encoding="utf-8-sig", errors="replace", newline="") as source:
            samples_csv = list(csv.reader(source, skipinitialspace=True))
        run(xperf, "-i", trace, "-o", output, "-a", "dumper", "-provider",
            "{3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}",
            "{3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c}")
        with output.open(encoding="utf-8-sig", errors="replace", newline="") as source:
            rows = list(csv.reader(source, skipinitialspace=True))
    samples = [fields for fields in samples_csv if len(fields) >= 5
               and fields[0] == "SampledProfile" and fields[4].startswith("0x")]
    counts = collections.Counter((int(fields[3]), int(fields[4], 16)) for fields in samples)
    assert counts, "xperf returned no CPU samples"

    def compare(selection, *filters):
        limit = 50
        text = run(etl2md, "query", trace, "--view", "cpu.hotspots", "--limit", str(limit),
                   *filters).decode()
        rows = re.findall(r"^\| (\d+) \| (0x[0-9a-f]+) \| (\d+) \| E\d+ \| (?:S\d+|N/A) \|$",
                          text, re.MULTILINE)
        actual = [(int(thread), int(address, 16), int(count))
                  for thread, address, count in rows]
        expected = sorted(((thread, address, count)
                           for (thread, address), count in selection.items()),
                          key=lambda item: (-item[2], item[0], item[1]))[:limit]
        assert actual == expected, (actual, expected)
        assert f"Selected decoded CPU samples: {sum(selection.values())}\n" in text, text

    compare(counts)
    ((peak_tid, peak_ip), peak) = min(counts.items(), key=lambda item: (-item[1], *item[0]))
    total = sum(counts.values())
    finding = run(etl2md, "query", trace, "--view", "findings",
                  "--rule", "cpu.hotspot.share.v1", "--threshold", "1",
                  "--min-samples", "1").decode()
    assert f"Peak sampled group: {peak} of {total} timed samples" in finding, finding
    if peak * 10_000 >= total:
        assert re.search(rf"^\| {peak_tid} \| {peak_ip:#x} \| {peak} \| E\d+ \|",
                         finding, re.MULTILINE), finding
    else:
        assert "Matched: 0" in finding, finding
    (thread, _), _ = counts.most_common(1)[0]
    compare({key: count for key, count in counts.items() if key[0] == thread},
            "--sample-tid", str(thread))
    print(f"Matched xperf totals and top 50 rankings for {sum(counts.values())} samples.")

    # The pinned PerfView capture has independent process/thread rundown
    # records for its workload. Keep other supplied CPU captures compatible.
    names = [row for row in rows if len(row) > 3 and row[0] == "P-DCStart"
             and row[2] == "SimpleAllocator.exe (106800)"]
    if names:
        thread_starts = [row for row in rows if len(row) > 3 and row[0] == "T-DCStart"
                         and row[2] == names[0][2] and row[3].strip() == "45728"]
        thread_stops = [row for row in rows if len(row) > 3 and row[0] == "T-DCEnd"
                        and row[2] == names[0][2] and row[3].strip() == "45728"]
        assert thread_starts and thread_stops
        process_page = run(etl2md, "query", trace, "--view", "processes",
                           "--pid", "106800").decode()
        process = re.search(r"^\| (P\d+) \| 106800 \| SimpleAllocator\.exe \| (\d+)"
                            r" \| rundown-start \|", process_page, re.MULTILINE)
        assert process and abs(int(process[2]) - int(names[0][1]) * 1000) <= 1000, process_page
        thread_page = run(etl2md, "query", trace, "--view", "threads", "--tid", "45728",
                          "--process", process[1]).decode()
        identity = re.search(rf"^\| (T\d+) \| 45728 \| 106800 \| {process[1]} \| (\d+)"
                             r" \| rundown-start \|", thread_page, re.MULTILINE)
        assert identity and abs(int(identity[2]) - int(thread_starts[0][1]) * 1000) <= 1000, thread_page

        start, stop = int(thread_starts[0][1]), int(thread_stops[-1][1])
        workload = sorted((int(row[1]), int(row[4], 16)) for row in samples
                          if row[2] == names[0][2] and row[3].strip() == "45728"
                          and start < int(row[1]) < stop)
        first, last = len(workload) // 8, 7 * len(workload) // 8
        low = (workload[first - 1][0] + workload[first][0]) // 2
        high = (workload[last - 1][0] + workload[last][0]) // 2
        selected = collections.Counter((45728, ip) for timestamp, ip in workload
                                       if low <= timestamp < high)
        compare(selected, "--process", process[1], "--thread", identity[1],
                "--from-ns", str(low * 1000), "--to-ns", str(high * 1000))
        print(f"Matched xperf rundown and {sum(selected.values())} scoped CPU samples.")

        # The first workload sample has one inline StackWalk. The xperf dumper
        # prints its target timestamp and all frames in payload order.
        sample_args = ("--sample-tid", "45728", "--from-ns", "22588000", "--to-ns", "22590000")
        events = run(etl2md, "query", trace, "--view", "events", *sample_args).decode()
        evidence = re.search(r"^\| (E\d+) \| 22589000 .*? \| 45728 \| (0x[0-9a-f]+) "
                             r"\| (S\d+) \|", events, re.MULTILINE)
        assert evidence, events
        with tempfile.TemporaryDirectory(prefix="etl2md-xperf-stack-") as temporary:
            output = pathlib.Path(temporary) / "stacks.csv"
            run(xperf, "-i", trace, "-o", output, "-a", "dumper", "-provider",
                "{def2fe46-7bd6-4b80-bd94-f57fe20d0ce3}")
            with output.open(encoding="utf-8-sig", errors="replace", newline="") as source:
                stack_rows = list(csv.reader(source, skipinitialspace=True))
        reference = [int(row[4], 16) for row in stack_rows
                     if len(row) > 4 and row[:3] == ["Stack", "22589", "45728"]]
        inspected = run(etl2md, "inspect", trace, "--id", evidence[3], "--limit", "192").decode()
        actual = [int(address, 16) for address in re.findall(
            r"^\| \d+ \| (0x[0-9a-f]+) \|$", inspected, re.MULTILINE)]
        assert actual == reference and len(reference) > 1 and actual[0] == int(evidence[2], 16), inspected
        inline = run(etl2md, "inspect", trace, "--id", evidence[1], "--request-stack", "true",
                     "--limit", "64", "--max-depth", "64").decode()
        assert f"Sample: {evidence[1]} | Inline StackWalk: E" in inline, inline
        assert [int(address, 16) for address in re.findall(
            r"^\| (0x[0-9a-f]+) \|", inline, re.MULTILINE)] == reference, inline
        tree = run(etl2md, "query", trace, "--view", "cpu.calltree", "--max-depth", "64",
                   "--limit", "64", *sample_args).decode()
        nodes = re.findall(r"^\| \d+ \| \d+ \| \d+ \| [EPT]\d+ \| (0x[0-9a-f]+) "
                           r"\| (\d+) \| (\d+) \| E\d+ \| S\d+ \|$", tree, re.MULTILINE)
        expected = [(address, 1, index == len(reference) - 1)
                    for index, address in enumerate(reversed(reference))]
        assert [(int(address, 16), int(inclusive), int(self_count))
                for address, inclusive, self_count in nodes] == expected, tree
        print(f"Matched all {len(reference)} inline frames with xperf and the corresponding call tree.")

        # Compare the first cached user stack for the same workload against its
        # terminal xperf definition. The xperf dump prints the target sample
        # timestamp, rather than the reference record's header timestamp.
        cached = next(row for row in stack_rows if len(row) == 5 and
                      row[:3] == ["StackWalkRef/User", "185420", "45728"])
        definition = next(row for row in stack_rows if len(row) > 3 and
                          row[0] == "StackWalkDef/Rundown" and row[2] == cached[4])
        reference = [int(address, 16) for address in definition[3:] if address.strip()]
        events = run(etl2md, "query", trace, "--view", "events", "--sample-tid", "45728",
                     "--from-ns", "185419000", "--to-ns", "185422000").decode()
        evidence = re.search(r"^\| (E\d+) \| 185420\d{3} .*? \| 45728 \| (0x[0-9a-f]+) "
                             r"\| (S\d+) \|", events, re.MULTILINE)
        assert evidence, events
        inspected = run(etl2md, "inspect", trace, "--id", evidence[3], "--limit", "192").decode()
        actual = [int(address, 16) for address in re.findall(
            r"^\| \d+ \| (0x[0-9a-f]+) \|$", inspected, re.MULTILINE)]
        assert re.search(r"StackWalk: E\d+ \| Cache definition: E\d+", inspected), inspected
        assert actual == reference and len(reference) > 1 and actual[0] == int(evidence[2], 16), inspected
        cached_source = run(etl2md, "inspect", trace, "--id", evidence[1], "--request-stack", "true",
                            "--limit", "64", "--max-depth", "64").decode()
        assert re.search(r"StackWalk: E\d+ \| Cache definition: E\d+", cached_source), cached_source
        assert [int(address, 16) for address in re.findall(
            r"^\| (0x[0-9a-f]+) \|", cached_source, re.MULTILINE)] == reference, cached_source
        print(f"Matched all {len(reference)} keyed user frames and retained both evidence events.")

        # The same workload has a kernel sample with two keyed fragments at
        # the same target timestamp and CPU.
        split_args = ("--sample-tid", "45728", "--from-ns", "197418000",
                      "--to-ns", "197421000")
        split_frames = []
        for kind in ("Kernel", "User"):
            [fragment] = [row for row in stack_rows if len(row) == 5 and
                          row[:4] == [f"StackWalkRef/{kind}", "197419", "45728", "9"]]
            [definition] = [row for row in stack_rows if len(row) > 3 and
                            row[0] == "StackWalkDef/Rundown" and row[2] == fragment[4]]
            split_frames.extend(int(address, 16) for address in definition[3:]
                                if address.strip())
        split_events = run(etl2md, "query", trace, "--view", "events", *split_args).decode()
        split = re.search(r"^\| (E\d+) \| 197419\d{3} .*? \| 45728 \| (0x[0-9a-f]+) "
                          r"\| (S\d+) \|", split_events, re.MULTILINE)
        assert split and int(split[2], 16) == split_frames[0], split_events
        split_inspected = run(etl2md, "inspect", trace, "--id", split[3],
                              "--limit", "192").decode()
        actual = [int(address, 16) for address in re.findall(
            r"^\| \d+ \| (0x[0-9a-f]+) \|$", split_inspected, re.MULTILINE)]
        assert actual == split_frames, split_inspected
        stack_evidence = re.search(
            r"StackWalk: (E\d+) \| Cache definition: (E\d+) \| User StackWalk: (E\d+) "
            r"\| User cache definition: (E\d+)", split_inspected)
        assert stack_evidence and len(set(stack_evidence.groups())) == 4, split_inspected
        split_source = run(etl2md, "inspect", trace, "--id", split[1], "--request-stack", "true",
                           "--limit", "64", "--max-depth", "64").decode()
        assert stack_evidence[0] in split_source, split_source
        assert [int(address, 16) for address in re.findall(
            r"^\| (0x[0-9a-f]+) \|", split_source, re.MULTILINE)] == split_frames, split_source
        split_tree = run(etl2md, "query", trace, "--view", "cpu.calltree", "--max-depth", "64",
                         "--limit", "64", *split_args).decode()
        split_nodes = re.findall(r"^\| \d+ \| \d+ \| \d+ \| [EPT]\d+ \| (0x[0-9a-f]+) "
                                 r"\| (\d+) \| (\d+) \| E\d+ \| S\d+ \|$",
                                 split_tree, re.MULTILINE)
        assert [(int(address, 16), int(inclusive), int(own))
                for address, inclusive, own in split_nodes] == [
                    (address, 1, i == len(split_frames) - 1)
                    for i, address in enumerate(reversed(split_frames))], split_tree
        print(f"Matched all {len(split_frames)} joined kernel/user frames with xperf.")

        with tempfile.TemporaryDirectory(prefix="etl2md-xperf-module-") as temporary:
            output = pathlib.Path(temporary) / "images.csv"
            run(xperf, "-i", trace, "-o", output, "-a", "dumper", "-provider",
                "{2cb15d1d-5fc1-11d2-abe1-00a0c911f518}")
            with output.open(encoding="utf-8-sig", errors="replace", newline="") as source:
                image = next(row for row in csv.reader(source, skipinitialspace=True)
                             if len(row) > 10 and row[0] == "I-DCStart" and row[2] == names[0][2]
                             and row[10].endswith(r"\coreclr.dll"))
            modules = run(etl2md, "query", trace, "--view", "modules",
                          "--process", process[1]).decode()
            mapping = re.search(rf"^\| (M\d+) \| {process[1]} \| 106800 \| (0x[0-9a-f]+) "
                                r"\| (\d+) \| .*?coreclr\.dll \| (\d+) \| rundown-start "
                                r"\| .*? \| (0x[0-9a-f]+) \| (0x[0-9a-f]+) \| E\d+",
                                modules, re.MULTILINE)
            assert mapping, modules
            base, end = int(image[3], 16), int(image[4], 16)
            assert int(mapping[2], 16) == base and int(mapping[3]) == end - base, mapping[0]
            assert abs(int(mapping[4]) - int(image[1]) * 1000) <= 1000, mapping[0]
            assert (int(mapping[5], 16), int(mapping[6], 16)) == (int(image[6], 16), int(image[5], 16))
            keyed_args = ("--sample-tid", "45728", "--from-ns", "185419000", "--to-ns", "185422000")
            selected = run(etl2md, "query", trace, "--module", mapping[1], *keyed_args).decode()
            sample_id = re.search(r"^\| (E\d+) \| 185420\d{3} .*? \| 45728 \| (0x[0-9a-f]+) "
                                  r"\| S\d+ \|", selected, re.MULTILINE)
            assert sample_id and "Matched: 1 | Returned: 1" in selected, selected
            detail = run(etl2md, "inspect", trace, "--id", sample_id[1]).decode()
            assert f"{mapping[1]} + {int(sample_id[2], 16) - base:#x}" in detail, detail
            exported = pathlib.Path(temporary) / "exported"
            run(etl2md, "export", trace, "--out", exported, "--module", mapping[1], *keyed_args)
            manifest = json.loads((exported / "manifest.json").read_bytes())
            assert manifest["items"] == 1
            assert f"| {sample_id[1]} |" in (exported / manifest["parts"][0]["file"]).read_text()
            index_file = pathlib.Path(temporary) / "capture.etli"
            run(etl2md, "index", trace, "--out", index_file)
            assert run(etl2md, "inspect", index_file, "--id", sample_id[1]).decode() == detail
            assert run(etl2md, "inspect", index_file, "--id", evidence[3], "--limit", "192").decode() == inspected
            assert run(etl2md, "query", index_file, "--view", "modules", "--process",
                       process[1]).decode() == modules
            assert run(etl2md, "inspect", index_file, "--storage", "disk", "--id",
                       evidence[3], "--limit", "192").decode() == inspected
            assert run(etl2md, "inspect", index_file, "--storage", "disk", "--id",
                       split[3], "--limit", "192").decode() == split_inspected
        print("Matched the CoreCLR image range, build fields and a linked sample with xperf.")


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
