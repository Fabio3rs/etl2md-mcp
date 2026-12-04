import csv
import math
import pathlib
import re
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=40).stdout


def reference(source):
    pending = {}
    rows = []
    kinds = {"DiskRead": "Read", "DiskWrite": "Write", "DiskFlush": "Flush"}
    for row in csv.reader(source, skipinitialspace=True):
        if len(row) < 6 or not row[1].isdigit() or row[0].removesuffix("Init") not in kinds:
            continue
        name, time, _, tid, cpu, irp = row[:6]
        time, tid, cpu = map(int, (time, tid, cpu))
        if name.endswith("Init") and name[:-4] in kinds:
            pending[irp] = None if irp in pending else (name[:-4], time, tid)
        elif name in kinds:
            start = pending.pop(irp, None)
            if start is not None and (start[0] != name or start[2] != tid):
                start = None
            flush = name == "DiskFlush"
            disk = int(row[7 if flush else 9])
            size = "N/A" if flush else str(int(row[7], 16))
            rows.append((time, kinds[name], disk, size, start[1] if start else None, cpu, tid))
    return rows


def main(exe, xperf, trace):
    with tempfile.TemporaryDirectory(prefix="etl2md-disk-") as folder:
        dump = pathlib.Path(folder) / "disk.csv"
        run(xperf, "-i", trace, "-o", dump, "-a", "dumper", "-provider",
            "{3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c}")
        with dump.open(encoding="utf-8-sig", errors="replace", newline="") as source:
            expected = reference(source)

        selection = ["--view", "disk.io", "--limit", "500", "--max-bytes", "65536"]
        cursor = []
        original = None
        actual = []
        while True:
            page = run(exe, "query", trace, *selection, *cursor).decode()
            if original is None:
                original = page
            for match in re.finditer(
                r"^\| (\d+) \| (Read|Write|Flush) \| (\d+) \| (\d+|N/A) \| "
                r"(\d+|N/A) \| (\d+|N/A) \| (\d+) \| (\d+|N/A) \| "
                r"[^\n]+ \| (E\d+|N/A) \| (E\d+) \|$", page, re.M
            ):
                actual.append(match.groups())
            next_cursor = re.search(r"^Next cursor: (.+)$", page, re.M)
            if next_cursor is None:
                break
            cursor = ["--cursor", next_cursor[1]]

        assert len(actual) == len(expected) > 0, (len(actual), len(expected), original.split("\n\n")[0])
        assert len({row[-1] for row in actual}) == len(actual), "Paginated evidence duplicated"
        assert {row[1] for row in actual} == {"Read", "Write", "Flush"}
        for row, ref in zip(actual, expected):
            end, kind, disk, size, start, elapsed, cpu, tid, first, _ = row
            ref_end, ref_kind, ref_disk, ref_size, ref_start, ref_cpu, ref_tid = ref
            assert abs(int(end) - ref_end * 1000) <= 1000, (row, ref)
            assert (kind, int(disk), size, int(cpu)) == (
                ref_kind, ref_disk, ref_size, ref_cpu), (row, ref)
            assert tid == str(ref_tid), (row, ref)
            if ref_start is None:
                assert (start, elapsed, first) == ("N/A", "N/A", "N/A"), (row, ref)
            else:
                assert start != "N/A" and abs(int(start) - ref_start * 1000) <= 1000, (row, ref)
                assert int(elapsed) == int(end) - int(start) and first.startswith("E"), row

        index = pathlib.Path(folder) / "disk.etli"
        run(exe, "index", trace, "--out", index)
        with index.open("rb") as source:
            assert source.read(8) == b"ETL2MDI4"
        assert run(exe, "query", index, "--storage", "disk", *selection).decode() == original
        left, right, width = 80_000_000, 240_000_000, 20_000_000
        reference_bursts = []
        for start in range(left, right, width):
            sizes = [int(size) for time, kind, _, size, *_ in expected
                     if kind == "Write" and start <= time * 1000 < start + width]
            if sum(sizes) * 1000 >= width:  # At least 1,000,000 bytes/s.
                reference_bursts.append((start, start + width, len(sizes), sum(sizes)))
        findings = run(exe, "query", index, "--storage", "disk", "--view", "findings",
                       "--rule", "disk.write.rate.v1", "--threshold", "1000000",
                       "--min-samples", "1", "--bucket", "20ms",
                       "--from-ns", str(left), "--to-ns", str(right)).decode()
        bursts = [tuple(map(int, row)) for row in re.findall(
            r"^\| (\d+) \| (\d+) \| (\d+) \| (\d+) \| [\d.]+ \| E\d+ \| E\d+ \|$",
            findings, re.MULTILINE)]
        assert bursts == reference_bursts and bursts, (bursts, reference_bursts, findings)
        # Anchor the independent latency calculation at completion time.
        width = 20_000_000
        ranks = ["--view", "timeline", "--metric", "disk.write.ns", "--bucket", "20ms",
                 "--group-by", "device", "--metrics", "count,observed,p50,p95,p99,max",
                 "--sort", "p99:desc", "--limit", "10"]
        ranked = run(exe, "query", trace, *ranks).decode()
        assert run(exe, "query", index, "--storage", "disk", *ranks).decode() == ranked
        groups = {}
        for time, kind, device, _, start, *_ in expected:
            if kind == "Write":
                end_ns = time * 1000
                key = (end_ns // width * width, device)
                groups.setdefault(key, []).append((end_ns, start))
        confirmed = 0
        previous = math.inf
        for row in re.findall(r"^\| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| "
                              r"(\d+) \| (\d+) \| (\d+) \| (\d+) \| (E\d+) \| (E\d+) \|$",
                              ranked, re.MULTILINE):
            start, stop, device, count, paired, p50, p95, p99, maximum = map(int, row[:9])
            assert p99 <= previous, ranked
            previous = p99
            # The CSV timestamps are quantized to microseconds. A completion
            # near either boundary can legitimately fall in a different bucket.
            if any(kind == "Write" and disk == device and
                   min(abs(time * 1000 - start), abs(time * 1000 - stop)) <= 1000
                   for time, kind, disk, *_ in expected):
                continue
            values = groups[start, device]
            durations = sorted(end - first * 1000 for end, first in values if first is not None)
            assert count == len(values) and paired == len(durations), row
            reference_ranks = [durations[math.ceil(paired * percentile) - 1]
                               for percentile in (0.5, 0.95, 0.99, 1)]
            assert all(abs(a - b) <= 1000 for a, b in zip((p50, p95, p99, maximum), reference_ranks)), row
            assert any((first, last) == row[9:] and int(elapsed) == p99
                       for end, kind, disk, _, _, elapsed, *_, first, last in actual
                       if kind == "Write" and int(disk) == device and start <= int(end) < stop
                       and elapsed != "N/A"), row
            confirmed += 1
        assert confirmed > 0, ranked
        print(f"Matched {confirmed} ranked disk latency windows with xperf.")
        print(f"Matched {len(actual)} disk completions with xperf, including "
              f"{sum(row[4] != 'N/A' for row in actual)} paired starts.")


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
